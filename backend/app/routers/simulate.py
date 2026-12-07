"""
simulate.py — Threat Lab: inject fake CloudTrail events to prove detection works.

A scenario builds a realistic CloudTrail event for a risky API call and feeds it through the
SAME detection rules the real pipeline uses (monitoring/rules.py). If a rule fires, a real
alert is stored (marked source="simulation") and sent to every notification channel — so the
Threat Lab tests detection, the alert feed, remediation and notifications end to end.
Nothing in AWS is touched until someone clicks Auto-remediate.

  GET  /api/simulate/scenarios
  POST /api/simulate/trigger/{rule_type}[?target_name=...]
"""

from __future__ import annotations

import json
import logging
from typing import Callable, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth import authorize_rw
from app.database import get_db
from app.models import AuditLog, NotificationChannel, User
from app.monitoring.rules import evaluate_event
from app.monitoring.service import SEVERITY_RANK, link_resource, raise_alert

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/simulate", tags=["Threat Simulation"], dependencies=[Depends(authorize_rw)])

_TIME = "2026-11-01T04:00:00Z"


def _base(source: str, name: str, region: str = "us-east-1", **extra) -> dict:
    return {"eventVersion": "1.08", "eventTime": _TIME, "eventSource": source, "eventName": name, "awsRegion": region, **extra}


# ── Event builders: target name -> CloudTrail event ──────────
def _s3_public(t):
    return _base("s3.amazonaws.com", "PutPublicAccessBlock", sourceIPAddress="198.51.100.42", userAgent="aws-cli/2.15.0",
                 requestParameters={"bucketName": t or "cp-demo-bucket", "PublicAccessBlockConfiguration": {
                     "BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": False, "RestrictPublicBuckets": False}})


def _sg_open(t):
    return _base("ec2.amazonaws.com", "AuthorizeSecurityGroupIngress", sourceIPAddress="203.0.113.15", userAgent="console.ec2.amazonaws.com",
                 requestParameters={"groupId": t or "sg-cp-web-server", "ipPermissions": {"items": [
                     {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}]}})


def _iam_wildcard(t):
    return _base("iam.amazonaws.com", "PutRolePolicy", sourceIPAddress="198.51.100.99",
                 requestParameters={"roleName": t or "cp-app-role", "policyName": "OverlyPermissiveAdmin",
                                    "policyDocument": json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})})


def _encryption_off(t):
    return _base("s3.amazonaws.com", "DeleteBucketEncryption", requestParameters={"bucketName": t or "cp-demo-bucket"})


def _key_created(t):
    return _base("iam.amazonaws.com", "CreateAccessKey", requestParameters={"userName": t or "admin-user"})


def _terminate(t):
    return _base("ec2.amazonaws.com", "TerminateInstances", sourceIPAddress="198.51.100.7",
                 requestParameters={"instancesSet": {"items": [{"instanceId": t or "i-0123456789abcdef0"}]}})


def _imds(t):
    return _base("ec2.amazonaws.com", "ModifyInstanceMetadataOptions",
                 requestParameters={"instanceId": t or "i-0123456789abcdef0", "httpTokens": "optional", "httpEndpoint": "enabled"})


def _versioning(t):
    return _base("s3.amazonaws.com", "PutBucketVersioning",
                 requestParameters={"bucketName": t or "cp-demo-bucket", "VersioningConfiguration": {"Status": "Suspended"}})


def _trust(t):
    return _base("iam.amazonaws.com", "UpdateAssumeRolePolicy",
                 requestParameters={"roleName": t or "cp-app-role",
                                    "policyDocument": json.dumps({"Version": "2012-10-17", "Statement": [
                                        {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]})})


def _admin_attached(t):
    return _base("iam.amazonaws.com", "AttachRolePolicy",
                 requestParameters={"roleName": t or "cp-app-role", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})


def _trail_off(t):
    return _base("cloudtrail.amazonaws.com", "StopLogging", requestParameters={"name": t or "management-events"})


# rule_type -> (builder, title, CloudTrail event, severity, description, default target hint, category)
SCENARIOS: dict[str, tuple[Callable, str, str, str, str, str]] = {
    "s3_public_access_disabled": (_s3_public, "Weaken S3 public access block", "PutPublicAccessBlock", "critical", "Someone turns off Block Public Access on a bucket, which could expose its data.", "S3 bucket name"),
    "sg_open_to_world": (_sg_open, "Open SSH to the internet", "AuthorizeSecurityGroupIngress", "critical", "A security group rule allows port 22 from 0.0.0.0/0, inviting brute-force attacks.", "Security group id"),
    "iam_wildcard_policy": (_iam_wildcard, "Attach an admin wildcard policy", "PutRolePolicy", "critical", "A role is granted Action * on Resource *, which is full account access.", "IAM role name"),
    "encryption_logging_off": (_encryption_off, "Remove S3 encryption", "DeleteBucketEncryption", "high", "Default encryption is deleted from a bucket, so new objects are stored unencrypted.", "S3 bucket name"),
    "privileged_key_created": (_key_created, "Create a long-lived access key", "CreateAccessKey", "high", "A static access key is generated for a privileged user and could leak.", "IAM user name"),
    "ec2_instance_terminated": (_terminate, "Terminate an instance", "TerminateInstances", "high", "Someone terminates an EC2 instance. The workload and its data are gone.", "Instance id"),
    "ec2_imdsv2_disabled": (_imds, "Re-enable IMDSv1 on an instance", "ModifyInstanceMetadataOptions", "critical", "IMDSv2 is made optional again, re-opening SSRF credential theft.", "Instance id"),
    "s3_versioning_suspended": (_versioning, "Suspend S3 versioning", "PutBucketVersioning", "medium", "Versioning is suspended, so overwritten or deleted objects can't be recovered.", "S3 bucket name"),
    "iam_trust_policy_changed": (_trust, "Let anyone assume a role", "UpdateAssumeRolePolicy", "critical", "A role's trust policy is rewritten to trust every principal.", "IAM role name"),
    "iam_admin_policy_attached": (_admin_attached, "Attach AdministratorAccess to a role", "AttachRolePolicy", "critical", "An administrator-level managed policy is attached to a role.", "IAM role name"),
    "cloudtrail_disabled": (_trail_off, "Turn off CloudTrail logging", "StopLogging", "critical", "Audit logging is stopped, which blinds detection and forensics.", "Trail name"),
}


@router.get("/scenarios")
def list_scenarios():
    """What the Threat Lab can simulate (the UI renders its cards from this)."""
    return [
        {"id": rid, "title": title, "event": event, "severity": sev, "description": desc, "target_hint": hint}
        for rid, (_, title, event, sev, desc, hint) in SCENARIOS.items()
    ]


@router.post("/trigger/{rule_type}")
def simulate_threat_event(
    rule_type: str,
    target_name: Optional[str] = None,
    db: Session = Depends(get_db),
    user: User = Depends(authorize_rw),
):
    """Run one scenario through the detection rules and store the resulting alert."""
    scenario = SCENARIOS.get(rule_type)
    if not scenario:
        raise HTTPException(status_code=400, detail=f"Unknown simulation rule: {rule_type}")

    event = scenario[0]((target_name or "").strip() or None)
    detected = next((a for a in evaluate_event(event) if a["rule_name"] == rule_type), None) or next(iter(evaluate_event(event)), None)
    if not detected:
        return {"status": "safe", "message": "The detection rules judged this event safe."}

    resource = link_resource(db, event)
    alert = raise_alert(
        db,
        rule_name=detected["rule_name"],
        severity=detected["severity"],
        detail=detected["detail"],
        raw_event=event,
        resource_id=resource.id if resource else None,
        source="simulation",
        simulated=True,
    )

    db.add(AuditLog(
        actor="threat-simulator", action="simulate", resource_type="alert", resource_id=alert.resource_id,
        detail=f"Simulated attack triggered alert: {alert.rule_name} ({alert.severity}) — started by {user.username}",
    ))
    db.commit()

    rank = SEVERITY_RANK.get(alert.severity, 0)
    channels = [
        c for c in db.query(NotificationChannel).filter(NotificationChannel.enabled.is_(True)).all()
        if rank >= SEVERITY_RANK.get(c.min_severity, 3)
    ]
    return {
        "status": "alert_created",
        "alert_id": alert.id,
        "rule_name": alert.rule_name,
        "severity": alert.severity,
        "detail": alert.detail,
        "linked_resource": resource.name if resource else None,
        "notified_channels": [c.name for c in channels],
    }
