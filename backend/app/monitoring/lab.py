"""
lab.py — "Live fire" Threat Lab: create a REAL vulnerability so you can watch the whole
detect → alert → notify → fix → verify cycle on actual AWS resources.

How it stays safe:
  • It never touches your own resources. It provisions its own disposable victims
    (cp-threatlab-xxxxxx, tagged ThreatLab=true) from the normal hardened templates.
  • Every scenario is reversible and none exposes data (the lab bucket is empty, the lab role
    can't be assumed by anyone, the lab instance has no login key).
  • Irreversible actions (terminate, delete) are not offered here; they stay in the event-only drills.
  • "Clean up" deletes the victims, and the alerts close only because the vulnerable thing is gone.

The alert it raises comes from the live monitor — the same code path as a real misconfiguration —
and stays open until a fresh look at AWS shows the resource is secure again.
"""

from __future__ import annotations

import json
import logging
import secrets
import threading
import time
from dataclasses import dataclass
from typing import Callable

from sqlalchemy.orm import Session

from app.config import settings
from app.models import Alert, AuditLog, Resource, User
from app.monitoring import drift
from app.monitoring.service import OPEN_STATES
from app.provisioners.aws_client import get_account_id, get_aws_client

logger = logging.getLogger(__name__)

LAB_PREFIX = "cp-threatlab"
_launch_lock = threading.Lock()


class LabError(Exception):
    """A lab action couldn't be completed (message is safe to show)."""


def _cfg(res: Resource) -> dict:
    return json.loads(res.config_json) if res.config_json else {}


# ── The attacks (each really changes AWS; each is reversible) ──
def _s3_pab_off(res, cfg):
    get_aws_client("s3", region_name=cfg["region"]).put_public_access_block(
        Bucket=res.name, PublicAccessBlockConfiguration={k: False for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
    return f"Turned off all four Block Public Access settings on bucket '{res.name}'"


def _s3_versioning_off(res, cfg):
    get_aws_client("s3", region_name=cfg["region"]).put_bucket_versioning(Bucket=res.name, VersioningConfiguration={"Status": "Suspended"})
    return f"Suspended versioning on bucket '{res.name}'"


def _s3_logging_off(res, cfg):
    get_aws_client("s3", region_name=cfg["region"]).put_bucket_logging(Bucket=res.name, BucketLoggingStatus={})
    return f"Turned off access logging on bucket '{res.name}'"


def _s3_policy_off(res, cfg):
    get_aws_client("s3", region_name=cfg["region"]).delete_bucket_policy(Bucket=res.name)
    return f"Deleted the HTTPS/TLS bucket policy on '{res.name}'"


def _sg_for(res, cfg):
    ec2 = get_aws_client("ec2", region_name=cfg["region"])
    inst = ec2.describe_instances(InstanceIds=[res.name])["Reservations"][0]["Instances"][0]
    return ec2, inst["SecurityGroups"][0]["GroupId"]


def _sg_world(res, cfg):
    ec2, sg = _sg_for(res, cfg)
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "Threat Lab"}]}])
    return f"Opened SSH (port 22) to the whole internet (0.0.0.0/0) on security group {sg}"


def _imds_off(res, cfg):
    get_aws_client("ec2", region_name=cfg["region"]).modify_instance_metadata_options(InstanceId=res.name, HttpTokens="optional", HttpEndpoint="enabled")
    return f"Made IMDSv2 optional (re-enabled IMDSv1) on instance {res.name}"


def _egress_open(res, cfg):
    ec2, sg = _sg_for(res, cfg)
    ec2.authorize_security_group_egress(GroupId=sg, IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": "Threat Lab"}]}])
    return f"Allowed all outbound traffic again on security group {sg}"


def _iam_wildcard(res, cfg):
    get_aws_client("iam").put_role_policy(
        RoleName=res.name, PolicyName="threatlab-backdoor",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    return f"Added an inline policy granting * on * to role '{res.name}'"


def _iam_admin(res, cfg):
    get_aws_client("iam").attach_role_policy(RoleName=res.name, PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    return f"Attached AdministratorAccess to role '{res.name}'"


def _iam_boundary_off(res, cfg):
    get_aws_client("iam").delete_role_permissions_boundary(RoleName=res.name)
    return f"Removed the permissions boundary from role '{res.name}'"


@dataclass(frozen=True)
class LabScenario:
    id: str
    title: str
    victim: str          # s3 | ec2 | iam
    rule: str            # the alert it must produce
    severity: str
    description: str     # what a real attacker/careless admin achieves
    does: str            # exactly what this lab changes in AWS
    danger: str | None   # honest note about real exposure
    apply: Callable


SCENARIOS: dict[str, LabScenario] = {s.id: s for s in [
    LabScenario("s3_public_access_disabled", "Turn off S3 Block Public Access", "s3", "s3_public_access_disabled", "critical",
                "Without the block, one wrong policy or ACL can publish a bucket's data to the internet.",
                "Disables all four Block Public Access settings on a disposable lab bucket.",
                "The lab bucket is empty and has no public policy, so nothing is actually exposed.", _s3_pab_off),
    LabScenario("s3_versioning_suspended", "Suspend S3 versioning", "s3", "s3_versioning_suspended", "medium",
                "Overwritten or deleted objects can no longer be recovered.",
                "Suspends versioning on the lab bucket.", None, _s3_versioning_off),
    LabScenario("encryption_logging_off", "Turn off S3 access logging", "s3", "encryption_logging_off", "high",
                "Requests to the bucket are no longer audited, so a breach leaves no trail.",
                "Disables server access logging on the lab bucket.", None, _s3_logging_off),
    LabScenario("s3_https_policy_removed", "Delete the S3 HTTPS-only policy", "s3", "s3_https_policy_removed", "high",
                "Plain-HTTP requests (and old TLS versions) are accepted again.",
                "Deletes the bucket policy that denies non-HTTPS requests on the lab bucket.", None, _s3_policy_off),
    LabScenario("sg_open_to_world", "Open SSH to the internet", "ec2", "sg_open_to_world", "critical",
                "Port 22 open to everyone invites brute-force and exploit attempts.",
                "Adds an ingress rule allowing 0.0.0.0/0 on port 22 to the lab instance's security group.",
                "The port is genuinely open to the internet until you secure it. The instance has no login key, so it can't be logged into, but fix it promptly.", _sg_world),
    LabScenario("ec2_imdsv2_disabled", "Re-enable IMDSv1 on an instance", "ec2", "ec2_imdsv2_disabled", "critical",
                "IMDSv1 lets an SSRF bug steal the instance's credentials.",
                "Sets the lab instance's metadata service to optional tokens (IMDSv1 allowed).", None, _imds_off),
    LabScenario("ec2_egress_unrestricted", "Allow all outbound traffic", "ec2", "ec2_egress_unrestricted", "medium",
                "A compromised instance could send data anywhere on any port.",
                "Adds an allow-all outbound rule to the lab instance's security group.", None, _egress_open),
    LabScenario("iam_wildcard_policy", "Grant a role * on *", "iam", "iam_wildcard_policy", "critical",
                "A role with Action * on Resource * is full account access.",
                "Adds an inline policy granting everything to a disposable lab role.",
                "The lab role can only be assumed by EC2 and is attached to no instance, so nobody can use it.", _iam_wildcard),
    LabScenario("iam_admin_policy_attached", "Attach AdministratorAccess to a role", "iam", "iam_admin_policy_attached", "critical",
                "An admin-level managed policy turns any role into a master key.",
                "Attaches the AWS-managed AdministratorAccess policy to the lab role.",
                "The lab role can only be assumed by EC2 and is attached to no instance, so nobody can use it.", _iam_admin),
    LabScenario("iam_boundary_removed", "Remove a permissions boundary", "iam", "iam_boundary_removed", "high",
                "Without its boundary nothing caps how much access the role could be given later.",
                "Removes the permissions boundary from the lab role.", None, _iam_boundary_off),
]}


# ── Victims ──────────────────────────────────────────────────
def lab_resources(db: Session, owner: str | None = None) -> list[Resource]:
    """Disposable lab victims. With `owner`, only the ones that user created."""
    q = db.query(Resource).filter(Resource.status == "active")
    if owner:
        q = q.filter(Resource.created_by == owner)
    return [r for r in q.all() if _cfg(r).get("threat_lab")]


def _create_victim(db: Session, vtype: str, user: User) -> Resource:
    """Provision one disposable, hardened victim through the normal provisioners and track it."""
    suffix = secrets.token_hex(3)
    name = f"{LAB_PREFIX}-{suffix}"
    tags = {"ManagedBy": "SecureDashboard", "ThreatLab": "true"}
    common = {"owner": "threat-lab", "environment": "development", "tags": tags}

    if vtype == "s3":
        from app.provisioners.s3_provisioner import create_s3_bucket
        from app.schemas.s3 import S3CreateRequest
        from app.templates.s3_template import build_merged_config

        merged = build_merged_config(S3CreateRequest(bucket_name=name, region=settings.aws_region, **common))
        result = create_s3_bucket(merged)
        resource_name, arn = result["bucket_name"], result["arn"]
    elif vtype == "ec2":
        from app.provisioners.ec2_provisioner import create_ec2_instance
        from app.schemas.ec2 import EC2CreateRequest
        from app.templates.ec2_template import build_merged_ec2_config

        merged = build_merged_ec2_config(EC2CreateRequest(instance_name=name, region=settings.aws_region, **common))
        result = create_ec2_instance(merged)
        resource_name, arn = result["instance_id"], result["arn"]
        ec2 = get_aws_client("ec2", region_name=merged["region"])
        ec2.get_waiter("instance_running").wait(InstanceIds=[resource_name], WaiterConfig={"Delay": 3, "MaxAttempts": 40})
    elif vtype == "iam":
        from app.provisioners.iam_provisioner import create_iam_role
        from app.schemas.iam import IAMCreateRequest
        from app.templates.iam_template import build_merged_iam_config

        merged = build_merged_iam_config(IAMCreateRequest(role_name=name, **common), get_account_id())
        result = create_iam_role(merged)
        resource_name, arn = result["role_name"], result["arn"]
    else:  # pragma: no cover
        raise LabError(f"Unknown victim type {vtype}")

    merged["threat_lab"] = True
    res = Resource(type=vtype, name=resource_name, aws_arn=arn, config_json=json.dumps(merged), status="active", created_by=user.username)
    db.add(res)
    db.flush()
    db.add(AuditLog(actor=user.username, action="create", resource_type=vtype, resource_id=res.id,
                    detail=f"Threat Lab created a disposable {vtype.upper()} victim '{resource_name}'"))
    db.commit()
    db.refresh(res)
    return res


def ensure_victim(db: Session, vtype: str, user: User) -> tuple[Resource, bool]:
    for r in lab_resources(db, user.username):
        if r.type == vtype:
            return r, False
    return _create_victim(db, vtype, user), True


# ── Launch ───────────────────────────────────────────────────
def launch(db: Session, scenario_id: str, user: User) -> dict:
    sc = SCENARIOS.get(scenario_id)
    if not sc:
        raise LabError(f"Unknown live-fire scenario: {scenario_id}")
    if not _launch_lock.acquire(blocking=False):
        raise LabError("Another Threat Lab action is still running. Wait a moment and try again.")
    try:
        res, created = ensure_victim(db, sc.victim, user)
        cfg = _cfg(res)
        what = sc.apply(res, cfg)
        db.add(AuditLog(actor=user.username, action="simulate", resource_type=res.type, resource_id=res.id,
                        detail=f"Threat Lab (live fire): {what}"))
        db.commit()

        alert = None
        for attempt in range(3):  # give AWS a moment to reflect the change
            drift._scan_resource(db, res)
            alert = (
                db.query(Alert)
                .filter(Alert.resource_id == res.id, Alert.rule_name == sc.rule, Alert.status.in_(OPEN_STATES))
                .order_by(Alert.detected_at.desc())
                .first()
            )
            if alert:
                break
            time.sleep(2)
        if not alert:
            raise LabError("The change was made in AWS but the monitor hasn't detected it yet. Click Scan now on the Monitoring page.")

        return {
            "scenario": sc.id, "title": sc.title, "applied": what,
            "created_victim": created, "victim": {"id": res.id, "type": res.type, "name": res.name},
            "alert_id": alert.id, "rule_name": alert.rule_name, "severity": alert.severity, "detail": alert.detail,
        }
    finally:
        _launch_lock.release()


# ── Clean up ─────────────────────────────────────────────────
class _ThreadTasks:
    """Stand-in for FastAPI's BackgroundTasks: runs slow clean-up (e.g. security group removal) in a thread."""

    def add_task(self, fn, *args, **kwargs):
        threading.Thread(target=fn, args=args, kwargs=kwargs, daemon=True).start()


def cleanup(db: Session, user: User) -> dict:
    """Delete every lab victim. Their alerts close because the vulnerable thing no longer exists."""
    from fastapi import HTTPException

    from app.routers.ec2 import terminate_ec2_instance
    from app.routers.iam import delete_iam_role
    from app.routers.s3 import delete_s3_bucket

    deleted, errors = [], []
    for res in lab_resources(db, user.username):
        try:
            if res.type == "s3":
                delete_s3_bucket(res.id, db, user)
            elif res.type == "ec2":
                terminate_ec2_instance(res.id, _ThreadTasks(), db, user)
            elif res.type == "iam":
                delete_iam_role(res.id, db, user)
            deleted.append(res.name)
        except HTTPException as e:
            errors.append(f"{res.name}: {e.detail}")
        except Exception as e:  # keep going so one failure doesn't strand the rest
            errors.append(f"{res.name}: {str(e)[:160]}")
            continue

        for a in db.query(Alert).filter(Alert.resource_id == res.id, Alert.status.in_(OPEN_STATES)).all():
            a.status = "resolved"
        db.add(AuditLog(actor=user.username, action="resolve", resource_type=res.type, resource_id=res.id,
                        detail=f"Threat Lab victim '{res.name}' deleted; its alerts closed because the vulnerable resource no longer exists"))
        db.commit()
    return {"deleted": deleted, "errors": errors}
