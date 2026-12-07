"""
drift.py — Live monitor: compares every tracked resource in AWS against the secure
configuration it was provisioned with, and raises an alert for anything that was
misconfigured, weakened, stopped, terminated or deleted.

It needs no CloudTrail setup: the backend simply re-reads the resources on a timer
(MONITOR_INTERVAL_SECONDS, default 5 minutes) or when someone clicks "Scan now".
CloudTrail + Lambda (infra/) remains the optional event-driven path for near-instant alerts
and for resources the dashboard doesn't track.
"""

from __future__ import annotations

import hashlib
import json
import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from app.config import settings
from app.database import SessionLocal
from app.models import Alert, AuditLog, Resource
from app.monitoring.service import OPEN_STATES, raise_alert
from app.provisioners.aws_client import get_aws_client

logger = logging.getLogger(__name__)

ADMIN_POLICY_NAMES = ("AdministratorAccess", "PowerUserAccess", "IAMFullAccess")


@dataclass
class Finding:
    rule: str
    severity: str
    detail: str
    key: str = ""                      # distinguishes several findings of the same rule on one resource
    evidence: dict = field(default_factory=dict)


def _code(e: ClientError) -> str:
    return str(e.response.get("Error", {}).get("Code", ""))


def _norm(value):
    """Normalise a policy document so cosmetic differences (str vs [str], ordering) don't look like drift."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if k in ("Action", "NotAction", "Resource", "NotResource") and isinstance(v, str):
                v = [v]
            out[k] = _norm(v)
        return out
    if isinstance(value, list):
        items = [_norm(v) for v in value]
        return sorted(items, key=lambda x: json.dumps(x, sort_keys=True, default=str))
    return value


def _same_policy(a, b) -> bool:
    return json.dumps(_norm(a), sort_keys=True, default=str) == json.dumps(_norm(b), sort_keys=True, default=str)


def _digest(doc) -> str:
    return hashlib.sha256(json.dumps(_norm(doc), sort_keys=True, default=str).encode()).hexdigest()[:12]


# ═════════════════════════════════════════════════════════════
# S3
# ═════════════════════════════════════════════════════════════
def scan_s3(res: Resource, cfg: dict) -> list[Finding]:
    name = res.name
    s3 = get_aws_client("s3", region_name=cfg.get("region", "us-east-1"))
    out: list[Finding] = []

    try:
        s3.head_bucket(Bucket=name)
    except ClientError as e:
        code = _code(e)
        if code in ("404", "NoSuchBucket", "NotFound"):
            return [Finding("s3_bucket_deleted", "high", f"S3 bucket '{name}' no longer exists in AWS. It was deleted outside the dashboard.")]
        if code in ("403", "AccessDenied"):
            return [Finding("s3_access_lost", "medium", f"The dashboard can no longer access bucket '{name}' (permissions or ownership changed).")]
        raise

    # Public access block
    if cfg.get("block_public_access", True):
        try:
            pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except ClientError as e:
            if _code(e) != "NoSuchPublicAccessBlockConfiguration":
                raise
            pab = {}
        weak = [f for f in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets") if pab.get(f) is not True]
        if weak:
            out.append(Finding("s3_public_access_disabled", "critical",
                               f"Public access blocking on '{name}' is weakened or missing ({', '.join(weak)}). The bucket may be exposed.",
                               evidence={"fields": weak}))

    # Bucket is actually public through its policy
    try:
        if s3.get_bucket_policy_status(Bucket=name).get("PolicyStatus", {}).get("IsPublic"):
            out.append(Finding("s3_bucket_public", "critical", f"The bucket policy on '{name}' makes it publicly accessible."))
    except ClientError as e:
        if _code(e) not in ("NoSuchBucketPolicy", "NoSuchBucket"):
            raise

    # Encryption
    try:
        rules = s3.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
        algo = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
        if cfg.get("encryption_algorithm") == "aws:kms" and algo != "aws:kms":
            out.append(Finding("encryption_logging_off", "high", f"Encryption on '{name}' was downgraded from SSE-KMS to {algo}.", key="encryption-downgrade"))
    except ClientError as e:
        if _code(e) != "ServerSideEncryptionConfigurationNotFoundError":
            raise
        out.append(Finding("encryption_logging_off", "high", f"Default encryption was removed from '{name}'. New objects are stored unencrypted.", key="encryption"))

    # Access logging
    if cfg.get("access_logging_enabled") and not s3.get_bucket_logging(Bucket=name).get("LoggingEnabled"):
        out.append(Finding("encryption_logging_off", "high", f"Access logging was turned off on '{name}'. Requests are no longer audited.", key="logging"))

    # Versioning
    if cfg.get("versioning_enabled") and s3.get_bucket_versioning(Bucket=name).get("Status") != "Enabled":
        out.append(Finding("s3_versioning_suspended", "medium", f"Versioning is no longer enabled on '{name}'. Deleted or overwritten objects can't be recovered."))

    # HTTPS / TLS policy
    wants_https = cfg.get("enforce_https", True)
    wants_tls12 = cfg.get("min_tls_12", False)
    if wants_https or wants_tls12:
        try:
            stmts = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"]).get("Statement", [])
        except ClientError as e:
            if _code(e) != "NoSuchBucketPolicy":
                raise
            stmts = []
        text = json.dumps(stmts)
        if wants_https and "aws:SecureTransport" not in text:
            out.append(Finding("s3_https_policy_removed", "high", f"The HTTPS-only rule on '{name}' is gone. Plain-HTTP requests are accepted again.", key="https"))
        if wants_tls12 and "s3:TlsVersion" not in text:
            out.append(Finding("s3_https_policy_removed", "high", f"The TLS 1.2 minimum on '{name}' is gone.", key="tls12"))

    # ACLs
    if cfg.get("ownership_enforced"):
        try:
            owner = s3.get_bucket_ownership_controls(Bucket=name)["OwnershipControls"]["Rules"][0]["ObjectOwnership"]
        except ClientError as e:
            if _code(e) != "OwnershipControlsNotFoundError":
                raise
            owner = "ObjectWriter"
        if owner != "BucketOwnerEnforced":
            out.append(Finding("s3_acl_enabled", "high", f"Object ACLs are enabled again on '{name}' (ownership = {owner}). Individual objects can be exposed."))
    return out


# ═════════════════════════════════════════════════════════════
# EC2
# ═════════════════════════════════════════════════════════════
def _world_open(perm: dict) -> bool:
    return any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", [])) or any(
        r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", [])
    )


def scan_ec2(res: Resource, cfg: dict) -> list[Finding]:
    iid = res.name
    ec2 = get_aws_client("ec2", region_name=cfg.get("region", "us-east-1"))
    try:
        reservations = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as e:
        if _code(e).startswith("InvalidInstanceID"):
            return [Finding("ec2_instance_terminated", "high", f"EC2 instance {iid} no longer exists. It was terminated outside the dashboard.", key="gone")]
        raise
    if not reservations:
        return [Finding("ec2_instance_terminated", "high", f"EC2 instance {iid} no longer exists.", key="gone")]

    inst = reservations[0]["Instances"][0]
    state = inst["State"]["Name"]
    label = cfg.get("instance_name") or iid
    if state in ("terminated", "shutting-down"):
        return [Finding("ec2_instance_terminated", "high", f"EC2 instance '{label}' ({iid}) was terminated outside the dashboard.", key="gone")]
    if state in ("stopped", "stopping"):
        return [Finding("ec2_instance_stopped", "medium", f"EC2 instance '{label}' ({iid}) is {state}.")]
    if state != "running":
        return []

    out: list[Finding] = []

    meta = inst.get("MetadataOptions")  # always present on real AWS
    if cfg.get("imdsv2_required", True) and meta and meta.get("HttpTokens") != "required":
        out.append(Finding("ec2_imdsv2_disabled", "critical", f"IMDSv2 is no longer required on '{label}' ({iid}). IMDSv1 allows SSRF credential theft."))

    group_ids = [g["GroupId"] for g in inst.get("SecurityGroups", [])]
    if group_ids:
        for sg in ec2.describe_security_groups(GroupIds=group_ids)["SecurityGroups"]:
            gid = sg["GroupId"]
            for perm in sg.get("IpPermissions", []):
                if _world_open(perm):
                    proto = perm.get("IpProtocol")
                    ports = "all ports" if proto == "-1" else f"{perm.get('FromPort')}-{perm.get('ToPort')}/{proto}"
                    out.append(Finding(
                        "sg_open_to_world", "critical",
                        f"Security group {gid} on '{label}' allows the whole internet in on {ports}.",
                        key=f"{gid}:{ports}",
                        evidence={"group_id": gid, "protocol": proto, "from_port": perm.get("FromPort"), "to_port": perm.get("ToPort")},
                    ))
            if cfg.get("restrict_egress") and any(
                p.get("IpProtocol") == "-1" and _world_open(p) for p in sg.get("IpPermissionsEgress", [])
            ):
                out.append(Finding("ec2_egress_unrestricted", "medium",
                                   f"Outbound traffic on security group {gid} is unrestricted again.", key=gid, evidence={"group_id": gid}))

    if cfg.get("termination_protection"):
        attr = ec2.describe_instance_attribute(InstanceId=iid, Attribute="disableApiTermination")
        if not attr["DisableApiTermination"]["Value"]:
            out.append(Finding("ec2_termination_protection_removed", "medium", f"Termination protection was removed from '{label}' ({iid})."))

    if cfg.get("assign_public_ip", True) is False and inst.get("PublicIpAddress"):
        out.append(Finding("ec2_public_ip_unexpected", "high", f"'{label}' ({iid}) is meant to be private but now has public IP {inst['PublicIpAddress']}."))

    if cfg.get("iam_instance_profile") and not inst.get("IamInstanceProfile"):
        out.append(Finding("ec2_instance_profile_removed", "medium", f"The IAM instance profile was detached from '{label}' ({iid})."))
    return out


# ═════════════════════════════════════════════════════════════
# IAM
# ═════════════════════════════════════════════════════════════
def _allows_everything(doc: dict) -> bool:
    for stmt in doc.get("Statement", []):
        actions = stmt.get("Action", [])
        resources = stmt.get("Resource", [])
        actions = [actions] if isinstance(actions, str) else actions
        resources = [resources] if isinstance(resources, str) else resources
        if stmt.get("Effect") == "Allow" and "*" in actions and "*" in resources:
            return True
    return False


def has_open_trust(trust: dict) -> bool:
    """A trust-policy statement that lets any principal assume the role, with no condition guarding it."""
    for s in trust.get("Statement", []):
        if s.get("Effect") != "Allow" or s.get("Condition"):
            continue
        principal = s.get("Principal")
        aws = principal.get("AWS") if isinstance(principal, dict) else None
        aws = [aws] if isinstance(aws, str) else (aws or [])
        if principal == "*" or "*" in aws:
            return True
    return False


def scan_iam(res: Resource, cfg: dict) -> list[Finding]:
    role_name = res.name
    iam = get_aws_client("iam")
    out: list[Finding] = []

    try:
        role = iam.get_role(RoleName=role_name)["Role"]
    except ClientError as e:
        if _code(e) == "NoSuchEntity":
            return [Finding("iam_role_deleted", "medium", f"IAM role '{role_name}' no longer exists. It was deleted outside the dashboard.")]
        raise

    # Trust policy
    expected_trust = cfg.get("trust_policy")
    actual_trust = role.get("AssumeRolePolicyDocument", {})
    imported = bool(cfg.get("imported"))
    changed = bool(expected_trust) and "<YOUR_ACCOUNT_ID>" not in json.dumps(expected_trust) and not _same_policy(expected_trust, actual_trust)
    # An imported role that already trusts everyone is a finding even though nothing "changed".
    if changed or (imported and has_open_trust(actual_trust)):
        wide = any(
            s.get("Principal") == "*" or (isinstance(s.get("Principal"), dict) and "*" in str(s["Principal"].get("AWS", "")))
            for s in actual_trust.get("Statement", [])
        )
        out.append(Finding(
            "iam_trust_policy_changed", "critical" if wide else "high",
            f"The trust policy of role '{role_name}' " + ("was changed" if changed else "is open") + (" and allows ANY principal to assume it." if wide else "."),
            key=_digest(actual_trust),
        ))

    # Permissions boundary
    if cfg.get("permissions_boundary") and not role.get("PermissionsBoundary"):
        out.append(Finding("iam_boundary_removed", "high", f"The permissions boundary was removed from role '{role_name}'."))

    # Inline policies
    expected_name = f"{role_name}-policy"
    expected_doc = cfg.get("policy_document")
    names = iam.list_role_policies(RoleName=role_name).get("PolicyNames", [])
    if expected_doc:
        if expected_name not in names:
            out.append(Finding("iam_policy_modified", "high", f"The permissions policy of role '{role_name}' was deleted.", key="missing"))
        else:
            actual = iam.get_role_policy(RoleName=role_name, PolicyName=expected_name)["PolicyDocument"]
            if not _same_policy(expected_doc, actual):
                sev_rule = ("iam_wildcard_policy", "critical") if _allows_everything(actual) else ("iam_policy_modified", "high")
                out.append(Finding(sev_rule[0], sev_rule[1], f"The permissions policy of role '{role_name}' was edited and no longer matches what was provisioned.",
                                   key=_digest(actual), evidence={"policy_name": expected_name}))
    baseline_inline = cfg.get("baseline_inline") or {}  # imported roles: policies that existed at import
    for pname in names:
        if pname == expected_name:
            continue
        doc = iam.get_role_policy(RoleName=role_name, PolicyName=pname)["PolicyDocument"]
        if pname in baseline_inline and not _allows_everything(doc):
            if not _same_policy(baseline_inline[pname], doc):
                out.append(Finding("iam_policy_modified", "high", f"The inline policy '{pname}' on role '{role_name}' was edited after it was added to monitoring.",
                                   key=f"changed:{pname}:{_digest(doc)}", evidence={"policy_name": pname}))
            continue
        if _allows_everything(doc):
            out.append(Finding("iam_wildcard_policy", "critical", f"Role '{role_name}' has an inline policy '{pname}' granting * on *.", key=pname, evidence={"policy_name": pname}))
        else:
            out.append(Finding("iam_policy_modified", "high", f"Role '{role_name}' has an unexpected inline policy '{pname}'.", key=f"extra:{pname}", evidence={"policy_name": pname}))

    # Attached managed policies (the dashboard attaches none to these roles)
    baseline_attached = cfg.get("baseline_attached") or []
    for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=role_name):
        for pol in page.get("AttachedPolicies", []):
            arn, pname = pol["PolicyArn"], pol["PolicyName"]
            if arn in baseline_attached and pname not in ADMIN_POLICY_NAMES:
                continue
            if pname in ADMIN_POLICY_NAMES:
                out.append(Finding("iam_admin_policy_attached", "critical", f"Administrator-level policy '{pname}' is attached to role '{role_name}'.", key=arn, evidence={"policy_arn": arn}))
            else:
                out.append(Finding("iam_policy_attached", "medium", f"Managed policy '{pname}' was attached to role '{role_name}'.", key=arn, evidence={"policy_arn": arn}))
    return out


SCANNERS = {"s3": scan_s3, "ec2": scan_ec2, "iam": scan_iam}

# ═════════════════════════════════════════════════════════════
# Orchestration
# ═════════════════════════════════════════════════════════════
_scan_lock = threading.Lock()
STATUS: dict = {
    "last_run_at": None, "last_duration_ms": None, "last_trigger": None,
    "checked": 0, "problems": 0, "new_alerts": 0, "resolved": 0, "errors": [],
    "running": False, "next_run_at": None,
}


def fingerprint(resource_id: str, f: Finding) -> str:
    return f"drift:{resource_id}:{f.rule}:{f.key}"[:190]


def _scan_resource(db, res: Resource) -> tuple[list[str], int, str | None]:
    """Scan one resource. Returns (fingerprints seen, new alerts, error)."""
    cfg = json.loads(res.config_json) if res.config_json else {}
    scanner = SCANNERS.get(res.type)
    if not scanner:
        return [], 0, None
    try:
        findings = scanner(res, cfg)
    except Exception as e:  # an AWS hiccup must not look like "all clear" nor like an attack
        return [], 0, f"{res.type} {res.name}: {str(e)[:160]}"

    new = 0
    seen = []
    for f in findings:
        fp = fingerprint(res.id, f)
        seen.append(fp)
        event = {
            "drift": True,
            "rule": f.rule,
            "key": f.key,
            "resource": {"id": res.id, "type": res.type, "name": res.name, "region": cfg.get("region")},
            "evidence": f.evidence,
        }
        lab = bool(cfg.get("threat_lab"))
        created = raise_alert(
            db, rule_name=f.rule, severity=f.severity, detail=f.detail, raw_event=event,
            resource_id=res.id, source="threat_lab" if lab else "live_scan", fingerprint=fp, simulated=lab,
        )
        new += 1 if created else 0
        if f.rule == "s3_bucket_deleted" and res.status == "active":
            res.status = "deleted"
            db.add(AuditLog(
                actor=res.created_by,
                action="delete",
                resource_type=res.type,
                resource_id=res.id,
                detail=f"Live monitor removed '{res.name}' from inventory after confirming it was deleted in AWS.",
            ))
            db.commit()
    return seen, new, None


def _auto_resolve(db, res: Resource, seen: list[str]) -> int:
    """Alerts for problems that no longer exist (someone fixed them) are marked resolved."""
    resolved = 0
    stale = (
        db.query(Alert)
        .filter(Alert.resource_id == res.id, Alert.source.in_(("live_scan", "threat_lab")), Alert.status.in_(OPEN_STATES))
        .all()
    )
    for a in stale:
        if a.fingerprint and a.fingerprint not in seen:
            a.status = "resolved"
            db.add(AuditLog(actor="live-monitor", action="resolve", resource_type=res.type, resource_id=res.id,
                            detail=f"Alert '{a.rule_name}' resolved automatically: the problem is no longer present on {res.name}"))
            resolved += 1
    if resolved:
        db.commit()
    return resolved


def verify_alert(db, alert: Alert, attempts: int = 3, delay: float = 1.5) -> tuple[bool, str | None]:
    """
    Is the problem behind this alert STILL present in AWS right now?
    Returns (still_present, detail). Re-reads the resource a few times, because some AWS
    changes (IAM especially) take a moment to become visible.
    Raises if the resource can't be inspected, so a failed check is never mistaken for "secure".
    """
    res = alert.resource
    scanner = SCANNERS.get(res.type) if res else None
    if not res or not scanner:
        raise ValueError("This alert isn't linked to a resource the dashboard can inspect.")
    cfg = json.loads(res.config_json) if res.config_json else {}

    present: list[Finding] = []
    for i in range(max(1, attempts)):
        findings = scanner(res, cfg)
        if alert.fingerprint and alert.fingerprint.startswith("drift:"):
            present = [f for f in findings if fingerprint(res.id, f) == alert.fingerprint]
        else:  # alerts that came from CloudTrail events: match by rule
            present = [f for f in findings if f.rule == alert.rule_name]
        if not present:
            return False, None
        if i < attempts - 1:
            time.sleep(delay)
    return True, present[0].detail


def run_scan(trigger: str = "scheduled") -> dict:
    """Check every active tracked resource. Safe to call from a thread; returns a summary."""
    if not _scan_lock.acquire(blocking=False):
        return {"skipped": True, "reason": "A scan is already running."}
    started = time.monotonic()
    STATUS["running"] = True
    db = SessionLocal()
    checked = new_alerts = resolved = 0
    errors: list[str] = []
    problems = 0
    try:
        for res in db.query(Resource).filter(Resource.status == "active").all():
            seen, new, error = _scan_resource(db, res)
            checked += 1
            if error:
                errors.append(error)
                continue
            problems += len(seen)
            new_alerts += new
            resolved += _auto_resolve(db, res, seen)
        STATUS.update({
            "last_run_at": datetime.now(timezone.utc), "last_duration_ms": int((time.monotonic() - started) * 1000),
            "last_trigger": trigger, "checked": checked, "problems": problems, "new_alerts": new_alerts,
            "resolved": resolved, "errors": errors[:10],
        })
        logger.info("Live scan (%s): %d checked, %d problems, %d new alerts, %d resolved, %d errors",
                    trigger, checked, problems, new_alerts, resolved, len(errors))
        return {"skipped": False, "checked": checked, "problems": problems, "new_alerts": new_alerts, "resolved": resolved, "errors": errors[:10]}
    finally:
        db.close()
        STATUS["running"] = False
        _scan_lock.release()


def set_next_run(seconds: int | None) -> None:
    STATUS["next_run_at"] = (datetime.now(timezone.utc) + timedelta(seconds=seconds)) if seconds else None


def status_snapshot() -> dict:
    return {
        **STATUS,
        "enabled": settings.monitor_interval_seconds > 0,
        "interval_seconds": settings.monitor_interval_seconds,
    }
