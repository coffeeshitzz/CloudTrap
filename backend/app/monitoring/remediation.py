"""
remediation.py — One-click fixes for alerts raised on resources the dashboard provisioned.

Each fix restores the secure configuration stored when the resource was created, so it
puts back exactly what was provisioned. Things that can't be undone (a terminated
instance, a deleted bucket or role) raise NotRemediable with advice instead.
"""

from __future__ import annotations

import json
import logging

from botocore.exceptions import ClientError

from app.models import Alert
from app.provisioners.aws_client import get_account_id, get_aws_client
from app.provisioners.iam_provisioner import ensure_boundary_policy
from app.templates.ec2_template import RESTRICTED_EGRESS
from app.templates.iam_template import generate_trust_policy
from app.templates.s3_template import generate_bucket_policy

logger = logging.getLogger(__name__)


class NotRemediable(Exception):
    """The problem can't be fixed automatically (message explains what to do instead)."""


def _cfg(alert: Alert) -> dict:
    res = alert.resource
    return json.loads(res.config_json) if res and res.config_json else {}


def _need_resource(alert: Alert):
    if not alert.resource:
        raise NotRemediable("This alert isn't linked to a resource the dashboard provisioned, so there is no stored baseline to restore. Fix it in the AWS console, then acknowledge the alert.")
    return alert.resource


# ── S3 ───────────────────────────────────────────────────────
def _s3(alert, cfg):
    return get_aws_client("s3", region_name=cfg.get("region", "us-east-1"))


def _fix_s3_public_access(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    _s3(alert, cfg).put_public_access_block(
        Bucket=res.name,
        PublicAccessBlockConfiguration={k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")},
    )
    return f"Re-enabled all four Block Public Access settings on '{res.name}'"


def _merge_https_statements(s3, res, cfg) -> None:
    """Imported buckets keep their own policy: add the secure-transport rule next to the existing statements."""
    wanted = json.loads(generate_bucket_policy({"bucket_name": res.name, "enforce_https": True}))["Statement"]
    try:
        policy = json.loads(s3.get_bucket_policy(Bucket=res.name)["Policy"])
    except ClientError as e:
        if "NoSuchBucketPolicy" not in str(e):
            raise
        policy = {"Version": "2012-10-17", "Statement": []}
    have = {s.get("Sid") for s in policy.get("Statement", [])}
    policy["Statement"] = policy.get("Statement", []) + [s for s in wanted if s["Sid"] not in have]
    s3.put_bucket_policy(Bucket=res.name, Policy=json.dumps(policy))


def _fix_s3_bucket_public(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    s3 = _s3(alert, cfg)
    if cfg.get("imported"):
        raise NotRemediable(
            f"The existing bucket policy on '{res.name}' makes it public. It is your own policy, so the dashboard won't overwrite it. "
            "Edit or remove the public statement in the S3 console, then use Re-check."
        )
    _fix_s3_public_access(alert, ev)
    policy = generate_bucket_policy({**cfg, "bucket_name": res.name})
    if policy:
        s3.put_bucket_policy(Bucket=res.name, Policy=policy)
    else:
        s3.delete_bucket_policy(Bucket=res.name)
    return f"Blocked public access and replaced the bucket policy on '{res.name}' with the secure baseline"


def _fix_s3_encryption_logging(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    s3 = _s3(alert, cfg)
    if ev.get("key") == "logging":
        target = cfg.get("logging_target_bucket") or f"{res.name}-access-logs"
        s3.put_bucket_logging(Bucket=res.name, BucketLoggingStatus={"LoggingEnabled": {"TargetBucket": target, "TargetPrefix": f"{res.name}/"}})
        return f"Re-enabled access logging on '{res.name}' → '{target}'"
    algo = cfg.get("encryption_algorithm", "AES256")
    s3.put_bucket_encryption(
        Bucket=res.name,
        ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": algo}, "BucketKeyEnabled": True}]},
    )
    return f"Re-enabled {algo} default encryption on '{res.name}'"


def _fix_s3_versioning(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    _s3(alert, cfg).put_bucket_versioning(Bucket=res.name, VersioningConfiguration={"Status": "Enabled"})
    return f"Re-enabled versioning on '{res.name}'"


def _fix_s3_policy(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    if cfg.get("imported"):
        _merge_https_statements(_s3(alert, cfg), res, cfg)
        return f"Added the HTTPS-only rule to the existing bucket policy on '{res.name}' (other statements kept)"
    policy = generate_bucket_policy({**cfg, "bucket_name": res.name})
    if not policy:
        raise NotRemediable("This bucket has no policy in its stored baseline.")
    _s3(alert, cfg).put_bucket_policy(Bucket=res.name, Policy=policy)
    return f"Re-applied the HTTPS/TLS bucket policy on '{res.name}'"


def _fix_s3_acl(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    _s3(alert, cfg).put_bucket_ownership_controls(Bucket=res.name, OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]})
    return f"Disabled ACLs again (BucketOwnerEnforced) on '{res.name}'"


# ── EC2 ──────────────────────────────────────────────────────
def _ec2(alert, cfg):
    return get_aws_client("ec2", region_name=cfg.get("region", "us-east-1"))


def _fix_imds(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    _ec2(alert, cfg).modify_instance_metadata_options(InstanceId=res.name, HttpTokens="required", HttpPutResponseHopLimit=1, HttpEndpoint="enabled")
    return f"Required IMDSv2 again on {res.name}"


def _fix_sg_world_open(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    gid = ev.get("group_id")
    if not gid:
        raise NotRemediable("The alert doesn't say which security group to fix. Run a scan to refresh it.")
    ec2 = _ec2(alert, cfg)
    base: dict = {"IpProtocol": ev.get("protocol", "tcp")}
    if base["IpProtocol"] != "-1":
        base["FromPort"], base["ToPort"] = ev.get("from_port"), ev.get("to_port")
    removed = 0
    for ranges in ({"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, {"Ipv6Ranges": [{"CidrIpv6": "::/0"}]}):
        try:
            ec2.revoke_security_group_ingress(GroupId=gid, IpPermissions=[{**base, **ranges}])
            removed += 1
        except ClientError as e:
            if "InvalidPermission.NotFound" not in str(e):
                raise
    return f"Revoked the open-to-internet rule on security group {gid}" if removed else f"The open rule on {gid} was already gone"


def _fix_egress(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    gid = ev.get("group_id")
    ec2 = _ec2(alert, cfg)
    try:
        ec2.revoke_security_group_egress(GroupId=gid, IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    except ClientError as e:
        if "InvalidPermission.NotFound" not in str(e):
            raise
    try:
        ec2.authorize_security_group_egress(GroupId=gid, IpPermissions=[
            {"IpProtocol": p, "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": d}]}
            for p, port, d in RESTRICTED_EGRESS
        ])
    except ClientError as e:
        if "InvalidPermission.Duplicate" not in str(e):
            raise
    return f"Restricted outbound traffic on {gid} to HTTPS, HTTP and DNS"


def _fix_termination_protection(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    _ec2(alert, cfg).modify_instance_attribute(InstanceId=res.name, DisableApiTermination={"Value": True})
    return f"Re-enabled termination protection on {res.name}"


def _fix_instance_profile(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    _ec2(alert, cfg).associate_iam_instance_profile(IamInstanceProfile={"Name": cfg["iam_instance_profile"]}, InstanceId=res.name)
    return f"Re-attached instance profile '{cfg['iam_instance_profile']}' to {res.name}"


def _fix_start(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    _ec2(alert, cfg).start_instances(InstanceIds=[res.name])
    return f"Started instance {res.name}"


def _cannot_undo(what: str, advice: str):
    def _raise(alert, ev):
        raise NotRemediable(f"{what} can't be undone automatically. {advice}")
    return _raise


# ── IAM ──────────────────────────────────────────────────────
def _fix_trust(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    if cfg.get("imported"):
        if not cfg.get("trust_policy"):
            raise NotRemediable(
                f"Role '{res.name}' already trusted everyone when it was added, so there is no safe earlier trust policy to restore. "
                "Edit its trust relationship in the IAM console, then use Re-check."
            )
        get_aws_client("iam").update_assume_role_policy(RoleName=res.name, PolicyDocument=json.dumps(cfg["trust_policy"]))
        return f"Restored the trust policy role '{res.name}' had when it was added to monitoring"
    trust = generate_trust_policy(
        cfg.get("service_principal", "ec2.amazonaws.com"), trust_type=cfg.get("trust_type", "service"),
        account_id=get_account_id(), confused_deputy=cfg.get("confused_deputy", True), enforce_mfa=cfg.get("enforce_mfa", True),
    )
    get_aws_client("iam").update_assume_role_policy(RoleName=res.name, PolicyDocument=json.dumps(trust))
    return f"Restored the original trust policy on role '{res.name}'"


def _fix_boundary(alert, ev):
    res = _need_resource(alert)
    iam = get_aws_client("iam")
    arn = ensure_boundary_policy(iam, get_account_id() or "")
    iam.put_role_permissions_boundary(RoleName=res.name, PermissionsBoundary=arn)
    return f"Re-attached the permissions boundary to role '{res.name}'"


def _fix_inline_policy(alert, ev):
    res, cfg = _need_resource(alert), _cfg(alert)
    iam = get_aws_client("iam")
    expected = f"{res.name}-policy"
    name = ev.get("policy_name", expected)
    if cfg.get("imported"):
        baseline = (cfg.get("baseline_inline") or {}).get(name)
        if baseline:
            iam.put_role_policy(RoleName=res.name, PolicyName=name, PolicyDocument=json.dumps(baseline))
            return f"Restored inline policy '{name}' on role '{res.name}' to what it was when added to monitoring"
        iam.delete_role_policy(RoleName=res.name, PolicyName=name)
        return f"Removed inline policy '{name}' from role '{res.name}'"
    if name == expected or ev.get("key") == "missing":
        if not cfg.get("policy_document"):
            raise NotRemediable("No stored policy to restore for this role.")
        iam.put_role_policy(RoleName=res.name, PolicyName=expected, PolicyDocument=json.dumps(cfg["policy_document"]))
        return f"Restored the original permissions policy on role '{res.name}'"
    iam.delete_role_policy(RoleName=res.name, PolicyName=name)
    return f"Removed the unexpected inline policy '{name}' from role '{res.name}'"


def _fix_detach(alert, ev):
    res = _need_resource(alert)
    arn = ev.get("policy_arn")
    if not arn:
        raise NotRemediable("The alert doesn't say which policy to detach. Run a scan to refresh it.")
    get_aws_client("iam").detach_role_policy(RoleName=res.name, PolicyArn=arn)
    return f"Detached {arn.split('/')[-1]} from role '{res.name}'"


REMEDIATIONS = {
    "s3_public_access_disabled": _fix_s3_public_access,
    "s3_bucket_public": _fix_s3_bucket_public,
    "encryption_logging_off": _fix_s3_encryption_logging,
    "s3_versioning_suspended": _fix_s3_versioning,
    "s3_https_policy_removed": _fix_s3_policy,
    "s3_policy_removed": _fix_s3_policy,
    "s3_acl_enabled": _fix_s3_acl,
    "s3_bucket_deleted": _cannot_undo("A deleted bucket", "Provision a new bucket from the Provision page (and restore data from a backup)."),
    "s3_access_lost": _cannot_undo("Lost access to a bucket", "Check its bucket policy and the credentials the dashboard uses."),
    "ec2_imdsv2_disabled": _fix_imds,
    "sg_open_to_world": _fix_sg_world_open,
    "ec2_egress_unrestricted": _fix_egress,
    "ec2_termination_protection_removed": _fix_termination_protection,
    "ec2_instance_profile_removed": _fix_instance_profile,
    "ec2_instance_stopped": _fix_start,
    "ec2_instance_terminated": _cannot_undo("A terminated instance", "Provision a replacement from the Provision page."),
    "ec2_public_ip_unexpected": _cannot_undo("Removing an Elastic IP", "Disassociate the address in the EC2 console, then acknowledge the alert."),
    "iam_trust_policy_changed": _fix_trust,
    "iam_boundary_removed": _fix_boundary,
    "iam_policy_modified": _fix_inline_policy,
    "iam_wildcard_policy": _fix_inline_policy,
    "iam_admin_policy_attached": _fix_detach,
    "iam_policy_attached": _fix_detach,
    "iam_role_deleted": _cannot_undo("A deleted role", "Provision a new role from the Provision page."),
}

# Rule names that exist only because of the live monitor / extended CloudTrail rules; these are
# handled here. (The original five CloudTrail rules keep their event-based fixes in routers/alerts.py.)
HANDLED_HERE_FOR_EVENTS = set(REMEDIATIONS) - {"s3_public_access_disabled", "sg_open_to_world", "encryption_logging_off", "iam_wildcard_policy"}


def remediate(alert: Alert, raw_event: dict) -> str:
    """Fix the problem behind an alert; returns a sentence describing what was done."""
    fn = REMEDIATIONS.get(alert.rule_name)
    if not fn:
        raise NotRemediable(f"There is no automatic fix for '{alert.rule_name}'. Resolve it in the AWS console, then acknowledge the alert.")
    evidence = dict(raw_event.get("evidence") or {})
    evidence["key"] = raw_event.get("key", evidence.get("key"))

    # Alerts that came from CloudTrail events carry their details in requestParameters.
    params = raw_event.get("requestParameters") or {}
    if params.get("groupId") and "group_id" not in evidence:
        evidence["group_id"] = params["groupId"]
        item = ((params.get("ipPermissions") or {}).get("items") or [{}])[0]
        evidence.setdefault("protocol", item.get("ipProtocol", "tcp"))
        evidence.setdefault("from_port", item.get("fromPort"))
        evidence.setdefault("to_port", item.get("toPort"))
    if params.get("policyName") and "policy_name" not in evidence:
        evidence["policy_name"] = params["policyName"]
    if alert.rule_name == "encryption_logging_off" and not evidence.get("key"):
        evidence["key"] = "logging" if raw_event.get("eventName") == "PutBucketLogging" else "encryption"
    return fn(alert, evidence)
