"""
importer.py — Bring an EXISTING S3 bucket, EC2 instance or IAM role under monitoring.

Resources the dashboard provisioned carry the secure baseline they were created with. An
existing resource has no such record, so the importer builds one from the live resource:

  * Controls that belong to the secure standard are REQUIRED (public access blocked, default
    encryption, HTTPS-only, versioning for S3; IMDSv2 for EC2). If the resource is missing one,
    the first scan raises an alert straight away.
  * Things that are a legitimate choice (an existing bucket policy, a role's own inline policies,
    its trust policy, an attached instance profile) are SNAPSHOTTED, so only a later change - or
    something unsafe like `*` on `*` - raises an alert.

Nothing is changed in AWS by importing, and removing an imported resource from the dashboard only
stops monitoring it. Imported configs carry "imported": true so remediation and delete stay careful.
"""

from __future__ import annotations

from botocore.exceptions import ClientError

from app.monitoring.drift import ADMIN_POLICY_NAMES, _allows_everything, has_open_trust
from app.provisioners.aws_client import get_account_id, get_aws_client


class ImportFailure(Exception):
    """The resource can't be imported; `status` is the HTTP status to answer with."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _code(e: ClientError) -> str:
    return str(e.response.get("Error", {}).get("Code", ""))


def _tags(pairs) -> dict:
    return {t["Key"]: t["Value"] for t in (pairs or []) if "Key" in t}


# ── Discovery (what could be imported) ───────────────────────
def discover(rtype: str, region: str) -> list[dict]:
    try:
        if rtype == "s3":
            buckets = get_aws_client("s3").list_buckets().get("Buckets", [])
            return [{"name": b["Name"], "detail": f"created {b['CreationDate']:%Y-%m-%d}"} for b in buckets]
        if rtype == "ec2":
            out = []
            for page in get_aws_client("ec2", region_name=region).get_paginator("describe_instances").paginate():
                for r in page["Reservations"]:
                    for i in r["Instances"]:
                        state = i["State"]["Name"]
                        if state in ("terminated", "shutting-down"):
                            continue
                        label = _tags(i.get("Tags")).get("Name", "")
                        out.append({"name": i["InstanceId"], "detail": f"{label + ' · ' if label else ''}{i.get('InstanceType', '')} · {state}"})
            return out
        out = []
        for page in get_aws_client("iam").get_paginator("list_roles").paginate():
            for r in page["Roles"]:
                if r.get("Path", "").startswith("/aws-service-role/"):
                    continue  # service-linked roles are owned by AWS
                out.append({"name": r["RoleName"], "detail": r.get("Description") or r["Arn"]})
        return out
    except ClientError as e:
        raise ImportFailure(502, f"AWS refused to list existing {rtype.upper()} resources: {e.response.get('Error', {}).get('Message', e)}")


# ── Baselines ────────────────────────────────────────────────
def build_s3(name: str) -> tuple[dict, str, str]:
    s3 = get_aws_client("s3")
    try:
        s3.head_bucket(Bucket=name)
        loc = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
    except ClientError as e:
        code = _code(e)
        if code in ("404", "NoSuchBucket", "NotFound"):
            raise ImportFailure(404, f"There is no S3 bucket named '{name}' (check the spelling).")
        if code in ("403", "AccessDenied"):
            raise ImportFailure(403, f"Access to bucket '{name}' was denied: it may belong to another AWS account, or the stored credentials lack permission to read it.")
        raise ImportFailure(502, f"Couldn't read bucket '{name}': {e.response.get('Error', {}).get('Message', e)}")
    region = "us-east-1" if not loc else "eu-west-1" if loc == "EU" else loc
    s3r = get_aws_client("s3", region_name=region)

    algo = "AES256"
    try:
        rules = s3r.get_bucket_encryption(Bucket=name)["ServerSideEncryptionConfiguration"]["Rules"]
        algo = rules[0]["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"]
    except (ClientError, KeyError, IndexError):
        pass  # not encrypted: the first scan flags it, and the fix applies AES256
    logging = {}
    try:
        logging = s3r.get_bucket_logging(Bucket=name).get("LoggingEnabled") or {}
    except ClientError:
        pass
    tags = {}
    try:
        tags = _tags(s3r.get_bucket_tagging(Bucket=name).get("TagSet"))
    except ClientError:
        pass

    cfg = {
        "imported": True, "template": "imported", "bucket_name": name, "region": region,
        # secure standard: required, so a missing control alerts immediately
        "block_public_access": True, "encryption_algorithm": algo if algo == "aws:kms" else "AES256",
        "enforce_https": True, "versioning_enabled": True,
        # snapshot: only demanded if it is on today (a log target can't be invented for an existing bucket)
        "access_logging_enabled": bool(logging), "logging_target_bucket": logging.get("TargetBucket"),
        "tags": tags,
    }
    return cfg, f"arn:aws:s3:::{name}", name


def build_ec2(instance_id: str, region: str) -> tuple[dict, str, str]:
    ec2 = get_aws_client("ec2", region_name=region)
    try:
        reservations = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
    except ClientError as e:
        if _code(e).startswith("InvalidInstanceID"):
            raise ImportFailure(404, f"There is no EC2 instance '{instance_id}' in {region}. Instances are regional: pick the right region.")
        raise ImportFailure(502, f"Couldn't read instance '{instance_id}': {e.response.get('Error', {}).get('Message', e)}")
    if not reservations:
        raise ImportFailure(404, f"There is no EC2 instance '{instance_id}' in {region}.")
    inst = reservations[0]["Instances"][0]
    if inst["State"]["Name"] in ("terminated", "shutting-down"):
        raise ImportFailure(409, f"Instance '{instance_id}' is terminated, so there is nothing to monitor.")

    tags = _tags(inst.get("Tags"))
    label = tags.get("Name") or instance_id
    try:
        protected = ec2.describe_instance_attribute(InstanceId=instance_id, Attribute="disableApiTermination")["DisableApiTermination"]["Value"]
    except ClientError:
        protected = False
    profile = (inst.get("IamInstanceProfile") or {}).get("Arn", "").split("/")[-1] or None

    cfg = {
        "imported": True, "template": "imported", "instance_id": instance_id, "instance_name": label, "region": region,
        "instance_type": inst.get("InstanceType"),
        "imdsv2_required": True,                      # secure standard
        "termination_protection": bool(protected),    # snapshot
        "iam_instance_profile": profile,              # snapshot
        "tags": tags,
    }
    account = get_account_id(region) or ""
    return cfg, f"arn:aws:ec2:{region}:{account}:instance/{instance_id}", label


def build_iam(role_name: str) -> tuple[dict, str, str]:
    iam = get_aws_client("iam")
    try:
        role = iam.get_role(RoleName=role_name)["Role"]
    except ClientError as e:
        if _code(e) == "NoSuchEntity":
            raise ImportFailure(404, f"There is no IAM role named '{role_name}' (check the spelling).")
        raise ImportFailure(502, f"Couldn't read role '{role_name}': {e.response.get('Error', {}).get('Message', e)}")
    if role.get("Path", "").startswith("/aws-service-role/"):
        raise ImportFailure(400, f"'{role_name}' is a service-linked role owned by AWS and can't be monitored here.")

    try:
        inline = {}
        for pname in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
            doc = iam.get_role_policy(RoleName=role_name, PolicyName=pname)["PolicyDocument"]
            if not _allows_everything(doc):  # a `*` on `*` policy is a finding, never a baseline
                inline[pname] = doc
        attached = []
        for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=role_name):
            attached += [p["PolicyArn"] for p in page.get("AttachedPolicies", []) if p["PolicyName"] not in ADMIN_POLICY_NAMES]
    except ClientError as e:
        raise ImportFailure(502, f"Couldn't read the policies of role '{role_name}': {e.response.get('Error', {}).get('Message', e)}")

    trust = role.get("AssumeRolePolicyDocument", {})
    cfg = {
        "imported": True, "template": "imported", "role_name": role_name,
        # snapshot (an open-to-anyone trust policy is a finding, never a baseline)
        "trust_policy": None if has_open_trust(trust) else trust,
        "baseline_inline": inline, "baseline_attached": attached,
    }
    return cfg, role["Arn"], role_name


def untrack(db, resource, user, label: str) -> dict:
    """Stop monitoring an imported resource. It stays in AWS exactly as it is; its open alerts are closed."""
    from app.models import Alert, AuditLog
    from app.monitoring.service import OPEN_STATES

    for a in db.query(Alert).filter(Alert.resource_id == resource.id, Alert.status.in_(OPEN_STATES)).all():
        a.status = "resolved"
    resource.status = "deleted"
    db.add(AuditLog(
        actor=user.username, action="untrack", resource_type=resource.type, resource_id=resource.id,
        detail=f"Stopped monitoring {label} '{resource.name}'. It was left untouched in AWS.",
    ))
    db.commit()
    return {"message": f"{label} '{resource.name}' is no longer monitored. It was left untouched in AWS."}


def build(rtype: str, name: str, region: str) -> tuple[dict, str, str]:
    """Returns (config, arn, display name) for the live resource."""
    if rtype == "s3":
        return build_s3(name)
    if rtype == "ec2":
        return build_ec2(name, region)
    return build_iam(name)
