"""
rules.py — Detection rules for risky AWS changes.

Each function takes a CloudTrail event dict and returns an alert dict
if the event matches a known risky pattern, or None if it's safe.

These same functions are used by:
  • The Lambda handler (in the real monitoring pipeline)
  • Unit tests (to verify detection logic locally)
"""

from __future__ import annotations


def check_s3_public_access_disabled(event: dict) -> dict | None:
    """
    Rule: s3_public_access_disabled
    Trigger: PutPublicAccessBlock with any field set to False.

    This is critical because disabling public access blocking
    can expose data to the entire internet.
    """
    event_name = event.get("eventName", "")
    if event_name != "PutPublicAccessBlock":
        return None

    # Extract the configuration from the request parameters
    request_params = event.get("requestParameters", {})
    config = request_params.get("PublicAccessBlockConfiguration", {})

    # Check if any of the four settings are being set to False
    fields_to_check = [
        "BlockPublicAcls",
        "IgnorePublicAcls",
        "BlockPublicPolicy",
        "RestrictPublicBuckets",
    ]

    weakened_fields = [
        field for field in fields_to_check
        if config.get(field) is False
    ]

    if not weakened_fields:
        return None  # All settings are True — safe

    bucket_name = request_params.get("bucketName", "unknown")
    return {
        "rule_name": "s3_public_access_disabled",
        "severity": "critical",
        "detail": (
            f"S3 bucket '{bucket_name}' had public access blocking weakened. "
            f"Disabled fields: {', '.join(weakened_fields)}. "
            f"This may expose the bucket to public access."
        ),
        "raw_event": event,
    }


def check_sg_open_to_world(event: dict) -> dict | None:
    """
    Rule: sg_open_to_world
    Trigger: AuthorizeSecurityGroupIngress opening port 22 or 3389 to 0.0.0.0/0.

    SSH (22) and RDP (3389) should never be open to the entire internet.
    """
    if event.get("eventName") != "AuthorizeSecurityGroupIngress":
        return None

    request_params = event.get("requestParameters", {})
    ip_permissions = request_params.get("ipPermissions", {}).get("items", [])

    dangerous_ports = {22, 3389}

    for perm in ip_permissions:
        from_port = perm.get("fromPort", 0)
        to_port = perm.get("toPort", 0)

        # Check if the port range overlaps with dangerous ports
        port_range = set(range(from_port, to_port + 1))
        if not port_range & dangerous_ports:
            continue

        # Check if 0.0.0.0/0 is in the CIDR ranges
        ip_ranges = perm.get("ipRanges", {}).get("items", [])
        for ip_range in ip_ranges:
            cidr = ip_range.get("cidrIp", "")
            if cidr == "0.0.0.0/0":
                sg_id = request_params.get("groupId", "unknown")
                exposed_ports = sorted(port_range & dangerous_ports)
                return {
                    "rule_name": "sg_open_to_world",
                    "severity": "critical",
                    "detail": (
                        f"Security group '{sg_id}' opened port(s) "
                        f"{exposed_ports} to 0.0.0.0/0 (the entire internet). "
                        f"This exposes SSH/RDP to brute-force attacks."
                    ),
                    "raw_event": event,
                }

    return None


def check_iam_wildcard_policy(event: dict) -> dict | None:
    """
    Rule: iam_wildcard_policy
    Trigger: IAM policy created or updated with Action=* and Resource=*.

    Wildcard IAM policies grant God-mode access and violate
    the principle of least privilege.
    """
    risky_events = {"PutUserPolicy", "PutRolePolicy", "CreatePolicy", "CreatePolicyVersion"}
    if event.get("eventName") not in risky_events:
        return None

    request_params = event.get("requestParameters", {})
    policy_doc = request_params.get("policyDocument", "")

    # The policy document may be a JSON string
    import json
    if isinstance(policy_doc, str):
        try:
            policy_doc = json.loads(policy_doc)
        except (json.JSONDecodeError, TypeError):
            return None

    # Check each statement for Action=* + Resource=*
    statements = policy_doc.get("Statement", [])
    for stmt in statements:
        actions = stmt.get("Action", [])
        resources = stmt.get("Resource", [])

        # Normalise to lists
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]

        if "*" in actions and "*" in resources and stmt.get("Effect") == "Allow":
            entity = (
                request_params.get("userName")
                or request_params.get("roleName")
                or request_params.get("policyName")
                or "unknown"
            )
            return {
                "rule_name": "iam_wildcard_policy",
                "severity": "critical",
                "detail": (
                    f"IAM entity '{entity}' was given a policy with "
                    f"Action=* and Resource=* (God-mode). "
                    f"This violates the principle of least privilege."
                ),
                "raw_event": event,
            }

    return None


def check_encryption_logging_off(event: dict) -> dict | None:
    """
    Rule: encryption_logging_off
    Trigger: Bucket encryption or logging removed.

    Disabling encryption risks data-at-rest exposure.
    Disabling logging eliminates audit trail.
    """
    event_name = event.get("eventName", "")
    request_params = event.get("requestParameters", {})

    if event_name == "DeleteBucketEncryption":
        bucket = request_params.get("bucketName", "unknown")
        return {
            "rule_name": "encryption_logging_off",
            "severity": "high",
            "detail": (
                f"Server-side encryption was removed from S3 bucket '{bucket}'. "
                f"New objects will no longer be encrypted at rest."
            ),
            "raw_event": event,
        }

    if event_name == "PutBucketLogging":
        # If the logging config is empty, logging is being disabled
        logging_config = request_params.get("BucketLoggingStatus", {})
        if not logging_config.get("LoggingEnabled"):
            bucket = request_params.get("bucketName", "unknown")
            return {
                "rule_name": "encryption_logging_off",
                "severity": "high",
                "detail": (
                    f"Access logging was disabled on S3 bucket '{bucket}'. "
                    f"Without logs, it is impossible to audit access patterns."
                ),
                "raw_event": event,
            }

    return None


def check_privileged_key_created(event: dict) -> dict | None:
    """
    Rule: privileged_key_created
    Trigger: CreateAccessKey for a user with Admin-like policies.

    Long-lived access keys for privileged users are high-risk
    because they can be leaked and never expire automatically.
    """
    if event.get("eventName") != "CreateAccessKey":
        return None

    request_params = event.get("requestParameters", {})
    username = request_params.get("userName", "unknown")

    # In a full implementation, we would check the user's attached
    # policies to see if they have admin-level access.  For the MVP,
    # we flag ANY access key creation as high-severity and note that
    # the user should be checked for admin policies.
    return {
        "rule_name": "privileged_key_created",
        "severity": "high",
        "detail": (
            f"A new access key was created for user '{username}'. "
            f"Verify that this user does not have admin-level privileges. "
            f"Prefer IAM roles with short-lived credentials over access keys."
        ),
        "raw_event": event,
    }



# ═════════════════════════════════════════════════════════════
# Rules for "someone terminated, deleted or weakened something"
# ═════════════════════════════════════════════════════════════
ADMIN_POLICY_NAMES = ("AdministratorAccess", "PowerUserAccess", "IAMFullAccess")


def _instance_ids(request_params: dict) -> list[str]:
    items = request_params.get("instancesSet", {}).get("items", [])
    return [i.get("instanceId", "") for i in items if i.get("instanceId")]


def check_instance_terminated(event: dict) -> dict | None:
    """
    Rule: ec2_instance_terminated / ec2_instance_stopped
    Trigger: TerminateInstances or StopInstances.
    """
    name = event.get("eventName")
    if name not in ("TerminateInstances", "StopInstances"):
        return None
    ids = ", ".join(_instance_ids(event.get("requestParameters", {}))) or "unknown"
    if name == "TerminateInstances":
        return {
            "rule_name": "ec2_instance_terminated",
            "severity": "high",
            "detail": f"EC2 instance(s) {ids} were terminated. If this wasn't planned, the workload is gone.",
            "raw_event": event,
        }
    return {
        "rule_name": "ec2_instance_stopped",
        "severity": "medium",
        "detail": f"EC2 instance(s) {ids} were stopped.",
        "raw_event": event,
    }


def check_imds_weakened(event: dict) -> dict | None:
    """
    Rule: ec2_imdsv2_disabled
    Trigger: ModifyInstanceMetadataOptions that makes IMDSv2 optional (re-enables IMDSv1).
    """
    if event.get("eventName") != "ModifyInstanceMetadataOptions":
        return None
    params = event.get("requestParameters", {})
    if str(params.get("httpTokens", "")).lower() != "optional":
        return None
    return {
        "rule_name": "ec2_imdsv2_disabled",
        "severity": "critical",
        "detail": (
            f"IMDSv2 was made optional on instance '{params.get('instanceId', 'unknown')}'. "
            "IMDSv1 is vulnerable to SSRF credential theft."
        ),
        "raw_event": event,
    }


def check_s3_bucket_changes(event: dict) -> dict | None:
    """
    Rules: s3_bucket_deleted, s3_policy_removed, s3_versioning_suspended
    Trigger: DeleteBucket, DeleteBucketPolicy, or PutBucketVersioning with Status=Suspended.
    """
    name = event.get("eventName")
    params = event.get("requestParameters", {})
    bucket = params.get("bucketName", "unknown")

    if name == "DeleteBucket":
        return {
            "rule_name": "s3_bucket_deleted",
            "severity": "high",
            "detail": f"S3 bucket '{bucket}' was deleted.",
            "raw_event": event,
        }
    if name == "DeleteBucketPolicy":
        return {
            "rule_name": "s3_policy_removed",
            "severity": "high",
            "detail": f"The bucket policy on '{bucket}' was deleted, removing its HTTPS/TLS enforcement.",
            "raw_event": event,
        }
    if name == "PutBucketVersioning":
        status = params.get("VersioningConfiguration", {}).get("Status", "")
        if str(status).lower() == "suspended":
            return {
                "rule_name": "s3_versioning_suspended",
                "severity": "medium",
                "detail": f"Versioning was suspended on bucket '{bucket}'. Overwritten or deleted objects can't be recovered.",
                "raw_event": event,
            }
    return None


def check_iam_trust_changed(event: dict) -> dict | None:
    """
    Rule: iam_trust_policy_changed
    Trigger: UpdateAssumeRolePolicy. Critical when it trusts everyone ("*").
    """
    if event.get("eventName") != "UpdateAssumeRolePolicy":
        return None
    import json

    params = event.get("requestParameters", {})
    role = params.get("roleName", "unknown")
    doc = params.get("policyDocument", "")
    wide_open = False
    try:
        parsed = json.loads(doc) if isinstance(doc, str) else doc
        for stmt in parsed.get("Statement", []):
            principal = stmt.get("Principal")
            if principal == "*" or (isinstance(principal, dict) and "*" in str(principal.get("AWS", ""))):
                wide_open = True
    except Exception:
        pass
    return {
        "rule_name": "iam_trust_policy_changed",
        "severity": "critical" if wide_open else "high",
        "detail": (
            f"The trust policy of role '{role}' was changed"
            + (" and now allows ANY principal to assume it." if wide_open else ". Verify who can assume it now.")
        ),
        "raw_event": event,
    }


def check_iam_admin_attached(event: dict) -> dict | None:
    """
    Rule: iam_admin_policy_attached
    Trigger: AttachRolePolicy / AttachUserPolicy / AttachGroupPolicy with an administrator-level managed policy.
    """
    if event.get("eventName") not in ("AttachRolePolicy", "AttachUserPolicy", "AttachGroupPolicy"):
        return None
    params = event.get("requestParameters", {})
    arn = params.get("policyArn", "")
    if not any(arn.endswith(f"/{n}") for n in ADMIN_POLICY_NAMES):
        return None
    entity = params.get("roleName") or params.get("userName") or params.get("groupName") or "unknown"
    return {
        "rule_name": "iam_admin_policy_attached",
        "severity": "critical",
        "detail": f"Administrator-level policy '{arn.split('/')[-1]}' was attached to '{entity}'.",
        "raw_event": event,
    }


def check_iam_role_changes(event: dict) -> dict | None:
    """
    Rules: iam_role_deleted, iam_boundary_removed
    Trigger: DeleteRole, or DeleteRolePermissionsBoundary (removes the ceiling on a role's access).
    """
    name = event.get("eventName")
    role = event.get("requestParameters", {}).get("roleName", "unknown")
    if name == "DeleteRole":
        return {
            "rule_name": "iam_role_deleted",
            "severity": "medium",
            "detail": f"IAM role '{role}' was deleted.",
            "raw_event": event,
        }
    if name == "DeleteRolePermissionsBoundary":
        return {
            "rule_name": "iam_boundary_removed",
            "severity": "high",
            "detail": f"The permissions boundary was removed from role '{role}', so nothing caps its access any more.",
            "raw_event": event,
        }
    return None


def check_cloudtrail_disabled(event: dict) -> dict | None:
    """
    Rule: cloudtrail_disabled
    Trigger: StopLogging / DeleteTrail / UpdateTrail turning logging off — blinds all other monitoring.
    """
    name = event.get("eventName")
    if name not in ("StopLogging", "DeleteTrail"):
        return None
    trail = event.get("requestParameters", {}).get("name", "unknown")
    verb = "stopped" if name == "StopLogging" else "deleted"
    return {
        "rule_name": "cloudtrail_disabled",
        "severity": "critical",
        "detail": f"CloudTrail trail '{trail}' was {verb}. Auditing and detection are blind until it is restored.",
        "raw_event": event,
    }


# ── Master dispatcher ────────────────────────────────────────
ALL_RULES = [
    check_s3_public_access_disabled,
    check_sg_open_to_world,
    check_iam_wildcard_policy,
    check_encryption_logging_off,
    check_privileged_key_created,
    check_instance_terminated,
    check_imds_weakened,
    check_s3_bucket_changes,
    check_iam_trust_changed,
    check_iam_admin_attached,
    check_iam_role_changes,
    check_cloudtrail_disabled,
]


def evaluate_event(event: dict) -> list[dict]:
    """
    Run all detection rules against a CloudTrail event.
    Returns a list of alert dicts (may be empty if nothing risky).
    """
    alerts = []
    for rule_fn in ALL_RULES:
        result = rule_fn(event)
        if result is not None:
            alerts.append(result)
    return alerts


# CloudTrail event names the detection rules understand. Keep in sync with infra/main.tf.
MONITORED_EVENT_NAMES = [
    "PutPublicAccessBlock", "DeleteBucketEncryption", "DeleteBucketLogging", "PutBucketLogging",
    "DeleteBucket", "DeleteBucketPolicy", "PutBucketVersioning",
    "AuthorizeSecurityGroupIngress", "TerminateInstances", "StopInstances", "ModifyInstanceMetadataOptions",
    "PutRolePolicy", "PutUserPolicy", "PutGroupPolicy", "CreatePolicy", "CreatePolicyVersion", "CreateAccessKey",
    "UpdateAssumeRolePolicy", "AttachRolePolicy", "AttachUserPolicy", "AttachGroupPolicy",
    "DeleteRole", "DeleteRolePermissionsBoundary",
    "StopLogging", "DeleteTrail",
]
