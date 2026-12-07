"""
catalog.py — The security template catalog for S3 and EC2.

This is the single source of truth for what a "template" is. The API serves it
(GET /api/templates/{service}) and the UI renders its template picker and
control checklist straight from it, so the two can never drift apart.

A template (profile) is a named set of values for the request fields.
A control is one security measure, shown as a row in the checklist:
  • locked  — can never be switched off (guardrails return a hard error if you try)
  • static  — always applied by the provisioner, not user-configurable
  • neither — recommended / optional; switching it off raises an advisory
"""

from __future__ import annotations

CLASSIFICATIONS = ["public-approved", "internal", "confidential", "restricted"]
ENVIRONMENTS = ["production", "staging", "development"]

# ─────────────────────────────────────────────────────────────
# S3
# ─────────────────────────────────────────────────────────────
S3_CATALOG = {
    "service": "s3",
    "default_profile": "hardened",
    "profiles": [
        {
            "id": "standard",
            "name": "Standard",
            "tagline": "Safe baseline",
            "description": "Private, encrypted, versioned and logged. Good for internal tooling and non-sensitive data.",
            "values": {
                "encryption_algorithm": "AES256",
                "versioning_enabled": True,
                "lifecycle_enabled": True,
                "access_logging_enabled": True,
                "min_tls_12": False,
                "deny_unencrypted_uploads": False,
                "data_classification": "internal",
            },
        },
        {
            "id": "hardened",
            "name": "Hardened",
            "tagline": "Recommended default",
            "description": "Standard plus TLS 1.2 minimum. The right choice for most production buckets.",
            "values": {
                "encryption_algorithm": "AES256",
                "versioning_enabled": True,
                "lifecycle_enabled": True,
                "access_logging_enabled": True,
                "min_tls_12": True,
                "deny_unencrypted_uploads": False,
                "data_classification": "internal",
            },
        },
        {
            "id": "strict",
            "name": "Strict",
            "tagline": "Sensitive data",
            "description": "Hardened plus KMS encryption and a policy that rejects any upload that is not encrypted. For confidential data.",
            "values": {
                "encryption_algorithm": "aws:kms",
                "versioning_enabled": True,
                "lifecycle_enabled": True,
                "access_logging_enabled": True,
                "min_tls_12": True,
                "deny_unencrypted_uploads": True,
                "data_classification": "confidential",
            },
        },
    ],
    "controls": [
        # Data protection
        {"id": "encryption", "category": "Data protection", "label": "Encryption at rest", "description": "Default server-side encryption on every object (SSE-S3, or SSE-KMS in Strict).", "locked": True, "static": True},
        {"id": "versioning_enabled", "category": "Data protection", "label": "Versioning", "description": "Keeps previous versions so overwrites and deletes are recoverable."},
        {"id": "lifecycle_enabled", "category": "Data protection", "label": "Lifecycle clean-up", "description": "Aborts incomplete multipart uploads after 7 days and expires old noncurrent versions after 90 days, so storage doesn’t grow unnoticed."},
        # Access control
        {"id": "block_public_access", "category": "Access control", "label": "Block all public access", "description": "All four S3 Block Public Access settings on.", "locked": True},
        {"id": "ownership_enforced", "category": "Access control", "label": "ACLs disabled", "description": "BucketOwnerEnforced: access is controlled by policies only, never by object ACLs.", "locked": True},
        # Transport
        {"id": "enforce_https", "category": "Data in transit", "label": "HTTPS only", "description": "Bucket policy denies any request sent over plain HTTP.", "locked": True},
        {"id": "min_tls_12", "category": "Data in transit", "label": "TLS 1.2 minimum", "description": "Bucket policy denies connections that use TLS 1.0 or 1.1."},
        {"id": "deny_unencrypted_uploads", "category": "Data in transit", "label": "Reject unencrypted uploads", "description": "Bucket policy denies PutObject unless the request states the required encryption."},
        # Monitoring
        {"id": "access_logging_enabled", "category": "Monitoring & audit", "label": "Access logging", "description": "Every request is logged to a companion “-access-logs” bucket protected by its own policy."},
        {"id": "tags", "category": "Governance", "label": "Mandatory tags", "description": "ManagedBy, Environment, DataClassification and Owner tags applied.", "static": True},
    ],
}

# ─────────────────────────────────────────────────────────────
# EC2
# ─────────────────────────────────────────────────────────────
EC2_CATALOG = {
    "service": "ec2",
    "default_profile": "hardened",
    "profiles": [
        {
            "id": "standard",
            "name": "Standard",
            "tagline": "Safe baseline",
            "description": "IMDSv2, encrypted disk and a locked-down security group. Reachable from the internet via a public IP.",
            "values": {
                "assign_public_ip": True,
                "ssm_session_manager": True,
                "detailed_monitoring": False,
                "termination_protection": False,
                "restrict_egress": False,
                "ssh_allowed_cidrs": ["10.0.0.0/16"],
                "data_classification": "internal",
            },
        },
        {
            "id": "hardened",
            "name": "Hardened",
            "tagline": "Recommended default",
            "description": "Standard plus detailed monitoring and outbound traffic limited to HTTPS, HTTP and DNS.",
            "values": {
                "assign_public_ip": True,
                "ssm_session_manager": True,
                "detailed_monitoring": True,
                "termination_protection": False,
                "restrict_egress": True,
                "ssh_allowed_cidrs": ["10.0.0.0/16"],
                "data_classification": "internal",
            },
        },
        {
            "id": "strict",
            "name": "Strict",
            "tagline": "Private workloads",
            "description": "Hardened plus no public IP, no SSH at all (Session Manager only) and termination protection. Needs a NAT gateway or VPC endpoints for Session Manager to connect.",
            "values": {
                "assign_public_ip": False,
                "ssm_session_manager": True,
                "detailed_monitoring": True,
                "termination_protection": True,
                "restrict_egress": True,
                "ssh_allowed_cidrs": [],
                "data_classification": "confidential",
            },
        },
    ],
    "controls": [
        # Instance hardening
        {"id": "imdsv2_required", "category": "Instance hardening", "label": "IMDSv2 required", "description": "Session-token metadata only with hop limit 1, which blocks SSRF credential theft.", "locked": True},
        {"id": "imds_tags_off", "category": "Instance hardening", "label": "Instance tags hidden from metadata", "description": "InstanceMetadataTags disabled so tag values can’t leak through IMDS.", "static": True},
        {"id": "termination_protection", "category": "Instance hardening", "label": "Termination protection", "description": "Blocks accidental termination. CloudTrap lifts it when you explicitly delete the instance."},
        {"id": "detailed_monitoring", "category": "Instance hardening", "label": "Detailed monitoring", "description": "1-minute CloudWatch metrics (small extra cost)."},
        # Data protection
        {"id": "encrypted_ebs", "category": "Data protection", "label": "Encrypted root volume", "description": "gp3 root volume encrypted at rest; deleted with the instance.", "locked": True},
        # Network
        {"id": "no_world_ssh", "category": "Network", "label": "SSH never open to the internet", "description": "0.0.0.0/0 and ::/0 are rejected for SSH; you may only allow specific CIDRs.", "locked": True, "static": True},
        {"id": "dedicated_sg", "category": "Network", "label": "Dedicated security group", "description": "One security group per instance, never shared or reused.", "static": True},
        {"id": "restrict_egress", "category": "Network", "label": "Restricted outbound traffic", "description": "Default allow-all egress is removed; only HTTPS (443), HTTP (80) and DNS (53) are allowed out."},
        {"id": "private_only", "category": "Network", "label": "No public IP address", "description": "The instance is reachable only from inside your VPC.", "field": "assign_public_ip", "invert": True},
        # Access
        {"id": "instance_profile", "category": "Access", "label": "IAM role instead of stored keys", "description": "An instance profile supplies temporary credentials; no access keys on disk.", "static": True},
        {"id": "ssm_session_manager", "category": "Access", "label": "Session Manager access", "description": "Adds AmazonSSMManagedInstanceCore so you can open a shell without SSH or open ports."},
        # Governance
        {"id": "tags", "category": "Governance", "label": "Mandatory tags", "description": "ManagedBy, Environment, DataClassification, Owner and Name tags applied.", "static": True},
    ],
}


# ─────────────────────────────────────────────────────────────
# IAM
# ─────────────────────────────────────────────────────────────
IAM_PRESETS = [
    {"id": "custom", "name": "Custom", "description": "Write your own actions and resources.", "actions": [], "resources": []},
    {"id": "s3_rw", "name": "S3 read & write", "description": "Read and write objects in cp-* buckets.",
     "actions": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"], "resources": ["arn:aws:s3:::cp-*", "arn:aws:s3:::cp-*/*"]},
    {"id": "s3_ro", "name": "S3 read-only", "description": "Read objects from cp-* buckets.",
     "actions": ["s3:GetObject", "s3:ListBucket"], "resources": ["arn:aws:s3:::cp-*", "arn:aws:s3:::cp-*/*"]},
    {"id": "logs_writer", "name": "CloudWatch Logs writer", "description": "Write to log groups under /dashboard/.",
     "actions": ["logs:CreateLogStream", "logs:PutLogEvents"], "resources": ["arn:aws:logs:*:*:log-group:/dashboard/*:*"]},
    {"id": "ssm_params", "name": "SSM parameters (read)", "description": "Read parameters under /dashboard/.",
     "actions": ["ssm:GetParameter", "ssm:GetParameters", "ssm:GetParametersByPath"], "resources": ["arn:aws:ssm:*:*:parameter/dashboard/*"]},
    {"id": "secrets_read", "name": "Secrets Manager (read)", "description": "Read secrets named dashboard/...",
     "actions": ["secretsmanager:GetSecretValue"], "resources": ["arn:aws:secretsmanager:*:*:secret:dashboard/*"]},
    {"id": "sqs_consumer", "name": "SQS consumer", "description": "Receive and delete messages from cp-* queues.",
     "actions": ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:GetQueueAttributes"], "resources": ["arn:aws:sqs:*:*:cp-*"]},
    {"id": "dynamodb_rw", "name": "DynamoDB table access", "description": "Read and write items in cp-* tables.",
     "actions": ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem", "dynamodb:DeleteItem", "dynamodb:Query"],
     "resources": ["arn:aws:dynamodb:*:*:table/cp-*"]},
]

IAM_CATALOG = {
    "service": "iam",
    "default_profile": "hardened",
    "presets": IAM_PRESETS,
    "profiles": [
        {
            "id": "standard",
            "name": "Standard",
            "tagline": "Safe baseline",
            "description": "Least-privilege permissions with no wildcards, no privilege escalation, and TLS enforced.",
            "values": {"permissions_boundary": False, "require_tls": True, "restrict_region": False, "confused_deputy": True,
                       "enforce_mfa": True, "data_classification": "internal"},
        },
        {
            "id": "hardened",
            "name": "Hardened",
            "tagline": "Recommended default",
            "description": "Standard plus a permissions boundary, so the role can never exceed a fixed safe ceiling or touch IAM.",
            "values": {"permissions_boundary": True, "require_tls": True, "restrict_region": False, "confused_deputy": True,
                       "enforce_mfa": True, "data_classification": "internal"},
        },
        {
            "id": "strict",
            "name": "Strict",
            "tagline": "Sensitive workloads",
            "description": "Hardened plus the role is locked to a single AWS region.",
            "values": {"permissions_boundary": True, "require_tls": True, "restrict_region": True, "confused_deputy": True,
                       "enforce_mfa": True, "data_classification": "confidential"},
        },
    ],
    "controls": [
        # Trust
        {"id": "trust_scoped", "category": "Trust", "label": "Trust limited to one principal", "description": "Only the chosen AWS service, or people in this account, can assume the role, never everyone.", "locked": True, "static": True},
        {"id": "confused_deputy", "category": "Trust", "label": "Confused-deputy protection", "description": "Adds an aws:SourceAccount condition to the trust policy so another account can not trick the service into using your role (applied to ECS tasks, where AWS supports it)."},
        {"id": "mfa_required", "category": "Trust", "label": "MFA to assume the role", "description": "When trusting people in this account, the trust policy requires multi-factor authentication. Not applicable to AWS-service roles.", "field": "enforce_mfa"},
        # Permissions
        {"id": "no_wildcards", "category": "Permissions", "label": "No wildcard actions or resources", "description": "A bare *, s3:* or a * resource are rejected; every permission is explicit.", "locked": True, "static": True},
        {"id": "no_priv_esc", "category": "Permissions", "label": "No privilege-escalation actions", "description": "Actions that let a role grant itself more access (iam:PutRolePolicy, iam:CreateAccessKey, iam:AttachRolePolicy, ...) are rejected, including via patterns like iam:Create*.", "locked": True, "static": True},
        {"id": "permissions_boundary", "category": "Permissions", "label": "Permissions boundary", "description": "Attaches cp-permissions-boundary: a fixed ceiling that allows common data services and denies all IAM, Organizations and account actions."},
        {"id": "require_tls", "category": "Permissions", "label": "Require TLS", "description": "A Deny statement blocks any request the role makes without HTTPS."},
        {"id": "restrict_region", "category": "Permissions", "label": "Limit to one region", "description": "The Allow statement only applies in the chosen region (aws:RequestedRegion)."},
        # Delivery
        {"id": "instance_profile", "category": "Delivery", "label": "Create EC2 instance profile", "description": "Also creates an instance profile with the same name, so an EC2 instance can use the role.", "field": "create_instance_profile"},
        {"id": "tags", "category": "Governance", "label": "Mandatory tags", "description": "ManagedBy, SecurityBaseline, Environment, DataClassification and Owner tags applied.", "static": True},
    ],
}

CATALOGS = {"s3": S3_CATALOG, "ec2": EC2_CATALOG, "iam": IAM_CATALOG}


def score_controls(service: str, config: dict) -> dict:
    """Count how many catalog controls are active for this configuration."""
    catalog = CATALOGS[service]
    enabled = 0
    total = 0
    for c in catalog["controls"]:
        total += 1
        if c.get("static"):
            on = True
        else:
            field = c.get("field", c["id"])
            on = bool(config.get(field))
            if c.get("invert"):
                on = not on
        enabled += 1 if on else 0
    return {"enabled": enabled, "total": total}
