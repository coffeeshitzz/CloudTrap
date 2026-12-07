"""
iam_template.py — Hardened IAM role template.

Renders three documents from the user's request:
  • the TRUST policy (who may assume the role),
  • the PERMISSIONS policy (what the role may do), and
  • the permissions BOUNDARY (a fixed ceiling the role can never exceed).

Controls (see catalog.py for the user-facing list):
  ✔ Trust limited to one principal (+ confused-deputy condition, or MFA for people)
  ✔ No wildcard actions/resources, no privilege-escalation actions
  ✔ Optional permissions boundary, TLS requirement and single-region lock
  ✔ Optional EC2 instance profile
  ✔ Mandatory governance tags
"""

from __future__ import annotations

import json

from app.schemas.iam import IAMCreateRequest
from app.templates.catalog import score_controls

BOUNDARY_NAME = "cp-permissions-boundary"

# Services whose AssumeRole call carries aws:SourceAccount (documented for ECS tasks).
SOURCE_ACCOUNT_SERVICES = {"ecs-tasks.amazonaws.com"}

IAM_SECURE_DEFAULTS = {
    "service_principal": "ec2.amazonaws.com",
    "allowed_actions": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
    "allowed_resources": ["arn:aws:s3:::cp-*/*", "arn:aws:s3:::cp-*"],
    "enforce_mfa": True,
    "max_session_duration": 3600,
    "tags": {"ManagedBy": "SecureDashboard", "SecurityBaseline": "LeastPrivilege"},
}

PLACEHOLDER_ACCOUNT = "<YOUR_ACCOUNT_ID>"


def generate_iam_policy_document(
    allowed_actions: list[str],
    allowed_resources: list[str],
    enforce_mfa: bool = False,  # kept for backwards compatibility; MFA now lives in the trust policy
    require_tls: bool = False,
    region: str | None = None,
) -> dict:
    """Generate the strict, least-privilege permissions policy."""
    allow = {
        "Sid": "LeastPrivilegeAppAccess",
        "Effect": "Allow",
        "Action": allowed_actions,
        "Resource": allowed_resources,
    }
    if region:
        allow["Condition"] = {"StringEquals": {"aws:RequestedRegion": region}}

    statements = [allow]
    if require_tls:
        statements.append({
            "Sid": "DenyInsecureTransport",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        })
    return {"Version": "2012-10-17", "Statement": statements}


def generate_trust_policy(
    service_principal: str,
    trust_type: str = "service",
    account_id: str | None = None,
    confused_deputy: bool = True,
    enforce_mfa: bool = True,
) -> dict:
    """Generate the assume-role (trust) policy."""
    account = account_id or PLACEHOLDER_ACCOUNT

    if trust_type == "account_users":
        statement: dict = {
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "sts:AssumeRole",
        }
        if enforce_mfa:
            statement["Condition"] = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    else:
        statement = {
            "Effect": "Allow",
            "Principal": {"Service": service_principal},
            "Action": "sts:AssumeRole",
        }
        if confused_deputy and service_principal in SOURCE_ACCOUNT_SERVICES:
            statement["Condition"] = {"StringEquals": {"aws:SourceAccount": account}}

    return {"Version": "2012-10-17", "Statement": [statement]}


def generate_boundary_policy() -> dict:
    """
    The permissions boundary: the most any cp-created role can ever do.
    Common data services are allowed; IAM, Organizations, billing and account
    management are denied outright, so a role can never escalate its own access.
    """
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AllowCommonWorkloadServices",
                "Effect": "Allow",
                "Action": [
                    "s3:*", "logs:*", "cloudwatch:*", "sqs:*", "sns:*", "dynamodb:*",
                    "secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret",
                    "ssm:Get*", "ssm:Describe*", "ssm:List*",
                    "kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey", "kms:DescribeKey",
                    "xray:Put*", "lambda:InvokeFunction", "events:PutEvents",
                    "ec2:Describe*", "sts:GetCallerIdentity",
                ],
                "Resource": "*",
            },
            {
                "Sid": "DenyIdentityAndAccountManagement",
                "Effect": "Deny",
                "Action": ["iam:*", "organizations:*", "account:*", "sts:AssumeRole", "billing:*", "aws-portal:*"],
                "Resource": "*",
            },
        ],
    }


def boundary_policy_json() -> str:
    return json.dumps(generate_boundary_policy())


def build_merged_iam_config(request: IAMCreateRequest, account_id: str | None = None) -> dict:
    """Merge user input with secure IAM defaults and render the policies."""
    config = {**IAM_SECURE_DEFAULTS}

    config["template"] = request.template
    config["permission_preset"] = request.permission_preset
    config["role_name"] = request.role_name
    config["description"] = request.description
    config["trust_type"] = request.trust_type
    config["service_principal"] = request.service_principal
    config["allowed_actions"] = list(request.allowed_actions)
    config["allowed_resources"] = list(request.allowed_resources)
    config["enforce_mfa"] = request.enforce_mfa
    config["confused_deputy"] = request.confused_deputy
    config["permissions_boundary"] = request.permissions_boundary
    config["require_tls"] = request.require_tls
    config["restrict_region"] = request.restrict_region
    config["region"] = request.region
    config["create_instance_profile"] = request.create_instance_profile
    config["max_session_duration"] = request.max_session_duration
    config["data_classification"] = request.data_classification
    config["environment"] = request.environment
    config["owner"] = request.owner

    merged_tags = {**IAM_SECURE_DEFAULTS["tags"], **request.tags}
    merged_tags["Environment"] = request.environment
    merged_tags["DataClassification"] = request.data_classification
    if request.owner.strip():
        merged_tags["Owner"] = request.owner.strip()
    config["tags"] = merged_tags

    config["policy_document"] = generate_iam_policy_document(
        allowed_actions=config["allowed_actions"],
        allowed_resources=config["allowed_resources"],
        require_tls=config["require_tls"],
        region=config["region"] if config["restrict_region"] else None,
    )
    config["trust_policy"] = generate_trust_policy(
        config["service_principal"],
        trust_type=config["trust_type"],
        account_id=account_id,
        confused_deputy=config["confused_deputy"],
        enforce_mfa=config["enforce_mfa"],
    )
    if config["permissions_boundary"]:
        config["boundary_policy"] = generate_boundary_policy()
    config["security_score"] = score_controls("iam", config)
    return config
