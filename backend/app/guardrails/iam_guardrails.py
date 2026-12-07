"""
iam_guardrails.py — Security guardrails for IAM provisioning.

Hard blocks:
  • Wildcard actions ('*', 's3:*') and wildcard resources ('*')
  • Privilege-escalation actions (also when reached through a pattern such as iam:Create*)
  • Malformed actions / ARNs, unknown trust types or classifications
  • Restricted-data roles without a boundary or TLS requirement

Warnings:
  • Partial wildcards, service-wide ARNs, iam:PassRole, sts:AssumeRole
  • Missing 'cp-' prefix, no owner, long sessions, MFA off for people
"""

from __future__ import annotations

import fnmatch
import re

from app.schemas.s3 import GuardrailMessage
from app.schemas.iam import IAMCreateRequest
from app.templates.catalog import CLASSIFICATIONS

# Actions that let a principal grant itself (or others) more access.
ESCALATION_ACTIONS = [
    "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile",
    "iam:PutRolePolicy", "iam:PutUserPolicy", "iam:PutGroupPolicy",
    "iam:AttachRolePolicy", "iam:AttachUserPolicy", "iam:AttachGroupPolicy",
    "iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
    "iam:UpdateAssumeRolePolicy", "iam:AddUserToGroup", "iam:CreateUser", "iam:CreateRole",
    "iam:PutRolePermissionsBoundary", "iam:DeleteRolePermissionsBoundary",
    "iam:PutUserPermissionsBoundary", "iam:DeleteUserPermissionsBoundary",
    "organizations:*", "account:*",
]
_ESC_LOWER = [a.lower() for a in ESCALATION_ACTIONS]

GLOBAL_SERVICES = {"iam", "sts", "route53", "cloudfront", "organizations", "account", "waf", "budgets"}

ACTION_RE = re.compile(r"^[A-Za-z0-9-]+:[A-Za-z0-9*?]+$")
SERVICE_WIDE_ARN_RE = re.compile(r"^arn:aws[a-z-]*:[a-z0-9-]+:[^:]*:[^:]*:\*$")


def _matching_escalation(action: str) -> str | None:
    """Return the escalation action this entry grants (directly or via a pattern), if any."""
    low = action.lower()
    for esc in _ESC_LOWER:
        # match both ways: a pattern in the request (iam:Create*) or a wildcard in our list (organizations:*)
        if low == esc or fnmatch.fnmatchcase(esc, low) or fnmatch.fnmatchcase(low, esc):
            return esc
    return None


def validate_iam_request(request: IAMCreateRequest) -> list[GuardrailMessage]:
    messages: list[GuardrailMessage] = []

    def err(field: str, message: str) -> None:
        messages.append(GuardrailMessage(level="error", field=field, message=message))

    def warn(field: str, message: str) -> None:
        messages.append(GuardrailMessage(level="warning", field=field, message=message))

    # ── HARD BLOCKS (errors) ─────────────────────────────────
    services_used: set[str] = set()
    for action in request.allowed_actions:
        act = action.strip()
        if act == "*" or act == "*:*" or act.endswith(":*"):
            err(
                "allowed_actions",
                f"Wildcard action '{act}' is strictly forbidden. "
                "Least-privilege requires explicit API actions (e.g., 's3:GetObject', not 's3:*').",
            )
            continue
        if not ACTION_RE.match(act):
            err("allowed_actions", f"'{act}' is not a valid action. Use the form service:Action, e.g. s3:GetObject.")
            continue

        services_used.add(act.split(":")[0].lower())
        esc = _matching_escalation(act)
        if esc:
            err(
                "allowed_actions",
                f"'{act}' would let this role grant itself more access ({esc}). Privilege-escalation actions are not allowed.",
            )
            continue
        if "*" in act or "?" in act:
            warn("allowed_actions", f"'{act}' is a partial wildcard and may grant more than you intend. Prefer listing exact actions.")
        if act.lower() == "iam:passrole":
            warn("allowed_actions", "iam:PassRole lets the role hand its permissions to other services. Scope its resource to specific role ARNs.")
        if act.lower() == "sts:assumerole":
            warn("allowed_actions", "sts:AssumeRole allows role chaining. Scope its resource to the exact roles it may assume.")

    for resource in request.allowed_resources:
        res = resource.strip()
        if res == "*":
            err(
                "allowed_resources",
                "Wildcard resource '*' is strictly forbidden. Policies must scope permissions to specific resource ARNs or ARN prefixes.",
            )
        elif not res.startswith("arn:"):
            err("allowed_resources", f"'{res}' is not an ARN. Resources must look like arn:aws:s3:::my-bucket/*.")
        elif SERVICE_WIDE_ARN_RE.match(res):
            warn("allowed_resources", f"'{res}' covers every resource of that service. Narrow it to a name prefix such as cp-*.")

    if request.trust_type not in ("service", "account_users"):
        err("trust_type", "Trusted entity must be an AWS service or users in this account.")

    if request.data_classification not in CLASSIFICATIONS:
        err("data_classification", f"Unknown data classification '{request.data_classification}'. Use one of: {', '.join(CLASSIFICATIONS)}.")
    elif request.data_classification == "restricted":
        if not request.permissions_boundary:
            err("permissions_boundary", "Restricted data requires the permissions boundary.")
        if not request.require_tls:
            err("require_tls", "Restricted data requires TLS to be enforced.")
        if not request.restrict_region:
            err("restrict_region", "Restricted data requires the role to be limited to one region.")

    # ── WARNINGS (advisories) ────────────────────────────────
    if request.max_session_duration > 14400:
        warn(
            "max_session_duration",
            f"Session duration of {request.max_session_duration // 3600} hours is high. Recommend 1 hour (3600s) for temporary privilege containment.",
        )

    if request.trust_type == "account_users" and not request.enforce_mfa:
        warn("enforce_mfa", "People can assume this role without multi-factor authentication. High-assurance roles should require MFA.")

    if not request.permissions_boundary:
        warn("permissions_boundary", "No permissions boundary: nothing caps this role's access if its policy is later widened.")

    if not request.require_tls:
        warn("require_tls", "Requests made without TLS are not blocked for this role.")

    if request.restrict_region and (services_used & GLOBAL_SERVICES):
        warn(
            "restrict_region",
            f"The region lock will break global services ({', '.join(sorted(services_used & GLOBAL_SERVICES))}); they don't report a region.",
        )

    if request.create_instance_profile and request.trust_type == "service" and request.service_principal != "ec2.amazonaws.com":
        warn("create_instance_profile", "An instance profile is only useful for roles trusted by Amazon EC2.")

    if not request.owner.strip():
        warn("owner", "No owner tag. Tag an owning team so someone is accountable for this role.")

    return messages
