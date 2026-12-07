"""
iam.py — Pydantic schemas for IAM provisioning requests and responses.
"""

from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, Field
from app.schemas.s3 import GuardrailMessage


class IAMCreateRequest(BaseModel):
    """
    Fields for provisioning a hardened, least-privilege IAM Role.
    """

    role_name: str = Field(
        default="cp-app-role",
        min_length=3,
        max_length=64,
        description="Name of the IAM role.",
        examples=["cp-api-service-role"],
    )

    service_principal: str = Field(
        default="ec2.amazonaws.com",
        description="AWS service principal allowed to assume this role (e.g., ec2.amazonaws.com, lambda.amazonaws.com).",
    )

    allowed_actions: list[str] = Field(
        default_factory=lambda: ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
        description="List of specific permitted API actions. Wildcards like '*' or 'iam:*' are strictly blocked.",
    )

    allowed_resources: list[str] = Field(
        default_factory=lambda: ["arn:aws:s3:::cp-*/*", "arn:aws:s3:::cp-*"],
        description="Specific resource ARNs this policy applies to. Wildcard '*' is strictly blocked.",
    )

    enforce_mfa: bool = Field(
        default=True,
        description="Require Multi-Factor Authentication for sensitive actions or user sessions.",
    )

    max_session_duration: int = Field(
        default=3600,
        ge=3600,
        le=43200,
        description="Maximum session duration in seconds (AWS allows 1h to 12h). Secure default: 3600 (1h).",
    )

    # ── Template-driven controls ─────────────────────────────
    template: str = Field(default="hardened", description="Security template: standard | hardened | strict.")
    permission_preset: str = Field(default="custom", description="Use-case preset the permissions started from.")
    description: str = Field(default="", max_length=200, description="What the role is for.")
    trust_type: str = Field(
        default="service",
        description="'service' = an AWS service assumes the role; 'account_users' = people/roles in this account (MFA can be required).",
    )
    confused_deputy: bool = Field(
        default=True,
        description="Add an aws:SourceAccount condition to the trust policy where the service supports it (ECS tasks).",
    )
    permissions_boundary: bool = Field(
        default=True,
        description="Attach the dashboard permissions boundary so the role can never exceed it (and can never touch IAM).",
    )
    require_tls: bool = Field(default=True, description="Deny every request the role makes over plain HTTP.")
    restrict_region: bool = Field(default=False, description="Limit the role to one AWS region.")
    region: str = Field(default="us-east-1", description="Region used when restrict_region is on.")
    create_instance_profile: bool = Field(
        default=False, description="Also create an instance profile so EC2 instances can use this role."
    )
    data_classification: str = Field(default="internal", description="public-approved | internal | confidential | restricted")
    environment: str = Field(default="production", description="Environment tag.")
    owner: str = Field(default="", description="Owner / team tag.")

    tags: dict[str, str] = Field(
        default_factory=lambda: {"ManagedBy": "SecureDashboard", "SecurityBaseline": "LeastPrivilege"},
        description="Key-value tags.",
    )


class IAMPreviewResponse(BaseModel):
    merged_config: dict = Field(description="Merged config with least-privilege policy document")
    policy_document: dict = Field(description="Rendered IAM Policy Document")
    guardrail_messages: list[GuardrailMessage] = Field(default_factory=list)
    can_proceed: bool = Field(description="False if wildcard actions/resources exist")


class IAMResourceResponse(BaseModel):
    id: str
    role_name: str
    aws_arn: str | None
    config: dict
    policy_document: dict
    status: str
    created_by: str
    created_at: datetime


class IAMListItem(BaseModel):
    id: str
    role_name: str
    aws_arn: str | None
    status: str
    created_at: datetime
    config: dict
