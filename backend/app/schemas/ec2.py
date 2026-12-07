"""
ec2.py — Pydantic schemas for EC2 provisioning requests and responses.
"""

from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, Field
from app.schemas.s3 import GuardrailMessage


# ── Request ──────────────────────────────────────────────────
class EC2CreateRequest(BaseModel):
    """
    Fields the user fills in on the EC2 provisioning form.
    Secure defaults are applied for security groups, IMDSv2, EBS encryption, etc.
    """

    instance_name: str = Field(
        default="cp-web-server",
        min_length=3,
        max_length=64,
        description="Name identifier for the instance.",
        examples=["cp-secure-app-node"],
    )

    region: str = Field(
        default="us-east-1",
        description="AWS region for deployment.",
    )

    instance_type: str = Field(
        default="t3.micro",
        description="EC2 instance type.",
    )

    ami_id: str = Field(
        default="",
        description="Amazon Machine Image ID. Leave empty to use the latest Amazon Linux 2023 for the region.",
    )

    ssh_allowed_cidrs: list[str] = Field(
        default_factory=lambda: ["10.0.0.0/16"],
        description="Allowed CIDRs for SSH access. Guardrails strictly block 0.0.0.0/0.",
    )

    encrypted_ebs: bool = Field(
        default=True,
        description="Enforce EBS volume encryption with KMS/default key. Secure default: True.",
    )

    imdsv2_required: bool = Field(
        default=True,
        description="Enforce Instance Metadata Service Version 2 (tokens required, hop limit 1). Secure default: True.",
    )

    iam_instance_profile: str = Field(
        default="cp-ec2-profile",
        description="IAM role / instance profile to attach, preventing hardcoded credentials.",
    )

    # ── Template-driven controls ─────────────────────────────
    template: str = Field(
        default="hardened",
        description="Security template the form started from: standard | hardened | strict.",
    )
    assign_public_ip: bool = Field(
        default=True,
        description="Give the instance a public IPv4 address. Off = private only.",
    )
    instance_connect: bool = Field(
        default=False,
        description="Allow browser SSH from the regional AWS-managed EC2 Instance Connect IPv4 prefix list.",
    )
    ssm_session_manager: bool = Field(
        default=True,
        description="Grant the instance role AmazonSSMManagedInstanceCore so Session Manager replaces SSH.",
    )
    detailed_monitoring: bool = Field(default=True, description="1-minute CloudWatch metrics.")
    termination_protection: bool = Field(default=False, description="Enable API termination protection.")
    restrict_egress: bool = Field(
        default=True,
        description="Limit outbound traffic to HTTPS, HTTP and DNS instead of allowing everything.",
    )
    root_volume_gb: int = Field(default=20, ge=8, le=200, description="Root volume size in GiB.")
    data_classification: str = Field(
        default="internal",
        description="public-approved | internal | confidential | restricted",
    )
    environment: str = Field(default="production", description="Environment tag.")
    owner: str = Field(default="", description="Owner / team tag.")

    tags: dict[str, str] = Field(
        default_factory=lambda: {"ManagedBy": "SecureDashboard", "Environment": "Production"},
        description="Resource tags.",
    )


# ── Preview Response ─────────────────────────────────────────
class EC2PreviewResponse(BaseModel):
    merged_config: dict = Field(description="Config with secure defaults applied")
    guardrail_messages: list[GuardrailMessage] = Field(default_factory=list)
    can_proceed: bool = Field(description="False if any hard security violations exist")


# ── Create Response ──────────────────────────────────────────
class EC2ResourceResponse(BaseModel):
    id: str
    instance_id: str
    instance_name: str
    aws_arn: str | None
    region: str
    config: dict
    status: str
    created_by: str
    created_at: datetime


class EC2ListItem(BaseModel):
    id: str
    instance_id: str
    instance_name: str
    aws_arn: str | None = None
    region: str
    status: str
    created_at: datetime
    config: dict
