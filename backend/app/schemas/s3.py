"""
s3.py — Pydantic schemas for S3 provisioning requests and responses.

These schemas define:
  • What the user sends  (S3CreateRequest)
  • What a dry-run returns (S3PreviewResponse)
  • What a create returns  (S3ResourceResponse)
"""

from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, Field


# ── Request ──────────────────────────────────────────────────
class S3CreateRequest(BaseModel):
    """
    Fields the user fills in on the S3 provisioning form.

    Only `bucket_name` is required.  Everything else has a secure
    default that the hardened template will apply.
    """

    bucket_name: str = Field(
        ...,
        min_length=3,
        max_length=63,
        pattern=r"^[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]$",
        description="Globally unique S3 bucket name (lowercase, no underscores).",
        examples=["cp-my-data-bucket"],
    )

    # ── User-customisable (but guardrails apply) ─────────────
    region: str = Field(
        default="us-east-1",
        description="AWS region for the bucket.",
    )
    versioning_enabled: bool = Field(
        default=True,
        description="Enable object versioning. Secure default: True.",
    )
    encryption_algorithm: str = Field(
        default="AES256",
        description="Server-side encryption algorithm. AES256 (SSE-S3) or aws:kms.",
    )
    block_public_access: bool = Field(
        default=True,
        description="Block all public access. Secure default: True.",
    )
    access_logging_enabled: bool = Field(
        default=True,
        description="Enable server access logging. Secure default: True.",
    )
    logging_target_bucket: str | None = Field(
        default=None,
        description="Bucket to receive access logs. Auto-set if left blank.",
    )
    enforce_https: bool = Field(
        default=True,
        description="Attach a bucket policy that denies non-HTTPS requests.",
    )
    tags: dict[str, str] = Field(
        default_factory=lambda: {"ManagedBy": "SecureDashboard"},
        description="Key-value tags applied to the bucket.",
    )

    # ── Template-driven controls ─────────────────────────────
    template: str = Field(
        default="hardened",
        description="Security template the form started from: standard | hardened | strict.",
    )
    ownership_enforced: bool = Field(
        default=True,
        description="Disable ACLs (BucketOwnerEnforced) so access is governed by policies only.",
    )
    min_tls_12: bool = Field(
        default=True,
        description="Deny requests that use TLS older than 1.2.",
    )
    lifecycle_enabled: bool = Field(
        default=True,
        description="Abort incomplete multipart uploads and expire old noncurrent versions.",
    )
    deny_unencrypted_uploads: bool = Field(
        default=False,
        description="Deny PutObject requests that do not state the required server-side encryption.",
    )
    data_classification: str = Field(
        default="internal",
        description="public-approved | internal | confidential | restricted",
    )
    environment: str = Field(default="production", description="Environment tag.")
    owner: str = Field(default="", description="Owner / team tag.")


# ── Warning / Error items ────────────────────────────────────
class GuardrailMessage(BaseModel):
    """A single warning or hard-block message from the guardrail engine."""
    level: str = Field(description="'warning' or 'error'")
    field: str = Field(description="Which input field triggered this")
    message: str


# ── Preview (dry-run) response ───────────────────────────────
class S3PreviewResponse(BaseModel):
    """
    Returned by POST /api/s3/preview.
    Shows exactly what *would* be created, plus any guardrail messages.
    """
    merged_config: dict       = Field(description="Final config after template merge")
    guardrail_messages: list[GuardrailMessage] = Field(default_factory=list)
    can_proceed: bool         = Field(description="False if any hard errors exist")


# ── Create response ──────────────────────────────────────────
class S3ResourceResponse(BaseModel):
    """Returned by POST /api/s3/create after successful provisioning."""
    id: str
    bucket_name: str
    aws_arn: str | None
    region: str
    config: dict
    status: str
    created_by: str
    created_at: datetime


# ── List item ────────────────────────────────────────────────
class S3ListItem(BaseModel):
    """One row in GET /api/s3/ results."""
    id: str
    bucket_name: str
    aws_arn: str | None
    region: str
    status: str
    created_by: str
    created_at: datetime
    config: dict = Field(default_factory=dict)

    class Config:
        from_attributes = True
