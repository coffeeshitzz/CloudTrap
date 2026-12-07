"""
s3_guardrails.py — Validation rules that enforce security baselines.

Two levels:
  • ERROR  — hard block.  The request is rejected.
  • WARNING — advisory.  The user sees a warning but can proceed.

These guardrails run BEFORE the provisioner touches AWS,
so they act as a policy gate.
"""

from __future__ import annotations

from app.schemas.s3 import S3CreateRequest, GuardrailMessage
from app.templates.catalog import CLASSIFICATIONS


def validate_s3_request(request: S3CreateRequest) -> list[GuardrailMessage]:
    """
    Run all S3 guardrail checks against the user's input.

    Returns a list of GuardrailMessage objects.  If any message
    has level="error", the request MUST be rejected.
    """
    messages: list[GuardrailMessage] = []

    # ── HARD BLOCKS (errors) ─────────────────────────────────

    # 1. Block Public Access must stay ON
    if not request.block_public_access:
        messages.append(GuardrailMessage(
            level="error",
            field="block_public_access",
            message=(
                "Disabling Block Public Access is not allowed. "
                "S3 buckets must have public access blocked to prevent "
                "accidental data exposure."
            ),
        ))

    # 2. Encryption must be enabled
    if request.encryption_algorithm not in ("AES256", "aws:kms"):
        messages.append(GuardrailMessage(
            level="error",
            field="encryption_algorithm",
            message=(
                f"Unsupported encryption algorithm '{request.encryption_algorithm}'. "
                "Use 'AES256' (SSE-S3) or 'aws:kms' (SSE-KMS)."
            ),
        ))

    # 3. HTTPS enforcement must stay ON
    if not request.enforce_https:
        messages.append(GuardrailMessage(
            level="error",
            field="enforce_https",
            message=(
                "HTTPS enforcement cannot be disabled. "
                "All bucket access must use TLS to protect data in transit."
            ),
        ))

    # 3b. ACLs must stay disabled
    if not request.ownership_enforced:
        messages.append(GuardrailMessage(
            level="error",
            field="ownership_enforced",
            message=(
                "Object ACLs cannot be enabled. Access must be governed by policies only "
                "(BucketOwnerEnforced) so individual objects can't be made public."
            ),
        ))

    # 3c. Data classification rules
    if request.data_classification not in CLASSIFICATIONS:
        messages.append(GuardrailMessage(
            level="error",
            field="data_classification",
            message=f"Unknown data classification '{request.data_classification}'. Use one of: {', '.join(CLASSIFICATIONS)}.",
        ))
    elif request.data_classification == "restricted":
        if request.encryption_algorithm != "aws:kms":
            messages.append(GuardrailMessage(
                level="error",
                field="encryption_algorithm",
                message="Restricted data requires SSE-KMS encryption.",
            ))
        if not request.versioning_enabled:
            messages.append(GuardrailMessage(
                level="error",
                field="versioning_enabled",
                message="Restricted data requires versioning so it can be recovered.",
            ))
        if not request.access_logging_enabled:
            messages.append(GuardrailMessage(
                level="error",
                field="access_logging_enabled",
                message="Restricted data requires access logging for auditability.",
            ))
    elif request.data_classification == "confidential" and request.encryption_algorithm != "aws:kms":
        messages.append(GuardrailMessage(
            level="warning",
            field="encryption_algorithm",
            message="Confidential data should use SSE-KMS rather than SSE-S3 for key-level audit and control.",
        ))

    # 3d. Unencrypted-upload rejection only makes sense with a stated algorithm
    if request.deny_unencrypted_uploads and request.encryption_algorithm == "aws:kms":
        messages.append(GuardrailMessage(
            level="warning",
            field="deny_unencrypted_uploads",
            message="With SSE-KMS, clients must send the x-amz-server-side-encryption: aws:kms header on every upload or it will be rejected.",
        ))

    # ── WARNINGS (advisories) ────────────────────────────────

    if not request.min_tls_12:
        messages.append(GuardrailMessage(
            level="warning",
            field="min_tls_12",
            message="TLS 1.0 and 1.1 are still accepted. Enable the TLS 1.2 minimum unless a legacy client needs them.",
        ))

    if not request.lifecycle_enabled:
        messages.append(GuardrailMessage(
            level="warning",
            field="lifecycle_enabled",
            message="No lifecycle rules: failed uploads and old object versions will accumulate and cost money.",
        ))

    if not request.owner.strip():
        messages.append(GuardrailMessage(
            level="warning",
            field="owner",
            message="No owner tag. Tag an owning team so someone is accountable for this bucket.",
        ))

    # 4. Versioning should stay on (but user can override)
    if not request.versioning_enabled:
        messages.append(GuardrailMessage(
            level="warning",
            field="versioning_enabled",
            message=(
                "Versioning is disabled. This means deleted or overwritten "
                "objects cannot be recovered. Consider keeping it enabled."
            ),
        ))

    # 5. Access logging should stay on
    if not request.access_logging_enabled:
        messages.append(GuardrailMessage(
            level="warning",
            field="access_logging_enabled",
            message=(
                "Access logging is disabled. Without logs, it is harder "
                "to audit who accessed the bucket. Consider keeping it enabled."
            ),
        ))

    return messages


def has_errors(messages: list[GuardrailMessage]) -> bool:
    """Return True if any guardrail message is a hard error."""
    return any(m.level == "error" for m in messages)
