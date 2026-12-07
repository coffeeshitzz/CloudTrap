"""
s3_template.py — Hardened S3 bucket configuration template.

Merges the user's request with secure defaults and renders the bucket policy,
lifecycle rules and logging-bucket policy that the provisioner applies.

Controls (see catalog.py for the user-facing list):
  ✔ Block Public Access            ✔ ACLs disabled (BucketOwnerEnforced)
  ✔ SSE encryption (S3 or KMS)     ✔ HTTPS-only (+ optional TLS 1.2 minimum)
  ✔ Versioning + lifecycle rules   ✔ Optional rejection of unencrypted uploads
  ✔ Access logging to a protected log bucket
  ✔ Mandatory governance tags
"""

from __future__ import annotations

import json

from app.schemas.s3 import S3CreateRequest
from app.templates.catalog import score_controls

S3_SECURE_DEFAULTS = {
    "versioning_enabled": True,
    "encryption_algorithm": "AES256",
    "block_public_access": True,
    "access_logging_enabled": True,
    "enforce_https": True,
    "ownership_enforced": True,
    "min_tls_12": True,
    "lifecycle_enabled": True,
    "deny_unencrypted_uploads": False,
    "tags": {"ManagedBy": "SecureDashboard"},
}

# Lifecycle values used when lifecycle_enabled is on.
MULTIPART_ABORT_DAYS = 7
NONCURRENT_EXPIRE_DAYS = 90


def build_merged_config(request: S3CreateRequest) -> dict:
    """Merge user input with secure defaults into the final configuration."""
    config = {**S3_SECURE_DEFAULTS}

    config["template"] = request.template
    config["bucket_name"] = request.bucket_name
    config["region"] = request.region
    config["versioning_enabled"] = request.versioning_enabled
    config["encryption_algorithm"] = request.encryption_algorithm
    config["block_public_access"] = request.block_public_access
    config["access_logging_enabled"] = request.access_logging_enabled
    config["enforce_https"] = request.enforce_https
    config["ownership_enforced"] = request.ownership_enforced
    config["min_tls_12"] = request.min_tls_12
    config["lifecycle_enabled"] = request.lifecycle_enabled
    config["deny_unencrypted_uploads"] = request.deny_unencrypted_uploads
    config["data_classification"] = request.data_classification
    config["environment"] = request.environment
    config["owner"] = request.owner

    merged_tags = {**S3_SECURE_DEFAULTS["tags"], **request.tags}
    merged_tags["Environment"] = request.environment
    merged_tags["DataClassification"] = request.data_classification
    if request.owner.strip():
        merged_tags["Owner"] = request.owner.strip()
    config["tags"] = merged_tags

    config["logging_target_bucket"] = request.logging_target_bucket or f"{request.bucket_name}-access-logs"
    config["security_score"] = score_controls("s3", config)
    return config


def generate_bucket_policy(config: dict) -> str:
    """
    Build the bucket policy from the enabled transport/upload controls.
    Returns "" when no statement applies.
    """
    bucket = config["bucket_name"]
    resources = [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]
    statements = []

    if config.get("enforce_https", True):
        statements.append({
            "Sid": "DenyNonHTTPS",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": resources,
            "Condition": {"Bool": {"aws:SecureTransport": "false"}},
        })

    if config.get("min_tls_12"):
        statements.append({
            "Sid": "DenyTLSBelow12",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:*",
            "Resource": resources,
            "Condition": {"NumericLessThan": {"s3:TlsVersion": "1.2"}},
        })

    if config.get("deny_unencrypted_uploads"):
        algo = config.get("encryption_algorithm", "AES256")
        statements.append({
            "Sid": "DenyUnencryptedUploads",
            "Effect": "Deny",
            "Principal": "*",
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringNotEquals": {"s3:x-amz-server-side-encryption": algo}},
        })

    if not statements:
        return ""
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def generate_https_only_policy(bucket_name: str) -> str:
    """HTTPS-only policy (kept for callers that only need the basic statement)."""
    return generate_bucket_policy({"bucket_name": bucket_name, "enforce_https": True})


def generate_lifecycle_configuration() -> dict:
    """Lifecycle rules: clean up failed uploads and expire old versions."""
    return {
        "Rules": [
            {
                "ID": "aegis-abort-incomplete-multipart",
                "Status": "Enabled",
                "Filter": {},
                "AbortIncompleteMultipartUpload": {"DaysAfterInitiation": MULTIPART_ABORT_DAYS},
            },
            {
                "ID": "aegis-expire-noncurrent-versions",
                "Status": "Enabled",
                "Filter": {},
                "NoncurrentVersionExpiration": {"NoncurrentDays": NONCURRENT_EXPIRE_DAYS},
            },
        ]
    }


def generate_log_bucket_policy(log_bucket: str, source_bucket: str, account_id: str | None) -> str:
    """
    Policy for the access-log bucket: lets the S3 logging service write, but only
    on behalf of the source bucket (and account), and only over HTTPS.
    """
    condition: dict = {"ArnLike": {"aws:SourceArn": f"arn:aws:s3:::{source_bucket}"}}
    if account_id:
        condition["StringEquals"] = {"aws:SourceAccount": account_id}
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "S3ServerAccessLogsDelivery",
                "Effect": "Allow",
                "Principal": {"Service": "logging.s3.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{log_bucket}/*",
                "Condition": condition,
            },
            {
                "Sid": "DenyNonHTTPS",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [f"arn:aws:s3:::{log_bucket}", f"arn:aws:s3:::{log_bucket}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
        ],
    })
