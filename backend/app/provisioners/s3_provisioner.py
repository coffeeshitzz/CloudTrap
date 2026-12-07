"""
s3_provisioner.py — Creates S3 buckets with hardened settings.

This module translates a merged config dict (from s3_template.py)
into actual boto3 API calls. Each security control is applied
as a separate step so failures are clear and recoverable.

Steps:
  1. Create the bucket (with proper LocationConstraint handling for all AWS regions)
  2. Block Public Access
  3. Enable server-side encryption
  4. Enable versioning
  5. Set up access logging (create log bucket if needed)
  6. Attach HTTPS-only bucket policy
  7. Apply tags
"""

from __future__ import annotations

import json
import logging
from botocore.exceptions import ClientError

from app.provisioners.aws_client import get_account_id, get_aws_client
from app.templates.s3_template import (
    generate_bucket_policy,
    generate_lifecycle_configuration,
    generate_log_bucket_policy,
)

logger = logging.getLogger(__name__)


class S3ProvisionError(Exception):
    """Raised when an S3 provisioning step fails."""
    pass


def _safe_create_bucket(s3_client, bucket_name: str, region: str) -> None:
    """
    Robust S3 bucket creation that handles AWS region-specific endpoint constraints.

    AWS S3 Rules:
      • In us-east-1, LocationConstraint must NOT be specified if sent to the us-east-1 endpoint.
      • Outside us-east-1, LocationConstraint MUST match the target region.
      • If a client sends a request to a regional endpoint without a constraint, AWS throws
        IllegalLocationConstraintException. This function handles the fallback seamlessly.
    """
    create_args: dict = {"Bucket": bucket_name}

    if region and region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {
            "LocationConstraint": region
        }

    try:
        s3_client.create_bucket(**create_args)
        logger.info(f"✓ Bucket '{bucket_name}' created in {region}")
    except ClientError as e:
        error_code = e.response.get("Error", {}).get("Code", "")
        error_msg = str(e)

        # Handle Location Constraint mismatch
        if error_code in ("IllegalLocationConstraintException", "InvalidLocationConstraintWithConfiguration") or "location constraint" in error_msg.lower():
            if "CreateBucketConfiguration" not in create_args and region:
                logger.warning(f"Endpoint demanded LocationConstraint for {region}. Retrying...")
                create_args["CreateBucketConfiguration"] = {"LocationConstraint": region}
                s3_client.create_bucket(**create_args)
                logger.info(f"✓ Bucket '{bucket_name}' created in {region} (with constraint)")
                return
            elif "CreateBucketConfiguration" in create_args:
                logger.warning("Endpoint rejected LocationConstraint. Retrying without constraint...")
                create_args.pop("CreateBucketConfiguration", None)
                s3_client.create_bucket(**create_args)
                logger.info(f"✓ Bucket '{bucket_name}' created in {region} (without constraint)")
                return

        # Never silently adopt an existing bucket: re-applying a baseline to a bucket we
        # did not create could overwrite someone else's configuration.
        if error_code == "BucketAlreadyOwnedByYou":
            raise S3ProvisionError(
                f"A bucket named '{bucket_name}' already exists in your account. Choose a different name."
            ) from e
        if error_code == "BucketAlreadyExists":
            raise S3ProvisionError(
                f"The bucket name '{bucket_name}' is already taken by another AWS account "
                "(S3 names are global). Choose a more unique name."
            ) from e

        raise


def create_s3_bucket(config: dict) -> dict:
    """
    Provision a fully hardened S3 bucket based on the merged config.

    Args:
        config: The merged config dict from build_merged_config().

    Returns:
        A result dict with bucket ARN and details.

    Raises:
        S3ProvisionError: If any provisioning step fails.
    """
    bucket_name = config["bucket_name"]
    region = config.get("region") or "us-east-1"
    s3 = get_aws_client("s3", region_name=region)
    created = False

    try:
        # ── Step 1: Create the bucket ────────────────────────
        logger.info(f"Creating bucket: {bucket_name} in region: {region}")
        # us-east-1 silently "succeeds" when re-creating a bucket you own, so check first.
        try:
            s3.head_bucket(Bucket=bucket_name)
            raise S3ProvisionError(
                f"A bucket named '{bucket_name}' already exists in your account. Choose a different name."
            )
        except ClientError as head_err:
            head_code = str(head_err.response.get("Error", {}).get("Code", ""))
            if head_code in ("403", "AccessDenied"):
                raise S3ProvisionError(
                    f"The bucket name '{bucket_name}' is already taken by another AWS account "
                    "(S3 names are global). Choose a more unique name."
                ) from head_err
            # 404 / NoSuchBucket -> free to create
        _safe_create_bucket(s3, bucket_name, region)
        created = True

        # ── Step 2: Block Public Access ──────────────────────
        if config.get("block_public_access", True):
            s3.put_public_access_block(
                Bucket=bucket_name,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
            logger.info(f"✓ Public access blocked on '{bucket_name}'")

        # ── Step 2b: Disable ACLs (BucketOwnerEnforced) ──────
        if config.get("ownership_enforced", True):
            s3.put_bucket_ownership_controls(
                Bucket=bucket_name,
                OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
            )
            logger.info(f"✓ ACLs disabled (BucketOwnerEnforced) on '{bucket_name}'")

        # ── Step 3: Server-side encryption ───────────────────
        encryption_algo = config.get("encryption_algorithm", "AES256")
        sse_rule = {
            "ApplyServerSideEncryptionByDefault": {
                "SSEAlgorithm": encryption_algo,
            },
            "BucketKeyEnabled": True,
        }
        s3.put_bucket_encryption(
            Bucket=bucket_name,
            ServerSideEncryptionConfiguration={
                "Rules": [sse_rule],
            },
        )
        logger.info(f"✓ Encryption ({encryption_algo}) enabled on '{bucket_name}'")

        # ── Step 4: Versioning ───────────────────────────────
        if config.get("versioning_enabled", True):
            s3.put_bucket_versioning(
                Bucket=bucket_name,
                VersioningConfiguration={"Status": "Enabled"},
            )
            logger.info(f"✓ Versioning enabled on '{bucket_name}'")

        # ── Step 4b: Lifecycle clean-up rules ────────────────
        if config.get("lifecycle_enabled", True):
            s3.put_bucket_lifecycle_configuration(
                Bucket=bucket_name,
                LifecycleConfiguration=generate_lifecycle_configuration(),
            )
            logger.info(f"✓ Lifecycle rules applied to '{bucket_name}'")

        # ── Step 5: Access logging ───────────────────────────
        if config.get("access_logging_enabled", True):
            log_bucket = config.get("logging_target_bucket", f"{bucket_name}-access-logs")
            _ensure_log_bucket_exists(s3, log_bucket, region, bucket_name)
            try:
                s3.put_bucket_logging(
                    Bucket=bucket_name,
                    BucketLoggingStatus={
                        "LoggingEnabled": {
                            "TargetBucket": log_bucket,
                            "TargetPrefix": f"{bucket_name}/",
                        }
                    },
                )
                logger.info(f"✓ Access logging → '{log_bucket}'")
            except Exception as log_err:
                logger.warning(
                    f"⚠ Could not enable access logging on '{bucket_name}': {log_err}. "
                    f"Continuing with other security controls."
                )

        # ── Step 6: Bucket policy (HTTPS, TLS 1.2, encrypted uploads) ──
        policy_json = generate_bucket_policy(config)
        if policy_json:
            s3.put_bucket_policy(Bucket=bucket_name, Policy=policy_json)
            logger.info(f"✓ Bucket policy attached to '{bucket_name}'")

        # ── Step 7: Tags ─────────────────────────────────────
        tags = config.get("tags", {})
        if tags:
            tag_set = [{"Key": k, "Value": v} for k, v in tags.items()]
            s3.put_bucket_tagging(
                Bucket=bucket_name,
                Tagging={"TagSet": tag_set},
            )
            logger.info(f"✓ Tags applied to '{bucket_name}'")

        # ── Build result ─────────────────────────────────────
        arn = f"arn:aws:s3:::{bucket_name}"
        return {
            "bucket_name": bucket_name,
            "arn": arn,
            "region": region,
            "config_applied": config,
        }

    except S3ProvisionError:
        raise
    except Exception as e:
        logger.error(f"Failed to provision bucket '{bucket_name}': {e}")
        if created:
            # Roll back so a half-configured (insecure) bucket is not left behind.
            try:
                s3.delete_bucket(Bucket=bucket_name)
                logger.info(f"Rolled back partially created bucket '{bucket_name}'")
            except Exception as cleanup_err:
                logger.warning(f"Rollback of '{bucket_name}' failed: {cleanup_err}")
        raise S3ProvisionError(f"Provisioning failed: {e}") from e


def _ensure_log_bucket_exists(s3, log_bucket: str, region: str, source_bucket: str) -> None:
    """
    Create the access-log target bucket if it doesn't already exist, and protect it:
    private, ACLs disabled, encrypted, HTTPS-only, and writable only by the S3 logging
    service on behalf of the source bucket.
    """
    try:
        s3.head_bucket(Bucket=log_bucket)
        logger.info(f"  Log bucket '{log_bucket}' already exists")
        return
    except Exception:
        pass

    _safe_create_bucket(s3, log_bucket, region)
    s3.put_public_access_block(
        Bucket=log_bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_ownership_controls(
        Bucket=log_bucket,
        OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]},
    )
    s3.put_bucket_encryption(
        Bucket=log_bucket,
        ServerSideEncryptionConfiguration={
            # S3 server access logging only supports SSE-S3 on the target bucket.
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
        },
    )
    s3.put_bucket_policy(
        Bucket=log_bucket,
        Policy=generate_log_bucket_policy(log_bucket, source_bucket, get_account_id(region)),
    )
    logger.info(f"  ✓ Created protected log bucket '{log_bucket}'")
