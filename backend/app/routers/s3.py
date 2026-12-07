"""
s3.py — API routes for S3 bucket provisioning.

Endpoints:
  POST /api/s3/preview  — Dry-run: show what would be created
  POST /api/s3/create   — Create a hardened S3 bucket
  GET  /api/s3/         — List all tracked S3 buckets
  DELETE /api/s3/{id}   — Mark a bucket as deleted (and optionally remove it)
"""

from __future__ import annotations

import json
import logging

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from botocore.exceptions import ClientError

from app.auth import authorize_rw
from app.database import get_db
from app.scoping import get_own_resource, own_resources
from app.models import Resource, AuditLog, User
from app.schemas.s3 import (
    S3CreateRequest,
    S3PreviewResponse,
    S3ResourceResponse,
    S3ListItem,
)
from app.guardrails.s3_guardrails import validate_s3_request, has_errors
from app.monitoring.importer import untrack as _untrack
from app.monitoring.service import raise_blocked_attempt
from app.templates.s3_template import build_merged_config
from app.provisioners.s3_provisioner import create_s3_bucket, S3ProvisionError
from app.provisioners.aws_client import get_aws_client

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/s3", tags=["S3"], dependencies=[Depends(authorize_rw)])


# ── POST /api/s3/preview ─────────────────────────────────────
@router.post("/preview", response_model=S3PreviewResponse)
def preview_s3_bucket(request: S3CreateRequest):
    """
    Dry-run endpoint.  Returns the merged config (secure defaults
    + user input) and any guardrail warnings/errors, WITHOUT
    creating anything in AWS.

    The frontend calls this when the user clicks "Preview".
    """
    # 1. Run guardrails
    messages = validate_s3_request(request)

    # 2. Merge with template
    merged = build_merged_config(request)

    # 3. Can the user proceed?
    can_proceed = not has_errors(messages)

    return S3PreviewResponse(
        merged_config=merged,
        guardrail_messages=messages,
        can_proceed=can_proceed,
    )


# ── POST /api/s3/create ──────────────────────────────────────
@router.post("/create", response_model=S3ResourceResponse, status_code=201)
def create_s3(request: S3CreateRequest, db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """
    Create a hardened S3 bucket.

    Flow:
      1. Validate against guardrails (reject if hard errors)
      2. Merge user input with secure template
      3. Provision in AWS
      4. Save to database + audit log
      5. Return the result
    """
    # 1. Guardrails — reject if any hard errors
    messages = validate_s3_request(request)
    if has_errors(messages):
        error_details = [m.message for m in messages if m.level == "error"]
        raise_blocked_attempt(db, actor=user.username, resource_type="s3", name=request.bucket_name, errors=error_details)
        raise HTTPException(
            status_code=400,
            detail={
                "message": "Security guardrails blocked this request.",
                "errors": error_details,
            },
        )

    # 2. Merge with template
    merged_config = build_merged_config(request)

    # 3. Provision in AWS
    try:
        result = create_s3_bucket(merged_config)
    except S3ProvisionError as e:
        raise HTTPException(status_code=409 if "already" in str(e).lower() else 500, detail=str(e))

    # 4. Save resource to database
    resource = Resource(
        type="s3",
        name=result["bucket_name"],
        aws_arn=result["arn"],
        config_json=json.dumps(merged_config),
        status="active",
        created_by=user.username,
    )
    db.add(resource)

    # 5. Audit log entry
    audit = AuditLog(
        actor=user.username,
        action="create",
        resource_type="s3",
        resource_id=resource.id,
        detail=f"Created S3 bucket '{result['bucket_name']}' with hardened config",
    )
    db.add(audit)
    db.commit()
    db.refresh(resource)

    logger.info(f"S3 bucket '{result['bucket_name']}' provisioned and saved (id={resource.id})")

    return S3ResourceResponse(
        id=resource.id,
        bucket_name=result["bucket_name"],
        aws_arn=result["arn"],
        region=merged_config["region"],
        config=merged_config,
        status=resource.status,
        created_by=resource.created_by,
        created_at=resource.created_at,
    )


# ── GET /api/s3/ ──────────────────────────────────────────────
@router.get("/", response_model=list[S3ListItem])
def list_s3_buckets(db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """
    Return all S3 buckets tracked by the dashboard.
    """
    resources = (
        own_resources(db, user)
        .filter(Resource.type == "s3", Resource.status != "deleted")
        .order_by(Resource.created_at.desc())
        .all()
    )

    return [
        S3ListItem(
            id=r.id,
            bucket_name=r.name,
            aws_arn=r.aws_arn,
            region=json.loads(r.config_json).get("region", "us-east-1"),
            status=r.status,
            created_by=r.created_by,
            created_at=r.created_at,
            config=json.loads(r.config_json),
        )
        for r in resources
    ]


# ── DELETE /api/s3/{resource_id} ──────────────────────────────
@router.delete("/{resource_id}")
def delete_s3_bucket(resource_id: str, db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """Delete a provisioned bucket or stop tracking an imported bucket."""
    resource = get_own_resource(db, resource_id, user, "s3")

    if resource.status == "deleted":
        return {"message": f"Bucket '{resource.name}' is no longer tracked."}

    cfg = json.loads(resource.config_json)
    if cfg.get("imported"):  # not ours to delete: just stop monitoring
        return _untrack(db, resource, user, "S3 bucket")

    # Remove the bucket (and its log bucket) from AWS, emptying versions first
    region = cfg.get("region", "us-east-1")
    s3 = get_aws_client("s3", region_name=region)
    targets = [resource.name]
    log_bucket = cfg.get("logging_target_bucket") or f"{resource.name}-access-logs"
    if log_bucket == f"{resource.name}-access-logs":  # only remove the log bucket we created
        targets.append(log_bucket)

    note = ""
    for b in targets:
        try:
            # Remove the restrictive bucket policy first so it can't block the clean-up.
            try:
                s3.delete_bucket_policy(Bucket=b)
            except ClientError:
                pass
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=b):
                for o in page.get("Versions", []) + page.get("DeleteMarkers", []):
                    s3.delete_object(Bucket=b, Key=o["Key"], VersionId=o["VersionId"])
            s3.delete_bucket(Bucket=b)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "NoSuchBucket":
                note = " (it no longer existed in AWS)"
                continue
            logger.error(f"Could not delete bucket {b}: {e}")
            raise HTTPException(
                status_code=502,
                detail=f"AWS refused to delete bucket '{b}': {e.response.get('Error', {}).get('Message', e)}",
            )

    resource.status = "deleted"

    # Audit log
    audit = AuditLog(
        actor=user.username,
        action="delete",
        resource_type="s3",
        resource_id=resource.id,
        detail=f"Marked S3 bucket '{resource.name}' as deleted",
    )
    db.add(audit)
    db.commit()

    return {"message": f"Bucket '{resource.name}' deleted{note}"}
