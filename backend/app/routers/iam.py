"""
iam.py — API routes for hardened IAM role and policy provisioning.

Endpoints:
  POST /api/iam/preview — Dry-run: view least-privilege policy and guardrails
  POST /api/iam/create  — Create hardened IAM role
  GET  /api/iam/        — List tracked IAM resources
  DELETE /api/iam/{id}  — Remove IAM role and mark deleted
"""

from __future__ import annotations

import json
import logging
from botocore.exceptions import ClientError
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth import authorize_rw
from app.database import get_db
from app.scoping import get_own_resource, own_resources
from app.models import Resource, AuditLog, User
from app.schemas.iam import (
    IAMCreateRequest,
    IAMPreviewResponse,
    IAMResourceResponse,
    IAMListItem,
)
from app.guardrails.iam_guardrails import validate_iam_request
from app.guardrails.s3_guardrails import has_errors
from app.monitoring.importer import untrack as _untrack
from app.monitoring.service import raise_blocked_attempt
from app.templates.iam_template import build_merged_iam_config
from app.provisioners.iam_provisioner import create_iam_role, remove_role, IAMProvisionError
from app.provisioners.aws_client import get_account_id, get_aws_client

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/iam", tags=["IAM"], dependencies=[Depends(authorize_rw)])


# ── POST /api/iam/preview ────────────────────────────────────
@router.post("/preview", response_model=IAMPreviewResponse)
def preview_iam_role(request: IAMCreateRequest):
    """
    Dry-run preview: shows the generated IAM policy document and
    checks for wildcard (*) action or resource violations.
    """
    messages = validate_iam_request(request)
    merged = build_merged_iam_config(request, get_account_id())
    can_proceed = not has_errors(messages)

    return IAMPreviewResponse(
        merged_config=merged,
        policy_document=merged["policy_document"],
        guardrail_messages=messages,
        can_proceed=can_proceed,
    )


# ── POST /api/iam/create ─────────────────────────────────────
@router.post("/create", response_model=IAMResourceResponse, status_code=201)
def create_iam(request: IAMCreateRequest, db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """
    Create a hardened IAM role with least-privilege policy.
    """
    messages = validate_iam_request(request)
    if has_errors(messages):
        error_details = [m.message for m in messages if m.level == "error"]
        raise_blocked_attempt(db, actor=user.username, resource_type="iam", name=request.role_name, errors=error_details)
        raise HTTPException(
            status_code=400,
            detail={
                "message": "Security guardrails blocked IAM provisioning.",
                "errors": error_details,
            },
        )

    merged = build_merged_iam_config(request, get_account_id())

    try:
        result = create_iam_role(merged)
    except IAMProvisionError as e:
        raise HTTPException(status_code=409 if "already" in str(e).lower() else 500, detail=str(e))

    resource = Resource(
        type="iam",
        name=result["role_name"],
        aws_arn=result["arn"],
        config_json=json.dumps(merged),
        status="active",
        created_by=user.username,
    )
    db.add(resource)
    db.commit()
    db.refresh(resource)

    audit = AuditLog(
        actor=user.username,
        action="create",
        resource_type="iam",
        resource_id=resource.id,
        detail=f"Created hardened IAM role '{result['role_name']}' with least-privilege permissions",
    )
    db.add(audit)
    db.commit()

    return IAMResourceResponse(
        id=resource.id,
        role_name=result["role_name"],
        aws_arn=resource.aws_arn,
        config=merged,
        policy_document=result["policy_document"],
        status=resource.status,
        created_by=resource.created_by,
        created_at=resource.created_at,
    )


# ── GET /api/iam/ ────────────────────────────────────────────
@router.get("/", response_model=list[IAMListItem])
def list_iam_roles(db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """List all tracked IAM roles."""
    resources = (
        own_resources(db, user)
        .filter(Resource.type == "iam", Resource.status != "deleted")
        .order_by(Resource.created_at.desc())
        .all()
    )

    items = []
    for r in resources:
        cfg = json.loads(r.config_json) if r.config_json else {}
        items.append(
            IAMListItem(
                id=r.id,
                role_name=r.name,
                aws_arn=r.aws_arn,
                status=r.status,
                created_at=r.created_at,
                config=cfg,
            )
        )
    return items


# ── DELETE /api/iam/{id} ──────────────────────────────────────
@router.delete("/{resource_id}")
def delete_iam_role(resource_id: str, db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """Delete an IAM role and mark deleted."""
    resource = get_own_resource(db, resource_id, user, "iam", "IAM resource not found")
    if json.loads(resource.config_json or "{}").get("imported"):  # not ours to delete: just stop monitoring
        return _untrack(db, resource, user, "IAM role")

    iam = get_aws_client("iam")
    note = ""
    try:
        # instance profile, managed + inline policies, then the role itself
        remove_role(iam, resource.name)
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") == "NoSuchEntity":
            note = " (it no longer existed in AWS)"
        else:
            logger.error(f"Could not delete IAM role {resource.name}: {e}")
            raise HTTPException(
                status_code=502,
                detail=f"AWS refused to delete role '{resource.name}': {e.response.get('Error', {}).get('Message', e)}",
            )

    resource.status = "deleted"

    audit = AuditLog(
        actor=user.username,
        action="delete",
        resource_type="iam",
        resource_id=resource.id,
        detail=f"Deleted IAM role '{resource.name}'",
    )
    db.add(audit)
    db.commit()

    return {"message": f"IAM role '{resource.name}' deleted{note}."}
