"""
imports.py — Add an EXISTING S3 bucket, EC2 instance or IAM role to monitoring.

Endpoints:
  GET  /api/import/{service}/discover — existing resources in AWS that aren't tracked yet
  POST /api/import/{service}          — start monitoring one; it is scanned immediately
"""

from __future__ import annotations

import json
import logging
import re
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth import authorize_rw
from app.config import settings
from app.database import get_db
from app.models import AuditLog, Resource, User
from app.monitoring import drift, importer
from app.scoping import own_resources

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/import", tags=["Import existing"], dependencies=[Depends(authorize_rw)])

Service = Literal["s3", "ec2", "iam"]
_EC2_ID = re.compile(r"^i-[0-9a-f]{8,17}$")


class ImportRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=255, description="Bucket name, instance id (i-…) or role name.")
    region: str | None = Field(default=None, description="Region of the instance (EC2 only).")


class ImportResponse(BaseModel):
    id: str
    type: str
    name: str
    display_name: str
    region: str | None
    aws_arn: str | None
    problems: int
    alerts_raised: int
    scan_error: str | None
    message: str


def _tracked_names(db: Session, user: User, rtype: str) -> set[str]:
    return {r.name for r in own_resources(db, user).filter(Resource.type == rtype, Resource.status == "active").all()}


@router.get("/{service}/discover")
def discover_existing(
    service: Service,
    region: str | None = Query(default=None, description="EC2 only"),
    db: Session = Depends(get_db),
    user: User = Depends(authorize_rw),
):
    """Existing resources visible to the stored AWS credentials, minus the ones already monitored."""
    try:
        found = importer.discover(service, region or settings.aws_region or "us-east-1")
    except importer.ImportFailure as e:
        raise HTTPException(status_code=e.status, detail=e.message)
    tracked = _tracked_names(db, user, service)
    return [r for r in found if r["name"] not in tracked]


@router.post("/{service}", response_model=ImportResponse, status_code=201)
def import_existing(service: Service, request: ImportRequest, db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """
    Start monitoring a resource that already exists. Nothing is changed in AWS: the live resource is read,
    a baseline is recorded, and a first scan runs straight away so existing weaknesses alert immediately.
    """
    name = request.name.strip()
    region = request.region or settings.aws_region or "us-east-1"
    if service == "ec2" and not _EC2_ID.match(name):
        raise HTTPException(status_code=422, detail="EC2 instances are identified by their instance id, like i-0123456789abcdef0.")
    if name in _tracked_names(db, user, service):
        raise HTTPException(status_code=409, detail=f"'{name}' is already being monitored.")

    try:
        cfg, arn, display = importer.build(service, name, region)
    except importer.ImportFailure as e:
        raise HTTPException(status_code=e.status, detail=e.message)

    resource = Resource(type=service, name=name, aws_arn=arn, config_json=json.dumps(cfg), status="active", created_by=user.username)
    db.add(resource)
    db.add(AuditLog(
        actor=user.username, action="import", resource_type=service, resource_id=resource.id,
        detail=f"Added existing {service.upper()} '{display}' to monitoring (nothing in AWS was changed)",
    ))
    db.commit()
    db.refresh(resource)

    seen, new, error = drift._scan_resource(db, resource)
    if error:
        logger.warning("First scan of imported %s %s failed: %s", service, name, error)

    if error:
        message = f"'{display}' is now monitored, but the first scan couldn't complete ({error}). The next scan will retry."
    elif new:
        message = f"'{display}' is now monitored. The first scan found {new} security problem{'s' if new != 1 else ''}: see the alert feed."
    else:
        message = f"'{display}' is now monitored. The first scan found no problems."
    return ImportResponse(
        id=resource.id, type=service, name=name, display_name=display, region=cfg.get("region"), aws_arn=arn,
        problems=len(seen), alerts_raised=new, scan_error=error, message=message,
    )
