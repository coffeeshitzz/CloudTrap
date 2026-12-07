"""
audit.py — API routes for the audit log.

Endpoints:
  GET /api/audit/ — Query the immutable audit log
"""

from __future__ import annotations

from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.auth import authorize_rw
from app.database import get_db
from app.models import AuditLog, User
from app.scoping import visible_audit

router = APIRouter(prefix="/api/audit", tags=["Audit"], dependencies=[Depends(authorize_rw)])


class AuditLogResponse(BaseModel):
    id: str
    actor: str
    action: str
    resource_type: str
    resource_id: str | None
    detail: str
    timestamp: datetime

    class Config:
        from_attributes = True


@router.get("/", response_model=list[AuditLogResponse])
def list_audit_logs(
    resource_type: Optional[str] = Query(None),
    action: Optional[str] = Query(None),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(authorize_rw),
):
    """
    Return audit log entries, newest first.
    """
    query = visible_audit(db, user)

    if resource_type:
        query = query.filter(AuditLog.resource_type == resource_type)
    if action:
        query = query.filter(AuditLog.action == action)

    return query.order_by(AuditLog.timestamp.desc()).limit(limit).all()
