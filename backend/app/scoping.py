"""
scoping.py — every user sees and manages only what they created.

The inventory, the alerts about it, the Threat Lab victims and the activity log are all
per user. A resource that belongs to someone else behaves as if it does not exist (404),
so one account can neither list nor guess its way into another account's resources.
"""

from __future__ import annotations

from fastapi import HTTPException
from sqlalchemy.orm import Session

from app.models import Alert, AuditLog, Resource, User


def own_resources(db: Session, user: User):
    return db.query(Resource).filter(Resource.created_by == user.username)


def get_own_resource(db: Session, resource_id: str, user: User, rtype: str | None = None, missing: str = "Resource not found") -> Resource:
    q = own_resources(db, user).filter(Resource.id == resource_id)
    if rtype:
        q = q.filter(Resource.type == rtype)
    res = q.first()
    if not res:
        raise HTTPException(status_code=404, detail=missing)
    return res


def visible_alerts(db: Session, user: User):
    """Alerts about my resources, plus resource-less ones (fake drills and unmatched events)."""
    mine = own_resources(db, user).with_entities(Resource.id)
    return db.query(Alert).filter((Alert.resource_id.is_(None)) | (Alert.resource_id.in_(mine)))


def get_visible_alert(db: Session, alert_id: str, user: User) -> Alert:
    alert = visible_alerts(db, user).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    return alert


def visible_audit(db: Session, user: User):
    return db.query(AuditLog).filter(AuditLog.actor == user.username)
