"""
notifications.py — Admin-only management of alert delivery channels.

  GET    /api/notifications          list channels (no secrets)
  POST   /api/notifications          add a webhook / email / SNS channel
  PATCH  /api/notifications/{id}     enable/disable, change minimum severity
  POST   /api/notifications/{id}/test  send a test message
  DELETE /api/notifications/{id}
"""

from __future__ import annotations

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app import notifications as notif
from app.auth import admin_only
from app.database import get_db
from app.models import AuditLog, NotificationChannel, User

router = APIRouter(prefix="/api/notifications", tags=["Notifications"], dependencies=[Depends(admin_only)])


class ChannelCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    type: str
    min_severity: str = "high"
    config: dict


class ChannelUpdate(BaseModel):
    enabled: Optional[bool] = None
    min_severity: Optional[str] = None


def _view(c: NotificationChannel) -> dict:
    """Public representation: never includes the stored configuration."""
    return {
        "id": c.id, "name": c.name, "type": c.type, "summary": c.summary,
        "min_severity": c.min_severity, "enabled": c.enabled,
        "last_status": c.last_status, "last_error": c.last_error, "last_sent_at": c.last_sent_at,
        "created_by": c.created_by, "created_at": c.created_at,
    }


def _audit(db: Session, user: User, action: str, detail: str) -> None:
    db.add(AuditLog(actor=user.username, action=action, resource_type="config", resource_id=None, detail=detail))
    db.commit()


@router.get("")
def list_channels(db: Session = Depends(get_db)):
    return [_view(c) for c in db.query(NotificationChannel).order_by(NotificationChannel.created_at).all()]


@router.post("", status_code=201)
def add_channel(payload: ChannelCreate, user: User = Depends(admin_only), db: Session = Depends(get_db)):
    try:
        channel = notif.new_channel(payload.name, payload.type, payload.config, payload.min_severity, user.username)
    except notif.ChannelError as e:
        raise HTTPException(status_code=422, detail=str(e))
    db.add(channel)
    db.commit()
    db.refresh(channel)
    _audit(db, user, "create", f"Added alert channel '{channel.name}' ({channel.summary})")
    return _view(channel)


@router.patch("/{channel_id}")
def update_channel(channel_id: str, payload: ChannelUpdate, user: User = Depends(admin_only), db: Session = Depends(get_db)):
    channel = db.get(NotificationChannel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")
    changes = []
    if payload.enabled is not None and payload.enabled != channel.enabled:
        channel.enabled = payload.enabled
        changes.append("enabled" if payload.enabled else "disabled")
    if payload.min_severity is not None and payload.min_severity != channel.min_severity:
        if payload.min_severity not in notif.SEVERITY_RANK:
            raise HTTPException(status_code=422, detail="Minimum severity must be low, medium, high or critical.")
        channel.min_severity = payload.min_severity
        changes.append(f"minimum severity → {payload.min_severity}")
    db.commit()
    if changes:
        _audit(db, user, "update", f"Alert channel '{channel.name}': {', '.join(changes)}")
    db.refresh(channel)
    return _view(channel)


@router.post("/{channel_id}/test")
def test_channel(channel_id: str, user: User = Depends(admin_only), db: Session = Depends(get_db)):
    channel = db.get(NotificationChannel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")
    ok, err = notif.send_test(channel)
    db.commit()
    _audit(db, user, "update", f"Sent a test message to alert channel '{channel.name}': {'delivered' if ok else 'failed'}")
    return {"status": "ok" if ok else "error", "error": err}


@router.delete("/{channel_id}")
def delete_channel(channel_id: str, user: User = Depends(admin_only), db: Session = Depends(get_db)):
    channel = db.get(NotificationChannel, channel_id)
    if not channel:
        raise HTTPException(status_code=404, detail="Channel not found")
    name = channel.name
    db.delete(channel)
    db.commit()
    _audit(db, user, "delete", f"Deleted alert channel '{name}'")
    return {"message": f"Channel '{name}' deleted."}
