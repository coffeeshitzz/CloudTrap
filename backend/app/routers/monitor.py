"""
monitor.py — Status of the live monitor and an on-demand scan.

  GET  /api/monitor/status   when it last ran, what it found, when it runs next
  POST /api/monitor/scan     check every tracked resource right now (operator)
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from app.auth import authorize_rw
from app.models import AuditLog, User
from app.database import get_db
from app.monitoring import drift

router = APIRouter(prefix="/api/monitor", tags=["Monitor"], dependencies=[Depends(authorize_rw)])


@router.get("/status")
def monitor_status():
    return drift.status_snapshot()


@router.post("/scan")
def scan_now(user: User = Depends(authorize_rw), db=Depends(get_db)):
    """Run a scan immediately. Blocking (a few seconds per resource), so it runs in the worker pool."""
    result = drift.run_scan("manual")
    if result.get("skipped"):
        raise HTTPException(status_code=409, detail=result["reason"])
    db.add(AuditLog(
        actor=user.username, action="scan", resource_type="alert", resource_id=None,
        detail=f"Manual security scan: {result['checked']} resources checked, {result['new_alerts']} new alerts, {result['resolved']} resolved",
    ))
    db.commit()
    return result
