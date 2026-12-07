"""
lab.py — Live-fire Threat Lab endpoints.

  GET    /api/lab/scenarios         the real attacks the lab can launch
  GET    /api/lab                   current lab victims and their open alerts
  POST   /api/lab/launch/{id}       create a real vulnerability and watch it get detected
  DELETE /api/lab                   delete every lab victim
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth import authorize_rw
from app.database import get_db
from app.models import Alert, User
from app.monitoring import lab
from app.monitoring.service import OPEN_STATES

router = APIRouter(prefix="/api/lab", tags=["Threat Lab"], dependencies=[Depends(authorize_rw)])


@router.get("/scenarios")
def scenarios():
    return [
        {"id": s.id, "title": s.title, "victim": s.victim, "rule": s.rule, "severity": s.severity,
         "description": s.description, "does": s.does, "danger": s.danger}
        for s in lab.SCENARIOS.values()
    ]


@router.get("")
def status(db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    items = []
    for r in lab.lab_resources(db, user.username):
        open_alerts = db.query(Alert).filter(Alert.resource_id == r.id, Alert.status.in_(OPEN_STATES)).count()
        items.append({"id": r.id, "type": r.type, "name": r.name, "created_at": r.created_at, "open_alerts": open_alerts})
    return {"resources": items}


@router.post("/launch/{scenario_id}")
def launch(scenario_id: str, db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """Blocking (an EC2 victim can take up to a minute to start), so it runs in the worker pool."""
    try:
        return lab.launch(db, scenario_id, user)
    except lab.LabError as e:
        raise HTTPException(status_code=409, detail=str(e))
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"The lab action failed: {str(e)[:240]}")


@router.delete("")
def cleanup(db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    result = lab.cleanup(db, user)
    if result["errors"] and not result["deleted"]:
        raise HTTPException(status_code=502, detail="; ".join(result["errors"]))
    return result
