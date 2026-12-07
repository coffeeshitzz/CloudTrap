"""
settings.py — Default AWS region and connection status.

AWS access keys are NOT handled here any more: they live in the encrypted credential vault
(see routers/credentials.py).
"""

from __future__ import annotations

import json
import logging
import re
import time
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from app.auth import admin_only, authorize_rw
from app.config import settings
from app.credentials import credential_source
from app.database import get_db
from app.models import AuditLog, User
from app.provisioners.aws_client import verify_aws_connection

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/settings", tags=["Settings"])

ENV_PATH = Path(__file__).resolve().parent.parent.parent / ".env"
REGION_RE = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")


class AWSSettingsUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    aws_region: str = Field(default="us-east-1", description="Default AWS region")


def _update_env_file(key_values: dict[str, str | None]) -> None:
    """Set or blank KEY=VALUE lines in backend/.env, preserving everything else."""
    lines = ENV_PATH.read_text(encoding="utf-8").splitlines(keepends=True) if ENV_PATH.exists() else []
    updated: set[str] = set()
    out = []
    for line in lines:
        hit = next((k for k in key_values if re.match(rf"^#?\s*{k}\s*=", line.strip())), None)
        if hit is None:
            out.append(line)
            continue
        updated.add(hit)
        v = key_values[hit]
        out.append(f"{hit}={v}\n" if v else f"#{hit}=\n")
    for k, v in key_values.items():
        if k not in updated and v:
            out.append(f"{k}={v}\n")
    ENV_PATH.write_text("".join(out), encoding="utf-8")


def scrub_env_credentials() -> None:
    """Blank any AWS keys left in plain text in .env (after they were moved to the vault)."""
    if ENV_PATH.exists():
        _update_env_file({"AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": ""})


# ── Cached connection probe (STS) so the header badge doesn't hammer AWS ──
_conn_cache: dict = {"at": 0.0, "value": None, "key": None}


def _connection(force: bool = False) -> dict:
    key = (credential_source(), settings.aws_region)
    if not force and _conn_cache["key"] == key and time.monotonic() - _conn_cache["at"] < 60:
        return _conn_cache["value"]
    value = verify_aws_connection(region=settings.aws_region)
    _conn_cache.update({"at": time.monotonic(), "value": value, "key": key})
    return value


# ── GET /api/settings/connection — any signed-in user ────────
@router.get("/connection")
def get_connection(_: User = Depends(authorize_rw)):
    """Minimal status for the app header. Never includes keys or the principal ARN."""
    conn = _connection()
    return {
        "region": settings.aws_region,
        "status": conn.get("status"),
        "account_id": conn.get("account_id"),
    }


# ── GET /api/settings/aws — admin ────────────────────────────
@router.get("/aws", dependencies=[Depends(admin_only)])
def get_aws_settings():
    return {
        "aws_region": settings.aws_region,
        "credential_source": credential_source(),
        "connection": _connection(force=True),
    }


# ── POST /api/settings/aws — admin ───────────────────────────
@router.post("/aws")
def update_aws_settings(payload: AWSSettingsUpdateRequest, admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    if not REGION_RE.match(payload.aws_region):
        raise HTTPException(status_code=422, detail="Invalid AWS region name.")

    _update_env_file({"AWS_REGION": payload.aws_region})
    settings.aws_region = payload.aws_region
    _conn_cache["key"] = None

    db.add(AuditLog(
        actor=admin.username, action="update", resource_type="config", resource_id=None,
        detail=f"Updated AWS region to {settings.aws_region}",
    ))
    db.commit()
    return get_aws_settings()


# ── GET /api/settings/policy — admin ─────────────────────────
@router.get("/policy", dependencies=[Depends(admin_only)])
def get_recommended_policy():
    """Return the recommended least-privilege IAM policy (iam_policy.json) for the backend identity."""
    policy_path = ENV_PATH.parent.parent / "iam_policy.json"
    if not policy_path.exists():
        raise HTTPException(status_code=404, detail="iam_policy.json not found")
    return json.loads(policy_path.read_text(encoding="utf-8"))
