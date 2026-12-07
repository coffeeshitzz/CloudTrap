"""
alerts.py — Pydantic schemas for alert endpoints.
"""

from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, Field


class AlertCreateRequest(BaseModel):
    """Used by Lambda (or tests) to POST a new alert."""
    resource_id: str | None = None
    rule_name: str
    severity: str = Field(pattern=r"^(critical|high|medium|low)$")
    detail: str
    raw_event_json: str | None = None


class AlertResponse(BaseModel):
    """Single alert returned to the frontend."""
    id: str
    resource_id: str | None
    rule_name: str
    severity: str
    detail: str
    status: str
    detected_at: datetime
    source: str = "api"

    class Config:
        from_attributes = True


class AlertUpdateRequest(BaseModel):
    """PATCH body to acknowledge or remediate an alert."""
    # Closing is not a status you can set: an alert closes only when the resource is verified secure.
    status: str = Field(pattern=r"^(acknowledged|open)$")
