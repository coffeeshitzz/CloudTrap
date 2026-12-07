"""
service.py — The one place alerts are created.

Every producer (live drift scan, CloudTrail Lambda, Threat Lab, API) calls raise_alert(),
which de-duplicates, stores the alert and fans it out to the notification channels.
"""

from __future__ import annotations

import json
import logging

from sqlalchemy.orm import Session

from app.models import Alert, Resource

logger = logging.getLogger(__name__)

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
OPEN_STATES = ("open", "acknowledged")


def link_resource(db: Session, event: dict) -> Resource | None:
    """Best-effort link between a CloudTrail event and a resource tracked by the dashboard."""
    params = event.get("requestParameters") or {}
    candidates: list[tuple[str, str]] = []
    if params.get("bucketName"):
        candidates.append(("s3", params["bucketName"]))
    if params.get("roleName"):
        candidates.append(("iam", params["roleName"]))
    if params.get("instanceId"):
        candidates.append(("ec2", params["instanceId"]))
    for item in (params.get("instancesSet") or {}).get("items", []):
        if item.get("instanceId"):
            candidates.append(("ec2", item["instanceId"]))
    for rtype, name in candidates:
        res = db.query(Resource).filter(Resource.type == rtype, Resource.name == name, Resource.status != "deleted").first()
        if res:
            return res
    return None


def raise_alert(
    db: Session,
    *,
    rule_name: str,
    severity: str,
    detail: str,
    raw_event: dict | str | None = None,
    resource_id: str | None = None,
    source: str = "api",
    fingerprint: str | None = None,
    simulated: bool = False,
    notify: bool = True,
) -> Alert | None:
    """
    Store a new alert and notify. Returns None when an identical problem is already open
    (same fingerprint), so a persistent misconfiguration produces one alert, not one per scan.
    """
    if fingerprint:
        existing = (
            db.query(Alert)
            .filter(Alert.fingerprint == fingerprint, Alert.status.in_(OPEN_STATES))
            .first()
        )
        if existing:
            return None

    raw = raw_event if isinstance(raw_event, str) or raw_event is None else json.dumps(raw_event, default=str)
    alert = Alert(
        resource_id=resource_id,
        rule_name=rule_name,
        severity=severity,
        detail=detail,
        raw_event_json=raw,
        status="open",
        source=source,
        fingerprint=fingerprint,
    )
    db.add(alert)
    db.commit()
    db.refresh(alert)
    logger.warning("🚨 New alert [%s] %s (%s): %s", severity.upper(), rule_name, source, detail)

    if notify:
        try:
            from app import notifications

            notifications.dispatch_alert(alert.id, simulated=simulated)
        except Exception as e:  # alerting must never break the producer
            logger.error("Could not dispatch notifications for alert %s: %s", alert.id, e)
    return alert


def raise_blocked_attempt(
    db: Session,
    *,
    actor: str,
    resource_type: str,
    name: str,
    errors: list[str],
) -> Alert | None:
    """
    Alert on a provisioning request that the guardrails refused.

    Nothing was created in AWS, so the alert has no resource behind it. Each attempt raises its
    own alert (no fingerprint): repeated attempts are exactly what a reviewer wants to see.
    """
    label = resource_type.upper() if resource_type != "iam" else "IAM"
    summary = "; ".join(errors)
    detail = f"{actor} tried to create an insecure {label} '{name}' — blocked by guardrails: {summary}"
    event = {"blocked": True, "actor": actor, "resource_type": resource_type, "name": name, "errors": errors}
    try:
        from app.models import AuditLog

        db.add(AuditLog(actor=actor, action="blocked", resource_type=resource_type, resource_id=None, detail=detail[:500]))
        db.commit()
    except Exception as e:  # the audit trail must not stop the alert
        db.rollback()
        logger.error("Could not audit blocked attempt: %s", e)
    try:
        return raise_alert(
            db,
            rule_name=f"blocked_{resource_type}_request",
            severity="high",
            detail=detail,
            raw_event=event,
            source="blocked",
        )
    except Exception as e:  # alerting must never turn a clean 400 into a 500
        db.rollback()
        logger.error("Could not raise blocked-attempt alert: %s", e)
        return None
