"""
alerts.py — API routes for the alert feed with automated remediation.

Endpoints:
  GET   /api/alerts/             — List all alerts (filterable)
  POST  /api/alerts/             — Create a new alert (used by Lambda)
  PATCH /api/alerts/{id}         — Update alert status (acknowledge / remediate)
  POST  /api/alerts/{id}/remediate — Execute automated security remediation
"""

from __future__ import annotations

import json
import logging
from typing import Optional

import secrets

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from sqlalchemy.orm import Session

from botocore.exceptions import ClientError

from app.auth import authorize_rw, get_session
from app.config import settings
from app.database import get_db
from app.scoping import get_visible_alert, visible_alerts
from app.models import Alert, AuditLog, Resource, User
from app.schemas.alerts import AlertCreateRequest, AlertResponse, AlertUpdateRequest
from app.provisioners.aws_client import get_aws_client
from app.monitoring import drift, remediation
from app.monitoring.service import link_resource, raise_alert

logger = logging.getLogger(__name__)
CLOSED_STATES = ("remediated", "resolved", "dismissed")
_TARGET_MISSING_CODES = {
    "NoSuchBucket", "InvalidGroup.NotFound", "InvalidGroupId.Malformed",
    "NoSuchEntity", "NoSuchPublicAccessBlockConfiguration",
}
router = APIRouter(prefix="/api/alerts", tags=["Alerts"])


def _authorize_ingest(http: Request, token: str | None, db: Session) -> None:
    """
    POST /api/alerts/ is called by the monitoring Lambda, which has no browser session.
    Accept either a shared ingest token (ALERT_INGEST_TOKEN) or a signed-in operator.
    """
    expected = settings.alert_ingest_token
    if expected and token and secrets.compare_digest(token, expected):
        return
    # Fall back to a normal session; get_session raises 401/403 itself.
    sess = get_session(http, db)
    authorize_rw(http, sess.user)


# ── GET /api/alerts/ ──────────────────────────────────────────
@router.get("/", response_model=list[AlertResponse])
def list_alerts(
    severity: Optional[str] = Query(None, description="Filter by severity"),
    status: Optional[str] = Query(None, description="Filter by status"),
    limit: int = Query(50, ge=1, le=200),
    db: Session = Depends(get_db),
    user: User = Depends(authorize_rw),
):
    """
    Return alerts, newest first. Supports optional filters.
    """
    query = visible_alerts(db, user)

    if severity:
        query = query.filter(Alert.severity == severity)
    if status:
        query = query.filter(Alert.status == status)

    alerts = query.order_by(Alert.detected_at.desc()).limit(limit).all()
    return alerts


# ── POST /api/alerts/ ─────────────────────────────────────────
@router.post("/", response_model=AlertResponse, status_code=201)
def create_alert(
    request: AlertCreateRequest,
    http: Request,
    db: Session = Depends(get_db),
    x_ingest_token: str | None = Header(default=None),
):
    """
    Create a new security alert. Called by Lambda or monitoring pipeline.
    """
    _authorize_ingest(http, x_ingest_token, db)

    try:
        event = json.loads(request.raw_event_json) if request.raw_event_json else {}
    except ValueError:
        event = {}
    resource = db.get(Resource, request.resource_id) if request.resource_id else link_resource(db, event)
    # CloudTrail delivery is at-least-once: the event id makes a retry a no-op.
    fingerprint = f"ct:{event['eventID']}:{request.rule_name}"[:190] if event.get("eventID") else None

    alert = raise_alert(
        db,
        rule_name=request.rule_name,
        severity=request.severity,
        detail=request.detail,
        raw_event=request.raw_event_json,
        resource_id=resource.id if resource else None,
        source="cloudtrail",
        fingerprint=fingerprint,
    )
    if alert is None:  # duplicate delivery of an event we already recorded
        alert = db.query(Alert).filter(Alert.fingerprint == fingerprint).first()
    return alert


# ── PATCH /api/alerts/{alert_id} ──────────────────────────────
@router.patch("/{alert_id}", response_model=AlertResponse)
def update_alert(
    alert_id: str,
    request: AlertUpdateRequest,
    db: Session = Depends(get_db),
    user: User = Depends(authorize_rw),
):
    """
    Acknowledge an alert ("I've seen this") or reopen it. An alert is never closed by hand:
    it closes only when the resource is verified secure (remediate, re-check, or the live scan).
    """
    alert = get_visible_alert(db, alert_id, user)
    if alert.status in CLOSED_STATES:
        raise HTTPException(status_code=409, detail=f"This alert is already {alert.status}.")

    alert.status = request.status
    db.add(AuditLog(
        actor=user.username,
        action="acknowledge",
        resource_type="alert",
        resource_id=alert.resource_id,
        detail=f"Alert '{alert.rule_name}' ({alert_id}) marked {request.status}. It stays open until the problem is actually fixed.",
    ))
    db.commit()
    db.refresh(alert)
    return alert


def _close(db: Session, alert: Alert, status: str, actor: str, detail: str) -> None:
    alert.status = status
    db.add(AuditLog(actor=actor, action="remediate" if status == "remediated" else "resolve",
                    resource_type="alert", resource_id=alert.resource_id, detail=detail))
    db.commit()
    db.refresh(alert)


# ── POST /api/alerts/{alert_id}/verify ─────────────────────────
@router.post("/{alert_id}/verify", response_model=AlertResponse)
def verify_alert_now(alert_id: str, db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """
    Re-check the resource behind an alert right now. If it is secure again the alert is
    resolved; if not, the alert stays open and you're told what's still wrong.
    """
    alert = get_visible_alert(db, alert_id, user)
    if alert.status in CLOSED_STATES:
        raise HTTPException(status_code=409, detail=f"This alert is already {alert.status}.")
    if not alert.resource_id:
        raise HTTPException(status_code=409, detail="This alert isn't linked to a resource the dashboard can inspect, so it can't be verified.")
    try:
        still, detail = drift.verify_alert(db, alert, attempts=1)
    except Exception as e:
        raise HTTPException(status_code=502, detail=f"Couldn't check the resource: {str(e)[:200]}")
    if still:
        raise HTTPException(status_code=409, detail=f"Still vulnerable: {detail}")
    _close(db, alert, "resolved", user.username,
           f"Alert '{alert.rule_name}' verified secure by {user.username}: the problem is no longer present")
    return alert


# ── POST /api/alerts/{alert_id}/dismiss ────────────────────────
@router.post("/{alert_id}/dismiss", response_model=AlertResponse)
def dismiss_simulated_alert(alert_id: str, db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """Dismiss an alert from a *fake* Threat Lab event. Real alerts can't be dismissed, only secured."""
    alert = get_visible_alert(db, alert_id, user)
    if alert.source not in ("simulation", "blocked") or alert.resource_id:
        raise HTTPException(status_code=409, detail="Only alerts with nothing real behind them (simulated events and blocked attempts) can be dismissed. Real problems close when they are fixed.")
    if alert.status in CLOSED_STATES:
        raise HTTPException(status_code=409, detail=f"This alert is already {alert.status}.")
    _close(db, alert, "dismissed", user.username, f"Simulated alert '{alert.rule_name}' dismissed by {user.username}")
    return alert


def _remediate_untracked_event(alert: Alert, params: dict) -> str:
    """CloudTrail alerts about resources the dashboard doesn't track: fix them straight from the event."""
    if alert.rule_name == "s3_public_access_disabled" and params.get("bucketName"):
        get_aws_client("s3").put_public_access_block(
            Bucket=params["bucketName"],
            PublicAccessBlockConfiguration={k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")},
        )
        return f"Enforced Block Public Access on S3 bucket '{params['bucketName']}'"
    if alert.rule_name == "sg_open_to_world" and params.get("groupId"):
        try:
            get_aws_client("ec2").revoke_security_group_ingress(
                GroupId=params["groupId"],
                IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
            )
        except ClientError as e:
            if "InvalidPermission.NotFound" not in str(e):
                raise
        return f"Revoked 0.0.0.0/0 ingress on port 22 for security group '{params['groupId']}'"
    if alert.rule_name == "encryption_logging_off" and params.get("bucketName"):
        get_aws_client("s3").put_bucket_encryption(
            Bucket=params["bucketName"],
            ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]},
        )
        return f"Re-enabled AES256 encryption on S3 bucket '{params['bucketName']}'"
    if alert.rule_name == "iam_wildcard_policy" and params.get("roleName") and params.get("policyName"):
        get_aws_client("iam").delete_role_policy(RoleName=params["roleName"], PolicyName=params["policyName"])
        return f"Removed policy '{params['policyName']}' from IAM role '{params['roleName']}'"
    raise remediation.NotRemediable(
        "The dashboard has no stored baseline for this resource, so it can't fix it automatically. "
        "Fix it in the AWS console, then add the resource to the dashboard or acknowledge the alert."
    )


# ── POST /api/alerts/{alert_id}/remediate ──────────────────────
@router.post("/{alert_id}/remediate", response_model=AlertResponse)
def remediate_alert(
    alert_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(authorize_rw),
):
    """
    Fix the problem behind an alert, then VERIFY the resource is secure before closing it.

    The alert closes (status "remediated") only if a fresh look at AWS shows the problem is gone.
    If AWS still reports it, the alert stays open and you're told why.
    """
    alert = get_visible_alert(db, alert_id, user)
    if alert.status in CLOSED_STATES:
        raise HTTPException(status_code=409, detail=f"This alert is already {alert.status}.")

    if alert.source == "simulation" and not alert.resource_id:
        raise HTTPException(
            status_code=409,
            detail="This alert came from a simulated event about something that doesn't exist in your AWS account, "
                   "so there is nothing to secure. Dismiss it — or use Live fire to create a real vulnerability and secure that.",
        )

    if alert.source == "blocked":
        raise HTTPException(
            status_code=409,
            detail="This alert records a request the guardrails blocked. Nothing was created in AWS, so there is nothing to fix. Dismiss it once reviewed.",
        )

    raw_event = json.loads(alert.raw_event_json) if alert.raw_event_json else {}
    tracked = alert.resource is not None and alert.resource.status == "active"

    try:
        if tracked and alert.rule_name in remediation.REMEDIATIONS:
            action = remediation.remediate(alert, raw_event)
        else:
            action = _remediate_untracked_event(alert, raw_event.get("requestParameters") or {})
    except remediation.NotRemediable as e:
        raise HTTPException(status_code=409, detail=str(e))
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if code in _TARGET_MISSING_CODES:
            raise HTTPException(status_code=409, detail=f"The target no longer exists in AWS ({code}), so there is nothing to fix. Acknowledge the alert once you've confirmed that.")
        logger.error(f"Remediation failed for alert {alert_id}: {e}")
        raise HTTPException(status_code=502, detail=f"Remediation failed: {e}")
    except Exception as e:
        logger.error(f"Remediation failed for alert {alert_id}: {e}")
        raise HTTPException(status_code=502, detail=f"Remediation failed: {e}")

    # Verify: never close an alert on the strength of "the API call succeeded".
    if tracked:
        try:
            still, detail = drift.verify_alert(db, alert)
        except Exception as e:
            raise HTTPException(status_code=502, detail=f"The fix was applied ({action}) but the dashboard couldn't confirm the result: {str(e)[:160]}. The alert stays open; use Re-check.")
        if still:
            db.add(AuditLog(actor="auto-remediation-engine", action="remediate", resource_type="alert", resource_id=alert.resource_id,
                            detail=f"Fix attempted for {alert.rule_name} ({action}) but AWS still reports it: {detail}. Alert left open."))
            db.commit()
            raise HTTPException(status_code=409, detail=f"The fix was applied but AWS still reports: {detail} The alert stays open until the resource is really secure.")
        verified = "verified secure"
    else:
        verified = "fix applied (this resource isn't tracked, so it couldn't be re-checked)"

    _close(db, alert, "remediated", "auto-remediation-engine",
           f"Automated remediation for {alert.rule_name}: {action} — {verified} (requested by {user.username})")
    logger.info(f"✓ Alert {alert_id} remediated: {action} — {verified}")
    return alert
