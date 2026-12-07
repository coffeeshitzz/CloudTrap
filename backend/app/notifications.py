"""
notifications.py — Delivers alerts to webhook, email (SMTP) and Amazon SNS channels.

Channel settings (webhook URLs, SMTP passwords, ...) are encrypted at rest and never
returned by the API. Webhook URLs must be HTTPS and must resolve to public addresses, so a
channel can't be abused to make the server call its own internal network (SSRF).
"""

from __future__ import annotations

import ipaddress
import json
import logging
import re
import smtplib
import socket
import ssl
import threading
import urllib.error
import urllib.request
from datetime import datetime, timezone
from email.message import EmailMessage
from urllib.parse import urlparse

from app.config import settings
from app.database import SessionLocal
from app.models import Alert, NotificationChannel, Resource
from app.monitoring.service import SEVERITY_RANK
from app.security import decrypt_secret, encrypt_secret

logger = logging.getLogger(__name__)

CHANNEL_TYPES = ("webhook", "email", "sns")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
SNS_ARN_RE = re.compile(r"^arn:aws[a-z-]*:sns:[a-z0-9-]+:\d{12}:[A-Za-z0-9_.-]{1,256}$")


class ChannelError(ValueError):
    """Invalid channel configuration (safe to show to the admin)."""


# ── Validation ───────────────────────────────────────────────
def require_https(url: str):
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ChannelError("Webhook URLs must start with https://")
    return parsed


def assert_public_host(host: str, port: int) -> None:
    """Reject hosts that resolve to private / loopback / link-local space (SSRF protection)."""
    try:
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    except socket.gaierror as e:
        raise ChannelError(f"Could not resolve '{host}'.") from e
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if not ip.is_global:
            raise ChannelError("That webhook resolves to a private or internal address, which is not allowed.")


def assert_public_https_url(url: str) -> None:
    parsed = require_https(url)
    assert_public_host(parsed.hostname, parsed.port or 443)


def validate_config(channel_type: str, cfg: dict) -> tuple[dict, str]:
    """Return (clean config, safe summary). Raises ChannelError for anything invalid."""
    if channel_type == "webhook":
        url = str(cfg.get("url", "")).strip()
        if not url:
            raise ChannelError("Enter the webhook URL.")
        require_https(url)
        assert_public_https_url(url)
        host = urlparse(url).hostname
        return {"url": url}, f"Webhook to {host}"

    if channel_type == "email":
        host = str(cfg.get("smtp_host", "")).strip()
        try:
            port = int(cfg.get("smtp_port") or 587)
        except (TypeError, ValueError):
            raise ChannelError("SMTP port must be a number.")
        security = cfg.get("security", "starttls")
        from_addr = str(cfg.get("from_addr", "")).strip()
        to_addrs = [a.strip() for a in (cfg.get("to_addrs") or []) if str(a).strip()]
        if not host:
            raise ChannelError("Enter the SMTP server.")
        if security not in ("starttls", "ssl"):
            raise ChannelError("Email must use STARTTLS or SSL.")
        if not EMAIL_RE.match(from_addr):
            raise ChannelError("Enter a valid From address.")
        if not to_addrs or not all(EMAIL_RE.match(a) for a in to_addrs):
            raise ChannelError("Enter at least one valid recipient address.")
        if len(to_addrs) > 20:
            raise ChannelError("At most 20 recipients.")
        clean = {
            "smtp_host": host, "smtp_port": port, "security": security,
            "username": str(cfg.get("username", "")).strip(), "password": str(cfg.get("password", "")),
            "from_addr": from_addr, "to_addrs": to_addrs,
        }
        return clean, f"Email to {', '.join(to_addrs)} via {host}"

    if channel_type == "sns":
        arn = str(cfg.get("topic_arn", "")).strip()
        if not SNS_ARN_RE.match(arn):
            raise ChannelError("Enter a valid SNS topic ARN (arn:aws:sns:region:account:name).")
        return {"topic_arn": arn}, f"SNS topic {arn.split(':')[-1]}"

    raise ChannelError(f"Unknown channel type. Use one of: {', '.join(CHANNEL_TYPES)}.")


def new_channel(name: str, channel_type: str, cfg: dict, min_severity: str, created_by: str) -> NotificationChannel:
    if min_severity not in SEVERITY_RANK:
        raise ChannelError("Minimum severity must be low, medium, high or critical.")
    clean, summary = validate_config(channel_type, cfg)
    return NotificationChannel(
        name=name.strip()[:80] or channel_type,
        type=channel_type,
        config_enc=encrypt_secret(json.dumps(clean)),
        summary=summary[:255],
        min_severity=min_severity,
        created_by=created_by,
    )


# ── Message ──────────────────────────────────────────────────
def build_message(alert: Alert, resource: Resource | None, simulated: bool = False) -> dict:
    sev = alert.severity.upper()
    tag = " (THREAT LAB)" if alert.source == "threat_lab" else " (SIMULATION)" if simulated else ""
    where = f" — {resource.type.upper()} {resource.name}" if resource else ""
    title = f"[{sev}] {alert.rule_name}{where}{tag}"
    lines = [
        title,
        alert.detail,
        f"Source: {alert.source}",
        f"Detected: {alert.detected_at:%Y-%m-%d %H:%M:%S} UTC" if alert.detected_at else "",
        "Open the CloudTrap dashboard → Monitoring to review or auto-remediate.",
    ]
    return {
        "title": title,
        "text": "\n".join(l for l in lines if l),
        "alert": {
            "id": alert.id, "rule": alert.rule_name, "severity": alert.severity, "detail": alert.detail,
            "source": alert.source, "simulated": simulated,
            "resource": {"type": resource.type, "name": resource.name} if resource else None,
        },
    }


# ── Senders ──────────────────────────────────────────────────
def _send_webhook(cfg: dict, msg: dict) -> None:
    assert_public_https_url(cfg["url"])  # re-check at send time (DNS may have changed)
    body = json.dumps({"text": msg["text"], "content": msg["text"], "alert": msg["alert"]}).encode()
    req = urllib.request.Request(cfg["url"], data=body, headers={"Content-Type": "application/json", "User-Agent": "CloudTrap-Alerts"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            if resp.status >= 300:
                raise RuntimeError(f"Webhook answered HTTP {resp.status}")
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Webhook answered HTTP {e.code}") from None
    except urllib.error.URLError as e:
        raise RuntimeError(f"Webhook unreachable: {e.reason}") from None


def _send_email(cfg: dict, msg: dict) -> None:
    mail = EmailMessage()
    mail["Subject"] = msg["title"][:200].replace("\n", " ")
    mail["From"] = cfg["from_addr"]
    mail["To"] = ", ".join(cfg["to_addrs"])
    mail.set_content(msg["text"])
    ctx = ssl.create_default_context()
    if cfg["security"] == "ssl":
        server = smtplib.SMTP_SSL(cfg["smtp_host"], cfg["smtp_port"], timeout=10, context=ctx)
    else:
        server = smtplib.SMTP(cfg["smtp_host"], cfg["smtp_port"], timeout=10)
        server.starttls(context=ctx)
    try:
        if cfg.get("username"):
            server.login(cfg["username"], cfg.get("password", ""))
        server.send_message(mail)
    finally:
        try:
            server.quit()
        except Exception:
            pass


def _send_sns(cfg: dict, msg: dict) -> None:
    from app.provisioners.aws_client import get_aws_client

    region = cfg["topic_arn"].split(":")[3]
    get_aws_client("sns", region_name=region).publish(
        TopicArn=cfg["topic_arn"],
        Subject=re.sub(r"[^\x20-\x7E]", " ", msg["title"])[:100],
        Message=msg["text"],
    )


_SENDERS = {"webhook": _send_webhook, "email": _send_email, "sns": _send_sns}


def send_to_channel(channel: NotificationChannel, msg: dict) -> None:
    """Send one message; raises on failure. Secrets are decrypted only here."""
    cfg = json.loads(decrypt_secret(channel.config_enc))
    _SENDERS[channel.type](cfg, msg)


def _short_error(e: Exception) -> str:
    text = str(e) or e.__class__.__name__
    return text[:300]


# ── Dispatch ─────────────────────────────────────────────────
def run_in_background(fn, *args) -> None:
    threading.Thread(target=fn, args=args, daemon=True).start()


def dispatch_alert(alert_id: str, simulated: bool = False) -> None:
    """Notify every enabled channel whose minimum severity this alert meets (non-blocking)."""
    run_in_background(_dispatch, alert_id, simulated)


def _dispatch(alert_id: str, simulated: bool) -> None:
    db = SessionLocal()
    try:
        alert = db.get(Alert, alert_id)
        if not alert:
            return
        resource = db.get(Resource, alert.resource_id) if alert.resource_id else None
        msg = build_message(alert, resource, simulated)
        rank = SEVERITY_RANK.get(alert.severity, 0)

        for channel in db.query(NotificationChannel).filter(NotificationChannel.enabled.is_(True)).all():
            if rank < SEVERITY_RANK.get(channel.min_severity, 3):
                continue
            try:
                send_to_channel(channel, msg)
                channel.last_status, channel.last_error = "ok", None
            except Exception as e:
                channel.last_status, channel.last_error = "error", _short_error(e)
                logger.error("Notification to channel '%s' failed: %s", channel.name, channel.last_error)
            channel.last_sent_at = datetime.now(timezone.utc)
            db.commit()
    except Exception as e:
        logger.error("Notification dispatch failed for alert %s: %s", alert_id, e)
    finally:
        db.close()


def send_test(channel: NotificationChannel) -> tuple[bool, str | None]:
    """Send a clearly-labelled test message to one channel and record the outcome."""
    msg = {
        "title": "[TEST] CloudTrap alert channel",
        "text": "This is a test message from CloudTrap. If you can read it, alert delivery to this channel works.",
        "alert": {"id": "test", "rule": "channel_test", "severity": "low", "detail": "Test message", "source": "test", "simulated": True, "resource": None},
    }
    try:
        send_to_channel(channel, msg)
        channel.last_status, channel.last_error = "ok", None
        ok, err = True, None
    except Exception as e:
        channel.last_status, channel.last_error = "error", _short_error(e)
        ok, err = False, channel.last_error
    channel.last_sent_at = datetime.now(timezone.utc)
    return ok, err
