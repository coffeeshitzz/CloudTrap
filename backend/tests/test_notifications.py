"""
test_notifications.py — alert channels: secure storage, validation, severity routing and delivery.
"""

import json

import pytest

from app import notifications as notif
from app.models import NotificationChannel
from app.security import decrypt_secret

HOOK = "https://hooks.example.com/services/T000/B000/SECRETSECRET"


@pytest.fixture(autouse=True)
def public_dns(monkeypatch):
    """Pretend every hostname resolves publicly (tests must not depend on real DNS)."""
    monkeypatch.setattr(notif, "assert_public_host", lambda host, port: None)


@pytest.fixture
def sent(monkeypatch):
    """Capture deliveries instead of calling Slack / SMTP / SNS."""
    log = []

    def fake(kind):
        return lambda cfg, msg: log.append((kind, cfg, msg))

    for kind in ("webhook", "email", "sns"):
        monkeypatch.setitem(notif._SENDERS, kind, fake(kind))
    return log


def add(client, **over):
    body = {"name": "Slack #sec", "type": "webhook", "min_severity": "high", "config": {"url": HOOK}, **over}
    return client.post("/api/notifications", json=body)


# ── Storage & secrecy ────────────────────────────────────────
def test_channel_config_is_encrypted_and_never_returned(client, db_session):
    res = add(client)
    assert res.status_code == 201
    assert "SECRETSECRET" not in json.dumps(res.json())
    assert res.json()["summary"] == "Webhook to hooks.example.com"

    row = db_session.query(NotificationChannel).one()
    assert "SECRETSECRET" not in row.config_enc and "SECRETSECRET" not in row.summary
    assert json.loads(decrypt_secret(row.config_enc)) == {"url": HOOK}
    assert "SECRETSECRET" not in json.dumps(client.get("/api/notifications").json())


def test_email_password_is_encrypted(client, db_session):
    cfg = {"smtp_host": "smtp.example.com", "smtp_port": 587, "security": "starttls", "username": "alerts",
           "password": "hunter2-smtp", "from_addr": "alerts@example.com", "to_addrs": ["oncall@example.com"]}
    res = add(client, type="email", config=cfg)
    assert res.status_code == 201
    assert "hunter2-smtp" not in json.dumps(res.json()) + db_session.query(NotificationChannel).one().config_enc


def test_only_admins_manage_channels(make_client):
    op = make_client("olga", "operator")
    assert op.get("/api/notifications").status_code == 403
    assert add(op).status_code == 403


# ── Validation ───────────────────────────────────────────────
def test_webhook_must_be_https_and_public(client, monkeypatch):
    assert add(client, config={"url": "http://hooks.example.com/x"}).status_code == 422
    monkeypatch.undo()  # use the real resolver for the SSRF check
    for url in ("https://127.0.0.1/hook", "https://localhost/hook", "https://169.254.169.254/latest/meta-data", "https://10.0.0.5/x"):
        res = add(client, config={"url": url})
        assert res.status_code == 422, url


@pytest.mark.parametrize("cfg", [
    {"smtp_host": "", "from_addr": "a@b.co", "to_addrs": ["c@d.co"]},
    {"smtp_host": "smtp.x.com", "from_addr": "not-an-email", "to_addrs": ["c@d.co"]},
    {"smtp_host": "smtp.x.com", "from_addr": "a@b.co", "to_addrs": []},
    {"smtp_host": "smtp.x.com", "from_addr": "a@b.co", "to_addrs": ["c@d.co"], "security": "none"},
])
def test_email_validation(client, cfg):
    assert add(client, type="email", config=cfg).status_code == 422


def test_sns_arn_validation(client):
    assert add(client, type="sns", config={"topic_arn": "nope"}).status_code == 422
    assert add(client, type="sns", config={"topic_arn": "arn:aws:sns:us-east-1:123456789012:aegis-alerts"}).status_code == 201


def test_unknown_type_and_severity(client):
    assert add(client, type="pager", config={}).status_code == 422
    assert add(client, min_severity="urgent").status_code == 422


# ── Delivery ─────────────────────────────────────────────────
def test_alerts_reach_channels_that_meet_their_threshold(client, sent):
    add(client, name="all", min_severity="low")
    add(client, name="critical-only", min_severity="critical", config={"url": HOOK + "2"})
    sent.clear()

    client.post("/api/alerts/", json={"rule_name": "s3_versioning_suspended", "severity": "medium", "detail": "medium thing"})
    assert len(sent) == 1                                   # only the "low and above" channel
    client.post("/api/alerts/", json={"rule_name": "iam_wildcard_policy", "severity": "critical", "detail": "critical thing"})
    assert len(sent) == 3                                   # both channels this time


def test_message_content(client, sent, aws_mock):
    add(client, min_severity="low")
    client.post("/api/s3/create", json={"bucket_name": "cp-notify-me"})
    client.post("/api/simulate/trigger/s3_versioning_suspended?target_name=cp-notify-me")

    kind, cfg, msg = sent[-1]
    assert kind == "webhook" and cfg["url"] == HOOK
    assert "SIMULATION" in msg["title"] and "s3_versioning_suspended" in msg["title"] and "S3 cp-notify-me" in msg["title"]
    assert msg["alert"]["simulated"] is True and msg["alert"]["resource"] == {"type": "s3", "name": "cp-notify-me"}


def test_live_scan_alerts_are_notified_once(client, sent, aws_mock):
    import boto3

    from app.monitoring import drift

    add(client, min_severity="low")
    client.post("/api/s3/create", json={"bucket_name": "cp-scan-notify"})
    sent.clear()
    boto3.client("s3", region_name="us-east-1").put_bucket_versioning(Bucket="cp-scan-notify", VersioningConfiguration={"Status": "Suspended"})

    drift.run_scan("test")
    drift.run_scan("test")
    drift.run_scan("test")
    assert len(sent) == 1 and "[MEDIUM]" in sent[0][2]["title"]


def test_disabled_channel_is_skipped(client, sent):
    cid = add(client, min_severity="low").json()["id"]
    client.patch(f"/api/notifications/{cid}", json={"enabled": False})
    sent.clear()
    client.post("/api/alerts/", json={"rule_name": "x", "severity": "critical", "detail": "d"})
    assert sent == []


def test_failures_are_recorded_and_do_not_break_alerting(client, monkeypatch):
    cid = add(client, min_severity="low").json()["id"]

    def broken(cfg, msg):
        raise RuntimeError("Webhook answered HTTP 410")

    monkeypatch.setitem(notif._SENDERS, "webhook", broken)
    res = client.post("/api/alerts/", json={"rule_name": "x", "severity": "high", "detail": "d"})
    assert res.status_code == 201                            # the alert is still stored
    ch = next(c for c in client.get("/api/notifications").json() if c["id"] == cid)
    assert ch["last_status"] == "error" and "410" in ch["last_error"]


def test_send_test_message_and_delete(client, sent):
    cid = add(client).json()["id"]
    sent.clear()
    res = client.post(f"/api/notifications/{cid}/test").json()
    assert res == {"status": "ok", "error": None}
    assert "[TEST]" in sent[0][2]["title"]
    assert next(c for c in client.get("/api/notifications").json() if c["id"] == cid)["last_status"] == "ok"

    assert client.delete(f"/api/notifications/{cid}").status_code == 200
    assert client.get("/api/notifications").json() == []


def test_threat_lab_reports_which_channels_were_notified(client, sent):
    add(client, name="Slack", min_severity="high")
    add(client, name="Pager", min_severity="critical", config={"url": HOOK + "2"})
    res = client.post("/api/simulate/trigger/ec2_instance_terminated").json()      # high
    assert res["notified_channels"] == ["Slack"]
    res = client.post("/api/simulate/trigger/cloudtrail_disabled").json()          # critical
    assert sorted(res["notified_channels"]) == ["Pager", "Slack"]


def test_channel_changes_are_audited_without_secrets(client, db_session):
    from app.models import AuditLog

    cid = add(client).json()["id"]
    client.delete(f"/api/notifications/{cid}")
    details = " ".join(a.detail for a in db_session.query(AuditLog).filter(AuditLog.resource_type == "config"))
    assert "Added alert channel" in details and "Deleted alert channel" in details and "SECRETSECRET" not in details
