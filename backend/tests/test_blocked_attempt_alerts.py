"""A provisioning request refused by the guardrails must show up in the alert feed."""

from app.models import Alert, AuditLog


def _blocked_alerts(db):
    db.expire_all()
    return db.query(Alert).filter(Alert.source == "blocked").all()


def test_blocked_s3_request_raises_alert(client, db_session, aws_mock):
    res = client.post("/api/s3/create", json={"bucket_name": "cp-insecure-one", "block_public_access": False})
    assert res.status_code == 400

    alerts = _blocked_alerts(db_session)
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_name == "blocked_s3_request"
    assert a.severity == "high"
    assert a.resource_id is None
    assert "cp-insecure-one" in a.detail

    # It is visible through the same API the UI polls.
    listed = client.get("/api/alerts/").json()
    assert any(x["id"] == a.id and x["source"] == "blocked" for x in listed)
    assert db_session.query(AuditLog).filter(AuditLog.action == "blocked").count() == 1


def test_each_blocked_attempt_raises_its_own_alert(client, db_session, aws_mock):
    body = {"bucket_name": "cp-insecure-two", "enforce_https": False}
    assert client.post("/api/s3/create", json=body).status_code == 400
    assert client.post("/api/s3/create", json=body).status_code == 400
    assert len(_blocked_alerts(db_session)) == 2


def test_valid_request_raises_no_blocked_alert(client, db_session, aws_mock):
    res = client.post("/api/s3/create", json={"bucket_name": "cp-secure-one"})
    assert res.status_code == 201
    assert _blocked_alerts(db_session) == []


def test_blocked_alert_can_be_dismissed_but_not_remediated(client, db_session, aws_mock):
    client.post("/api/s3/create", json={"bucket_name": "cp-insecure-three", "block_public_access": False})
    alert_id = _blocked_alerts(db_session)[0].id

    assert client.post(f"/api/alerts/{alert_id}/remediate").status_code == 409
    done = client.post(f"/api/alerts/{alert_id}/dismiss")
    assert done.status_code == 200
    assert done.json()["status"] == "dismissed"
