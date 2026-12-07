"""Every user has their own inventory, alerts, lab victims and activity log."""

from app.models import Alert


def _bucket(c, name):
    r = c.post("/api/s3/create", json={"bucket_name": name})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def test_inventory_is_per_user(make_client, aws_mock):
    a = make_client("olga", "operator")
    b = make_client("omar", "operator")
    a_id = _bucket(a, "cp-olga-data")
    _bucket(b, "cp-omar-data")

    assert [x["bucket_name"] for x in a.get("/api/s3/").json()] == ["cp-olga-data"]
    assert [x["bucket_name"] for x in b.get("/api/s3/").json()] == ["cp-omar-data"]
    assert b.delete(f"/api/s3/{a_id}").status_code == 404           # can't touch someone else's
    assert a.get("/api/s3/").json()                                   # and it is still there


def test_alerts_follow_the_resource_owner(make_client, db_session, aws_mock):
    a = make_client("olga", "operator")
    b = make_client("omar", "operator")
    _bucket(a, "cp-olga-alerts")
    assert a.post("/api/lab/launch/s3_public_access_disabled").status_code == 200

    mine = a.get("/api/alerts/?status=open").json()
    assert any(x["rule_name"] == "s3_public_access_disabled" for x in mine)
    alert_id = next(x["id"] for x in mine if x["resource_id"])
    assert all(not x["resource_id"] for x in b.get("/api/alerts/").json())
    for path in ("remediate", "verify"):
        assert b.post(f"/api/alerts/{alert_id}/{path}").status_code == 404
    assert b.patch(f"/api/alerts/{alert_id}", json={"status": "acknowledged"}).status_code == 404


def test_lab_victims_and_activity_log_are_per_user(make_client, aws_mock):
    a = make_client("olga", "operator")
    b = make_client("omar", "operator")
    assert a.post("/api/lab/launch/s3_public_access_disabled").status_code == 200
    assert a.get("/api/lab").json()["resources"]
    assert b.get("/api/lab").json()["resources"] == []
    assert b.delete("/api/lab").json()["deleted"] == []               # can't clean up olga's victims
    assert a.get("/api/lab").json()["resources"]
    assert {e["actor"] for e in b.get("/api/audit/").json()} <= {"omar"}
    assert any(e["resource_type"] == "s3" for e in a.get("/api/audit/").json())
