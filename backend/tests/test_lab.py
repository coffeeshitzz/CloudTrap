"""
test_lab.py — Live-fire Threat Lab (real vulnerabilities) and "an alert closes only when secure".
"""

import json

import boto3
import pytest

from app.models import Alert, AuditLog, Resource
from app.monitoring import drift, lab, remediation

# scenario -> a function proving the vulnerability really exists in AWS right now
def _s3():
    return boto3.client("s3", region_name="us-east-1")


def _ec2():
    return boto3.client("ec2", region_name="us-east-1")


def _iam():
    return boto3.client("iam", region_name="us-east-1")


def _bucket(db):
    return next(r.name for r in db.query(Resource).filter(Resource.type == "s3"))


def _role(db):
    return next(r.name for r in db.query(Resource).filter(Resource.type == "iam"))


def _sg(db):
    iid = next(r.name for r in db.query(Resource).filter(Resource.type == "ec2"))
    inst = _ec2().describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]
    return inst["SecurityGroups"][0]["GroupId"]


PROOFS = {
    "s3_public_access_disabled": lambda db: not any(_s3().get_public_access_block(Bucket=_bucket(db))["PublicAccessBlockConfiguration"].values()),
    "s3_versioning_suspended": lambda db: _s3().get_bucket_versioning(Bucket=_bucket(db)).get("Status") == "Suspended",
    "encryption_logging_off": lambda db: "LoggingEnabled" not in _s3().get_bucket_logging(Bucket=_bucket(db)),
    "s3_https_policy_removed": lambda db: _bucket_has_no_policy(db),
    "sg_open_to_world": lambda db: any(r.get("CidrIp") == "0.0.0.0/0" for p in _ec2().describe_security_groups(GroupIds=[_sg(db)])["SecurityGroups"][0]["IpPermissions"] for r in p.get("IpRanges", [])),
    "ec2_egress_unrestricted": lambda db: any(p["IpProtocol"] == "-1" for p in _ec2().describe_security_groups(GroupIds=[_sg(db)])["SecurityGroups"][0]["IpPermissionsEgress"]),
    "iam_wildcard_policy": lambda db: "threatlab-backdoor" in _iam().list_role_policies(RoleName=_role(db))["PolicyNames"],
    "iam_admin_policy_attached": lambda db: any(p["PolicyName"] == "AdministratorAccess" for p in _iam().list_attached_role_policies(RoleName=_role(db))["AttachedPolicies"]),
    "iam_boundary_removed": lambda db: "PermissionsBoundary" not in _iam().get_role(RoleName=_role(db))["Role"],
}


def _bucket_has_no_policy(db):
    from botocore.exceptions import ClientError

    try:
        _s3().get_bucket_policy(Bucket=_bucket(db))
        return False
    except ClientError as e:
        return e.response["Error"]["Code"] == "NoSuchBucketPolicy"


LIVE = [s for s in lab.SCENARIOS if s != "ec2_imdsv2_disabled"]  # moto doesn't echo MetadataOptions


def launch(client, sid):
    return client.post(f"/api/lab/launch/{sid}")


# ── Catalog ──────────────────────────────────────────────────
def test_lab_lists_real_scenarios_with_honest_descriptions(client):
    data = client.get("/api/lab/scenarios").json()
    assert len(data) == 10
    for s in data:
        assert s["does"] and s["description"] and s["victim"] in ("s3", "ec2", "iam")
    assert next(s for s in data if s["id"] == "sg_open_to_world")["danger"]  # real exposure is disclosed


def test_only_reversible_actions_are_offered():
    assert not any("terminate" in s.id or "deleted" in s.id for s in lab.SCENARIOS.values())


# ── Really creates the vulnerability ─────────────────────────
@pytest.mark.parametrize("sid", LIVE)
def test_launch_creates_a_real_vulnerability_and_a_real_alert(client, db_session, aws_mock, sid):
    res = launch(client, sid)
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["rule_name"] == lab.SCENARIOS[sid].rule and body["created_victim"] is True
    assert body["victim"]["name"].startswith(("cp-threatlab-", "i-"))  # EC2 victims are named by instance id

    assert PROOFS[sid](db_session), f"{sid}: AWS was not actually weakened"

    alert = db_session.get(Alert, body["alert_id"])
    assert alert.status == "open" and alert.source == "threat_lab" and alert.resource_id
    assert alert.fingerprint.startswith("drift:")


def test_victims_are_tagged_tracked_and_reused(client, db_session, aws_mock):
    first = launch(client, "s3_versioning_suspended").json()
    second = launch(client, "encryption_logging_off").json()
    assert second["created_victim"] is False and second["victim"]["id"] == first["victim"]["id"]

    res = db_session.query(Resource).one()
    cfg = json.loads(res.config_json)
    assert cfg["threat_lab"] is True and cfg["tags"]["ThreatLab"] == "true" and res.created_by == "tester"
    tags = {t["Key"]: t["Value"] for t in _s3().get_bucket_tagging(Bucket=res.name)["TagSet"]}
    assert tags["ThreatLab"] == "true"

    status = client.get("/api/lab").json()
    assert [(r["type"], r["open_alerts"]) for r in status["resources"]] == [("s3", 2)]


def test_lab_does_not_touch_your_own_resources(client, db_session, aws_mock):
    client.post("/api/s3/create", json={"bucket_name": "cp-mine", "owner": "me"})
    launch(client, "s3_public_access_disabled")
    pab = _s3().get_public_access_block(Bucket="cp-mine")["PublicAccessBlockConfiguration"]
    assert all(pab.values())  # untouched
    assert drift.run_scan("t")["problems"] == 1  # only the lab victim is broken


def test_viewers_cannot_launch(make_client):
    assert launch(make_client("vera", "viewer"), "s3_versioning_suspended").status_code == 403


# ── An alert closes only when the resource is really secure ──
def test_remediation_closes_the_alert_only_after_verifying(client, db_session, aws_mock):
    body = launch(client, "s3_public_access_disabled").json()
    res = client.post(f"/api/alerts/{body['alert_id']}/remediate")
    assert res.status_code == 200 and res.json()["status"] == "remediated"
    assert all(_s3().get_public_access_block(Bucket=_bucket(db_session))["PublicAccessBlockConfiguration"].values())
    detail = " ".join(a.detail for a in db_session.query(AuditLog).filter(AuditLog.actor == "auto-remediation-engine"))
    assert "verified secure" in detail
    assert drift.run_scan("t")["problems"] == 0


def test_a_fix_that_does_not_work_leaves_the_alert_open(client, db_session, aws_mock, monkeypatch):
    body = launch(client, "s3_versioning_suspended").json()
    monkeypatch.setitem(remediation.REMEDIATIONS, "s3_versioning_suspended", lambda alert, ev: "pretended to fix it")
    monkeypatch.setattr(drift.time, "sleep", lambda s: None)

    res = client.post(f"/api/alerts/{body['alert_id']}/remediate")
    assert res.status_code == 409 and "still reports" in res.json()["detail"]
    assert db_session.get(Alert, body["alert_id"]).status == "open"
    assert _s3().get_bucket_versioning(Bucket=_bucket(db_session))["Status"] == "Suspended"
    assert "Alert left open" in " ".join(a.detail for a in db_session.query(AuditLog))


def test_manual_fix_resolves_on_recheck_but_not_before(client, db_session, aws_mock):
    body = launch(client, "s3_versioning_suspended").json()
    aid = body["alert_id"]

    res = client.post(f"/api/alerts/{aid}/verify")
    assert res.status_code == 409 and "Still vulnerable" in res.json()["detail"]
    assert db_session.get(Alert, aid).status == "open"

    _s3().put_bucket_versioning(Bucket=_bucket(db_session), VersioningConfiguration={"Status": "Enabled"})  # fixed by hand
    res = client.post(f"/api/alerts/{aid}/verify")
    assert res.status_code == 200 and res.json()["status"] == "resolved"


def test_scheduled_scan_resolves_a_hand_fixed_lab_alert(client, db_session, aws_mock):
    body = launch(client, "iam_admin_policy_attached").json()
    _iam().detach_role_policy(RoleName=_role(db_session), PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    assert drift.run_scan("t")["resolved"] == 1
    assert db_session.get(Alert, body["alert_id"]).status == "resolved"


def test_acknowledging_does_not_close_an_alert(client, db_session, aws_mock):
    aid = launch(client, "sg_open_to_world").json()["alert_id"]
    assert client.patch(f"/api/alerts/{aid}", json={"status": "acknowledged"}).json()["status"] == "acknowledged"
    drift.run_scan("t")
    drift.run_scan("t")
    alert = db_session.get(Alert, aid)
    assert alert.status == "acknowledged"                              # still open: the SG is still open
    assert db_session.query(Alert).count() == 1                        # and no duplicate was raised


@pytest.mark.parametrize("status", ["remediated", "resolved", "dismissed", "closed"])
def test_an_alert_cannot_be_closed_by_hand(client, db_session, aws_mock, status):
    aid = launch(client, "s3_versioning_suspended").json()["alert_id"]
    assert client.patch(f"/api/alerts/{aid}", json={"status": status}).status_code == 422
    assert db_session.get(Alert, aid).status == "open"


def test_closed_alerts_cannot_be_reopened_or_remediated_twice(client, db_session, aws_mock):
    aid = launch(client, "s3_versioning_suspended").json()["alert_id"]
    assert client.post(f"/api/alerts/{aid}/remediate").status_code == 200
    assert client.post(f"/api/alerts/{aid}/remediate").status_code == 409
    assert client.patch(f"/api/alerts/{aid}", json={"status": "acknowledged"}).status_code == 409


# ── Fake (event-only) drills ─────────────────────────────────
def test_a_fake_drill_cannot_be_remediated_only_dismissed(client, db_session):
    res = client.post("/api/simulate/trigger/s3_public_access_disabled").json()
    aid = res["alert_id"]
    r = client.post(f"/api/alerts/{aid}/remediate")
    assert r.status_code == 409 and "nothing to secure" in r.json()["detail"]
    assert db_session.get(Alert, aid).status == "open"

    assert client.post(f"/api/alerts/{aid}/dismiss").json()["status"] == "dismissed"


def test_real_alerts_cannot_be_dismissed(client, db_session, aws_mock):
    aid = launch(client, "s3_versioning_suspended").json()["alert_id"]
    r = client.post(f"/api/alerts/{aid}/dismiss")
    assert r.status_code == 409 and db_session.get(Alert, aid).status == "open"


# ── Clean up ─────────────────────────────────────────────────
def test_cleanup_deletes_victims_and_closes_their_alerts(client, db_session, aws_mock):
    launch(client, "s3_public_access_disabled")
    launch(client, "iam_wildcard_policy")
    launch(client, "sg_open_to_world")

    res = client.delete("/api/lab")
    assert res.status_code == 200 and len(res.json()["deleted"]) == 3 and res.json()["errors"] == []

    assert client.get("/api/lab").json()["resources"] == []
    assert not [b for b in _s3().list_buckets()["Buckets"] if b["Name"].startswith("cp-threatlab")]
    assert not [r for r in _iam().list_roles()["Roles"] if r["RoleName"].startswith("cp-threatlab")]
    assert {a.status for a in db_session.query(Alert)} == {"resolved"}


# ── Notifications mention the lab ────────────────────────────
def test_lab_alerts_are_labelled_in_notifications(client, aws_mock, monkeypatch):
    from app import notifications as notif

    sent = []
    monkeypatch.setattr(notif, "assert_public_host", lambda h, p: None)
    monkeypatch.setitem(notif._SENDERS, "webhook", lambda cfg, msg: sent.append(msg))
    client.post("/api/notifications", json={"name": "hook", "type": "webhook", "min_severity": "low", "config": {"url": "https://hooks.example.com/x"}})
    launch(client, "s3_versioning_suspended")
    assert any("(THREAT LAB)" in m["title"] for m in sent)
