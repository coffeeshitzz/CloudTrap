"""
test_monitoring.py — CloudTrail rules, the live drift monitor, alert de-duplication,
one-click remediation, and the Threat Lab.
"""

import json
import re
import sys
from pathlib import Path

import boto3
import pytest

from app.models import Alert, AuditLog
from app.monitoring import drift
from app.monitoring.rules import MONITORED_EVENT_NAMES, evaluate_event

REPO = Path(__file__).resolve().parents[2]


def names(client):
    return {a["rule_name"] for a in client.get("/api/alerts/?status=open&limit=200").json()}


# ── CloudTrail rules ─────────────────────────────────────────
@pytest.mark.parametrize("event,rule,severity", [
    ({"eventName": "TerminateInstances", "requestParameters": {"instancesSet": {"items": [{"instanceId": "i-1"}]}}}, "ec2_instance_terminated", "high"),
    ({"eventName": "StopInstances", "requestParameters": {"instancesSet": {"items": [{"instanceId": "i-1"}]}}}, "ec2_instance_stopped", "medium"),
    ({"eventName": "ModifyInstanceMetadataOptions", "requestParameters": {"instanceId": "i-1", "httpTokens": "optional"}}, "ec2_imdsv2_disabled", "critical"),
    ({"eventName": "DeleteBucket", "requestParameters": {"bucketName": "b"}}, "s3_bucket_deleted", "high"),
    ({"eventName": "DeleteBucketPolicy", "requestParameters": {"bucketName": "b"}}, "s3_policy_removed", "high"),
    ({"eventName": "PutBucketVersioning", "requestParameters": {"bucketName": "b", "VersioningConfiguration": {"Status": "Suspended"}}}, "s3_versioning_suspended", "medium"),
    ({"eventName": "UpdateAssumeRolePolicy", "requestParameters": {"roleName": "r", "policyDocument": json.dumps({"Statement": [{"Principal": {"AWS": "*"}}]})}}, "iam_trust_policy_changed", "critical"),
    ({"eventName": "UpdateAssumeRolePolicy", "requestParameters": {"roleName": "r", "policyDocument": json.dumps({"Statement": [{"Principal": {"Service": "ec2.amazonaws.com"}}]})}}, "iam_trust_policy_changed", "high"),
    ({"eventName": "AttachRolePolicy", "requestParameters": {"roleName": "r", "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}}, "iam_admin_policy_attached", "critical"),
    ({"eventName": "DeleteRole", "requestParameters": {"roleName": "r"}}, "iam_role_deleted", "medium"),
    ({"eventName": "DeleteRolePermissionsBoundary", "requestParameters": {"roleName": "r"}}, "iam_boundary_removed", "high"),
    ({"eventName": "StopLogging", "requestParameters": {"name": "trail"}}, "cloudtrail_disabled", "critical"),
])
def test_cloudtrail_rules_fire(event, rule, severity):
    alerts = evaluate_event(event)
    assert [(a["rule_name"], a["severity"]) for a in alerts] == [(rule, severity)]


@pytest.mark.parametrize("event", [
    {"eventName": "ModifyInstanceMetadataOptions", "requestParameters": {"instanceId": "i-1", "httpTokens": "required"}},
    {"eventName": "PutBucketVersioning", "requestParameters": {"bucketName": "b", "VersioningConfiguration": {"Status": "Enabled"}}},
    {"eventName": "AttachRolePolicy", "requestParameters": {"roleName": "r", "policyArn": "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess"}},
    {"eventName": "StartInstances", "requestParameters": {}},
])
def test_safe_events_raise_nothing(event):
    assert evaluate_event(event) == []


def test_terraform_forwards_exactly_the_events_the_rules_understand():
    tf = (REPO / "infra" / "main.tf").read_text(encoding="utf-8")
    block = tf[tf.index('"eventName" : ['): tf.index("]", tf.index('"eventName" : ['))]
    in_tf = set(re.findall(r'"([A-Za-z]+)"', block.split("[", 1)[1]))
    assert in_tf == set(MONITORED_EVENT_NAMES)


def test_lambda_handler_uses_the_shared_rules(monkeypatch):
    monkeypatch.syspath_prepend(str(REPO / "backend" / "app" / "monitoring"))
    monkeypatch.syspath_prepend(str(REPO / "infra" / "lambda_src"))
    sys.modules.pop("handler", None)
    handler = __import__("handler")
    posted = []
    monkeypatch.setattr(handler, "post_alert_to_dashboard", lambda alert, raw: posted.append(alert["rule_name"]))
    res = handler.lambda_handler({"detail": {"eventName": "TerminateInstances", "requestParameters": {"instancesSet": {"items": [{"instanceId": "i-9"}]}}}}, None)
    assert res["alerts_count"] == 1 and posted == ["ec2_instance_terminated"]
    sys.modules.pop("handler", None)


# ── Ingest: linking and de-duplication ───────────────────────
def test_ingest_links_to_tracked_resource_and_ignores_duplicates(client, aws_mock):
    client.post("/api/s3/create", json={"bucket_name": "cp-ingest-link"})
    body = {
        "rule_name": "s3_policy_removed", "severity": "high", "detail": "policy deleted",
        "raw_event_json": json.dumps({"eventID": "evt-1", "eventName": "DeleteBucketPolicy", "requestParameters": {"bucketName": "cp-ingest-link"}}),
    }
    first = client.post("/api/alerts/", json=body)
    second = client.post("/api/alerts/", json=body)  # CloudTrail redelivery
    assert first.status_code == second.status_code == 201
    assert first.json()["id"] == second.json()["id"]
    assert first.json()["resource_id"] and first.json()["source"] == "cloudtrail"
    assert len(client.get("/api/alerts/").json()) == 1


# ── Live monitor ─────────────────────────────────────────────
@pytest.fixture
def stack(client, aws_mock):
    """A hardened bucket, instance and role provisioned through the app."""
    assert client.post("/api/s3/create", json={"bucket_name": "cp-watch-bucket", "owner": "t"}).status_code == 201
    ec2 = client.post("/api/ec2/create", json={"instance_name": "cp-watch-node", "owner": "t"})
    assert ec2.status_code == 201, ec2.text
    assert client.post("/api/iam/create", json={"role_name": "cp-watch-role", "owner": "t"}).status_code == 201
    return {"s3": boto3.client("s3", region_name="us-east-1"), "ec2": boto3.client("ec2", region_name="us-east-1"),
            "iam": boto3.client("iam", region_name="us-east-1"), "instance_id": ec2.json()["instance_id"]}


def test_healthy_resources_raise_nothing(client, stack):
    result = drift.run_scan("test")
    assert result["checked"] == 3 and result["problems"] == 0 and result["new_alerts"] == 0, result
    assert result["errors"] == []


def test_s3_weakening_is_detected(client, stack):
    s3 = stack["s3"]
    b = "cp-watch-bucket"
    s3.put_public_access_block(Bucket=b, PublicAccessBlockConfiguration={k: False for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
    s3.delete_bucket_encryption(Bucket=b)
    s3.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Suspended"})
    s3.delete_bucket_policy(Bucket=b)
    s3.put_bucket_logging(Bucket=b, BucketLoggingStatus={})

    drift.run_scan("test")
    found = names(client)
    assert {"s3_public_access_disabled", "encryption_logging_off", "s3_versioning_suspended", "s3_https_policy_removed"} <= found
    alerts = client.get("/api/alerts/?limit=200").json()
    assert all(a["source"] == "live_scan" for a in alerts)
    assert {a["severity"] for a in alerts if a["rule_name"] == "s3_public_access_disabled"} == {"critical"}


def test_ec2_exposure_and_termination_are_detected(client, stack):
    ec2, iid = stack["ec2"], stack["instance_id"]
    sg_id = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["SecurityGroups"][0]["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    drift.run_scan("test")
    assert "sg_open_to_world" in names(client)

    ec2.terminate_instances(InstanceIds=[iid])
    drift.run_scan("test")
    assert "ec2_instance_terminated" in names(client)


def test_iam_privilege_changes_are_detected(client, stack):
    iam = stack["iam"]
    role = "cp-watch-role"
    iam.put_role_policy(RoleName=role, PolicyName="backdoor", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    iam.attach_role_policy(RoleName=role, PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    iam.update_assume_role_policy(RoleName=role, PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}))
    iam.delete_role_permissions_boundary(RoleName=role)

    drift.run_scan("test")
    found = {a["rule_name"]: a["severity"] for a in client.get("/api/alerts/?limit=200").json()}
    assert found["iam_wildcard_policy"] == "critical"
    assert found["iam_admin_policy_attached"] == "critical"
    assert found["iam_trust_policy_changed"] == "critical"
    assert found["iam_boundary_removed"] == "high"


def test_resources_deleted_outside_the_dashboard_are_detected(client, stack):
    s3, iam = stack["s3"], stack["iam"]
    s3.delete_bucket_policy(Bucket="cp-watch-bucket")
    for v in s3.list_object_versions(Bucket="cp-watch-bucket").get("Versions", []):
        s3.delete_object(Bucket="cp-watch-bucket", Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket="cp-watch-bucket")
    for p in iam.list_role_policies(RoleName="cp-watch-role")["PolicyNames"]:
        iam.delete_role_policy(RoleName="cp-watch-role", PolicyName=p)
    iam.delete_role(RoleName="cp-watch-role")

    response = client.post("/api/monitor/scan")
    assert response.status_code == 200
    assert {"s3_bucket_deleted", "iam_role_deleted"} <= names(client)
    assert client.get("/api/s3/").json() == []
    assert any(
        log["action"] == "delete" and "cp-watch-bucket" in log["detail"]
        for log in client.get("/api/audit/").json()
    )
    assert drift.run_scan("test")["checked"] == 2


def test_s3_access_denied_keeps_bucket_in_inventory(client, stack, monkeypatch):
    from botocore.exceptions import ClientError

    def deny_head(**kwargs):
        raise ClientError({"Error": {"Code": "403", "Message": "Forbidden"}}, "HeadBucket")

    monkeypatch.setattr(stack["s3"], "head_bucket", deny_head)
    aws_client = drift.get_aws_client
    monkeypatch.setattr(
        drift, "get_aws_client",
        lambda service, **kwargs: stack["s3"] if service == "s3" else aws_client(service, **kwargs),
    )

    drift.run_scan("test")
    assert "s3_access_lost" in names(client)
    assert len(client.get("/api/s3/").json()) == 1


def test_persistent_problem_alerts_once_and_resolves_when_fixed(client, stack):
    s3, b = stack["s3"], "cp-watch-bucket"
    s3.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Suspended"})

    assert drift.run_scan("test")["new_alerts"] == 1
    assert drift.run_scan("test")["new_alerts"] == 0          # same problem, no second alert
    assert len(client.get("/api/alerts/").json()) == 1

    s3.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Enabled"})  # someone fixes it by hand
    result = drift.run_scan("test")
    assert result["resolved"] == 1
    assert client.get("/api/alerts/").json()[0]["status"] == "resolved"

    s3.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Suspended"})  # and breaks it again
    assert drift.run_scan("test")["new_alerts"] == 1


def test_an_aws_error_is_reported_not_treated_as_an_attack(client, stack, monkeypatch):
    def boom(res, cfg):
        raise RuntimeError("throttled")

    monkeypatch.setitem(drift.SCANNERS, "s3", boom)
    result = drift.run_scan("test")
    assert result["errors"] and "throttled" in result["errors"][0]
    assert client.get("/api/alerts/").json() == []


def test_deleted_resources_are_not_scanned(client, stack):
    rid = client.get("/api/s3/").json()[0]["id"]
    client.delete(f"/api/s3/{rid}")
    assert drift.run_scan("test")["checked"] == 2


# ── Monitor API ──────────────────────────────────────────────
def test_monitor_status_and_manual_scan(client, stack, make_client):
    status = client.get("/api/monitor/status").json()
    assert {"enabled", "interval_seconds", "last_run_at", "running", "next_run_at"} <= set(status)

    res = client.post("/api/monitor/scan")
    assert res.status_code == 200 and res.json()["checked"] == 3
    assert client.get("/api/monitor/status").json()["last_trigger"] == "manual"

    viewer = make_client("vera", "viewer")
    assert viewer.get("/api/monitor/status").status_code == 200
    assert viewer.post("/api/monitor/scan").status_code == 403


# ── Remediation ──────────────────────────────────────────────
def remediate_first(client, rule):
    alert = next(a for a in client.get("/api/alerts/?status=open&limit=200").json() if a["rule_name"] == rule)
    return client.post(f"/api/alerts/{alert['id']}/remediate"), alert


def test_remediation_restores_s3_baseline(client, stack):
    s3, b = stack["s3"], "cp-watch-bucket"
    s3.put_public_access_block(Bucket=b, PublicAccessBlockConfiguration={k: False for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
    s3.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Suspended"})
    s3.delete_bucket_policy(Bucket=b)
    drift.run_scan("test")

    for rule in ("s3_public_access_disabled", "s3_versioning_suspended", "s3_https_policy_removed"):
        res, _ = remediate_first(client, rule)
        assert res.status_code == 200 and res.json()["status"] == "remediated", (rule, res.text)

    assert all(s3.get_public_access_block(Bucket=b)["PublicAccessBlockConfiguration"].values())
    assert s3.get_bucket_versioning(Bucket=b)["Status"] == "Enabled"
    assert "aws:SecureTransport" in s3.get_bucket_policy(Bucket=b)["Policy"]
    assert drift.run_scan("test")["problems"] == 0  # the monitor agrees it's fixed


def test_remediation_closes_open_security_group(client, stack):
    ec2, iid = stack["ec2"], stack["instance_id"]
    sg_id = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["SecurityGroups"][0]["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    drift.run_scan("test")
    res, _ = remediate_first(client, "sg_open_to_world")
    assert res.status_code == 200, res.text
    sg = ec2.describe_security_groups(GroupIds=[sg_id])["SecurityGroups"][0]
    assert not any(r.get("CidrIp") == "0.0.0.0/0" for p in sg["IpPermissions"] for r in p.get("IpRanges", []))


def test_remediation_reverses_iam_tampering(client, stack):
    iam, role = stack["iam"], "cp-watch-role"
    iam.attach_role_policy(RoleName=role, PolicyArn="arn:aws:iam::aws:policy/AdministratorAccess")
    iam.update_assume_role_policy(RoleName=role, PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}))
    iam.put_role_policy(RoleName=role, PolicyName="backdoor", PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    drift.run_scan("test")

    for rule in ("iam_admin_policy_attached", "iam_trust_policy_changed", "iam_wildcard_policy"):
        res, _ = remediate_first(client, rule)
        assert res.status_code == 200, (rule, res.text)

    assert iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"] == []
    assert "backdoor" not in iam.list_role_policies(RoleName=role)["PolicyNames"]
    trust = iam.get_role(RoleName=role)["Role"]["AssumeRolePolicyDocument"]["Statement"][0]["Principal"]
    assert trust == {"Service": "ec2.amazonaws.com"}
    assert drift.run_scan("test")["problems"] == 0


def test_terminated_or_deleted_things_explain_why_they_cannot_be_undone(client, stack):
    stack["ec2"].terminate_instances(InstanceIds=[stack["instance_id"]])
    drift.run_scan("test")
    res, alert = remediate_first(client, "ec2_instance_terminated")
    assert res.status_code == 409 and "Provision a replacement" in res.json()["detail"]
    assert next(a for a in client.get("/api/alerts/").json() if a["id"] == alert["id"])["status"] == "open"


# ── Threat Lab ───────────────────────────────────────────────
def test_threat_lab_lists_and_triggers_every_scenario(client):
    scenarios = client.get("/api/simulate/scenarios").json()
    assert len(scenarios) >= 11
    for s in scenarios:
        res = client.post(f"/api/simulate/trigger/{s['id']}").json()
        assert res["status"] == "alert_created" and res["rule_name"] == s["id"], s["id"]
    alerts = client.get("/api/alerts/?limit=200").json()
    assert {a["source"] for a in alerts} == {"simulation"}


def test_threat_lab_unknown_scenario(client):
    assert client.post("/api/simulate/trigger/nope").status_code == 400


def test_threat_lab_links_to_tracked_resource_by_name(client, aws_mock):
    client.post("/api/s3/create", json={"bucket_name": "cp-lab-target"})
    res = client.post("/api/simulate/trigger/s3_versioning_suspended?target_name=cp-lab-target").json()
    assert res["linked_resource"] == "cp-lab-target"


def test_simulated_alert_remediates_a_real_tracked_resource(client, aws_mock):
    client.post("/api/s3/create", json={"bucket_name": "cp-lab-fix"})
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.put_bucket_versioning(Bucket="cp-lab-fix", VersioningConfiguration={"Status": "Suspended"})
    alert = client.post("/api/simulate/trigger/s3_versioning_suspended?target_name=cp-lab-fix").json()
    assert client.post(f"/api/alerts/{alert['alert_id']}/remediate").status_code == 200
    assert s3.get_bucket_versioning(Bucket="cp-lab-fix")["Status"] == "Enabled"


# ── Schema migration ─────────────────────────────────────────
def test_ensure_columns_upgrades_an_old_alerts_table(tmp_path):
    from sqlalchemy import create_engine, inspect, text

    from app.database import ensure_columns

    eng = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with eng.begin() as c:
        c.execute(text("CREATE TABLE alerts (id VARCHAR(36) PRIMARY KEY, rule_name VARCHAR(100))"))
        c.execute(text("INSERT INTO alerts VALUES ('a1', 'old_rule')"))
    ensure_columns(eng)
    ensure_columns(eng)  # idempotent
    assert {"source", "fingerprint"} <= {c["name"] for c in inspect(eng).get_columns("alerts")}
    with eng.connect() as c:
        assert c.execute(text("SELECT source FROM alerts")).scalar() == "api"
