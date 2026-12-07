"""Adding EXISTING S3 buckets, EC2 instances and IAM roles to monitoring."""

import json

import boto3
import pytest

from app.models import Alert, Resource

ADMIN = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
READ = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::x/*"}]}
EC2_TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
OPEN_TRUST = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]}


def open_rules(client):
    return {a["rule_name"] for a in client.get("/api/alerts/?status=open&limit=200").json()}


@pytest.fixture
def aws(client, aws_mock):

    return {n: boto3.client(n, region_name="us-east-1") for n in ("s3", "ec2", "iam")}


# ── S3 ───────────────────────────────────────────────────────
def test_insecure_existing_bucket_alerts_immediately(client, aws):
    aws["s3"].create_bucket(Bucket="legacy-reports")  # no prefix, no hardening at all
    res = client.post("/api/import/s3", json={"name": "legacy-reports"})
    assert res.status_code == 201, res.text
    body = res.json()
    assert body["alerts_raised"] >= 3 and body["scan_error"] is None
    assert {"s3_public_access_disabled", "encryption_logging_off", "s3_https_policy_removed"} <= open_rules(client)
    # shows up in the same inventory the UI lists, flagged as imported
    listed = client.get("/api/s3/").json()
    assert [b["bucket_name"] for b in listed] == ["legacy-reports"]
    assert listed[0]["config"]["imported"] is True


def test_fully_secure_existing_bucket_raises_nothing(client, aws):
    s3, b = aws["s3"], "legacy-secure"
    s3.create_bucket(Bucket=b)
    s3.put_public_access_block(Bucket=b, PublicAccessBlockConfiguration={k: True for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
    s3.put_bucket_encryption(Bucket=b, ServerSideEncryptionConfiguration={"Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
    s3.put_bucket_versioning(Bucket=b, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket=b, Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "TLS", "Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": [f"arn:aws:s3:::{b}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}))
    body = client.post("/api/import/s3", json={"name": b}).json()
    assert body["alerts_raised"] == 0 and body["problems"] == 0


def test_https_fix_keeps_the_buckets_own_policy_statements(client, aws):
    s3, b = aws["s3"], "legacy-policy"
    s3.create_bucket(Bucket=b)
    mine = {"Sid": "MyOwnRule", "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::123456789012:root"}, "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{b}/*"}
    s3.put_bucket_policy(Bucket=b, Policy=json.dumps({"Version": "2012-10-17", "Statement": [mine]}))
    client.post("/api/import/s3", json={"name": b})
    alert = next(a for a in client.get("/api/alerts/?status=open").json() if a["rule_name"] == "s3_https_policy_removed")

    done = client.post(f"/api/alerts/{alert['id']}/remediate")
    assert done.status_code == 200, done.text
    sids = {s["Sid"] for s in json.loads(s3.get_bucket_policy(Bucket=b)["Policy"])["Statement"]}
    assert sids == {"MyOwnRule", "DenyNonHTTPS"}


def test_removing_an_imported_bucket_never_deletes_it(client, aws, db_session):
    aws["s3"].create_bucket(Bucket="legacy-keep")
    rid = client.post("/api/import/s3", json={"name": "legacy-keep"}).json()["id"]
    res = client.delete(f"/api/s3/{rid}")
    assert res.status_code == 200 and "untouched" in res.json()["message"]
    assert "legacy-keep" in [b["Name"] for b in aws["s3"].list_buckets()["Buckets"]]
    db_session.expire_all()
    assert db_session.get(Resource, rid).status == "deleted"
    assert db_session.query(Alert).filter(Alert.resource_id == rid, Alert.status == "open").count() == 0


# ── EC2 ──────────────────────────────────────────────────────
def _instance(ec2, sg_id=None):
    ami = ec2.describe_images()["Images"][0]["ImageId"]
    extra = {"SecurityGroupIds": [sg_id]} if sg_id else {}
    inst = ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, InstanceType="t3.micro", **extra,
                             TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "legacy-web"}]}])
    return inst["Instances"][0]["InstanceId"]


def test_existing_instance_with_imdsv1_and_open_ssh_alerts(client, aws):
    ec2 = aws["ec2"]
    sg = ec2.create_security_group(GroupName="legacy-sg", Description="legacy")["GroupId"]
    iid = _instance(ec2, sg)
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])

    res = client.post("/api/import/ec2", json={"name": iid})
    assert res.status_code == 201, res.text
    assert res.json()["display_name"] == "legacy-web"
    assert "sg_open_to_world" in open_rules(client)
    assert client.get("/api/ec2/").json()[0]["instance_name"] == "legacy-web"


def test_removing_an_imported_instance_never_terminates_it(client, aws):
    ec2 = aws["ec2"]
    iid = _instance(ec2)
    rid = client.post("/api/import/ec2", json={"name": iid}).json()["id"]
    assert client.delete(f"/api/ec2/{rid}").status_code == 200
    state = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0]["State"]["Name"]
    assert state in ("running", "pending")


def test_ec2_needs_an_instance_id(client, aws):
    assert client.post("/api/import/ec2", json={"name": "legacy-web"}).status_code == 422


# ── IAM ──────────────────────────────────────────────────────
def test_wildcard_and_open_trust_roles_alert_but_normal_policies_do_not(client, aws):
    iam = aws["iam"]
    iam.create_role(RoleName="legacy-ok", AssumeRolePolicyDocument=json.dumps(EC2_TRUST))
    iam.put_role_policy(RoleName="legacy-ok", PolicyName="read", PolicyDocument=json.dumps(READ))
    ok = client.post("/api/import/iam", json={"name": "legacy-ok"}).json()
    assert ok["alerts_raised"] == 0, "a role's own legitimate policies are its baseline, not a finding"

    iam.create_role(RoleName="legacy-bad", AssumeRolePolicyDocument=json.dumps(OPEN_TRUST))
    iam.put_role_policy(RoleName="legacy-bad", PolicyName="god", PolicyDocument=json.dumps(ADMIN))
    bad = client.post("/api/import/iam", json={"name": "legacy-bad"}).json()
    assert bad["alerts_raised"] == 2
    assert {"iam_wildcard_policy", "iam_trust_policy_changed"} <= open_rules(client)


def test_later_changes_to_an_imported_role_alert_and_can_be_reverted(client, aws):
    iam = aws["iam"]
    iam.create_role(RoleName="legacy-drift", AssumeRolePolicyDocument=json.dumps(EC2_TRUST))
    iam.put_role_policy(RoleName="legacy-drift", PolicyName="read", PolicyDocument=json.dumps(READ))
    client.post("/api/import/iam", json={"name": "legacy-drift"})

    iam.put_role_policy(RoleName="legacy-drift", PolicyName="read", PolicyDocument=json.dumps({**READ, "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::x/*"}]}))
    from app.monitoring import drift

    assert drift.run_scan("test")["new_alerts"] == 1
    alert = next(a for a in client.get("/api/alerts/?status=open").json() if a["rule_name"] == "iam_policy_modified")
    assert client.post(f"/api/alerts/{alert['id']}/remediate").status_code == 200
    restored = iam.get_role_policy(RoleName="legacy-drift", PolicyName="read")["PolicyDocument"]
    assert restored["Statement"][0]["Action"] == "s3:GetObject"


# ── Shared behaviour ─────────────────────────────────────────
def test_unknown_and_duplicate_imports_are_rejected(client, aws):
    assert client.post("/api/import/s3", json={"name": "no-such-bucket-here"}).status_code == 404
    assert client.post("/api/import/iam", json={"name": "no-such-role"}).status_code == 404
    aws["s3"].create_bucket(Bucket="legacy-dup")
    assert client.post("/api/import/s3", json={"name": "legacy-dup"}).status_code == 201
    assert client.post("/api/import/s3", json={"name": "legacy-dup"}).status_code == 409


def test_discover_lists_only_untracked_resources(client, aws):
    aws["s3"].create_bucket(Bucket="legacy-a")
    aws["s3"].create_bucket(Bucket="legacy-b")
    client.post("/api/import/s3", json={"name": "legacy-a"})
    names = [r["name"] for r in client.get("/api/import/s3/discover").json()]
    assert "legacy-b" in names and "legacy-a" not in names


def test_viewers_cannot_import(make_client, aws):
    viewer = make_client("viewer1", "viewer")
    aws["s3"].create_bucket(Bucket="legacy-viewer")
    assert viewer.post("/api/import/s3", json={"name": "legacy-viewer"}).status_code == 403
