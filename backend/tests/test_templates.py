"""
test_templates.py — the S3 / EC2 security template catalog, policies and guardrails.
"""

import json

import boto3


# ── Catalog API ───────────────────────────────────────────────
def test_catalog_lists_three_profiles_for_each_service(client):
    for service in ("s3", "ec2"):
        data = client.get(f"/api/templates/{service}").json()
        assert [p["id"] for p in data["profiles"]] == ["standard", "hardened", "strict"]
        assert data["default_profile"] == "hardened"
        assert data["controls"]


def test_catalog_unknown_service_404(client):
    assert client.get("/api/templates/rds").status_code == 404


def test_every_profile_value_is_a_valid_request_field(client):
    """Profile values must be accepted by the preview endpoints (no drift)."""
    for service, extra in (("s3", {"bucket_name": "cp-catalog-check"}), ("ec2", {"instance_name": "cp-catalog-check"})):
        for p in client.get(f"/api/templates/{service}").json()["profiles"]:
            res = client.post(f"/api/{service}/preview", json={**extra, **p["values"], "template": p["id"], "owner": "team-a"})
            assert res.status_code == 200, (service, p["id"], res.text)
            assert res.json()["can_proceed"], (service, p["id"], res.json()["guardrail_messages"])


# ── S3 ────────────────────────────────────────────────────────
def test_s3_strict_applies_kms_policy_lifecycle_and_ownership(client, aws_mock):
    strict = next(p for p in client.get("/api/templates/s3").json()["profiles"] if p["id"] == "strict")
    body = {"bucket_name": "cp-strict-bucket", "template": "strict", "owner": "team-a", **strict["values"]}
    assert client.post("/api/s3/create", json=body).status_code == 201

    s3 = boto3.client("s3", region_name="us-east-1")
    rule = s3.get_bucket_encryption(Bucket="cp-strict-bucket")["ServerSideEncryptionConfiguration"]["Rules"][0]
    assert rule["ApplyServerSideEncryptionByDefault"]["SSEAlgorithm"] == "aws:kms"

    sids = {s["Sid"] for s in json.loads(s3.get_bucket_policy(Bucket="cp-strict-bucket")["Policy"])["Statement"]}
    assert sids == {"DenyNonHTTPS", "DenyTLSBelow12", "DenyUnencryptedUploads"}

    ids = {r["ID"] for r in s3.get_bucket_lifecycle_configuration(Bucket="cp-strict-bucket")["Rules"]}
    assert ids == {"aegis-abort-incomplete-multipart", "aegis-expire-noncurrent-versions"}

    owner = s3.get_bucket_ownership_controls(Bucket="cp-strict-bucket")["OwnershipControls"]["Rules"][0]
    assert owner["ObjectOwnership"] == "BucketOwnerEnforced"

    tags = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket="cp-strict-bucket")["TagSet"]}
    assert tags["DataClassification"] == "confidential" and tags["Owner"] == "team-a"


def test_s3_log_bucket_is_protected(client, aws_mock):
    client.post("/api/s3/create", json={"bucket_name": "cp-logs-src"})
    s3 = boto3.client("s3", region_name="us-east-1")
    log = "cp-logs-src-access-logs"
    pab = s3.get_public_access_block(Bucket=log)["PublicAccessBlockConfiguration"]
    assert all(pab.values())
    statements = json.loads(s3.get_bucket_policy(Bucket=log)["Policy"])["Statement"]
    delivery = next(s for s in statements if s["Sid"] == "S3ServerAccessLogsDelivery")
    assert delivery["Principal"] == {"Service": "logging.s3.amazonaws.com"}
    assert delivery["Condition"]["ArnLike"]["aws:SourceArn"] == "arn:aws:s3:::cp-logs-src"


def test_s3_acls_cannot_be_enabled(client):
    res = client.post("/api/s3/preview", json={"bucket_name": "cp-acl", "ownership_enforced": False})
    assert res.json()["can_proceed"] is False


def test_s3_restricted_data_requires_kms(client):
    res = client.post("/api/s3/preview", json={"bucket_name": "cp-secret", "data_classification": "restricted"})
    assert res.json()["can_proceed"] is False
    ok = client.post("/api/s3/preview", json={"bucket_name": "cp-secret", "data_classification": "restricted", "encryption_algorithm": "aws:kms"})
    assert ok.json()["can_proceed"] is True


def test_preview_reports_security_score(client):
    cfg = client.post("/api/s3/preview", json={"bucket_name": "cp-score"}).json()["merged_config"]
    assert cfg["security_score"]["enabled"] <= cfg["security_score"]["total"]
    strict = client.post("/api/s3/preview", json={"bucket_name": "cp-score", "deny_unencrypted_uploads": True}).json()["merged_config"]
    assert strict["security_score"]["enabled"] == cfg["security_score"]["enabled"] + 1


# ── EC2 ───────────────────────────────────────────────────────
def test_ec2_invalid_and_too_broad_cidrs_blocked(client):
    for cidr in ("not-a-cidr", "10.0.0.0/4"):
        res = client.post("/api/ec2/preview", json={"instance_name": "cp-x", "ssh_allowed_cidrs": [cidr]})
        assert res.json()["can_proceed"] is False, cidr


def test_ec2_restricted_workload_must_be_private(client):
    res = client.post("/api/ec2/preview", json={"instance_name": "cp-x", "data_classification": "restricted"})
    assert res.json()["can_proceed"] is False


def test_ec2_hardened_restricts_egress_and_attaches_ssm(client, aws_mock):
    res = client.post("/api/ec2/create", json={"instance_name": "cp-hard-node", "owner": "team-a"})
    assert res.status_code == 201
    ec2 = boto3.client("ec2", region_name="us-east-1")
    sg = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["cp-hard-node-sg"]}])["SecurityGroups"][0]
    egress_ports = sorted((p["IpProtocol"], p["FromPort"]) for p in sg["IpPermissionsEgress"])
    assert egress_ports == [("tcp", 53), ("tcp", 80), ("tcp", 443), ("udp", 53)]

    attached = boto3.client("iam", region_name="us-east-1").list_attached_role_policies(RoleName="cp-ec2-profile-role")
    assert any(p["PolicyName"] == "AmazonSSMManagedInstanceCore" for p in attached["AttachedPolicies"])

    inst = ec2.describe_instances()["Reservations"][0]["Instances"][0]
    assert inst["Monitoring"]["State"] in ("enabled", "pending")  # moto doesn't echo MetadataOptions


def test_ec2_strict_private_with_termination_protection_can_be_deleted(client, aws_mock):
    strict = next(p for p in client.get("/api/templates/ec2").json()["profiles"] if p["id"] == "strict")
    body = {"instance_name": "cp-strict-node", "template": "strict", "owner": "team-a", **strict["values"]}
    created = client.post("/api/ec2/create", json=body)
    assert created.status_code == 201, created.text

    ec2 = boto3.client("ec2", region_name="us-east-1")
    inst = ec2.describe_instances()["Reservations"][0]["Instances"][0]
    assert not inst.get("PublicIpAddress")
    assert inst["NetworkInterfaces"][0]["SubnetId"]  # placed explicitly in the default VPC

    assert client.delete(f"/api/ec2/{created.json()['id']}").status_code == 200
    state = ec2.describe_instances(InstanceIds=[inst["InstanceId"]])["Reservations"][0]["Instances"][0]["State"]["Name"]
    assert state in ("shutting-down", "terminated")
