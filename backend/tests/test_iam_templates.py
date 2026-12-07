"""
test_iam_templates.py — IAM template catalog, trust/permission policies, boundary and guardrails.
"""

import json

import boto3
import pytest


def iam_client():
    return boto3.client("iam", region_name="us-east-1")


def preview(client, **over):
    return client.post("/api/iam/preview", json={"role_name": "cp-tpl-role", "owner": "team-a", **over})


# ── Catalog ──────────────────────────────────────────────────
def test_catalog_has_profiles_controls_and_presets(client):
    data = client.get("/api/templates/iam").json()
    assert [p["id"] for p in data["profiles"]] == ["standard", "hardened", "strict"]
    assert len(data["controls"]) >= 8
    assert "custom" in {p["id"] for p in data["presets"]}


def test_every_profile_and_preset_is_valid(client):
    data = client.get("/api/templates/iam").json()
    for p in data["profiles"]:
        res = preview(client, template=p["id"], **p["values"])
        assert res.status_code == 200 and res.json()["can_proceed"], (p["id"], res.json())
    for preset in data["presets"]:
        if preset["id"] == "custom":
            continue
        res = preview(client, allowed_actions=preset["actions"], allowed_resources=preset["resources"])
        assert res.json()["can_proceed"], (preset["id"], res.json()["guardrail_messages"])


# ── Guardrails ───────────────────────────────────────────────
@pytest.mark.parametrize("action", [
    "iam:CreateAccessKey", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:UpdateAssumeRolePolicy",
    "iam:Create*", "iam:Put*Policy", "iam:*Policy", "organizations:DescribeAccount",
])
def test_privilege_escalation_actions_are_blocked(client, action):
    res = preview(client, allowed_actions=[action], allowed_resources=["arn:aws:iam::123456789012:role/x"])
    assert res.json()["can_proceed"] is False, action


def test_malformed_action_and_resource_blocked(client):
    assert preview(client, allowed_actions=["GetObject"]).json()["can_proceed"] is False
    assert preview(client, allowed_resources=["my-bucket/*"]).json()["can_proceed"] is False


def test_partial_wildcards_and_service_wide_arns_only_warn(client):
    res = preview(client, allowed_actions=["s3:Get*"], allowed_resources=["arn:aws:s3:::*"]).json()
    assert res["can_proceed"] is True
    text = " ".join(m["message"] for m in res["guardrail_messages"])
    assert "partial wildcard" in text and "every resource of that service" in text


def test_passrole_and_assumerole_warn(client):
    res = preview(client, allowed_actions=["iam:PassRole", "sts:AssumeRole"], allowed_resources=["arn:aws:iam::123456789012:role/app"]).json()
    assert res["can_proceed"] is True
    assert sum("PassRole" in m["message"] or "AssumeRole" in m["message"] for m in res["guardrail_messages"]) >= 2


def test_restricted_data_requires_boundary_tls_and_region(client):
    res = preview(client, data_classification="restricted").json()
    assert res["can_proceed"] is False  # region lock off by default
    ok = preview(client, data_classification="restricted", restrict_region=True).json()
    assert ok["can_proceed"] is True


def test_session_duration_must_meet_aws_minimum(client):
    assert preview(client, max_session_duration=900).status_code == 422


# ── Policies ─────────────────────────────────────────────────
def test_permissions_policy_has_tls_deny_and_region_lock(client):
    doc = preview(client, require_tls=True, restrict_region=True, region="eu-west-1").json()["policy_document"]
    allow = next(s for s in doc["Statement"] if s["Effect"] == "Allow")
    deny = next(s for s in doc["Statement"] if s["Effect"] == "Deny")
    assert allow["Condition"] == {"StringEquals": {"aws:RequestedRegion": "eu-west-1"}}
    assert deny["Condition"] == {"Bool": {"aws:SecureTransport": "false"}}


def test_trust_policy_for_people_requires_mfa(client):
    cfg = preview(client, trust_type="account_users").json()["merged_config"]
    stmt = cfg["trust_policy"]["Statement"][0]
    assert stmt["Principal"] == {"AWS": "arn:aws:iam::123456789012:root"}
    assert stmt["Condition"] == {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
    no_mfa = preview(client, trust_type="account_users", enforce_mfa=False).json()["merged_config"]
    assert "Condition" not in no_mfa["trust_policy"]["Statement"][0]


def test_trust_policy_confused_deputy_for_ecs_only(client):
    ecs = preview(client, service_principal="ecs-tasks.amazonaws.com").json()["merged_config"]["trust_policy"]["Statement"][0]
    assert ecs["Condition"] == {"StringEquals": {"aws:SourceAccount": "123456789012"}}
    ec2 = preview(client, service_principal="ec2.amazonaws.com").json()["merged_config"]["trust_policy"]["Statement"][0]
    assert "Condition" not in ec2


def test_boundary_denies_iam_and_org_actions():
    from app.templates.iam_template import generate_boundary_policy

    deny = next(s for s in generate_boundary_policy()["Statement"] if s["Effect"] == "Deny")
    assert "iam:*" in deny["Action"] and "organizations:*" in deny["Action"]


# ── Provisioning ─────────────────────────────────────────────
def test_hardened_role_gets_boundary_and_tls_policy(client, aws_mock):
    res = client.post("/api/iam/create", json={"role_name": "cp-hard-role", "owner": "team-a"})
    assert res.status_code == 201, res.text
    iam = iam_client()
    role = iam.get_role(RoleName="cp-hard-role")["Role"]
    assert role["PermissionsBoundary"]["PermissionsBoundaryArn"].endswith("policy/cp-permissions-boundary")
    assert iam.get_policy(PolicyArn=role["PermissionsBoundary"]["PermissionsBoundaryArn"])["Policy"]["PolicyName"] == "cp-permissions-boundary"

    inline = iam.get_role_policy(RoleName="cp-hard-role", PolicyName="cp-hard-role-policy")["PolicyDocument"]
    assert {s["Sid"] for s in inline["Statement"]} == {"LeastPrivilegeAppAccess", "DenyInsecureTransport"}
    tags = {t["Key"]: t["Value"] for t in role["Tags"]}
    assert tags["Owner"] == "team-a" and tags["DataClassification"] == "internal"


def test_standard_template_has_no_boundary(client, aws_mock):
    std = next(p for p in client.get("/api/templates/iam").json()["profiles"] if p["id"] == "standard")
    assert client.post("/api/iam/create", json={"role_name": "cp-std-role", "template": "standard", **std["values"]}).status_code == 201
    assert "PermissionsBoundary" not in iam_client().get_role(RoleName="cp-std-role")["Role"]


def test_boundary_policy_is_created_once_and_reused(client, aws_mock):
    client.post("/api/iam/create", json={"role_name": "cp-one-role"})
    client.post("/api/iam/create", json={"role_name": "cp-two-role"})
    policies = [p for p in iam_client().list_policies(Scope="Local")["Policies"] if p["PolicyName"] == "cp-permissions-boundary"]
    assert len(policies) == 1


def test_instance_profile_created_and_removed_with_role(client, aws_mock):
    created = client.post("/api/iam/create", json={"role_name": "cp-ec2-role", "create_instance_profile": True})
    assert created.status_code == 201
    iam = iam_client()
    prof = iam.get_instance_profile(InstanceProfileName="cp-ec2-role")["InstanceProfile"]
    assert prof["Roles"][0]["RoleName"] == "cp-ec2-role"

    assert client.delete(f"/api/iam/{created.json()['id']}").status_code == 200
    names = [r["RoleName"] for r in iam.list_roles()["Roles"]]
    profiles = [p["InstanceProfileName"] for p in iam.list_instance_profiles()["InstanceProfiles"]]
    assert "cp-ec2-role" not in names and "cp-ec2-role" not in profiles


def test_delete_detaches_managed_policies(client, aws_mock):
    created = client.post("/api/iam/create", json={"role_name": "cp-attached-role"}).json()
    iam = iam_client()
    iam.attach_role_policy(RoleName="cp-attached-role", PolicyArn="arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore")
    assert client.delete(f"/api/iam/{created['id']}").status_code == 200
    assert "cp-attached-role" not in [r["RoleName"] for r in iam.list_roles()["Roles"]]


def test_failed_provisioning_rolls_back_the_role(client, aws_mock, monkeypatch):
    from app.provisioners import iam_provisioner

    real_factory = iam_provisioner.get_aws_client

    class FailingIam:
        """Delegates to the real (moto) client but fails when attaching the inline policy."""

        def __init__(self, inner):
            self._inner = inner

        def put_role_policy(self, **kwargs):
            raise RuntimeError("simulated AWS failure")

        def __getattr__(self, name):
            return getattr(self._inner, name)

    monkeypatch.setattr(iam_provisioner, "get_aws_client", lambda svc, *a, **k: FailingIam(real_factory(svc, *a, **k)) if svc == "iam" else real_factory(svc, *a, **k))
    res = client.post("/api/iam/create", json={"role_name": "cp-rollback-role"})
    assert res.status_code == 500
    monkeypatch.undo()
    assert "cp-rollback-role" not in [r["RoleName"] for r in iam_client().list_roles()["Roles"]]


def test_security_score_in_preview(client):
    cfg = preview(client).json()["merged_config"]
    assert cfg["security_score"]["enabled"] <= cfg["security_score"]["total"]
    plain = preview(client, permissions_boundary=False).json()["merged_config"]
    assert plain["security_score"]["enabled"] == cfg["security_score"]["enabled"] - 1
