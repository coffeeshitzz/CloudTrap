"""
test_iam_provisioner.py — Tests for IAM guardrails, templates, and provisioning.
"""

import pytest
from app.schemas.iam import IAMCreateRequest
from app.guardrails.iam_guardrails import validate_iam_request
from app.guardrails.s3_guardrails import has_errors
from app.templates.iam_template import build_merged_iam_config
from app.provisioners.iam_provisioner import create_iam_role


def test_iam_defaults_pass():
    req = IAMCreateRequest(role_name="cp-service-role")
    msgs = validate_iam_request(req)
    assert not has_errors(msgs)


def test_iam_wildcard_action_blocked():
    req = IAMCreateRequest(
        role_name="cp-service-role",
        allowed_actions=["*"],
    )
    msgs = validate_iam_request(req)
    assert has_errors(msgs)
    assert any("Wildcard action" in m.message for m in msgs)


def test_iam_wildcard_service_action_blocked():
    req = IAMCreateRequest(
        role_name="cp-service-role",
        allowed_actions=["s3:*"],
    )
    msgs = validate_iam_request(req)
    assert has_errors(msgs)
    assert any("Wildcard action" in m.message for m in msgs)


def test_iam_wildcard_resource_blocked():
    req = IAMCreateRequest(
        role_name="cp-service-role",
        allowed_resources=["*"],
    )
    msgs = validate_iam_request(req)
    assert has_errors(msgs)
    assert any("Wildcard resource" in m.message for m in msgs)


def test_iam_provisioning_success():
    req = IAMCreateRequest(
        role_name="cp-test-app-role",
        allowed_actions=["s3:GetObject", "s3:PutObject"],
        allowed_resources=["arn:aws:s3:::cp-data/*"],
    )
    config = build_merged_iam_config(req)
    result = create_iam_role(config)

    assert result["role_name"] == "cp-test-app-role"
    assert "arn:aws:iam::" in result["arn"]
    assert "LeastPrivilegeAppAccess" in str(result["policy_document"])
