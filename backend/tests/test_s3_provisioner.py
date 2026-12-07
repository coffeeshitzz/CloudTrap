"""
test_s3_provisioner.py — Tests for S3 provisioning end-to-end.

Tests cover:
  1. Dry-run preview returns correct merged config
  2. Creating a bucket with all secure defaults
  3. Guardrails block disabling public access
  4. Guardrails block disabling HTTPS enforcement
  5. Guardrails warn (but allow) disabling versioning
  6. Created bucket appears in the list endpoint
  7. Delete marks resource as deleted
  8. Audit log entries are created
"""

import json


# ── Test 1: Preview / dry-run ────────────────────────────────
def test_preview_returns_merged_config(client):
    """
    POST /api/s3/preview should return the merged config
    with secure defaults applied, without creating anything.
    """
    response = client.post("/api/s3/preview", json={
        "bucket_name": "cp-test-bucket",
    })
    assert response.status_code == 200

    data = response.json()
    config = data["merged_config"]

    # Secure defaults should be applied
    assert config["block_public_access"] is True
    assert config["versioning_enabled"] is True
    assert config["enforce_https"] is True
    assert config["encryption_algorithm"] == "AES256"
    assert config["access_logging_enabled"] is True
    assert data["can_proceed"] is True


# ── Test 2: Create with all defaults ─────────────────────────
def test_create_bucket_with_defaults(client, aws_mock):
    """
    POST /api/s3/create with only the bucket name should
    provision a fully hardened bucket.
    """
    response = client.post("/api/s3/create", json={
        "bucket_name": "cp-test-bucket",
    })
    assert response.status_code == 201

    data = response.json()
    assert data["bucket_name"] == "cp-test-bucket"
    assert data["aws_arn"] == "arn:aws:s3:::cp-test-bucket"
    assert data["status"] == "active"
    assert data["config"]["block_public_access"] is True
    assert data["config"]["versioning_enabled"] is True


# ── Test 3: Guardrail blocks public access OFF ───────────────
def test_guardrail_blocks_public_access_off(client):
    """
    Trying to disable Block Public Access should be rejected
    with a 400 error.
    """
    response = client.post("/api/s3/create", json={
        "bucket_name": "cp-test-bucket",
        "block_public_access": False,
    })
    assert response.status_code == 400

    detail = response.json()["detail"]
    assert "Security guardrails blocked" in detail["message"]
    assert any("public access" in e.lower() for e in detail["errors"])


# ── Test 4: Guardrail blocks HTTPS enforcement OFF ───────────
def test_guardrail_blocks_https_off(client):
    """
    Trying to disable HTTPS enforcement should be rejected.
    """
    response = client.post("/api/s3/create", json={
        "bucket_name": "cp-test-bucket",
        "enforce_https": False,
    })
    assert response.status_code == 400


# ── Test 5: Warning for versioning OFF (not blocked) ─────────
def test_warning_for_versioning_off(client, aws_mock):
    """
    Disabling versioning should produce a warning but still
    allow creation (it's a soft guardrail).
    """
    # Preview should show the warning
    preview = client.post("/api/s3/preview", json={
        "bucket_name": "cp-test-bucket",
        "versioning_enabled": False,
    })
    assert preview.status_code == 200
    data = preview.json()

    # Should have a warning but still be able to proceed
    assert data["can_proceed"] is True
    warnings = [m for m in data["guardrail_messages"] if m["level"] == "warning"]
    assert any("versioning" in w["message"].lower() for w in warnings)

    # Create should still succeed
    create = client.post("/api/s3/create", json={
        "bucket_name": "cp-test-bucket",
        "versioning_enabled": False,
    })
    assert create.status_code == 201


# ── Test 6: List shows created bucket ────────────────────────
def test_list_shows_created_bucket(client, aws_mock):
    """
    GET /api/s3/ should include buckets we've created.
    """
    # Create a bucket first
    client.post("/api/s3/create", json={
        "bucket_name": "cp-list-test",
    })

    response = client.get("/api/s3/")
    assert response.status_code == 200

    buckets = response.json()
    assert len(buckets) >= 1
    names = [b["bucket_name"] for b in buckets]
    assert "cp-list-test" in names


# ── Test 7: Delete marks resource as deleted ──────────────────
def test_delete_marks_as_deleted(client, aws_mock):
    """
    DELETE /api/s3/{id} should change status to 'deleted'.
    """
    # Create
    create_resp = client.post("/api/s3/create", json={
        "bucket_name": "cp-delete-test",
    })
    resource_id = create_resp.json()["id"]

    # Delete
    delete_resp = client.delete(f"/api/s3/{resource_id}")
    assert delete_resp.status_code == 200

    # Deleted buckets are hidden from the list (same as EC2 / IAM)
    list_resp = client.get("/api/s3/")
    assert all(b["id"] != resource_id for b in list_resp.json())


# ── Test 8: Audit log records actions ─────────────────────────
def test_audit_log_records_create(client, aws_mock):
    """
    Creating a bucket should produce an audit log entry.
    """
    client.post("/api/s3/create", json={
        "bucket_name": "cp-audit-test",
    })

    audit_resp = client.get("/api/audit/", params={"resource_type": "s3"})
    assert audit_resp.status_code == 200

    logs = audit_resp.json()
    assert len(logs) >= 1
    assert logs[0]["action"] == "create"
    assert "cp-audit-test" in logs[0]["detail"]


# ── Test 9: Invalid bucket name is rejected by Pydantic ──────
def test_invalid_bucket_name_rejected(client):
    """
    Bucket names that don't match S3 naming rules should be
    rejected at the schema validation level (422).
    """
    response = client.post("/api/s3/create", json={
        "bucket_name": "INVALID_UPPERCASE!",
    })
    assert response.status_code == 422


# ── Test 10: Preview for guardrail-blocked request ───────────
def test_preview_shows_errors(client):
    """
    Preview should show errors and set can_proceed=False
    when hard guardrails are violated.
    """
    response = client.post("/api/s3/preview", json={
        "bucket_name": "cp-test-bucket",
        "block_public_access": False,
        "enforce_https": False,
    })
    assert response.status_code == 200

    data = response.json()
    assert data["can_proceed"] is False
    errors = [m for m in data["guardrail_messages"] if m["level"] == "error"]
    assert len(errors) >= 2  # Both public access and HTTPS should be flagged
