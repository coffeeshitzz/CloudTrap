"""
test_guardrails.py — Unit tests for guardrail validation logic.

Tests the guardrail functions directly (no HTTP, no DB).
"""

from app.schemas.s3 import S3CreateRequest
from app.guardrails.s3_guardrails import validate_s3_request, has_errors


def test_all_defaults_pass():
    """A request with all defaults should produce no errors."""
    req = S3CreateRequest(bucket_name="cp-test")
    messages = validate_s3_request(req)
    assert not has_errors(messages)


def test_public_access_off_is_error():
    """Disabling public access block must be a hard error."""
    req = S3CreateRequest(bucket_name="cp-test", block_public_access=False)
    messages = validate_s3_request(req)
    assert has_errors(messages)
    error_fields = [m.field for m in messages if m.level == "error"]
    assert "block_public_access" in error_fields


def test_https_off_is_error():
    """Disabling HTTPS enforcement must be a hard error."""
    req = S3CreateRequest(bucket_name="cp-test", enforce_https=False)
    messages = validate_s3_request(req)
    assert has_errors(messages)


def test_bad_encryption_algo_is_error():
    """An unsupported encryption algorithm must be a hard error."""
    req = S3CreateRequest(bucket_name="cp-test", encryption_algorithm="none")
    messages = validate_s3_request(req)
    assert has_errors(messages)


def test_versioning_off_is_warning():
    """Disabling versioning should warn but not block."""
    req = S3CreateRequest(bucket_name="cp-test", versioning_enabled=False)
    messages = validate_s3_request(req)
    assert not has_errors(messages)  # No hard errors
    warnings = [m for m in messages if m.level == "warning"]
    assert any("versioning" in w.message.lower() for w in warnings)


def test_logging_off_is_warning():
    """Disabling access logging should warn but not block."""
    req = S3CreateRequest(bucket_name="cp-test", access_logging_enabled=False)
    messages = validate_s3_request(req)
    assert not has_errors(messages)
    warnings = [m for m in messages if m.level == "warning"]
    assert any("logging" in w.message.lower() for w in warnings)


def test_any_bucket_name_is_accepted_without_prefix_warning():
    """No naming prefix is required: a custom name gets no warning about it."""
    req = S3CreateRequest(bucket_name="my-custom-bucket")
    messages = validate_s3_request(req)
    assert not has_errors(messages)
    assert not any(m.field == "bucket_name" for m in messages)


def test_multiple_errors():
    """Multiple violations should produce multiple error messages."""
    req = S3CreateRequest(
        bucket_name="cp-test",
        block_public_access=False,
        enforce_https=False,
        encryption_algorithm="none",
    )
    messages = validate_s3_request(req)
    errors = [m for m in messages if m.level == "error"]
    assert len(errors) == 3
