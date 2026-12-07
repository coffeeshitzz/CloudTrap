"""
test_vault.py — the encrypted AWS credential vault.
"""

import json
import os
from unittest.mock import patch

import pytest

from app import credentials as creds_module
from app.config import settings
from app.models import AuditLog, AwsCredential
from app.routers import credentials as cred_router
from app.routers import settings as settings_router
from app.security import decrypt_secret, encrypt_secret, mask_key_id

# Obviously fake credentials, assembled at runtime so no literal key appears in the source.
KEY_ID = "AK" + "IA" + "TESTKEY0" + "ABCDEFGH"
SECRET = "fake" + "secretfortestsonly" + "0123456789abcdef"  # 38 chars, letters/digits only
OTHER_KEY_ID = "AK" + "IA" + "OTHERKEY" + "ZZZZZZZZ"
TEMP_KEY_ID = "AS" + "IA" + "TEMPKEY0" + "ABCDEFGH"


@pytest.fixture(autouse=True)
def fresh_cache():
    creds_module.invalidate_cache()
    yield
    creds_module.invalidate_cache()


@pytest.fixture
def aws_ok(monkeypatch):
    """Pretend STS accepts whatever keys it is given."""
    calls = []

    def fake_verify(region=None, access_key=None, secret_key=None, session_token=None):
        calls.append(access_key)
        return {"status": "connected", "account_id": "111122223333", "arn": "arn:aws:iam::111122223333:user/ci", "region": "us-east-1"}

    monkeypatch.setattr(cred_router, "verify_aws_connection", fake_verify)
    return calls


def add(client, **over):
    body = {"label": "CI user", "access_key_id": KEY_ID, "secret_access_key": SECRET, **over}
    return client.post("/api/credentials", json=body)


# ── Storage & encryption ─────────────────────────────────────
def test_secret_is_encrypted_at_rest_and_never_returned(client, db_session, aws_ok):
    res = add(client)
    assert res.status_code == 201
    text = json.dumps(res.json())
    assert SECRET not in text and KEY_ID not in text           # only a masked id comes back
    assert res.json()["access_key_id_masked"] == mask_key_id(KEY_ID)
    assert res.json()["is_active"] is True and res.json()["account_id"] == "111122223333"

    row = db_session.query(AwsCredential).one()
    assert SECRET not in row.secret_enc                         # ciphertext, not plaintext
    assert decrypt_secret(row.secret_enc) == SECRET

    listing = json.dumps(client.get("/api/credentials").json())
    assert SECRET not in listing and KEY_ID not in listing and "secret_enc" not in listing


def test_encryption_round_trip_and_tamper_detection():
    token = encrypt_secret("hello-secret")
    assert token != "hello-secret" and decrypt_secret(token) == "hello-secret"
    with pytest.raises(ValueError):
        decrypt_secret(token[:-4] + "AAAA")


def test_keys_are_verified_with_aws_before_storing(client, db_session, monkeypatch):
    monkeypatch.setattr(
        cred_router, "verify_aws_connection",
        lambda **kw: {"status": "error", "error_message": "InvalidClientTokenId: The security token included in the request is invalid."},
    )
    res = add(client)
    assert res.status_code == 422 and "rejected" in res.json()["detail"]
    assert db_session.query(AwsCredential).count() == 0


@pytest.mark.parametrize("over", [
    {"access_key_id": "short"},
    {"access_key_id": "akia-lowercase-not-valid"},
    {"secret_access_key": "too-short"},
    {"access_key_id": TEMP_KEY_ID},  # temporary key without a session token
])
def test_malformed_credentials_are_rejected(client, aws_ok, over):
    assert add(client, **over).status_code == 422


def test_duplicate_key_is_rejected(client, aws_ok):
    assert add(client).status_code == 201
    assert add(client, label="again").status_code == 409


# ── Activation & usage ───────────────────────────────────────
def test_only_one_credential_is_active_and_it_is_what_aws_calls_use(client, aws_ok):
    first = add(client, label="first").json()
    second = add(client, label="second", access_key_id=OTHER_KEY_ID).json()
    assert second["is_active"] is True

    listing = client.get("/api/credentials").json()
    assert [c["is_active"] for c in listing["credentials"]].count(True) == 1
    assert listing["source"] == "vault"

    assert creds_module.resolve_credentials().access_key_id == OTHER_KEY_ID
    assert client.post(f"/api/credentials/{first['id']}/activate").status_code == 200
    resolved = creds_module.resolve_credentials()
    assert resolved.access_key_id == KEY_ID and resolved.secret_access_key == SECRET and resolved.source == "vault"


def test_delete_removes_the_key(client, db_session, aws_ok):
    cid = add(client).json()["id"]
    assert client.delete(f"/api/credentials/{cid}").status_code == 200
    assert db_session.query(AwsCredential).count() == 0
    assert creds_module.resolve_credentials() is None or creds_module.resolve_credentials().source != "vault"


def test_test_endpoint_reverifies_stored_key(client, aws_ok):
    cid = add(client).json()["id"]
    res = client.post(f"/api/credentials/{cid}/test")
    assert res.json()["status"] == "connected"
    assert aws_ok[-1] == KEY_ID  # decrypted internally, never sent to the browser


def test_credential_changes_are_audited_without_secrets(client, db_session, aws_ok):
    cid = add(client).json()["id"]
    client.delete(f"/api/credentials/{cid}")
    details = " ".join(a.detail for a in db_session.query(AuditLog).filter(AuditLog.resource_type == "config"))
    assert "Added AWS credential" in details and "Deleted AWS credential" in details
    assert SECRET not in details and KEY_ID not in details


# ── Legacy .env migration ────────────────────────────────────
def test_plaintext_env_keys_are_migrated_into_the_vault_and_scrubbed(db_session, tmp_path, monkeypatch):
    env = tmp_path / ".env"
    env.write_text(f"AWS_REGION=us-east-1\nAWS_ACCESS_KEY_ID={KEY_ID}\nAWS_SECRET_ACCESS_KEY={SECRET}\n")
    monkeypatch.setattr(settings_router, "ENV_PATH", env)
    monkeypatch.setattr(settings, "aws_access_key_id", KEY_ID)
    monkeypatch.setattr(settings, "aws_secret_access_key", SECRET)
    monkeypatch.setattr(settings, "aws_session_token", None)

    # The migration removes AWS variables. Restore Moto’s test environment before teardown.
    with patch.dict(os.environ):
        assert creds_module.import_legacy_env_credentials() is True

    row = db_session.query(AwsCredential).one()
    assert row.is_active and decrypt_secret(row.secret_enc) == SECRET
    text = env.read_text()
    assert SECRET not in text and KEY_ID not in text
    assert "AWS_REGION=us-east-1" in text  # other settings untouched
    assert creds_module.import_legacy_env_credentials() is False          # idempotent


# ── Connection endpoint exposes no secrets ───────────────────
def test_connection_status_has_no_key_material(make_client):
    viewer = make_client("vera", "viewer")
    body = viewer.get("/api/settings/connection").json()
    assert set(body) == {"region", "status", "account_id"}
