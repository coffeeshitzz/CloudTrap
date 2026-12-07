"""
test_auth.py — sign-in, sessions, CSRF, roles, lockout, setup and user administration.
"""

from datetime import timedelta

import pytest

from app.auth import utcnow
from app.models import AuditLog, User, UserSession
from app.routers import auth as auth_router
from app.security import password_problems

from conftest import TEST_PASSWORD, make_user, sign_in


# ── First-run setup ───────────────────────────────────────────
def test_setup_flow_requires_the_logged_code(anon_client, db_session):
    assert anon_client.get("/api/auth/status").json()["setup_required"] is True
    auth_router.ensure_setup_code(db_session)
    code = auth_router._setup_code
    assert code

    body = {"username": "Admin", "password": TEST_PASSWORD}
    assert anon_client.post("/api/auth/setup", json={**body, "setup_code": "WRONG-CODE"}).status_code == 403

    ok = anon_client.post("/api/auth/setup", json={**body, "setup_code": code})
    assert ok.status_code == 201
    assert ok.json()["role"] == "admin" and ok.json()["username"] == "admin"
    assert "password_hash" not in ok.json()
    assert anon_client.get("/api/auth/status").json()["setup_required"] is False

    # Cannot be reused to create another admin
    again = anon_client.post("/api/auth/setup", json={"username": "evil", "password": TEST_PASSWORD, "setup_code": code})
    assert again.status_code == 409


def test_setup_rejects_weak_password(anon_client, db_session):
    auth_router.ensure_setup_code(db_session)
    res = anon_client.post("/api/auth/setup", json={"setup_code": auth_router._setup_code, "username": "boss", "password": "short"})
    assert res.status_code == 422


# ── Login ────────────────────────────────────────────────────
def test_login_sets_hardened_cookies(anon_client, db_session):
    make_user(db_session, "alice", "viewer")
    res = anon_client.post("/api/auth/login", json={"username": "alice", "password": TEST_PASSWORD})
    assert res.status_code == 200
    cookies = res.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith("aegis_session="))
    csrf_cookie = next(c for c in cookies if c.startswith("aegis_csrf="))
    assert "HttpOnly" in session_cookie and "SameSite=strict" in session_cookie
    assert "HttpOnly" not in csrf_cookie  # the UI must be able to read it


def test_login_errors_do_not_reveal_whether_user_exists(anon_client, db_session):
    make_user(db_session, "alice", "viewer")
    wrong_pw = anon_client.post("/api/auth/login", json={"username": "alice", "password": "nope-nope-nope"})
    no_user = anon_client.post("/api/auth/login", json={"username": "ghost", "password": "nope-nope-nope"})
    assert wrong_pw.status_code == no_user.status_code == 401
    assert wrong_pw.json() == no_user.json()


def test_account_locks_after_repeated_failures(anon_client, db_session):
    make_user(db_session, "alice", "viewer")
    for _ in range(5):
        assert anon_client.post("/api/auth/login", json={"username": "alice", "password": "wrong-wrong-1"}).status_code == 401
    locked = anon_client.post("/api/auth/login", json={"username": "alice", "password": TEST_PASSWORD})
    assert locked.status_code == 429  # even the right password is refused while locked

    user = db_session.query(User).filter_by(username="alice").one()
    user.locked_until = utcnow() - timedelta(seconds=1)
    db_session.commit()
    assert anon_client.post("/api/auth/login", json={"username": "alice", "password": TEST_PASSWORD}).status_code == 200


def test_ip_rate_limit(anon_client, db_session):
    codes = [anon_client.post("/api/auth/login", json={"username": f"u{i}", "password": "x" * 12}).status_code for i in range(25)]
    assert 429 in codes


def test_disabled_user_cannot_sign_in(anon_client, db_session):
    u = make_user(db_session, "alice", "viewer")
    u.is_active = False
    db_session.commit()
    assert anon_client.post("/api/auth/login", json={"username": "alice", "password": TEST_PASSWORD}).status_code == 401


def test_failed_and_successful_logins_are_audited(anon_client, db_session):
    make_user(db_session, "alice", "viewer")
    anon_client.post("/api/auth/login", json={"username": "alice", "password": "bad-bad-bad-1"})
    anon_client.post("/api/auth/login", json={"username": "alice", "password": TEST_PASSWORD})
    actions = [a.action for a in db_session.query(AuditLog).filter(AuditLog.resource_type == "auth")]
    assert "login_failed" in actions and "login" in actions


# ── Sessions ─────────────────────────────────────────────────
def test_every_api_route_requires_a_session(anon_client):
    for method, url in [
        ("get", "/api/s3/"), ("get", "/api/ec2/"), ("get", "/api/iam/"), ("get", "/api/alerts/"),
        ("get", "/api/audit/"), ("get", "/api/templates/s3"), ("get", "/api/settings/connection"),
        ("get", "/api/settings/aws"), ("get", "/api/credentials"), ("get", "/api/users"),
        ("post", "/api/s3/create"), ("post", "/api/simulate/trigger/sg_open_to_world"),
    ]:
        assert getattr(anon_client, method)(url).status_code == 401, url
    assert anon_client.get("/api/health").status_code == 200  # the only open endpoint (besides auth)


def test_logout_revokes_the_session(client):
    assert client.get("/api/s3/").status_code == 200
    assert client.post("/api/auth/logout").status_code == 200
    assert client.get("/api/s3/").status_code == 401


def test_session_token_is_stored_hashed(client, db_session):
    token = client.cookies.get("aegis_session")
    stored = db_session.query(UserSession).one()
    assert token not in (stored.token_hash, stored.csrf_hash) and len(stored.token_hash) == 64


def test_expired_and_idle_sessions_are_rejected(client, db_session):
    sess = db_session.query(UserSession).one()
    sess.last_seen_at = utcnow() - timedelta(hours=3)  # beyond the 60 min idle timeout
    db_session.commit()
    assert client.get("/api/s3/").status_code == 401

    # absolute expiry
    client.headers.pop("X-CSRF-Token", None)
    sign_in(client, "tester")
    sess = db_session.query(UserSession).one()
    sess.expires_at = utcnow() - timedelta(seconds=1)
    db_session.commit()
    assert client.get("/api/s3/").status_code == 401


# ── CSRF ─────────────────────────────────────────────────────
def test_state_changing_requests_need_a_matching_csrf_header(client):
    body = {"bucket_name": "cp-csrf-check"}
    good = client.headers.pop("X-CSRF-Token")
    assert client.post("/api/s3/preview", json=body).status_code == 403
    assert client.post("/api/s3/preview", json=body, headers={"X-CSRF-Token": "forged"}).status_code == 403
    assert client.post("/api/s3/preview", json=body, headers={"X-CSRF-Token": good}).status_code == 200


# ── Roles ────────────────────────────────────────────────────
def test_viewer_is_read_only(make_client):
    viewer = make_client("vera", "viewer")
    assert viewer.get("/api/s3/").status_code == 200
    assert viewer.post("/api/s3/create", json={"bucket_name": "cp-nope"}).status_code == 403
    assert viewer.post("/api/simulate/trigger/sg_open_to_world").status_code == 403
    assert viewer.get("/api/settings/aws").status_code == 403
    assert viewer.get("/api/users").status_code == 403
    assert viewer.get("/api/credentials").status_code == 403


def test_operator_can_provision_but_not_administer(make_client, aws_mock):
    op = make_client("olga", "operator")
    assert op.post("/api/s3/create", json={"bucket_name": "cp-op-bucket"}).status_code == 201
    assert op.post("/api/settings/aws", json={"aws_region": "us-east-1"}).status_code == 403
    assert op.post("/api/users", json={"username": "x-user", "password": TEST_PASSWORD}).status_code == 403
    assert op.post("/api/credentials", json={"label": "x", "access_key_id": "AK" + "IA" + "TESTKEY0ABCDEFGH", "secret_access_key": "a" * 40}).status_code == 403


def test_actions_are_attributed_to_the_real_user(make_client, db_session, aws_mock):
    op = make_client("olga", "operator")
    op.post("/api/s3/create", json={"bucket_name": "cp-attrib"})
    log = db_session.query(AuditLog).filter(AuditLog.resource_type == "s3").one()
    assert log.actor == "olga"


# ── Password handling ────────────────────────────────────────
def test_password_policy():
    assert password_problems("short")
    assert password_problems("password123")
    assert password_problems("alicealicealice", username="alice")
    assert not password_problems(TEST_PASSWORD, username="alice")


def test_change_password_signs_out_other_devices(client, db_session, make_client):
    other = client.__class__(client.app)  # second browser for the same user
    other.__enter__()
    assert sign_in(other, "tester").status_code == 200

    assert client.post("/api/auth/change-password", json={"current_password": "wrong-wrong-1", "new_password": "A-brand-new-passphrase-1"}).status_code == 403
    assert client.post("/api/auth/change-password", json={"current_password": TEST_PASSWORD, "new_password": "short"}).status_code == 422
    ok = client.post("/api/auth/change-password", json={"current_password": TEST_PASSWORD, "new_password": "A-brand-new-passphrase-1"})
    assert ok.status_code == 200

    assert client.get("/api/auth/me").status_code == 200       # this device stays signed in
    assert other.get("/api/auth/me").status_code == 401        # the other one is signed out
    other.__exit__(None, None, None)

    fresh = client.__class__(client.app)
    fresh.__enter__()
    assert fresh.post("/api/auth/login", json={"username": "tester", "password": TEST_PASSWORD}).status_code == 401
    assert fresh.post("/api/auth/login", json={"username": "tester", "password": "A-brand-new-passphrase-1"}).status_code == 200
    fresh.__exit__(None, None, None)


def test_forced_password_change_blocks_everything_else(anon_client, db_session):
    make_user(db_session, "newbie", "operator", must_change=True)
    assert sign_in(anon_client, "newbie").status_code == 200
    assert anon_client.get("/api/s3/").status_code == 403
    assert anon_client.get("/api/auth/me").status_code == 200
    assert anon_client.post("/api/auth/change-password", json={"current_password": TEST_PASSWORD, "new_password": "A-brand-new-passphrase-1"}).status_code == 200
    assert anon_client.get("/api/s3/").status_code == 200


# ── User administration ──────────────────────────────────────
def test_admin_manages_users(client, db_session):
    created = client.post("/api/users", json={"username": "Bob.Smith", "password": TEST_PASSWORD, "role": "operator"})
    assert created.status_code == 201
    uid = created.json()["id"]
    assert created.json()["username"] == "bob.smith" and created.json()["must_change_password"] is True
    assert "password_hash" not in created.json()

    assert client.post("/api/users", json={"username": "bob.smith", "password": TEST_PASSWORD}).status_code == 409
    assert client.post("/api/users", json={"username": "weak", "password": "short"}).status_code == 422
    assert client.post("/api/users", json={"username": "bad role", "password": TEST_PASSWORD}).status_code == 422

    assert client.patch(f"/api/users/{uid}", json={"role": "viewer"}).json()["role"] == "viewer"
    assert client.post(f"/api/users/{uid}/reset-password", json={"new_password": "Another-long-passphrase-2"}).status_code == 200
    assert client.delete(f"/api/users/{uid}").status_code == 200


def test_cannot_remove_or_lock_out_the_last_admin(client, db_session):
    me = db_session.query(User).filter_by(username="tester").one()
    assert client.patch(f"/api/users/{me.id}", json={"role": "viewer"}).status_code == 409
    assert client.patch(f"/api/users/{me.id}", json={"is_active": False}).status_code == 409
    assert client.delete(f"/api/users/{me.id}").status_code == 409


def test_disabling_a_user_ends_their_sessions(client, make_client, db_session):
    victim = make_client("victor", "operator")
    assert victim.get("/api/s3/").status_code == 200
    uid = db_session.query(User).filter_by(username="victor").one().id
    assert client.patch(f"/api/users/{uid}", json={"is_active": False}).status_code == 200
    assert victim.get("/api/s3/").status_code == 401


# ── Alert ingestion from the monitoring Lambda ───────────────
def test_alert_ingest_with_shared_token(anon_client, monkeypatch):
    from app.config import settings

    monkeypatch.setattr(settings, "alert_ingest_token", "lambda-secret-token")
    body = {"rule_name": "sg_open_to_world", "severity": "critical", "detail": "test"}
    assert anon_client.post("/api/alerts/", json=body).status_code == 401
    assert anon_client.post("/api/alerts/", json=body, headers={"X-Ingest-Token": "wrong"}).status_code == 401
    assert anon_client.post("/api/alerts/", json=body, headers={"X-Ingest-Token": "lambda-secret-token"}).status_code == 201


# ── Hardening ────────────────────────────────────────────────
def test_security_headers_present(anon_client):
    h = anon_client.get("/api/health").headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert "default-src 'none'" in h["content-security-policy"]
    assert h["cache-control"].startswith("no-store")


def test_cors_rejects_unknown_origins(anon_client):
    res = anon_client.get("/api/health", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in res.headers
    ok = anon_client.get("/api/health", headers={"Origin": "http://localhost:5173"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
