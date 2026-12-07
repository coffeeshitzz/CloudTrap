"""
test_deploy.py — single-port hosting of the built frontend, preset setup code, flexible master key.
"""

import pytest

from app import security
from app.config import settings
from app.routers import auth as auth_router


@pytest.fixture
def dist(tmp_path, monkeypatch):
    (tmp_path / "assets").mkdir()
    (tmp_path / "index.html").write_text("<!doctype html><title>CloudTrap</title><div id=root></div>", encoding="utf-8")
    (tmp_path / "assets" / "app-abc123.js").write_text("console.log('app')", encoding="utf-8")
    (tmp_path / "sw.js").write_text("// service worker", encoding="utf-8")
    secret = tmp_path.parent / "outside-secret.txt"
    secret.write_text("TOP SECRET", encoding="utf-8")
    monkeypatch.setattr(settings, "frontend_dist", str(tmp_path))
    return tmp_path


def test_root_serves_the_app_with_an_app_csp(anon_client, dist):
    res = anon_client.get("/")
    assert res.status_code == 200 and "CloudTrap" in res.text
    csp = res.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "default-src 'none'" not in csp
    assert res.headers["cache-control"] == "no-cache"


def test_hashed_assets_are_cached_for_a_year(anon_client, dist):
    res = anon_client.get("/assets/app-abc123.js")
    assert res.status_code == 200 and "immutable" in res.headers["cache-control"]


def test_service_worker_is_always_revalidated(anon_client, dist):
    res = anon_client.get("/sw.js")
    assert res.status_code == 200 and res.headers["cache-control"] == "no-cache"


def test_unknown_page_falls_back_to_the_app(anon_client, dist):
    assert "CloudTrap" in anon_client.get("/inventory/anything").text


def test_unknown_api_paths_stay_json_404s(anon_client, dist):
    res = anon_client.get("/api/does-not-exist")
    assert res.status_code == 404 and res.headers["content-type"].startswith("application/json")
    assert "CloudTrap" not in res.text


def test_api_keeps_its_strict_csp_and_no_store(anon_client, dist):
    h = anon_client.get("/api/health").headers
    assert "default-src 'none'" in h["content-security-policy"] and h["cache-control"].startswith("no-store")


def test_path_traversal_cannot_escape_the_build_folder(anon_client, dist):
    for url in ("/..%2foutside-secret.txt", "/%2e%2e/outside-secret.txt", "/assets/..%2f..%2foutside-secret.txt"):
        res = anon_client.get(url)
        assert "TOP SECRET" not in res.text, url


def test_without_a_build_the_root_is_a_plain_404(anon_client, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "frontend_dist", str(tmp_path / "missing"))
    assert anon_client.get("/").status_code == 404


# ── Hosts that generate an arbitrary secret / want a preset setup code ──
def test_any_strong_secret_works_as_the_master_key(monkeypatch):
    monkeypatch.setattr(settings, "app_master_key", "render-generated-value-8f3a9c1d5e7b2a4c")
    monkeypatch.setattr(security, "_fernet", None)
    token = security.encrypt_secret("aws-secret")
    assert token != "aws-secret" and security.decrypt_secret(token) == "aws-secret"
    monkeypatch.setattr(security, "_fernet", None)  # a restart derives the same key
    assert security.decrypt_secret(token) == "aws-secret"


def test_a_real_fernet_key_is_still_used_verbatim(monkeypatch):
    from cryptography.fernet import Fernet

    key = Fernet.generate_key().decode()
    monkeypatch.setattr(settings, "app_master_key", key)
    assert security._normalize_key(key) == key.encode()


def test_preset_setup_code_is_honoured(anon_client, db_session, monkeypatch):
    monkeypatch.setattr(settings, "setup_code", "my-preset-code-2026")
    auth_router.ensure_setup_code(db_session)
    body = {"username": "boss", "password": "Correct-Horse-Battery-9"}
    assert anon_client.post("/api/auth/setup", json={**body, "setup_code": "WRONG"}).status_code == 403
    assert anon_client.post("/api/auth/setup", json={**body, "setup_code": "MY-PRESET-CODE-2026"}).status_code == 201


def test_short_preset_codes_are_ignored(db_session, monkeypatch):
    monkeypatch.setattr(settings, "setup_code", "short")
    auth_router.ensure_setup_code(db_session)
    assert auth_router._setup_code and auth_router._setup_code != "SHORT"
