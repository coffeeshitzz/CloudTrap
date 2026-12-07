"""
conftest.py — Shared pytest fixtures for all backend tests.

Key fixtures:
  • db_session  — in-memory SQLite session (clean per test)
  • client      — FastAPI TestClient wired to the test DB
  • mock_aws    — moto context for mocking AWS services
"""

import os
import pytest
from unittest.mock import patch

# Disable scheduled scans during tests. AWS calls are intercepted by Moto.
os.environ["MONITOR_INTERVAL_SECONDS"] = "0"
os.environ["DATABASE_URL"] = "sqlite:///./test.db"
# Keep startup credential migration isolated from the developer’s shell and .env.
for variable in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
    os.environ[variable] = ""
# Throw-away master key so tests never create or touch backend/.master.key.
from cryptography.fernet import Fernet  # noqa: E402

os.environ["APP_MASTER_KEY"] = Fernet.generate_key().decode()

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from fastapi.testclient import TestClient
from moto import mock_s3, mock_ec2, mock_iam, mock_sts

from app.database import Base, get_db
from app.main import app


# ── In-memory SQLite for tests ───────────────────────────────
TEST_DB_URL = "sqlite:///./test.db"
test_engine = create_engine(TEST_DB_URL, connect_args={"check_same_thread": False})
TestSession = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)


@pytest.fixture(autouse=True)
def setup_db():
    """Create all tables before each test, drop after."""
    Base.metadata.create_all(bind=test_engine)
    yield
    Base.metadata.drop_all(bind=test_engine)


@pytest.fixture
def db_session():
    """Provide a clean database session for a test."""
    session = TestSession()
    try:
        yield session
    finally:
        session.close()


TEST_PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture(autouse=True)
def isolated_env_file(monkeypatch, tmp_path):
    """Settings changes write to .env; tests must never touch the real backend/.env."""
    from app.routers import settings as settings_router

    fake = tmp_path / ".env"
    fake.write_text("AWS_REGION=us-east-1\n", encoding="utf-8")
    monkeypatch.setattr(settings_router, "ENV_PATH", fake)
    yield


@pytest.fixture(autouse=True)
def sync_notifications(monkeypatch):
    """Deliver alert notifications inline so tests are deterministic (production uses a thread)."""
    from app import notifications

    monkeypatch.setattr(notifications, "run_in_background", lambda fn, *a: fn(*a))
    yield


@pytest.fixture(autouse=True)
def reset_limiters():
    from app.security import login_limiter, setup_limiter

    login_limiter.reset()
    setup_limiter.reset()
    yield


def make_user(db, username="tester", role="admin", password=TEST_PASSWORD, must_change=False):
    from app.models import User
    from app.security import hash_password

    user = User(username=username, password_hash=hash_password(password), role=role, must_change_password=must_change)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


def sign_in(c, username, password=TEST_PASSWORD):
    """Log in through the real endpoint and arm the client with its CSRF header."""
    res = c.post("/api/auth/login", json={"username": username, "password": password})
    if res.status_code == 200:
        c.headers["X-CSRF-Token"] = c.cookies.get("aegis_csrf")
    return res


@pytest.fixture
def anon_client(db_session):
    """TestClient wired to the test DB with NO session."""
    def _override_get_db():
        try:
            yield db_session
        finally:
            pass

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


@pytest.fixture
def client(anon_client, db_session):
    """Signed-in ADMIN client (most tests exercise features, not auth)."""
    make_user(db_session, "tester", "admin")
    assert sign_in(anon_client, "tester").status_code == 200
    return anon_client


@pytest.fixture
def make_client(db_session):
    """Factory for extra clients signed in as a given role."""
    created = []

    def _factory(username, role):
        make_user(db_session, username, role)
        c = TestClient(app)
        c.__enter__()
        created.append(c)
        assert sign_in(c, username).status_code == 200
        return c

    yield _factory
    for c in created:
        c.__exit__(None, None, None)


@pytest.fixture(autouse=True)
def aws_mock():
    """
    Start moto mock contexts for AWS services.
    moto 4.x uses per-service decorators.
    All boto3 calls inside these contexts go to moto.
    """
    with mock_s3(), mock_ec2(), mock_iam(), mock_sts():
        yield
