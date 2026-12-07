"""
credentials.py — Resolves which AWS credentials the backend uses.

Order of precedence:
  1. The active credential in the encrypted vault (managed by admins in the UI).
  2. Deprecated fallback: AWS_* variables from the environment / .env.
  3. The standard boto3 chain (IAM role, SSO profile, ~/.aws) — the best option on AWS.

Decrypted secrets are held in memory only briefly and are never logged or returned by the API.
"""

from __future__ import annotations

import logging
import os
import threading
import time
from dataclasses import dataclass

from app.config import settings
from app.database import SessionLocal
from app.models import AwsCredential
from app.security import decrypt_secret, encrypt_secret, mask_key_id

logger = logging.getLogger(__name__)

_CACHE_SECONDS = 30
_cache: dict = {"value": None, "at": 0.0, "loaded": False}
_lock = threading.Lock()


@dataclass(frozen=True)
class ResolvedCredentials:
    access_key_id: str
    secret_access_key: str
    session_token: str | None
    source: str  # "vault" | "env"
    credential_id: str | None = None


def invalidate_cache() -> None:
    with _lock:
        _cache.update({"value": None, "at": 0.0, "loaded": False})


def _from_vault() -> ResolvedCredentials | None:
    db = SessionLocal()
    try:
        row = db.query(AwsCredential).filter(AwsCredential.is_active.is_(True)).first()
        if not row:
            return None
        return ResolvedCredentials(
            access_key_id=row.access_key_id,
            secret_access_key=decrypt_secret(row.secret_enc),
            session_token=decrypt_secret(row.session_token_enc) if row.session_token_enc else None,
            source="vault",
            credential_id=row.id,
        )
    except Exception as e:  # undecryptable / DB not ready: fall through to other sources
        logger.error("Could not load vault credentials: %s", e)
        return None
    finally:
        db.close()


def resolve_credentials() -> ResolvedCredentials | None:
    """Return the credentials to use, or None to let boto3 use its default chain."""
    with _lock:
        fresh = _cache["loaded"] and (time.monotonic() - _cache["at"] < _CACHE_SECONDS)
        if fresh:
            return _cache["value"]

    value = _from_vault()
    if value is None:
        ak = settings.aws_access_key_id or os.environ.get("AWS_ACCESS_KEY_ID")
        sk = settings.aws_secret_access_key or os.environ.get("AWS_SECRET_ACCESS_KEY")
        if ak and sk:
            value = ResolvedCredentials(
                access_key_id=ak,
                secret_access_key=sk,
                session_token=settings.aws_session_token or os.environ.get("AWS_SESSION_TOKEN"),
                source="env",
            )

    with _lock:
        _cache.update({"value": value, "at": time.monotonic(), "loaded": True})
    return value


def credential_source() -> str:
    cred = resolve_credentials()
    return cred.source if cred else "default-chain"


def import_legacy_env_credentials() -> bool:
    """
    One-time migration: if the vault is empty and AWS keys sit in plain text in .env,
    move them into the encrypted vault and blank them in .env.
    """
    ak, sk = settings.aws_access_key_id, settings.aws_secret_access_key
    if not (ak and sk):
        return False

    db = SessionLocal()
    try:
        if db.query(AwsCredential).count() > 0:
            return False
        row = AwsCredential(
            label="Imported from .env",
            access_key_id=ak,
            secret_enc=encrypt_secret(sk),
            session_token_enc=encrypt_secret(settings.aws_session_token) if settings.aws_session_token else None,
            is_active=True,
            created_by="system",
        )
        # Prove the ciphertext round-trips before removing the plain-text copy.
        if decrypt_secret(row.secret_enc) != sk:
            return False
        db.add(row)
        db.commit()
    finally:
        db.close()

    from app.routers.settings import scrub_env_credentials  # local import: avoids a cycle

    scrub_env_credentials()
    settings.aws_access_key_id = settings.aws_secret_access_key = settings.aws_session_token = None
    for var in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        os.environ.pop(var, None)
    invalidate_cache()
    logger.warning(
        "Moved the AWS key %s from .env into the encrypted credential vault and removed it from .env.",
        mask_key_id(ak),
    )
    return True
