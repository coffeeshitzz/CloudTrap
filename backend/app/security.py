"""
security.py — Password hashing, session tokens, secret encryption and rate limiting.

  • Passwords: Argon2id (memory-hard), with transparent re-hash when parameters change.
  • Session tokens: 256-bit random; only a SHA-256 hash is stored, so a database leak
    cannot be replayed as a valid session.
  • AWS secrets: encrypted at rest with Fernet (AES-128-CBC + HMAC-SHA256) using a master key
    that lives outside the database (APP_MASTER_KEY or backend/.master.key).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import secrets
import stat
import threading
import time
from collections import defaultdict, deque
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from app.config import settings

logger = logging.getLogger(__name__)

# ── Password hashing ─────────────────────────────────────────
_hasher = PasswordHasher()  # Argon2id, library defaults (RFC 9106 low-memory profile)
# Verifying against this when the user doesn't exist keeps response time uniform,
# so login can't be used to discover which usernames exist.
_DUMMY_HASH = _hasher.hash(secrets.token_urlsafe(16))

_COMMON = {
    "password", "password1", "password12", "password123", "password1234", "123456789012",
    "qwertyuiop12", "iloveyou1234", "administrator", "letmein123456", "welcome12345",
    "changeme1234", "aegiscloud123", "admin1234567",
}


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    """Constant-effort verification. Pass None when the user doesn't exist."""
    try:
        return _hasher.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def password_problems(password: str, username: str = "") -> list[str]:
    """Return a list of reasons the password is unacceptable (empty list = OK)."""
    problems = []
    if len(password) < settings.min_password_length:
        problems.append(f"Use at least {settings.min_password_length} characters.")
    if len(password) > 256:
        problems.append("Use at most 256 characters.")
    if password.lower() in _COMMON or len(set(password)) < 5:
        problems.append("That password is too common or too repetitive.")
    if username and username.lower() in password.lower():
        problems.append("The password must not contain the username.")
    return problems


# ── Session / CSRF tokens ────────────────────────────────────
def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def tokens_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def new_setup_code() -> str:
    """Human-typable one-time code shown in the server log for first-admin setup."""
    return "-".join(secrets.token_hex(2).upper() for _ in range(4))


# ── Secret encryption (AWS keys) ─────────────────────────────
_MASTER_KEY_FILE = Path(__file__).resolve().parent.parent / ".master.key"
_fernet: Fernet | None = None
_fernet_lock = threading.Lock()


def _normalize_key(raw: str) -> bytes:
    """Use a Fernet key as-is; derive one from any other strong secret (e.g. a host's generated value)."""
    try:
        Fernet(raw.encode())
        return raw.encode()
    except Exception:
        return base64.urlsafe_b64encode(hashlib.sha256(raw.encode()).digest())


def _load_master_key() -> bytes:
    if settings.app_master_key:
        return _normalize_key(settings.app_master_key.strip())
    if _MASTER_KEY_FILE.exists():
        return _MASTER_KEY_FILE.read_bytes().strip()
    key = Fernet.generate_key()
    _MASTER_KEY_FILE.write_bytes(key)
    try:
        os.chmod(_MASTER_KEY_FILE, stat.S_IRUSR | stat.S_IWUSR)  # 600 where supported
    except OSError:
        pass
    logger.warning(
        "Generated a new master encryption key at %s. Back it up and keep it private: "
        "without it, stored AWS credentials cannot be decrypted. In production set APP_MASTER_KEY instead.",
        _MASTER_KEY_FILE,
    )
    return key


def _get_fernet() -> Fernet:
    global _fernet
    with _fernet_lock:
        if _fernet is None:
            _fernet = Fernet(_load_master_key())
        return _fernet


def encrypt_secret(plain: str) -> str:
    return _get_fernet().encrypt(plain.encode()).decode()


def decrypt_secret(token: str) -> str:
    try:
        return _get_fernet().decrypt(token.encode()).decode()
    except InvalidToken as e:
        raise ValueError(
            "Stored credential cannot be decrypted (the master key changed). Re-enter the AWS credentials."
        ) from e


def mask_key_id(key_id: str) -> str:
    return f"{key_id[:4]}…{key_id[-4:]}" if len(key_id) > 8 else "••••••••"


# ── Rate limiting (per client IP, in memory) ─────────────────
class RateLimiter:
    """Sliding-window limiter. Enough for one process; use a shared store when scaling out."""

    def __init__(self, limit: int, window_seconds: int):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key: str) -> bool:
        """Record an attempt. Returns False when the caller is over the limit."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


login_limiter = RateLimiter(limit=20, window_seconds=600)
setup_limiter = RateLimiter(limit=10, window_seconds=600)
