"""
auth.py — Session handling, CSRF protection and role-based access control.

Sessions live in the database; the browser holds two cookies:
  • aegis_session — random token, HttpOnly (JavaScript can't read it), SameSite=Strict.
  • aegis_csrf    — readable token the UI echoes in an X-CSRF-Token header on every
                    state-changing request (double-submit CSRF defence).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import Depends, HTTPException, Request, Response
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import User, UserSession
from app.security import hash_token, new_token, tokens_equal

SESSION_COOKIE = "aegis_session"
CSRF_COOKIE = "aegis_csrf"
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
PASSWORD_CHANGE_ALLOWED = {"/api/auth/me", "/api/auth/change-password", "/api/auth/logout"}

ROLE_RANK = {"viewer": 1, "operator": 2, "admin": 3}
ROLES = list(ROLE_RANK)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def aware(dt: datetime | None) -> datetime | None:
    """SQLite returns naive datetimes; treat them as UTC."""
    if dt is not None and dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def client_ip(request: Request) -> str:
    if settings.trust_proxy_headers:
        fwd = request.headers.get("x-forwarded-for")
        if fwd:
            return fwd.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


# ── Session lifecycle ────────────────────────────────────────
def create_session(db: Session, user: User, request: Request) -> tuple[str, str]:
    token, csrf = new_token(), new_token()
    now = utcnow()
    db.add(
        UserSession(
            user_id=user.id,
            token_hash=hash_token(token),
            csrf_hash=hash_token(csrf),
            ip=client_ip(request),
            user_agent=(request.headers.get("user-agent") or "")[:255],
            created_at=now,
            last_seen_at=now,
            expires_at=now + timedelta(hours=settings.session_ttl_hours),
        )
    )
    db.commit()
    return token, csrf


def set_auth_cookies(response: Response, token: str, csrf: str) -> None:
    max_age = settings.session_ttl_hours * 3600
    secure = settings.cookie_secure or settings.is_production
    response.set_cookie(
        SESSION_COOKIE, token, max_age=max_age, httponly=True, secure=secure, samesite="strict", path="/"
    )
    response.set_cookie(
        CSRF_COOKIE, csrf, max_age=max_age, httponly=False, secure=secure, samesite="strict", path="/"
    )


def clear_auth_cookies(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/")
    response.delete_cookie(CSRF_COOKIE, path="/")


def revoke_user_sessions(db: Session, user_id: str, except_session_id: str | None = None) -> None:
    q = db.query(UserSession).filter(UserSession.user_id == user_id)
    if except_session_id:
        q = q.filter(UserSession.id != except_session_id)
    q.delete(synchronize_session=False)
    db.commit()


# ── Dependencies ─────────────────────────────────────────────
def _unauthorized(detail: str = "Authentication required") -> HTTPException:
    return HTTPException(status_code=401, detail=detail, headers={"WWW-Authenticate": "Cookie"})


def get_session(request: Request, db: Session = Depends(get_db)) -> UserSession:
    token = request.cookies.get(SESSION_COOKIE)
    if not token:
        raise _unauthorized()

    sess = db.query(UserSession).filter(UserSession.token_hash == hash_token(token)).first()
    if not sess:
        raise _unauthorized("Session not found. Please sign in again.")

    now = utcnow()
    idle_limit = aware(sess.last_seen_at) + timedelta(minutes=settings.session_idle_minutes)
    if now >= aware(sess.expires_at) or now >= idle_limit:
        db.delete(sess)
        db.commit()
        raise _unauthorized("Your session expired. Please sign in again.")

    user = sess.user
    if not user or not user.is_active:
        db.delete(sess)
        db.commit()
        raise _unauthorized("This account is disabled.")

    # CSRF: state-changing requests must echo the CSRF cookie in a header.
    if request.method not in SAFE_METHODS:
        header = request.headers.get("x-csrf-token", "")
        cookie = request.cookies.get(CSRF_COOKIE, "")
        if (
            not header
            or not cookie
            or not tokens_equal(header, cookie)
            or not tokens_equal(hash_token(header), sess.csrf_hash)
        ):
            raise HTTPException(status_code=403, detail="CSRF validation failed. Reload the page and try again.")

    # Accounts flagged by an admin must pick a new password before doing anything else.
    if user.must_change_password and request.url.path not in PASSWORD_CHANGE_ALLOWED:
        raise HTTPException(status_code=403, detail="You must change your password before continuing.", headers={"X-Password-Change-Required": "1"})

    # Sliding idle timeout (write at most once a minute).
    if now - aware(sess.last_seen_at) > timedelta(minutes=1):
        sess.last_seen_at = now
        db.commit()

    request.state.session = sess
    return sess


def current_user(sess: UserSession = Depends(get_session)) -> User:
    return sess.user


def require_role(minimum: str):
    """Dependency factory: the signed-in user must have at least this role."""

    def checker(user: User = Depends(current_user)) -> User:
        if ROLE_RANK.get(user.role, 0) < ROLE_RANK[minimum]:
            raise HTTPException(status_code=403, detail=f"This action requires the '{minimum}' role.")
        return user

    return checker


def authorize_rw(request: Request, user: User = Depends(current_user)) -> User:
    """Read-only requests need `viewer`; anything that changes state needs `operator`."""
    needed = "viewer" if request.method in SAFE_METHODS else "operator"
    if ROLE_RANK.get(user.role, 0) < ROLE_RANK[needed]:
        raise HTTPException(status_code=403, detail=f"This action requires the '{needed}' role.")
    return user


admin_only = require_role("admin")
