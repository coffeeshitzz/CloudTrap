"""
auth.py — Sign-in, first-run setup, password changes and user administration.

Public endpoints (no session needed): status, setup, login.
Everything else requires a valid session; user administration requires `admin`.
"""

from __future__ import annotations

import logging
import re
import secrets
from datetime import timedelta
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth import (
    ROLES,
    admin_only,
    aware,
    clear_auth_cookies,
    client_ip,
    create_session,
    current_user,
    get_session,
    revoke_user_sessions,
    set_auth_cookies,
    utcnow,
)
from app.config import settings
from app.database import get_db
from app.models import AuditLog, User, UserSession
from app.security import (
    hash_password,
    login_limiter,
    needs_rehash,
    new_setup_code,
    password_problems,
    setup_limiter,
    verify_password,
)

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/auth", tags=["Auth"])
users_router = APIRouter(prefix="/api/users", tags=["Users"], dependencies=[Depends(admin_only)])

USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._@-]{2,63}$")

# One-time code printed in the server log while no user exists, so a stranger who finds a
# freshly deployed instance can't claim the admin account.
_setup_code: Optional[str] = None


def ensure_setup_code(db: Session) -> None:
    """Called at startup: when there are no users, create and log a one-time setup code."""
    global _setup_code
    if db.query(User).count() == 0:
        preset = (settings.setup_code or "").strip()
        if len(preset) >= 12:
            _setup_code = preset.upper()
            logger.warning("FIRST-RUN SETUP: no users exist yet. Use the SETUP_CODE you configured to create the admin account.")
        else:
            _setup_code = new_setup_code()
            logger.warning("=" * 62)
            logger.warning(" FIRST-RUN SETUP: no users exist yet.")
            logger.warning(" Open the app and create the admin account with this code:")
            logger.warning("   %s", _setup_code)
            logger.warning("=" * 62)
    else:
        _setup_code = None


# ── Schemas ──────────────────────────────────────────────────
class SetupRequest(BaseModel):
    setup_code: str
    username: str
    password: str


class LoginRequest(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


class CreateUserRequest(BaseModel):
    username: str
    password: str
    role: str = "viewer"
    must_change_password: bool = True


class UpdateUserRequest(BaseModel):
    role: Optional[str] = None
    is_active: Optional[bool] = None


class ResetPasswordRequest(BaseModel):
    new_password: str = Field(max_length=256)


def user_dict(u: User) -> dict:
    return {
        "id": u.id,
        "username": u.username,
        "role": u.role,
        "is_active": u.is_active,
        "must_change_password": u.must_change_password,
        "last_login_at": u.last_login_at,
        "created_at": u.created_at,
        "locked": bool(u.locked_until and aware(u.locked_until) > utcnow()),
    }


def _audit(db: Session, actor: str, action: str, detail: str) -> None:
    db.add(AuditLog(actor=actor, action=action, resource_type="auth", resource_id=None, detail=detail))
    db.commit()


def _validate_username(username: str) -> str:
    name = username.strip().lower()
    if not USERNAME_RE.match(name):
        raise HTTPException(
            status_code=422,
            detail="Usernames are 3–64 characters: lowercase letters, numbers and . _ @ - (starting with a letter or number).",
        )
    return name


def _validate_password(password: str, username: str) -> None:
    problems = password_problems(password, username)
    if problems:
        raise HTTPException(status_code=422, detail=" ".join(problems))


# ── Status / setup / login / logout ──────────────────────────
@router.get("/status")
def auth_status(db: Session = Depends(get_db)):
    """Tells the UI whether first-run setup is still needed."""
    return {"setup_required": db.query(User).count() == 0, "min_password_length": settings.min_password_length}


@router.post("/setup", status_code=201)
def first_run_setup(payload: SetupRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    global _setup_code
    if not setup_limiter.hit(client_ip(request)):
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
    if db.query(User).count() > 0 or not _setup_code:
        raise HTTPException(status_code=409, detail="Setup is already complete.")
    if not secrets.compare_digest(payload.setup_code.strip().upper(), _setup_code):
        raise HTTPException(status_code=403, detail="Invalid setup code. It is printed in the server log.")

    username = _validate_username(payload.username)
    _validate_password(payload.password, username)

    user = User(username=username, password_hash=hash_password(payload.password), role="admin", last_login_at=utcnow())
    db.add(user)
    db.commit()
    db.refresh(user)
    _setup_code = None

    token, csrf = create_session(db, user, request)
    set_auth_cookies(response, token, csrf)
    _audit(db, username, "create", f"First-run setup: created admin account '{username}'")
    return user_dict(user)


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if not login_limiter.hit(ip):
        raise HTTPException(status_code=429, detail="Too many sign-in attempts from this address. Try again in a few minutes.")

    username = payload.username.strip().lower()
    user = db.query(User).filter(User.username == username).first()
    now = utcnow()

    if user and user.locked_until and aware(user.locked_until) > now:
        mins = int((aware(user.locked_until) - now).total_seconds() // 60) + 1
        raise HTTPException(status_code=429, detail=f"Too many failed attempts. Try again in {mins} minute(s).")

    # Always run the (slow) hash verification, even for unknown users, to keep timing uniform.
    ok = verify_password(payload.password, user.password_hash if user else None)

    if not ok or not user or not user.is_active:
        if user:
            user.failed_logins = (user.failed_logins or 0) + 1
            if user.failed_logins >= settings.max_failed_logins:
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
                user.failed_logins = 0
            db.commit()
            _audit(db, user.username, "login_failed", f"Failed sign-in from {ip}")
        raise HTTPException(status_code=401, detail="Incorrect username or password.")

    user.failed_logins = 0
    user.locked_until = None
    user.last_login_at = now
    if needs_rehash(user.password_hash):
        user.password_hash = hash_password(payload.password)
    db.commit()

    token, csrf = create_session(db, user, request)
    set_auth_cookies(response, token, csrf)
    _audit(db, user.username, "login", f"Signed in from {ip}")
    return user_dict(user)


@router.post("/logout")
def logout(response: Response, sess: UserSession = Depends(get_session), db: Session = Depends(get_db)):
    username = sess.user.username
    db.delete(sess)
    db.commit()
    clear_auth_cookies(response)
    _audit(db, username, "logout", "Signed out")
    return {"message": "Signed out"}


@router.get("/me")
def me(user: User = Depends(current_user)):
    return user_dict(user)


@router.post("/change-password")
def change_password(
    payload: ChangePasswordRequest,
    sess: UserSession = Depends(get_session),
    db: Session = Depends(get_db),
):
    user = sess.user
    if not verify_password(payload.current_password, user.password_hash):
        raise HTTPException(status_code=403, detail="Current password is incorrect.")
    if payload.new_password == payload.current_password:
        raise HTTPException(status_code=422, detail="Choose a password different from the current one.")
    _validate_password(payload.new_password, user.username)

    user.password_hash = hash_password(payload.new_password)
    user.must_change_password = False
    db.commit()
    revoke_user_sessions(db, user.id, except_session_id=sess.id)  # sign out other devices
    _audit(db, user.username, "update", "Changed own password (other sessions signed out)")
    return {"message": "Password changed. Other devices were signed out."}


# ── User administration (admin only) ─────────────────────────
def _active_admin_count(db: Session, excluding: str | None = None) -> int:
    q = db.query(User).filter(User.role == "admin", User.is_active.is_(True))
    if excluding:
        q = q.filter(User.id != excluding)
    return q.count()


@users_router.get("")
def list_users(db: Session = Depends(get_db)):
    return [user_dict(u) for u in db.query(User).order_by(User.created_at).all()]


@users_router.post("", status_code=201)
def create_user(payload: CreateUserRequest, admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    if payload.role not in ROLES:
        raise HTTPException(status_code=422, detail=f"Role must be one of: {', '.join(ROLES)}.")
    username = _validate_username(payload.username)
    if db.query(User).filter(User.username == username).first():
        raise HTTPException(status_code=409, detail="That username is already taken.")
    _validate_password(payload.password, username)

    user = User(
        username=username,
        password_hash=hash_password(payload.password),
        role=payload.role,
        must_change_password=payload.must_change_password,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    _audit(db, admin.username, "create", f"Created user '{username}' with role {payload.role}")
    return user_dict(user)


@users_router.patch("/{user_id}")
def update_user(user_id: str, payload: UpdateUserRequest, admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    changes = []
    if payload.role is not None and payload.role != user.role:
        if payload.role not in ROLES:
            raise HTTPException(status_code=422, detail=f"Role must be one of: {', '.join(ROLES)}.")
        if user.role == "admin" and _active_admin_count(db, excluding=user.id) == 0:
            raise HTTPException(status_code=409, detail="There must always be at least one active admin.")
        user.role = payload.role
        changes.append(f"role → {payload.role}")
    if payload.is_active is not None and payload.is_active != user.is_active:
        if not payload.is_active:
            if user.id == admin.id:
                raise HTTPException(status_code=409, detail="You can't disable your own account.")
            if user.role == "admin" and _active_admin_count(db, excluding=user.id) == 0:
                raise HTTPException(status_code=409, detail="There must always be at least one active admin.")
        user.is_active = payload.is_active
        changes.append("enabled" if payload.is_active else "disabled")
        if payload.is_active:
            user.failed_logins, user.locked_until = 0, None
    db.commit()

    if changes:
        revoke_user_sessions(db, user.id)  # role/state changes take effect immediately
        _audit(db, admin.username, "update", f"Updated user '{user.username}': {', '.join(changes)}")
    db.refresh(user)
    return user_dict(user)


@users_router.post("/{user_id}/reset-password")
def reset_password(user_id: str, payload: ResetPasswordRequest, admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    _validate_password(payload.new_password, user.username)
    user.password_hash = hash_password(payload.new_password)
    user.must_change_password = True
    user.failed_logins, user.locked_until = 0, None
    db.commit()
    revoke_user_sessions(db, user.id)
    _audit(db, admin.username, "update", f"Reset password for '{user.username}' (they must change it at next sign-in)")
    return {"message": f"Password reset. {user.username} must choose a new one at next sign-in."}


@users_router.delete("/{user_id}")
def delete_user(user_id: str, admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == admin.id:
        raise HTTPException(status_code=409, detail="You can't delete your own account.")
    if user.role == "admin" and _active_admin_count(db, excluding=user.id) == 0:
        raise HTTPException(status_code=409, detail="There must always be at least one active admin.")
    name = user.username
    db.delete(user)
    db.commit()
    _audit(db, admin.username, "delete", f"Deleted user '{name}'")
    return {"message": f"User '{name}' deleted."}
