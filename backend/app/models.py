"""
models.py — SQLAlchemy ORM models for the dashboard.

Three tables:
  • Resource  – every S3 bucket / EC2 instance / IAM entity we provision
  • Alert     – security alerts detected by the monitoring pipeline
  • AuditLog  – who did what, when (immutable append-only log)
"""

import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, Integer, String, Text, DateTime, ForeignKey
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.database import Base


def _uuid() -> str:
    """Generate a new UUID4 string for use as a primary key."""
    return str(uuid.uuid4())


def _utcnow() -> datetime:
    """Current UTC time (timezone-aware)."""
    return datetime.now(timezone.utc)


# ── Resource ─────────────────────────────────────────────────
class Resource(Base):
    """
    A provisioned AWS resource tracked by the dashboard.
    Stores the full configuration snapshot so we can show
    exactly what was deployed.
    """
    __tablename__ = "resources"

    id: Mapped[str]           = mapped_column(String(36), primary_key=True, default=_uuid)
    type: Mapped[str]         = mapped_column(String(10))   # "s3" | "ec2" | "iam"
    name: Mapped[str]         = mapped_column(String(255))  # bucket name, instance id, etc.
    aws_arn: Mapped[str | None] = mapped_column(String(512), nullable=True)
    config_json: Mapped[str]  = mapped_column(Text)          # JSON blob of the full config
    status: Mapped[str]       = mapped_column(String(20), default="active")  # active | deleted | error
    created_by: Mapped[str]   = mapped_column(String(100), default="local-user")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow, onupdate=_utcnow)

    # Relationships
    alerts: Mapped[list["Alert"]]     = relationship(back_populates="resource")
    audit_logs: Mapped[list["AuditLog"]] = relationship(back_populates="resource")


# ── Alert ────────────────────────────────────────────────────
class Alert(Base):
    """
    A security alert raised when a risky change is detected
    on a tracked resource.
    """
    __tablename__ = "alerts"

    id: Mapped[str]            = mapped_column(String(36), primary_key=True, default=_uuid)
    resource_id: Mapped[str | None] = mapped_column(ForeignKey("resources.id"), nullable=True)
    rule_name: Mapped[str]     = mapped_column(String(100))   # e.g. "s3_public_access_disabled"
    severity: Mapped[str]      = mapped_column(String(20))     # critical | high | medium | low
    detail: Mapped[str]        = mapped_column(Text)
    raw_event_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[str]        = mapped_column(String(20), default="open")  # open | acknowledged | remediated | resolved
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    # Where the alert came from: live_scan (drift monitor) | cloudtrail | simulation | api
    source: Mapped[str]        = mapped_column(String(20), default="api")
    # Stable identity of a problem, so the same misconfiguration doesn't raise a new alert every scan.
    fingerprint: Mapped[str | None] = mapped_column(String(190), nullable=True, index=True)

    # Relationships
    resource: Mapped["Resource | None"] = relationship(back_populates="alerts")


# ── Audit Log ────────────────────────────────────────────────
class AuditLog(Base):
    """
    Immutable record of every action taken through the dashboard.
    This covers creates, updates, deletes, dry runs, and remediations.
    """
    __tablename__ = "audit_logs"

    id: Mapped[str]            = mapped_column(String(36), primary_key=True, default=_uuid)
    actor: Mapped[str]         = mapped_column(String(100))   # username or "system"
    action: Mapped[str]        = mapped_column(String(50))     # create | update | delete | dry_run | remediate
    resource_type: Mapped[str] = mapped_column(String(10))     # s3 | ec2 | iam
    resource_id: Mapped[str | None] = mapped_column(ForeignKey("resources.id"), nullable=True)
    detail: Mapped[str]        = mapped_column(Text)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    # Relationships
    resource: Mapped["Resource | None"] = relationship(back_populates="audit_logs")


# ── User ─────────────────────────────────────────────────────
class User(Base):
    """A person who can sign in. Passwords are stored only as Argon2id hashes."""
    __tablename__ = "users"

    id: Mapped[str]            = mapped_column(String(36), primary_key=True, default=_uuid)
    username: Mapped[str]      = mapped_column(String(64), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str]          = mapped_column(String(16), default="viewer")  # viewer | operator | admin
    is_active: Mapped[bool]    = mapped_column(Boolean, default=True)
    must_change_password: Mapped[bool] = mapped_column(Boolean, default=False)
    failed_logins: Mapped[int] = mapped_column(Integer, default=0)
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)

    sessions: Mapped[list["UserSession"]] = relationship(back_populates="user", cascade="all, delete-orphan")


# ── Session ──────────────────────────────────────────────────
class UserSession(Base):
    """
    A server-side login session. Only the SHA-256 hash of the token is stored,
    so sessions can be revoked and a database leak can't be replayed.
    """
    __tablename__ = "user_sessions"

    id: Mapped[str]          = mapped_column(String(36), primary_key=True, default=_uuid)
    user_id: Mapped[str]     = mapped_column(ForeignKey("users.id"), index=True)
    token_hash: Mapped[str]  = mapped_column(String(64), unique=True, index=True)
    csrf_hash: Mapped[str]   = mapped_column(String(64))
    ip: Mapped[str | None]   = mapped_column(String(64), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(255), nullable=True)
    created_at: Mapped[datetime]   = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    expires_at: Mapped[datetime]   = mapped_column(DateTime(timezone=True))

    user: Mapped["User"] = relationship(back_populates="sessions")


# ── AWS credential vault ─────────────────────────────────────
class AwsCredential(Base):
    """
    An AWS access key pair. The secret (and optional session token) are encrypted at rest
    with the master key; they are never returned by the API.
    """
    __tablename__ = "aws_credentials"

    id: Mapped[str]            = mapped_column(String(36), primary_key=True, default=_uuid)
    label: Mapped[str]         = mapped_column(String(80))
    access_key_id: Mapped[str] = mapped_column(String(128))          # an identifier, not a secret
    secret_enc: Mapped[str]    = mapped_column(Text)                  # Fernet ciphertext
    session_token_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    account_id: Mapped[str | None] = mapped_column(String(20), nullable=True)
    principal_arn: Mapped[str | None] = mapped_column(String(255), nullable=True)
    is_active: Mapped[bool]    = mapped_column(Boolean, default=False)
    created_by: Mapped[str]    = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ── Alert notification channels ──────────────────────────────
class NotificationChannel(Base):
    """
    Where alerts are delivered (webhook / email / SNS). The configuration (webhook URL,
    SMTP password, ...) is encrypted at rest and is never returned by the API.
    """
    __tablename__ = "notification_channels"

    id: Mapped[str]            = mapped_column(String(36), primary_key=True, default=_uuid)
    name: Mapped[str]          = mapped_column(String(80))
    type: Mapped[str]          = mapped_column(String(12))                 # webhook | email | sns
    config_enc: Mapped[str]    = mapped_column(Text)                        # Fernet-encrypted JSON
    summary: Mapped[str]       = mapped_column(String(255), default="")     # safe-to-show description
    min_severity: Mapped[str]  = mapped_column(String(10), default="high")  # low | medium | high | critical
    enabled: Mapped[bool]      = mapped_column(Boolean, default=True)
    created_by: Mapped[str]    = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_utcnow)
    last_status: Mapped[str | None] = mapped_column(String(10), nullable=True)   # ok | error
    last_error: Mapped[str | None]  = mapped_column(String(300), nullable=True)
    last_sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
