"""
config.py — Application settings loaded from environment variables and .env file.
"""

from __future__ import annotations

from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    # ── Deployment ───────────────────────────────────────────
    # "production" hides API docs and internal error details and requires secure cookies.
    environment: str = "development"

    # ── AWS Configuration ────────────────────────────────────
    # Access keys are managed (encrypted) in the app's credential vault, not here.
    # These env values are only a fallback when the vault is empty, and are
    # deprecated: prefer the vault, or an IAM role when running on AWS.
    aws_region: str = "us-east-1"
    aws_access_key_id: str | None = None
    aws_secret_access_key: str | None = None
    aws_session_token: str | None = None

    # ── Database ─────────────────────────────────────────────
    database_url: str = "sqlite:///./dashboard.db"

    # ── Optional integrations ────────────────────────────────
    sns_topic_arn: str | None = None

    # ── Security ─────────────────────────────────────────────
    # 32-byte url-safe base64 Fernet key that encrypts stored AWS secrets.
    # If unset, a key is generated once and saved to backend/.master.key.
    app_master_key: str | None = None
    # Send the session cookie only over HTTPS. Must be true in production.
    cookie_secure: bool = False
    # Absolute session lifetime and idle timeout.
    session_ttl_hours: int = 12
    session_idle_minutes: int = 60
    # Comma-separated browser origins allowed to call the API with cookies.
    cors_origins: str = (
        "http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173,http://127.0.0.1:4173,"
        "http://localhost:3000,http://127.0.0.1:3000"
    )
    # Failed-login lockout: after N bad passwords, lock the account for M minutes.
    max_failed_logins: int = 5
    lockout_minutes: int = 15
    # Minimum password length for new passwords.
    min_password_length: int = 12
    # Set to true only behind a trusted reverse proxy that sets X-Forwarded-For.
    trust_proxy_headers: bool = False
    # Folder with the built frontend (npm run build). Default: frontend/dist next to backend/.
    frontend_dist: str | None = None
    # Optional fixed first-run setup code (12+ chars) for hosts where reading the startup log is awkward.
    setup_code: str | None = None
    # Shared secret the monitoring Lambda sends (X-Ingest-Token) to post alerts without a browser session.
    alert_ingest_token: str | None = None
    # How often the live monitor re-checks every tracked resource against its secure baseline (0 = off).
    monitor_interval_seconds: int = 300

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"
        extra = "ignore"

    @property
    def is_production(self) -> bool:
        return self.environment.lower() == "production"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]


# Singleton
settings = Settings()
