"""
database.py — Database connection. SQLite (WAL mode) by default; PostgreSQL (e.g. Neon) when
DATABASE_URL points at one, which is what a hosted deployment with a disposable disk should use.
"""

from __future__ import annotations

from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker, Session, DeclarativeBase

from app.config import settings

def normalize_database_url(url: str) -> str:
    """Hosts hand out `postgres://` / `postgresql://`; SQLAlchemy needs the driver named."""
    for prefix in ("postgres://", "postgresql://"):
        if url.startswith(prefix):
            return "postgresql+psycopg2://" + url[len(prefix):]
    return url


DATABASE_URL = normalize_database_url(settings.database_url)
IS_SQLITE = DATABASE_URL.startswith("sqlite")

# ── Engine ───────────────────────────────────────────────────
engine = create_engine(
    DATABASE_URL,
    connect_args={"check_same_thread": False, "timeout": 30} if IS_SQLITE else {},
    pool_pre_ping=True,
    pool_recycle=300,  # serverless Postgres drops idle connections
    echo=False,
)


# SQLite PRAGMA configuration for high-concurrency production reliability
@event.listens_for(engine, "connect")
def set_sqlite_pragma(dbapi_connection, connection_record):
    if not IS_SQLITE:
        return
    cursor = dbapi_connection.cursor()
    try:
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.execute("PRAGMA foreign_keys=ON")
    finally:
        cursor.close()


# ── Session factory ──────────────────────────────────────────
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


# ── Declarative base ────────────────────────────────────────
class Base(DeclarativeBase):
    """All ORM models inherit from this class."""
    pass


def ensure_columns(eng=None) -> None:
    """Add columns introduced after a database was first created (lightweight, idempotent migration)."""
    from sqlalchemy import inspect, text

    wanted = {
        "alerts": {
            "source": "VARCHAR(20) DEFAULT 'api'",
            "fingerprint": "VARCHAR(190)",
        },
    }
    eng = eng or engine
    insp = inspect(eng)
    with eng.begin() as conn:
        for table, cols in wanted.items():
            if not insp.has_table(table):
                continue
            existing = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols.items():
                if name not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))


# ── Dependency for FastAPI routes ────────────────────────────
def get_db() -> Session:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
