"""
main.py — FastAPI application entrypoint.
"""

from __future__ import annotations

import asyncio
import time
import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from starlette.middleware.base import BaseHTTPMiddleware

from app.config import settings
from app.frontend import register_frontend
from app.database import engine, Base, SessionLocal, ensure_columns
from app.routers import imports, s3, ec2, iam, alerts, audit, simulate, templates, auth, credentials, lab, monitor, notifications, settings as settings_router

# ── Structured Logging ───────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-8s  %(name)s  %(message)s",
)
logger = logging.getLogger("cloudtrap")


# ── Security headers ─────────────────────────────────────────
# The API serves JSON only, so it gets a lock-down CSP. The React app (served from the same origin)
# needs scripts/styles/fonts from itself plus Google Fonts.
_API_CSP = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
_APP_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; manifest-src 'self'; "
    "worker-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)
_DOCS_CSP = (
    "default-src 'self'; img-src 'self' data: https://fastapi.tiangolo.com; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; frame-ancestors 'none'"
)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        path = request.url.path
        is_docs = path in ("/docs", "/redoc", "/openapi.json")
        is_api = path.startswith("/api")
        response.headers["Content-Security-Policy"] = _DOCS_CSP if is_docs else _API_CSP if is_api else _APP_CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        if is_api or is_docs:
            response.headers["Cache-Control"] = "no-store, max-age=0"
        elif path.startswith("/assets/"):
            response.headers["Cache-Control"] = "public, max-age=31536000, immutable"  # content-hashed files
        else:
            response.headers["Cache-Control"] = "no-cache"  # index.html, service worker, manifest: always revalidate
        if settings.cookie_secure or settings.is_production:
            response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
        return response


# ── Live monitor (background) ────────────────────────────────
async def _monitor_loop():
    """Every MONITOR_INTERVAL_SECONDS, compare tracked resources in AWS with their secure baseline."""
    from app.monitoring import drift

    interval = settings.monitor_interval_seconds
    if interval <= 0:
        logger.info("Live monitor is disabled (MONITOR_INTERVAL_SECONDS=0)")
        return
    logger.info("Live monitor started: scanning tracked resources every %ds", interval)
    await asyncio.sleep(20)  # let startup finish first
    while True:
        try:
            await asyncio.to_thread(drift.run_scan, "scheduled")
        except Exception as e:  # the loop must survive anything
            logger.error("Live scan failed: %s", e)
        drift.set_next_run(interval)
        await asyncio.sleep(interval)


# ── Lifespan (Startup / Shutdown) ────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("==================================================")
    logger.info(" CloudTrap Secure AWS Provisioning Platform")
    logger.info(f" Environment: {settings.environment}")
    logger.info(f" Region:      {settings.aws_region}")
    logger.info("==================================================")


    Base.metadata.create_all(bind=engine)
    ensure_columns()
    logger.info("✓ Database schema verified and ready")

    # Move any plain-text AWS keys from .env into the encrypted vault.
    from app.credentials import import_legacy_env_credentials

    try:
        import_legacy_env_credentials()
    except Exception as e:
        logger.error("Legacy credential import failed (keys left in .env): %s", e)

    db = SessionLocal()
    try:
        auth.ensure_setup_code(db)
    finally:
        db.close()

    monitor_task = asyncio.create_task(_monitor_loop())

    yield

    monitor_task.cancel()
    logger.info("CloudTrap service shutdown cleanly.")


# ── App Instance ─────────────────────────────────────────────
_docs = not settings.is_production
app = FastAPI(
    title="CloudTrap — Secure AWS Provisioning Dashboard",
    description="Secure AWS infrastructure provisioning with pre-flight guardrails and continuous monitoring.",
    version="1.1.0",
    docs_url="/docs" if _docs else None,
    redoc_url="/redoc" if _docs else None,
    openapi_url="/openapi.json" if _docs else None,
    lifespan=lifespan,
)

# ── Middlewares ──────────────────────────────────────────────
app.add_middleware(SecurityHeadersMiddleware)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Content-Type", "X-CSRF-Token", "X-Ingest-Token"],
)


# ── Global Exception Handler ─────────────────────────────────
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error(f"Unhandled error on {request.method} {request.url.path}: {exc}", exc_info=True)
    detail = {"message": "An internal error occurred."}
    if not settings.is_production:
        detail["error"] = str(exc)
    return JSONResponse(status_code=500, content={"detail": detail})


# ── Register Routers ────────────────────────────────────────
app.include_router(auth.router)
app.include_router(auth.users_router)
app.include_router(credentials.router)
app.include_router(templates.router)
app.include_router(imports.router)
app.include_router(s3.router)
app.include_router(ec2.router)
app.include_router(iam.router)
app.include_router(alerts.router)
app.include_router(audit.router)
app.include_router(simulate.router)
app.include_router(monitor.router)
app.include_router(lab.router)
app.include_router(notifications.router)
app.include_router(settings_router.router)


# ── Health Check (public, deliberately minimal) ──────────────
@app.get("/api/health", tags=["Health"])
def health_check():
    return {"status": "healthy", "timestamp": int(time.time())}


# Serve the built frontend (if present). Must stay last so every API route takes precedence.
register_frontend(app)
