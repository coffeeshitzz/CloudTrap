"""
frontend.py — Serves the built React app from the same server (single-port deployment).

If a build exists (frontend/dist, or the folder named by FRONTEND_DIST) the backend serves it, so
the whole product is one process behind one HTTPS endpoint. API routes always win; any other path
falls back to index.html so client-side routing and the installable PWA work.
"""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse

from app.config import settings

_DEFAULT_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"


def dist_dir() -> Path | None:
    candidate = Path(settings.frontend_dist) if settings.frontend_dist else _DEFAULT_DIST
    return candidate if (candidate / "index.html").is_file() else None


def register_frontend(app: FastAPI) -> None:
    """Add the catch-all route. Must be called AFTER every API router is included."""

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_frontend(full_path: str):
        root = dist_dir()
        if full_path.startswith("api/") or full_path == "api":
            raise HTTPException(status_code=404, detail="Not found")
        if root is None:
            raise HTTPException(status_code=404, detail="Not found")

        target = (root / full_path).resolve()
        # Never serve anything outside the build folder (path traversal).
        if full_path and root.resolve() in target.parents and target.is_file():
            return FileResponse(target)
        return FileResponse(root / "index.html")
