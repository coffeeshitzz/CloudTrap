"""
templates.py — Serves the security template catalog (profiles + controls) to the UI.

  GET /api/templates/{service}   service = s3 | ec2
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException

from app.auth import authorize_rw

from app.templates.catalog import CATALOGS, CLASSIFICATIONS, ENVIRONMENTS

router = APIRouter(prefix="/api/templates", tags=["Templates"], dependencies=[Depends(authorize_rw)])


@router.get("/{service}")
def get_template_catalog(service: str):
    catalog = CATALOGS.get(service)
    if not catalog:
        raise HTTPException(status_code=404, detail=f"No templates for '{service}'")
    return {**catalog, "classifications": CLASSIFICATIONS, "environments": ENVIRONMENTS}
