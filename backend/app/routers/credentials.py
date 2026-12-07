"""
credentials.py — Admin-only management of AWS access keys (the credential vault).

  • Secrets are verified against AWS (sts:GetCallerIdentity) BEFORE being stored,
    encrypted at rest, and never returned by any endpoint — only a masked key id.
  • Exactly one credential is active at a time; the backend uses it for every AWS call.
  • Rotating a key = add the new one (activate it), confirm things work, delete the old one.
"""

from __future__ import annotations

import logging
import re
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.auth import admin_only, utcnow
from app.credentials import credential_source, invalidate_cache
from app.database import get_db
from app.models import AuditLog, AwsCredential, User
from app.provisioners.aws_client import verify_aws_connection
from app.config import settings
from app.security import decrypt_secret, encrypt_secret, mask_key_id

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/credentials", tags=["AWS credentials"], dependencies=[Depends(admin_only)])

KEY_ID_RE = re.compile(r"^[A-Z0-9]{16,128}$")
SECRET_RE = re.compile(r"^[A-Za-z0-9/+=]{30,128}$")


class CredentialCreate(BaseModel):
    label: str = Field(min_length=1, max_length=80)
    access_key_id: str = Field(max_length=128)
    secret_access_key: str = Field(max_length=128)
    session_token: Optional[str] = Field(default=None, max_length=4096)
    activate: bool = True


def _view(c: AwsCredential) -> dict:
    """Public representation. Deliberately has no secret fields."""
    return {
        "id": c.id,
        "label": c.label,
        "access_key_id_masked": mask_key_id(c.access_key_id),
        "account_id": c.account_id,
        "principal_arn": c.principal_arn,
        "is_active": c.is_active,
        "is_temporary": c.access_key_id.startswith("ASIA"),
        "created_by": c.created_by,
        "created_at": c.created_at,
        "last_verified_at": c.last_verified_at,
    }


def _audit(db: Session, user: User, action: str, detail: str) -> None:
    db.add(AuditLog(actor=user.username, action=action, resource_type="config", resource_id=None, detail=detail))
    db.commit()


@router.get("")
def list_credentials(db: Session = Depends(get_db)):
    rows = db.query(AwsCredential).order_by(AwsCredential.created_at.desc()).all()
    return {
        "credentials": [_view(c) for c in rows],
        "source": credential_source(),  # vault | env | default-chain
    }


@router.post("", status_code=201)
def add_credential(payload: CredentialCreate, user: User = Depends(admin_only), db: Session = Depends(get_db)):
    key_id = payload.access_key_id.strip()
    secret = payload.secret_access_key.strip()
    token = (payload.session_token or "").strip() or None

    if not KEY_ID_RE.match(key_id):
        raise HTTPException(status_code=422, detail="That doesn’t look like an AWS access key ID (e.g. AKIA…, 16–128 uppercase letters/digits).")
    if not SECRET_RE.match(secret):
        raise HTTPException(status_code=422, detail="That doesn’t look like an AWS secret access key (usually 40 characters).")
    if key_id.startswith("ASIA") and not token:
        raise HTTPException(status_code=422, detail="Temporary keys (ASIA…) require a session token.")

    # Prove the keys work before storing anything.
    check = verify_aws_connection(region=settings.aws_region, access_key=key_id, secret_key=secret, session_token=token)
    if check["status"] != "connected":
        raise HTTPException(status_code=422, detail=f"AWS rejected these credentials: {check.get('error_message', 'unknown error')}")

    if db.query(AwsCredential).filter(AwsCredential.access_key_id == key_id).first():
        raise HTTPException(status_code=409, detail="This access key is already stored.")

    cred = AwsCredential(
        label=payload.label.strip(),
        access_key_id=key_id,
        secret_enc=encrypt_secret(secret),
        session_token_enc=encrypt_secret(token) if token else None,
        account_id=check.get("account_id"),
        principal_arn=check.get("arn"),
        is_active=False,
        created_by=user.username,
        last_verified_at=utcnow(),
    )
    db.add(cred)
    db.flush()

    if payload.activate:
        db.query(AwsCredential).update({AwsCredential.is_active: False})
        cred.is_active = True
    db.commit()
    invalidate_cache()

    _audit(db, user, "create", f"Added AWS credential '{cred.label}' ({mask_key_id(key_id)}) for account {cred.account_id}"
           + (" and activated it" if cred.is_active else ""))
    db.refresh(cred)
    return _view(cred)


@router.post("/{credential_id}/activate")
def activate_credential(credential_id: str, user: User = Depends(admin_only), db: Session = Depends(get_db)):
    cred = db.get(AwsCredential, credential_id)
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    db.query(AwsCredential).update({AwsCredential.is_active: False})
    cred.is_active = True
    db.commit()
    invalidate_cache()
    _audit(db, user, "update", f"Activated AWS credential '{cred.label}' ({mask_key_id(cred.access_key_id)})")
    return _view(cred)


@router.post("/{credential_id}/test")
def test_credential(credential_id: str, user: User = Depends(admin_only), db: Session = Depends(get_db)):
    cred = db.get(AwsCredential, credential_id)
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    try:
        secret = decrypt_secret(cred.secret_enc)
        token = decrypt_secret(cred.session_token_enc) if cred.session_token_enc else None
    except ValueError as e:
        raise HTTPException(status_code=409, detail=str(e))

    result = verify_aws_connection(region=settings.aws_region, access_key=cred.access_key_id, secret_key=secret, session_token=token)
    if result["status"] == "connected":
        cred.last_verified_at = utcnow()
        cred.account_id = result.get("account_id")
        cred.principal_arn = result.get("arn")
        db.commit()
    return {"status": result["status"], "account_id": result.get("account_id"), "arn": result.get("arn"),
            "error_message": result.get("error_message")}


@router.delete("/{credential_id}")
def delete_credential(credential_id: str, user: User = Depends(admin_only), db: Session = Depends(get_db)):
    cred = db.get(AwsCredential, credential_id)
    if not cred:
        raise HTTPException(status_code=404, detail="Credential not found")
    label, masked, was_active = cred.label, mask_key_id(cred.access_key_id), cred.is_active
    db.delete(cred)
    db.commit()
    invalidate_cache()
    _audit(db, user, "delete", f"Deleted AWS credential '{label}' ({masked})" + (" — it was the active one" if was_active else ""))
    return {"message": f"Credential '{label}' deleted." + (" No credential is active now." if was_active else "")}
