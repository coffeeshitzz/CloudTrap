"""Build boto3 clients using the credential vault or the standard AWS credential chain."""

from __future__ import annotations

import time

import boto3

from app.config import settings
from app.credentials import resolve_credentials

def get_boto_session() -> boto3.Session:
    """
    Build a boto3 Session from the active vault credential (or the fallbacks described in
    app.credentials). With no explicit credentials, boto3's default chain is used.
    """
    kwargs = {"region_name": settings.aws_region}
    cred = resolve_credentials()
    if cred:
        kwargs["aws_access_key_id"] = cred.access_key_id
        kwargs["aws_secret_access_key"] = cred.secret_access_key
        if cred.session_token:
            kwargs["aws_session_token"] = cred.session_token
    return boto3.Session(**kwargs)


_account_cache: dict = {"id": None, "at": 0.0, "key": None}


def get_account_id(region_name: str | None = None) -> str | None:
    """
    The AWS account id calls are made against (cached for 5 minutes).
    """
    cred = resolve_credentials()
    key = (cred.credential_id if cred else None, cred.access_key_id if cred else None)
    if _account_cache["id"] and _account_cache["key"] == key and time.monotonic() - _account_cache["at"] < 300:
        return _account_cache["id"]
    try:
        ident = get_aws_client("sts", region_name=region_name).get_caller_identity()
        _account_cache.update({"id": ident["Account"], "at": time.monotonic(), "key": key})
        return ident["Account"]
    except Exception:
        return None


def get_aws_client(service_name: str, region_name: str | None = None):
    """
    Return a boto3 client for the given AWS service with region-awareness.
    """
    reg = region_name or settings.aws_region or "us-east-1"
    session = get_boto_session()
    return session.client(service_name, region_name=reg)


def get_aws_resource(service_name: str, region_name: str | None = None):
    """
    Return a boto3 resource (higher-level API) for the given service.
    """
    reg = region_name or settings.aws_region or "us-east-1"
    session = get_boto_session()
    return session.resource(service_name, region_name=reg)


def verify_aws_connection(
    region: str | None = None,
    access_key: str | None = None,
    secret_key: str | None = None,
    session_token: str | None = None,
) -> dict:
    """
    Verify AWS connectivity and identity via sts:GetCallerIdentity.
    Explicit keys are tested as given; otherwise the active credentials are used.
    """
    reg = region or settings.aws_region or "us-east-1"
    session_kwargs = {"region_name": reg}

    if access_key and secret_key:
        session_kwargs["aws_access_key_id"] = access_key
        session_kwargs["aws_secret_access_key"] = secret_key
        if session_token:
            session_kwargs["aws_session_token"] = session_token
    else:
        cred = resolve_credentials()
        if cred:
            session_kwargs["aws_access_key_id"] = cred.access_key_id
            session_kwargs["aws_secret_access_key"] = cred.secret_access_key
            if cred.session_token:
                session_kwargs["aws_session_token"] = cred.session_token

    try:
        session = boto3.Session(**session_kwargs)
        sts = session.client("sts", region_name=reg)
        identity = sts.get_caller_identity()
        return {
            "status": "connected",
            "account_id": identity.get("Account"),
            "arn": identity.get("Arn"),
            "user_id": identity.get("UserId"),
            "region": reg,
        }
    except Exception as e:
        # botocore errors never contain the secret key, but keep the message short anyway.
        return {
            "status": "error",
            "error_message": str(e)[:300],
            "region": reg,
        }
