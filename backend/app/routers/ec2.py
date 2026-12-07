"""
ec2.py — API routes for hardened EC2 instance provisioning.

Endpoints:
  POST /api/ec2/preview — Dry-run preview
  POST /api/ec2/create  — Launch hardened EC2 instance
  GET  /api/ec2/        — List tracked EC2 instances
  DELETE /api/ec2/{id}  — Terminate instance and mark deleted
"""

from __future__ import annotations

import json
import logging
from botocore.exceptions import ClientError
from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from sqlalchemy.orm import Session

from app.auth import authorize_rw
from app.database import get_db
from app.scoping import get_own_resource, own_resources
from app.models import Resource, AuditLog, User
from app.schemas.ec2 import (
    EC2CreateRequest,
    EC2PreviewResponse,
    EC2ResourceResponse,
    EC2ListItem,
)
from app.guardrails.ec2_guardrails import validate_ec2_request
from app.guardrails.s3_guardrails import has_errors
from app.monitoring.importer import untrack as _untrack
from app.monitoring.service import raise_blocked_attempt
from app.templates.ec2_template import build_merged_ec2_config
from app.provisioners.ec2_provisioner import allow_instance_connect, create_ec2_instance, EC2ProvisionError
from app.provisioners.aws_client import get_aws_client

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/api/ec2", tags=["EC2"], dependencies=[Depends(authorize_rw)])


def _delete_security_group_when_ready(region: str, instance_id: str, sg_name: str) -> None:
    """Background task: wait for termination, then remove the dedicated security group."""
    if not sg_name or sg_name == "-sg":
        return
    try:
        ec2 = get_aws_client("ec2", region_name=region)
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=[instance_id], WaiterConfig={"Delay": 5, "MaxAttempts": 36}
        )
        groups = ec2.describe_security_groups(
            Filters=[{"Name": "group-name", "Values": [sg_name]}]
        )["SecurityGroups"]
        for g in groups:
            ec2.delete_security_group(GroupId=g["GroupId"])
            logger.info(f"Deleted security group {g['GroupId']} ({sg_name})")
    except Exception as e:
        logger.warning(f"Security group cleanup for {sg_name} skipped: {e}")


# ── POST /api/ec2/preview ────────────────────────────────────
@router.post("/preview", response_model=EC2PreviewResponse)
def preview_ec2_instance(request: EC2CreateRequest):
    """
    Dry-run preview for EC2 instance.
    Evaluates guardrails (SSH 0.0.0.0/0, unencrypted EBS, IMDSv2)
    and merges hardened defaults.
    """
    messages = validate_ec2_request(request)
    merged = build_merged_ec2_config(request)
    can_proceed = not has_errors(messages)

    return EC2PreviewResponse(
        merged_config=merged,
        guardrail_messages=messages,
        can_proceed=can_proceed,
    )


# ── POST /api/ec2/create ─────────────────────────────────────
@router.post("/create", response_model=EC2ResourceResponse, status_code=201)
def create_ec2(request: EC2CreateRequest, db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """
    Launch a hardened EC2 instance with IMDSv2 and EBS encryption.
    """
    # 1. Guardrail validation
    messages = validate_ec2_request(request)
    if has_errors(messages):
        error_details = [m.message for m in messages if m.level == "error"]
        raise_blocked_attempt(db, actor=user.username, resource_type="ec2", name=request.instance_name, errors=error_details)
        raise HTTPException(
            status_code=400,
            detail={
                "message": "Security guardrails blocked EC2 provisioning.",
                "errors": error_details,
            },
        )

    # 2. Merge config
    merged = build_merged_ec2_config(request)

    # 3. Provision via boto3
    try:
        result = create_ec2_instance(merged)
    except EC2ProvisionError as e:
        raise HTTPException(status_code=409 if "already" in str(e).lower() else 500, detail=str(e))

    # 4. Save to database
    resource = Resource(
        type="ec2",
        name=result["instance_id"],
        aws_arn=result["arn"],
        config_json=json.dumps(merged),
        status="active",
        created_by=user.username,
    )
    db.add(resource)
    db.commit()
    db.refresh(resource)

    # 5. Audit log
    audit = AuditLog(
        actor=user.username,
        action="create",
        resource_type="ec2",
        resource_id=resource.id,
        detail=f"Provisioned hardened EC2 instance '{result['instance_id']}' ({merged['instance_type']}) with IMDSv2 & encrypted EBS",
    )
    db.add(audit)
    db.commit()

    return EC2ResourceResponse(
        id=resource.id,
        instance_id=result["instance_id"],
        instance_name=result["instance_name"],
        aws_arn=resource.aws_arn,
        region=merged["region"],
        config=merged,
        status=resource.status,
        created_by=resource.created_by,
        created_at=resource.created_at,
    )


# ── GET /api/ec2/ ────────────────────────────────────────────
@router.get("/", response_model=list[EC2ListItem])
def list_ec2_instances(db: Session = Depends(get_db), user: User = Depends(authorize_rw)):
    """List all tracked EC2 instances."""
    resources = (
        own_resources(db, user)
        .filter(Resource.type == "ec2", Resource.status != "deleted")
        .order_by(Resource.created_at.desc())
        .all()
    )

    items = []
    for r in resources:
        cfg = json.loads(r.config_json) if r.config_json else {}
        items.append(
            EC2ListItem(
                id=r.id,
                instance_id=r.name,
                instance_name=cfg.get("instance_name", r.name),
                aws_arn=r.aws_arn,
                region=cfg.get("region", "us-east-1"),
                status=r.status,
                created_at=r.created_at,
                config=cfg,
            )
        )
    return items


@router.post("/{resource_id}/instance-connect")
def enable_instance_connect(
    resource_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(authorize_rw),
):
    """Enable browser SSH on the dedicated group of an owned CloudTrap instance."""
    resource = get_own_resource(db, resource_id, user, "ec2", "EC2 resource not found")
    cfg = json.loads(resource.config_json or "{}")
    if resource.status != "active" or cfg.get("imported") or cfg.get("threat_lab"):
        raise HTTPException(status_code=409, detail="Browser SSH can only be enabled for active instances provisioned through CloudTrap.")
    if cfg.get("assign_public_ip") is False or cfg.get("data_classification") == "restricted":
        raise HTTPException(status_code=409, detail="Browser SSH is unavailable for private or restricted instances.")

    region = cfg.get("region", "us-east-1")
    group_name = f"{cfg.get('instance_name', '')}-sg"
    try:
        ec2 = get_aws_client("ec2", region_name=region)
        result = ec2.describe_instances(InstanceIds=[resource.name])
        instance = next(
            (item for reservation in result["Reservations"] for item in reservation["Instances"]
             if item["InstanceId"] == resource.name),
            {},
        )
        if instance.get("State", {}).get("Name") != "running" or not instance.get("PublicIpAddress"):
            raise HTTPException(status_code=409, detail="The instance must be running with a public IPv4 address.")
        group_ids = [
            group["GroupId"] for group in instance.get("SecurityGroups", [])
            if group["GroupName"] == group_name
        ]
        if len(group_ids) != 1:
            raise HTTPException(status_code=409, detail="The CloudTrap security group is no longer attached to this instance.")
        interfaces = ec2.get_paginator("describe_network_interfaces").paginate(
            Filters=[{"Name": "group-id", "Values": group_ids}],
        )
        attached_instances = {
            interface.get("Attachment", {}).get("InstanceId")
            for page in interfaces for interface in page["NetworkInterfaces"]
        }
        if attached_instances != {resource.name}:
            raise HTTPException(status_code=409, detail="The security group is shared. CloudTrap only updates dedicated groups.")
        allow_instance_connect(ec2, group_ids[0], region)
    except EC2ProvisionError as e:
        raise HTTPException(status_code=502, detail=str(e)) from e
    except ClientError as e:
        detail = e.response.get("Error", {}).get("Message", str(e))
        raise HTTPException(status_code=502, detail=f"AWS could not enable EC2 Instance Connect: {detail}") from e

    if not cfg.get("instance_connect"):
        cfg["instance_connect"] = True
        resource.config_json = json.dumps(cfg)
        db.add(AuditLog(
            actor=user.username, action="update", resource_type="ec2", resource_id=resource.id,
            detail=f"Enabled EC2 Instance Connect browser SSH for '{resource.name}' ({group_ids[0]}).",
        ))
        db.commit()
    return {"message": "EC2 Instance Connect is enabled. In the AWS console, choose Connect → EC2 Instance Connect."}


# ── DELETE /api/ec2/{id} ──────────────────────────────────────
@router.delete("/{resource_id}")
def terminate_ec2_instance(
    resource_id: str,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
    user: User = Depends(authorize_rw),
):
    """Terminate an EC2 instance, clean up its security group, and mark deleted."""
    resource = get_own_resource(db, resource_id, user, "ec2", "EC2 resource not found")

    cfg = json.loads(resource.config_json) if resource.config_json else {}
    if cfg.get("imported"):  # not ours to terminate: just stop monitoring
        return _untrack(db, resource, user, "EC2 instance")
    region = cfg.get("region", "us-east-1")
    ec2 = get_aws_client("ec2", region_name=region)
    try:
        if cfg.get("termination_protection"):
            # Explicit delete from the dashboard is the one sanctioned way to lift protection.
            ec2.modify_instance_attribute(InstanceId=resource.name, DisableApiTermination={"Value": False})
        ec2.terminate_instances(InstanceIds=[resource.name])
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        if not code.startswith("InvalidInstanceID"):
            logger.error(f"Could not terminate {resource.name}: {e}")
            raise HTTPException(
                status_code=502,
                detail=f"AWS refused to terminate '{resource.name}': {e.response.get('Error', {}).get('Message', e)}",
            )

    # The security group can only be deleted once the instance is gone.
    background_tasks.add_task(
        _delete_security_group_when_ready, region, resource.name, f"{cfg.get('instance_name', '')}-sg"
    )

    resource.status = "deleted"

    audit = AuditLog(
        actor=user.username,
        action="delete",
        resource_type="ec2",
        resource_id=resource.id,
        detail=f"Terminated EC2 instance '{resource.name}'",
    )
    db.add(audit)
    db.commit()

    return {"message": f"Instance '{resource.name}' terminated successfully."}
