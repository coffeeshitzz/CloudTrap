"""
iam_provisioner.py — Provisions hardened IAM roles with least-privilege policies.

Steps:
  1. (optional) Ensure the shared permissions-boundary policy exists
  2. Create the role with its trust policy, tags and boundary
  3. Attach the inline least-privilege policy
  4. (optional) Create an EC2 instance profile for the role
Any failure rolls back everything created in this call.
"""

from __future__ import annotations

import json
import logging

from botocore.exceptions import ClientError

from app.provisioners.aws_client import get_account_id, get_aws_client
from app.templates.iam_template import BOUNDARY_NAME, boundary_policy_json, generate_trust_policy

logger = logging.getLogger(__name__)


class IAMProvisionError(Exception):
    """Raised when IAM provisioning fails."""
    pass


def _code(e: ClientError) -> str:
    return e.response.get("Error", {}).get("Code", "")


def ensure_boundary_policy(iam, account_id: str) -> str:
    """Create the shared permissions-boundary managed policy if it doesn't exist; return its ARN."""
    arn = f"arn:aws:iam::{account_id}:policy/{BOUNDARY_NAME}"
    try:
        iam.get_policy(PolicyArn=arn)
        return arn
    except ClientError as e:
        if _code(e) != "NoSuchEntity":
            raise
    iam.create_policy(
        PolicyName=BOUNDARY_NAME,
        PolicyDocument=boundary_policy_json(),
        Description="Maximum permissions for roles created by CloudTrap. Denies IAM, Organizations and account actions.",
        Tags=[{"Key": "ManagedBy", "Value": "SecureDashboard"}],
    )
    logger.info(f"✓ Created permissions boundary policy {BOUNDARY_NAME}")
    return arn


def remove_role(iam, role_name: str) -> None:
    """Fully delete a role: instance profiles, managed and inline policies, then the role."""
    for page in iam.get_paginator("list_instance_profiles_for_role").paginate(RoleName=role_name):
        for prof in page.get("InstanceProfiles", []):
            iam.remove_role_from_instance_profile(InstanceProfileName=prof["InstanceProfileName"], RoleName=role_name)
            if prof["InstanceProfileName"] == role_name:  # the one we created for this role
                iam.delete_instance_profile(InstanceProfileName=prof["InstanceProfileName"])
    for page in iam.get_paginator("list_attached_role_policies").paginate(RoleName=role_name):
        for pol in page.get("AttachedPolicies", []):
            iam.detach_role_policy(RoleName=role_name, PolicyArn=pol["PolicyArn"])
    for name in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
        iam.delete_role_policy(RoleName=role_name, PolicyName=name)
    iam.delete_role(RoleName=role_name)


def create_iam_role(config: dict) -> dict:
    """Provision a hardened IAM role with a least-privilege policy attached."""
    iam = get_aws_client("iam")
    role_name = config["role_name"]
    policy_doc = config["policy_document"]
    max_duration = config.get("max_session_duration", 3600)
    tags = [{"Key": k, "Value": v} for k, v in config.get("tags", {}).items()]
    account_id = get_account_id() or ""

    # Re-render the trust policy with the real account id (previews may use a placeholder).
    trust_policy = generate_trust_policy(
        config.get("service_principal", "ec2.amazonaws.com"),
        trust_type=config.get("trust_type", "service"),
        account_id=account_id,
        confused_deputy=config.get("confused_deputy", True),
        enforce_mfa=config.get("enforce_mfa", True),
    )

    role_created = False
    profile_created = False
    try:
        logger.info(f"Creating IAM role '{role_name}'")

        create_args = {
            "RoleName": role_name,
            "AssumeRolePolicyDocument": json.dumps(trust_policy),
            "Description": config.get("description") or "Least-privilege role created by CloudTrap",
            "MaxSessionDuration": max_duration,
            "Tags": tags,
        }
        if config.get("permissions_boundary"):
            create_args["PermissionsBoundary"] = ensure_boundary_policy(iam, account_id)

        try:
            resp = iam.create_role(**create_args)
        except ClientError as e:
            # Never overwrite a role we did not just create.
            if _code(e) == "EntityAlreadyExists":
                raise IAMProvisionError(
                    f"An IAM role named '{role_name}' already exists. Choose a different name."
                ) from e
            raise
        role_created = True
        role_arn = resp["Role"]["Arn"]

        policy_name = f"{role_name}-policy"
        logger.info(f"Attaching inline policy '{policy_name}' to '{role_name}'")
        iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(policy_doc))

        instance_profile_arn = None
        if config.get("create_instance_profile"):
            try:
                ip = iam.create_instance_profile(
                    InstanceProfileName=role_name,
                    Tags=[{"Key": "ManagedBy", "Value": "SecureDashboard"}],
                )
            except ClientError as e:
                if _code(e) == "EntityAlreadyExists":
                    raise IAMProvisionError(
                        f"An instance profile named '{role_name}' already exists. Choose a different role name."
                    ) from e
                raise
            profile_created = True
            iam.add_role_to_instance_profile(InstanceProfileName=role_name, RoleName=role_name)
            instance_profile_arn = ip["InstanceProfile"]["Arn"]

        logger.info(f"✓ IAM role '{role_name}' successfully provisioned with ARN: {role_arn}")
        return {
            "role_name": role_name,
            "arn": role_arn,
            "policy_name": policy_name,
            "policy_document": policy_doc,
            "trust_policy": trust_policy,
            "instance_profile_arn": instance_profile_arn,
        }

    except IAMProvisionError:
        raise
    except Exception as e:
        # Roll back so no half-configured role is left behind.
        if role_created:
            try:
                if profile_created:
                    iam.remove_role_from_instance_profile(InstanceProfileName=role_name, RoleName=role_name)
                    iam.delete_instance_profile(InstanceProfileName=role_name)
                remove_role(iam, role_name)
                logger.info(f"Rolled back partially created role '{role_name}'")
            except Exception as cleanup_err:
                logger.warning(f"Rollback of role '{role_name}' failed: {cleanup_err}")
        logger.exception(f"Failed to provision IAM role: {e}")
        raise IAMProvisionError(f"IAM provisioning failed: {str(e)}") from e
