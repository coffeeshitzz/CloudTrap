"""
ec2_provisioner.py — Launches EC2 instances with hardened security configurations.

Security controls applied:
  1. Creates dedicated Security Group restricting SSH to allowed CIDRs (no 0.0.0.0/0)
  2. Ensures IAM Instance Profile exists
  3. Launches EC2 instance with:
     - Encrypted EBS volumes (gp3, Encrypted=True)
     - IMDSv2 enforced (HttpTokens='required', HttpPutResponseHopLimit=1)
     - Bound to hardened Security Group
     - Bound to IAM Instance Profile
     - Standard metadata tags
"""

from __future__ import annotations

import logging
import time
from botocore.exceptions import ClientError
from app.provisioners.aws_client import get_account_id, get_aws_client
from app.templates.ec2_template import RESTRICTED_EGRESS

logger = logging.getLogger(__name__)


class EC2ProvisionError(Exception):
    """Raised when an EC2 provisioning step fails."""
    pass


SSM_POLICY_ARN = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"


def _ensure_instance_profile(profile_name: str, ssm: bool = False) -> None:
    """Ensure the instance profile and default role exist in IAM (optionally with Session Manager access)."""
    iam = get_aws_client("iam")
    role_name = f"{profile_name}-role"

    assume_role_policy = """{
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole"
            }
        ]
    }"""

    try:
        iam.get_role(RoleName=role_name)
    except ClientError:
        try:
            iam.create_role(
                RoleName=role_name,
                AssumeRolePolicyDocument=assume_role_policy,
                Description="Default least-privilege role for secure EC2 instances",
            )
        except Exception as e:
            logger.warning(f"Could not create role {role_name}: {e}")

    try:
        iam.get_instance_profile(InstanceProfileName=profile_name)
    except ClientError:
        try:
            iam.create_instance_profile(InstanceProfileName=profile_name)
            iam.add_role_to_instance_profile(
                InstanceProfileName=profile_name,
                RoleName=role_name,
            )
        except Exception as e:
            logger.warning(f"Could not create instance profile {profile_name}: {e}")

    if ssm:
        try:
            iam.attach_role_policy(RoleName=role_name, PolicyArn=SSM_POLICY_ARN)
            logger.info(f"✓ Session Manager policy attached to {role_name}")
        except Exception as e:
            logger.warning(f"Could not attach the Session Manager policy to {role_name}: {e}")


def _default_subnet(ec2, instance_type: str) -> str:
    """
    Pick a subnet in the default VPC whose Availability Zone offers the instance type.
    Needed to launch without a public IP, because that requires an explicit network interface.
    """
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "isDefault", "Values": ["true"]}]).get("Vpcs", [])
    if not vpcs:
        raise EC2ProvisionError("No default VPC found in this region, so the instance subnet can't be selected automatically.")
    subnets = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpcs[0]["VpcId"]]}]).get("Subnets", [])
    if not subnets:
        raise EC2ProvisionError("The default VPC has no subnets.")
    try:
        offered = {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone",
                Filters=[{"Name": "instance-type", "Values": [instance_type]}],
            ).get("InstanceTypeOfferings", [])
        }
        subnets = [s for s in subnets if s["AvailabilityZone"] in offered] or subnets
    except ClientError:
        pass  # fall back to any subnet
    return sorted(subnets, key=lambda s: s["AvailabilityZone"])[0]["SubnetId"]


def _resolve_ami(ec2, ami_id: str) -> str:
    """
    Return a usable AMI id. AMI ids are region- and time-specific, so the
    hardcoded default usually does not exist in a real account. If the
    requested AMI is not found, fall back to the newest Amazon Linux 2023.
    """
    try:
        if ami_id and ec2.describe_images(ImageIds=[ami_id]).get("Images"):
            return ami_id
    except ClientError as e:
        logger.warning(f"AMI '{ami_id}' not usable ({e}); looking up latest Amazon Linux 2023")
    try:
        images = ec2.describe_images(
            Owners=["amazon"],
            Filters=[
                {"Name": "name", "Values": ["al2023-ami-2023*-x86_64"]},
                {"Name": "state", "Values": ["available"]},
                {"Name": "architecture", "Values": ["x86_64"]},
            ],
        ).get("Images", [])
        if images:
            latest = max(images, key=lambda i: i["CreationDate"])
            logger.info(f"Using AMI {latest['ImageId']} ({latest.get('Name')})")
            return latest["ImageId"]
    except ClientError as e:
        logger.warning(f"Could not look up a replacement AMI: {e}")
    return ami_id


def allow_instance_connect(ec2, group_id: str, region: str) -> None:
    """Add only the regional AWS-managed IPv4 service prefix list on TCP 22."""
    name = f"com.amazonaws.{region}.ec2-instance-connect"
    paginator = ec2.get_paginator("describe_managed_prefix_lists")
    prefix_ids = [
        entry["PrefixListId"]
        for page in paginator.paginate(Filters=[
            {"Name": "owner-id", "Values": ["AWS"]},
            {"Name": "prefix-list-name", "Values": [name]},
        ])
        for entry in page["PrefixLists"]
        if entry["OwnerId"] == "AWS" and entry["PrefixListName"] == name and entry["AddressFamily"] == "IPv4"
    ]
    if len(prefix_ids) != 1:
        raise EC2ProvisionError(f"Could not find the AWS-managed EC2 Instance Connect IPv4 prefix list for {region}.")

    try:
        ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[{
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "PrefixListIds": [{"PrefixListId": prefix_ids[0], "Description": "EC2 Instance Connect browser SSH"}],
        }])
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") != "InvalidPermission.Duplicate":
            raise


def create_ec2_instance(config: dict) -> dict:
    """
    Provision a hardened EC2 instance based on merged config.
    """
    instance_name = config["instance_name"]
    region = config.get("region", "us-east-1")
    ec2 = get_aws_client("ec2", region_name=region)
    allowed_cidrs = config.get("ssh_allowed_cidrs", ["10.0.0.0/16"])
    instance_type = config.get("instance_type", "t3.micro")
    ami_id = config.get("ami_id") or ""  # empty -> resolve latest Amazon Linux 2023
    sg_created = False
    sg_id = None
    profile_name = config.get("iam_instance_profile", "cp-ec2-profile")

    try:
        # Step 1: Create dedicated hardened Security Group
        # AWS rejects group names that start with "sg-"
        sg_name = f"{instance_name}-sg"
        logger.info(f"Setting up security group '{sg_name}' for instance '{instance_name}'")

        try:
            sg_resp = ec2.create_security_group(
                GroupName=sg_name,
                Description=f"Hardened security group for {instance_name}",
            )
            sg_id = sg_resp["GroupId"]
            sg_created = True
        except ClientError as e:
            if "InvalidGroup.Duplicate" in str(e):
                raise EC2ProvisionError(
                    f"A security group named '{sg_name}' already exists. "
                    "Choose a different instance name (it is already in use)."
                ) from e
            raise

        # Authorize SSH only for allowed CIDRs
        ip_permissions = []
        for cidr in allowed_cidrs:
            if cidr.strip():
                ip_permissions.append({
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": cidr.strip(), "Description": "Hardened SSH access"}],
                })

        if ip_permissions:
            try:
                ec2.authorize_security_group_ingress(
                    GroupId=sg_id,
                    IpPermissions=ip_permissions,
                )
                logger.info(f"✓ Security group '{sg_id}' ingress rules configured")
            except ClientError as e:
                # Ingress already exists
                if "InvalidPermission.Duplicate" not in str(e):
                    logger.warning(f"Ingress update note: {e}")

        if config.get("instance_connect"):
            allow_instance_connect(ec2, sg_id, region)

        # Step 1b: Restrict outbound traffic (remove allow-all egress, allow HTTPS/HTTP/DNS)
        if config.get("restrict_egress"):
            try:
                ec2.revoke_security_group_egress(
                    GroupId=sg_id,
                    IpPermissions=[{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
                )
            except ClientError as e:
                if "InvalidPermission.NotFound" not in str(e):
                    raise
            ec2.authorize_security_group_egress(
                GroupId=sg_id,
                IpPermissions=[
                    {
                        "IpProtocol": proto,
                        "FromPort": port,
                        "ToPort": port,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0", "Description": desc}],
                    }
                    for proto, port, desc in RESTRICTED_EGRESS
                ],
            )
            logger.info(f"✓ Egress on '{sg_id}' restricted to HTTPS/HTTP/DNS")

        # Step 2: Ensure Instance Profile
        if profile_name:
            _ensure_instance_profile(profile_name, ssm=config.get("ssm_session_manager", False))

        # Step 3: Launch Instance with IMDSv2 & Encrypted EBS
        tags = [
            {"Key": k, "Value": v}
            for k, v in config.get("tags", {}).items()
        ]

        run_args = {
            "ImageId": ami_id,
            "InstanceType": instance_type,
            "MinCount": 1,
            "MaxCount": 1,
            "SecurityGroupIds": [sg_id],
            "Monitoring": {"Enabled": bool(config.get("detailed_monitoring", False))},
            "BlockDeviceMappings": [
                {
                    "DeviceName": "/dev/xvda",
                    "Ebs": {
                        "VolumeSize": int(config.get("root_volume_gb", 20)),
                        "VolumeType": "gp3",
                        "Encrypted": config.get("encrypted_ebs", True),
                        "DeleteOnTermination": True,
                    },
                }
            ],
            "MetadataOptions": {
                "HttpTokens": "required" if config.get("imdsv2_required", True) else "optional",
                "HttpPutResponseHopLimit": 1,
                "HttpEndpoint": "enabled",
                "InstanceMetadataTags": "disabled",
            },
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": tags},
                {"ResourceType": "volume", "Tags": tags},
            ],
        }

        if config.get("termination_protection"):
            run_args["DisableApiTermination"] = True

        public_ip = config.get("assign_public_ip", True)
        if not public_ip or config.get("instance_connect"):
            # Attach the security group to the interface when setting public IPv4 explicitly.
            subnet_id = _default_subnet(ec2, instance_type)
            del run_args["SecurityGroupIds"]
            run_args["NetworkInterfaces"] = [
                {
                    "DeviceIndex": 0,
                    "SubnetId": subnet_id,
                    "AssociatePublicIpAddress": public_ip,
                    "Groups": [sg_id],
                    "DeleteOnTermination": True,
                }
            ]

        if profile_name:
            run_args["IamInstanceProfile"] = {"Name": profile_name}

        logger.info(f"Launching hardened EC2 instance '{instance_name}' ({instance_type})")
        run_args["ImageId"] = _resolve_ami(ec2, ami_id)

        # A freshly created instance profile can take a few seconds to propagate.
        resp = None
        for attempt in range(6):
            try:
                resp = ec2.run_instances(**run_args)
                break
            except ClientError as e:
                msg = str(e)
                if attempt < 5 and "InvalidParameterValue" in msg and "instance profile" in msg.lower():
                    logger.info("Instance profile not propagated yet, retrying...")
                    time.sleep(5)
                    continue
                raise
        instance_data = resp["Instances"][0]
        instance_id = instance_data["InstanceId"]
        account_id = get_account_id(region) or "unknown"
        arn = f"arn:aws:ec2:{region}:{account_id}:instance/{instance_id}"

        logger.info(f"✓ EC2 instance '{instance_id}' successfully launched with IMDSv2 and Encrypted EBS")

        return {
            "instance_id": instance_id,
            "instance_name": instance_name,
            "arn": arn,
            "security_group_id": sg_id,
            "region": region,
            "instance_type": instance_type,
        }

    except Exception as e:
        if sg_created and sg_id:
            try:
                ec2.delete_security_group(GroupId=sg_id)
                logger.info(f"Rolled back security group {sg_id}")
            except Exception as cleanup_err:
                logger.warning(f"Could not roll back security group {sg_id}: {cleanup_err}")
        if isinstance(e, EC2ProvisionError):
            raise
        logger.exception(f"Failed to provision EC2 instance: {e}")
        raise EC2ProvisionError(f"EC2 provisioning failed: {str(e)}") from e
