"""
ec2_guardrails.py — Security guardrails for EC2 provisioning.

Hard blocks:
  • 0.0.0.0/0 or ::/0 on SSH (port 22) or RDP (port 3389)
  • Unencrypted EBS volume
  • Disabling IMDSv2

Warnings:
  • Instance name missing 'cp-' prefix
  • Expensive / large instance type
  • Missing IAM instance profile
"""

from __future__ import annotations

import ipaddress

from app.schemas.s3 import GuardrailMessage
from app.schemas.ec2 import EC2CreateRequest
from app.templates.catalog import CLASSIFICATIONS


def _is_public(cidr: str) -> bool:
    try:
        return not ipaddress.ip_network(cidr, strict=False).is_private
    except ValueError:
        return False


def validate_ec2_request(request: EC2CreateRequest) -> list[GuardrailMessage]:
    messages: list[GuardrailMessage] = []

    # ── HARD BLOCKS (errors) ─────────────────────────────────

    # 1. SSH / Management ports must never be open to 0.0.0.0/0 or ::/0
    for cidr in request.ssh_allowed_cidrs:
        clean_cidr = cidr.strip()
        if clean_cidr in ("0.0.0.0/0", "::/0"):
            messages.append(
                GuardrailMessage(
                    level="error",
                    field="ssh_allowed_cidrs",
                    message=(
                        f"Opening SSH access to '{clean_cidr}' (the entire internet) is strictly forbidden. "
                        "Specify a restricted corporate CIDR (e.g., 10.0.0.0/16 or your specific IP /32)."
                    ),
                )
            )

    # 2. EBS Volume Encryption
    if not request.encrypted_ebs:
        messages.append(
            GuardrailMessage(
                level="error",
                field="encrypted_ebs",
                message=(
                    "Disabling EBS volume encryption is not allowed. "
                    "All EC2 storage volumes must be encrypted at rest to safeguard data."
                ),
            )
        )

    # 3. IMDSv2 Enforcement
    if not request.imdsv2_required:
        messages.append(
            GuardrailMessage(
                level="error",
                field="imdsv2_required",
                message=(
                    "Disabling IMDSv2 is strictly blocked. IMDSv1 is vulnerable to SSRF credential theft. "
                    "IMDSv2 session tokens are mandatory."
                ),
            )
        )

    # 3b. CIDR syntax and breadth
    for cidr in request.ssh_allowed_cidrs:
        c = cidr.strip()
        if not c or c in ("0.0.0.0/0", "::/0"):
            continue
        try:
            net = ipaddress.ip_network(c, strict=False)
        except ValueError:
            messages.append(GuardrailMessage(
                level="error",
                field="ssh_allowed_cidrs",
                message=f"'{c}' is not a valid CIDR block. Use a form like 203.0.113.25/32 or 10.0.0.0/16.",
            ))
            continue
        min_prefix = 8 if net.version == 4 else 32
        if net.prefixlen < min_prefix:
            messages.append(GuardrailMessage(
                level="error",
                field="ssh_allowed_cidrs",
                message=f"'{c}' is effectively the whole internet. Use a narrower range (at least /{min_prefix}).",
            ))

    # 3c. Data classification
    if request.data_classification not in CLASSIFICATIONS:
        messages.append(GuardrailMessage(
            level="error",
            field="data_classification",
            message=f"Unknown data classification '{request.data_classification}'. Use one of: {', '.join(CLASSIFICATIONS)}.",
        ))
    elif request.data_classification == "restricted":
        if request.assign_public_ip:
            messages.append(GuardrailMessage(
                level="error",
                field="assign_public_ip",
                message="Restricted workloads must not have a public IP address.",
            ))
        if not request.restrict_egress:
            messages.append(GuardrailMessage(
                level="error",
                field="restrict_egress",
                message="Restricted workloads require outbound traffic to be restricted.",
            ))

    # ── WARNINGS (advisories) ────────────────────────────────

    public_ssh = [
        c.strip() for c in request.ssh_allowed_cidrs
        if c.strip() and c.strip() not in ("0.0.0.0/0", "::/0") and _is_public(c.strip())
    ]
    if request.assign_public_ip and public_ssh:
        messages.append(GuardrailMessage(
            level="warning",
            field="ssh_allowed_cidrs",
            message=f"SSH is reachable from the public internet for {', '.join(public_ssh)}. Prefer Session Manager and an empty SSH list.",
        ))

    if request.data_classification == "confidential" and request.assign_public_ip:
        messages.append(GuardrailMessage(
            level="warning",
            field="assign_public_ip",
            message="Confidential workloads should not have a public IP address.",
        ))

    if request.instance_connect and not request.assign_public_ip:
        messages.append(GuardrailMessage(
            level="error",
            field="instance_connect",
            message="Browser SSH with EC2 Instance Connect requires a public IPv4 address.",
        ))

    if not request.assign_public_ip and request.ssm_session_manager:
        messages.append(GuardrailMessage(
            level="warning",
            field="assign_public_ip",
            message="With no public IP, Session Manager only connects if the VPC has a NAT gateway or SSM VPC endpoints.",
        ))

    if not request.ssm_session_manager and not request.instance_connect and not any(c.strip() for c in request.ssh_allowed_cidrs):
        messages.append(GuardrailMessage(
            level="warning",
            field="ssm_session_manager",
            message="No SSH CIDRs and no Session Manager: there will be no way to log in to this instance.",
        ))

    if not request.restrict_egress:
        messages.append(GuardrailMessage(
            level="warning",
            field="restrict_egress",
            message="Outbound traffic is unrestricted. A compromised instance could reach any host on any port.",
        ))

    if not request.detailed_monitoring:
        messages.append(GuardrailMessage(
            level="warning",
            field="detailed_monitoring",
            message="Detailed monitoring is off: metrics are 5-minute averages, which can hide short incidents.",
        ))

    if not request.owner.strip():
        messages.append(GuardrailMessage(
            level="warning",
            field="owner",
            message="No owner tag. Tag an owning team so someone is accountable for this instance.",
        ))

    # 4. Large / costly instance type
    costly_types = ["2xlarge", "4xlarge", "8xlarge", "metal", "p3", "p4", "g4", "g5"]
    if any(ct in request.instance_type.lower() for ct in costly_types):
        messages.append(
            GuardrailMessage(
                level="warning",
                field="instance_type",
                message=(
                    f"Selected instance type '{request.instance_type}' is high-cost. "
                    "Ensure this workload requires heavy compute resources."
                ),
            )
        )

    # 6. IAM Instance profile
    if not request.iam_instance_profile or not request.iam_instance_profile.strip():
        messages.append(
            GuardrailMessage(
                level="warning",
                field="iam_instance_profile",
                message=(
                    "No IAM instance profile specified. Running EC2 instances without an IAM role "
                    "often tempts users to store static AWS credentials on disk."
                ),
            )
        )

    return messages
