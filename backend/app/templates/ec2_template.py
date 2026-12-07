"""
ec2_template.py — Hardened EC2 instance configuration template.

Controls (see catalog.py for the user-facing list):
  ✔ IMDSv2 required, hop limit 1, instance tags hidden from metadata
  ✔ Encrypted gp3 root volume, deleted with the instance
  ✔ Dedicated security group; SSH never open to the internet
  ✔ Optional egress restriction (HTTPS / HTTP / DNS only)
  ✔ Optional private-only networking (no public IP)
  ✔ IAM instance profile (+ Session Manager) instead of stored keys
  ✔ Optional termination protection and detailed monitoring
  ✔ Mandatory governance tags
"""

from __future__ import annotations

from app.schemas.ec2 import EC2CreateRequest
from app.templates.catalog import score_controls

EC2_SECURE_DEFAULTS = {
    "instance_type": "t3.micro",
    "encrypted_ebs": True,
    "imdsv2_required": True,
    "iam_instance_profile": "cp-ec2-profile",
    "ssh_allowed_cidrs": ["10.0.0.0/16"],
    "tags": {"ManagedBy": "SecureDashboard"},
}

# Outbound rules used when restrict_egress is on: (protocol, port, description)
RESTRICTED_EGRESS = [
    ("tcp", 443, "HTTPS out"),
    ("tcp", 80, "HTTP out (package mirrors)"),
    ("tcp", 53, "DNS over TCP"),
    ("udp", 53, "DNS over UDP"),
]


def build_merged_ec2_config(request: EC2CreateRequest) -> dict:
    """Merge user input with EC2 hardened defaults."""
    config = {**EC2_SECURE_DEFAULTS}

    config["template"] = request.template
    config["instance_name"] = request.instance_name
    config["region"] = request.region
    config["instance_type"] = request.instance_type
    config["ami_id"] = request.ami_id
    config["ssh_allowed_cidrs"] = list(request.ssh_allowed_cidrs)
    config["encrypted_ebs"] = request.encrypted_ebs
    config["imdsv2_required"] = request.imdsv2_required
    config["iam_instance_profile"] = request.iam_instance_profile
    config["assign_public_ip"] = request.assign_public_ip
    config["instance_connect"] = request.instance_connect
    config["ssm_session_manager"] = request.ssm_session_manager
    config["detailed_monitoring"] = request.detailed_monitoring
    config["termination_protection"] = request.termination_protection
    config["restrict_egress"] = request.restrict_egress
    config["root_volume_gb"] = request.root_volume_gb
    config["data_classification"] = request.data_classification
    config["environment"] = request.environment
    config["owner"] = request.owner

    merged_tags = {**EC2_SECURE_DEFAULTS["tags"], **request.tags}
    merged_tags["Name"] = request.instance_name
    merged_tags["Environment"] = request.environment
    merged_tags["DataClassification"] = request.data_classification
    if request.owner.strip():
        merged_tags["Owner"] = request.owner.strip()
    config["tags"] = merged_tags

    config["security_score"] = score_controls("ec2", config)
    return config
