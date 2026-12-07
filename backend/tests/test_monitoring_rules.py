"""
test_monitoring_rules.py — Unit tests for the detection rule engine.

Each test creates a fake CloudTrail event and verifies that the
correct rule fires (or doesn't fire).
"""

import json
from app.monitoring.rules import (
    check_s3_public_access_disabled,
    check_sg_open_to_world,
    check_iam_wildcard_policy,
    check_encryption_logging_off,
    check_privileged_key_created,
    evaluate_event,
)


# ── S3 Public Access Disabled ────────────────────────────────
class TestS3PublicAccessDisabled:

    def test_detects_weakened_public_access(self):
        """Should fire when any BlockPublicAccess field is False."""
        event = {
            "eventName": "PutPublicAccessBlock",
            "requestParameters": {
                "bucketName": "cp-test",
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            },
        }
        result = check_s3_public_access_disabled(event)
        assert result is not None
        assert result["rule_name"] == "s3_public_access_disabled"
        assert result["severity"] == "critical"
        assert "BlockPublicAcls" in result["detail"]

    def test_ignores_all_true(self):
        """Should NOT fire when all fields are True (secure state)."""
        event = {
            "eventName": "PutPublicAccessBlock",
            "requestParameters": {
                "bucketName": "cp-test",
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            },
        }
        assert check_s3_public_access_disabled(event) is None

    def test_ignores_unrelated_event(self):
        """Should NOT fire for unrelated events."""
        event = {"eventName": "CreateBucket", "requestParameters": {}}
        assert check_s3_public_access_disabled(event) is None


# ── Security Group Open to World ─────────────────────────────
class TestSGOpenToWorld:

    def test_detects_ssh_open(self):
        """Should fire when port 22 is opened to 0.0.0.0/0."""
        event = {
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-12345",
                "ipPermissions": {
                    "items": [
                        {
                            "fromPort": 22,
                            "toPort": 22,
                            "ipRanges": {
                                "items": [{"cidrIp": "0.0.0.0/0"}]
                            },
                        }
                    ]
                },
            },
        }
        result = check_sg_open_to_world(event)
        assert result is not None
        assert result["severity"] == "critical"
        assert "22" in result["detail"]

    def test_detects_rdp_open(self):
        """Should fire when port 3389 is opened to 0.0.0.0/0."""
        event = {
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-99999",
                "ipPermissions": {
                    "items": [
                        {
                            "fromPort": 3389,
                            "toPort": 3389,
                            "ipRanges": {
                                "items": [{"cidrIp": "0.0.0.0/0"}]
                            },
                        }
                    ]
                },
            },
        }
        result = check_sg_open_to_world(event)
        assert result is not None
        assert "3389" in result["detail"]

    def test_ignores_restricted_cidr(self):
        """Should NOT fire when port 22 is opened to a specific IP."""
        event = {
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-12345",
                "ipPermissions": {
                    "items": [
                        {
                            "fromPort": 22,
                            "toPort": 22,
                            "ipRanges": {
                                "items": [{"cidrIp": "10.0.0.0/8"}]
                            },
                        }
                    ]
                },
            },
        }
        assert check_sg_open_to_world(event) is None

    def test_ignores_safe_port(self):
        """Should NOT fire when port 443 (HTTPS) is opened to 0.0.0.0/0."""
        event = {
            "eventName": "AuthorizeSecurityGroupIngress",
            "requestParameters": {
                "groupId": "sg-12345",
                "ipPermissions": {
                    "items": [
                        {
                            "fromPort": 443,
                            "toPort": 443,
                            "ipRanges": {
                                "items": [{"cidrIp": "0.0.0.0/0"}]
                            },
                        }
                    ]
                },
            },
        }
        assert check_sg_open_to_world(event) is None


# ── IAM Wildcard Policy ──────────────────────────────────────
class TestIAMWildcardPolicy:

    def test_detects_star_star_policy(self):
        """Should fire when Action=* and Resource=* with Allow."""
        event = {
            "eventName": "PutUserPolicy",
            "requestParameters": {
                "userName": "admin-user",
                "policyDocument": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": "*",
                        "Resource": "*",
                    }],
                }),
            },
        }
        result = check_iam_wildcard_policy(event)
        assert result is not None
        assert result["severity"] == "critical"
        assert "God-mode" in result["detail"]

    def test_ignores_scoped_policy(self):
        """Should NOT fire for a properly scoped policy."""
        event = {
            "eventName": "PutUserPolicy",
            "requestParameters": {
                "userName": "readonly-user",
                "policyDocument": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::my-bucket/*",
                    }],
                }),
            },
        }
        assert check_iam_wildcard_policy(event) is None

    def test_ignores_deny_star(self):
        """Should NOT fire for Deny statements (even with *)."""
        event = {
            "eventName": "PutUserPolicy",
            "requestParameters": {
                "userName": "restricted",
                "policyDocument": json.dumps({
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Deny",
                        "Action": "*",
                        "Resource": "*",
                    }],
                }),
            },
        }
        assert check_iam_wildcard_policy(event) is None


# ── Encryption / Logging Off ─────────────────────────────────
class TestEncryptionLoggingOff:

    def test_detects_encryption_removed(self):
        """Should fire when DeleteBucketEncryption is called."""
        event = {
            "eventName": "DeleteBucketEncryption",
            "requestParameters": {"bucketName": "cp-test"},
        }
        result = check_encryption_logging_off(event)
        assert result is not None
        assert result["severity"] == "high"

    def test_detects_logging_disabled(self):
        """Should fire when PutBucketLogging has no LoggingEnabled."""
        event = {
            "eventName": "PutBucketLogging",
            "requestParameters": {
                "bucketName": "cp-test",
                "BucketLoggingStatus": {},  # Empty = logging disabled
            },
        }
        result = check_encryption_logging_off(event)
        assert result is not None
        assert "logging" in result["detail"].lower()


# ── Privileged Key Created ───────────────────────────────────
class TestPrivilegedKeyCreated:

    def test_detects_key_creation(self):
        """Should fire for any CreateAccessKey event."""
        event = {
            "eventName": "CreateAccessKey",
            "requestParameters": {"userName": "admin-user"},
        }
        result = check_privileged_key_created(event)
        assert result is not None
        assert result["severity"] == "high"
        assert "admin-user" in result["detail"]


# ── Master Dispatcher ────────────────────────────────────────
class TestEvaluateEvent:

    def test_returns_empty_for_safe_event(self):
        """Safe events should produce no alerts."""
        event = {"eventName": "DescribeBuckets", "requestParameters": {}}
        alerts = evaluate_event(event)
        assert alerts == []

    def test_returns_alert_for_risky_event(self):
        """Risky events should produce one or more alerts."""
        event = {
            "eventName": "PutPublicAccessBlock",
            "requestParameters": {
                "bucketName": "cp-test",
                "PublicAccessBlockConfiguration": {
                    "BlockPublicAcls": False,
                    "IgnorePublicAcls": False,
                    "BlockPublicPolicy": False,
                    "RestrictPublicBuckets": False,
                },
            },
        }
        alerts = evaluate_event(event)
        assert len(alerts) == 1
        assert alerts[0]["rule_name"] == "s3_public_access_disabled"
