"""
handler.py — AWS Lambda function for event-driven security monitoring.

Triggered by EventBridge whenever CloudTrail records a relevant AWS API call (someone weakened
a security setting, deleted or terminated something, ...). It runs the SAME detection rules as
the dashboard — rules.py is copied from backend/app/monitoring/rules.py when Terraform builds
the package, so the two can never drift apart — then:
  1. posts each alert to the dashboard (POST /api/alerts/, authenticated with INGEST_TOKEN), and
  2. publishes it to Amazon SNS for email / chat notification.
"""

from __future__ import annotations

import json
import os
import urllib.request

import boto3

from rules import evaluate_event  # packaged next to this file by Terraform

DASHBOARD_API_URL = os.environ.get("DASHBOARD_API_URL", "http://localhost:8000")
SNS_TOPIC_ARN = os.environ.get("SNS_TOPIC_ARN", "")
# Shared secret the dashboard requires on POST /api/alerts/ (its ALERT_INGEST_TOKEN setting).
INGEST_TOKEN = os.environ.get("INGEST_TOKEN", "")

sns_client = boto3.client("sns") if SNS_TOPIC_ARN else None


def post_alert_to_dashboard(alert: dict, raw_event: dict):
    payload = {
        "rule_name": alert["rule_name"],
        "severity": alert["severity"],
        "detail": alert["detail"],
        "raw_event_json": json.dumps(raw_event),
    }
    try:
        url = f"{DASHBOARD_API_URL.rstrip('/')}/api/alerts/"
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Ingest-Token": INGEST_TOKEN},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as response:
            return response.status
    except Exception as e:
        print(f"Warning: Could not post alert to dashboard API at {DASHBOARD_API_URL}: {e}")
        return None


def publish_sns_alert(alert: dict):
    if not sns_client or not SNS_TOPIC_ARN:
        return
    try:
        subject = f"[{alert['severity'].upper()}] AWS security change detected: {alert['rule_name']}"
        message = (
            f"Rule: {alert['rule_name']}\n"
            f"Severity: {alert['severity'].upper()}\n"
            f"Detail: {alert['detail']}\n\n"
            f"Review or auto-remediate in the CloudTrap dashboard (Monitoring)."
        )
        sns_client.publish(TopicArn=SNS_TOPIC_ARN, Subject=subject[:100], Message=message)
    except Exception as e:
        print(f"Warning: Could not publish alert to SNS: {e}")


def lambda_handler(event, context):
    """EventBridge passes the CloudTrail event inside event['detail']."""
    detail = event.get("detail", event)
    alerts = evaluate_event(detail)
    for alert in alerts:
        post_alert_to_dashboard(alert, detail)
        publish_sns_alert(alert)
    return {
        "statusCode": 200,
        "alerts_count": len(alerts),
        "alerts": [{k: v for k, v in a.items() if k != "raw_event"} for a in alerts],
    }
