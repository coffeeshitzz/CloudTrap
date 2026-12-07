terraform {
  required_version = ">= 1.3.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = var.project_name
      ManagedBy   = "Terraform"
      Environment = "Production"
    }
  }
}

data "aws_caller_identity" "current" {}

# ─────────────────────────────────────────────────────────────
# 1. CloudTrail S3 Bucket (Encrypted, Blocked Public Access)
# ─────────────────────────────────────────────────────────────
resource "aws_s3_bucket" "trail_logs" {
  bucket        = "${var.project_name}-cloudtrail-logs-${data.aws_caller_identity.current.account_id}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "trail_logs_block" {
  bucket                  = aws_s3_bucket.trail_logs.id
  block_public_acls       = true
  ignore_public_acls      = true
  block_public_policy     = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail_logs_encryption" {
  bucket = aws_s3_bucket.trail_logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_policy" "trail_bucket_policy" {
  bucket = aws_s3_bucket.trail_logs.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "AWSCloudTrailAclCheck"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:GetBucketAcl"
        Resource = aws_s3_bucket.trail_logs.arn
      },
      {
        Sid    = "AWSCloudTrailWrite"
        Effect = "Allow"
        Principal = {
          Service = "cloudtrail.amazonaws.com"
        }
        Action   = "s3:PutObject"
        Resource = "${aws_s3_bucket.trail_logs.arn}/AWSLogs/${data.aws_caller_identity.current.account_id}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl" = "bucket-owner-full-control"
          }
        }
      }
    ]
  })
}

# ─────────────────────────────────────────────────────────────
# 2. CloudTrail Trail
# ─────────────────────────────────────────────────────────────
resource "aws_cloudtrail" "security_trail" {
  name                          = "${var.project_name}-security-trail"
  s3_bucket_name                = aws_s3_bucket.trail_logs.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_logging                = true

  depends_on = [aws_s3_bucket_policy.trail_bucket_policy]
}

# ─────────────────────────────────────────────────────────────
# 3. SNS Topic for Security Alerts
# ─────────────────────────────────────────────────────────────
resource "aws_sns_topic" "alerts_topic" {
  name = "${var.project_name}-security-alerts"
}

resource "aws_sns_topic_subscription" "email_sub" {
  topic_arn = aws_sns_topic.alerts_topic.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# ─────────────────────────────────────────────────────────────
# 4. Lambda Function (Monitoring Engine)
# ─────────────────────────────────────────────────────────────
# The package holds the handler plus the dashboard's own detection rules, so the Lambda and the
# dashboard always evaluate events identically.
data "archive_file" "lambda_zip" {
  type        = "zip"
  output_path = "${path.module}/lambda_package.zip"

  source {
    content  = file("${path.module}/lambda_src/handler.py")
    filename = "handler.py"
  }

  source {
    content  = file("${path.module}/../backend/app/monitoring/rules.py")
    filename = "rules.py"
  }
}

resource "aws_iam_role" "lambda_role" {
  name = "${var.project_name}-monitoring-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Principal = {
          Service = "lambda.amazonaws.com"
        }
        Action = "sts:AssumeRole"
      }
    ]
  })
}

resource "aws_iam_policy" "lambda_policy" {
  name = "${var.project_name}-monitoring-lambda-policy"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = [
          "logs:CreateLogGroup",
          "logs:CreateLogStream",
          "logs:PutLogEvents"
        ]
        Resource = "arn:aws:logs:*:*:*"
      },
      {
        Effect = "Allow"
        Action = [
          "sns:Publish"
        ]
        Resource = aws_sns_topic.alerts_topic.arn
      }
    ]
  })
}

resource "aws_iam_role_policy_attachment" "lambda_attach" {
  role       = aws_iam_role.lambda_role.name
  policy_arn = aws_iam_policy.lambda_policy.arn
}

resource "aws_lambda_function" "monitor" {
  function_name    = "${var.project_name}-security-monitor"
  filename         = data.archive_file.lambda_zip.output_path
  source_code_hash = data.archive_file.lambda_zip.output_base64sha256
  role             = aws_iam_role.lambda_role.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.11"
  timeout          = 30

  environment {
    variables = {
      DASHBOARD_API_URL = var.dashboard_api_url
      INGEST_TOKEN      = var.ingest_token
      SNS_TOPIC_ARN     = aws_sns_topic.alerts_topic.arn
    }
  }
}

# ─────────────────────────────────────────────────────────────
# 5. EventBridge Rule & Target
# ─────────────────────────────────────────────────────────────
resource "aws_cloudwatch_event_rule" "security_events" {
  name        = "${var.project_name}-detect-security-regressions"
  description = "Routes risky AWS CloudTrail API calls to Lambda for security analysis"

  event_pattern = jsonencode({
    "source" : ["aws.s3", "aws.ec2", "aws.iam", "aws.cloudtrail"],
    "detail-type" : ["AWS API Call via CloudTrail"],
    "detail" : {
      # Keep in sync with MONITORED_EVENT_NAMES in backend/app/monitoring/rules.py
      "eventName" : [
        # S3: weakened, deleted or reconfigured
        "PutPublicAccessBlock", "DeleteBucketEncryption", "DeleteBucketLogging", "PutBucketLogging",
        "DeleteBucket", "DeleteBucketPolicy", "PutBucketVersioning",
        # EC2: opened up, weakened, stopped or terminated
        "AuthorizeSecurityGroupIngress", "TerminateInstances", "StopInstances", "ModifyInstanceMetadataOptions",
        # IAM: privilege changes
        "PutRolePolicy", "PutUserPolicy", "PutGroupPolicy", "CreatePolicy", "CreatePolicyVersion", "CreateAccessKey",
        "UpdateAssumeRolePolicy", "AttachRolePolicy", "AttachUserPolicy", "AttachGroupPolicy",
        "DeleteRole", "DeleteRolePermissionsBoundary",
        # Audit logging switched off
        "StopLogging", "DeleteTrail"
      ]
    }
  })
}

resource "aws_cloudwatch_event_target" "lambda_target" {
  rule      = aws_cloudwatch_event_rule.security_events.name
  target_id = "SecurityMonitorLambdaTarget"
  arn       = aws_lambda_function.monitor.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowExecutionFromEventBridge"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.monitor.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.security_events.arn
}
