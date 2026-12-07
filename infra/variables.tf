variable "aws_region" {
  type        = string
  default     = "us-east-1"
  description = "AWS region for deployment"
}

variable "project_name" {
  type        = string
  default     = "secure-aws-dashboard"
  description = "Project name prefix for resource naming"
}

variable "dashboard_api_url" {
  type        = string
  default     = "http://localhost:8000"
  description = "Endpoint of the dashboard API where alerts are ingested"
}

variable "alert_email" {
  type        = string
  default     = "admin@example.com"
  description = "Email address for SNS security alert notifications"
}

variable "ingest_token" {
  type        = string
  sensitive   = true
  description = "Shared secret the Lambda sends (X-Ingest-Token) to post alerts. Must equal ALERT_INGEST_TOKEN on the dashboard backend. Generate with: python -c \"import secrets; print(secrets.token_urlsafe(32))\""
}
