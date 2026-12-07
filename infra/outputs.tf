output "cloudtrail_arn" {
  value       = aws_cloudtrail.security_trail.arn
  description = "ARN of the monitoring CloudTrail trail"
}

output "cloudtrail_s3_bucket" {
  value       = aws_s3_bucket.trail_logs.bucket
  description = "S3 bucket storing CloudTrail audit logs"
}

output "eventbridge_rule_name" {
  value       = aws_cloudwatch_event_rule.security_events.name
  description = "Name of the EventBridge rule detecting risky API events"
}

output "lambda_function_name" {
  value       = aws_lambda_function.monitor.function_name
  description = "Name of the security detection Lambda function"
}

output "sns_topic_arn" {
  value       = aws_sns_topic.alerts_topic.arn
  description = "ARN of the SNS topic for real-time security alerts"
}
