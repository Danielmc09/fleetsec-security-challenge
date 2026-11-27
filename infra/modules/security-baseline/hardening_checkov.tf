resource "aws_default_security_group" "default" {
  vpc_id = aws_vpc.fleetsec_vpc.id
}

resource "aws_s3_bucket_public_access_block" "telemetry_pab" {
  bucket                  = aws_s3_bucket.telemetry_data.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_public_access_block" "audit_logs_pab" {
  bucket                  = aws_s3_bucket.audit_logs_worm.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_cloudwatch_log_group" "alb_waf_logs" {
  name              = "aws-waf-logs-${var.project_name}-alb-${var.environment}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service_cmk["s3"].arn
}

resource "aws_wafv2_web_acl_logging_configuration" "alb_waf_logging" {
  log_destination_configs = [aws_cloudwatch_log_group.alb_waf_logs.arn]
  resource_arn            = aws_wafv2_web_acl.alb_waf.arn
}

resource "aws_cloudwatch_log_group" "cf_waf_logs" {
  name              = "aws-waf-logs-${var.project_name}-cf-${var.environment}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service_cmk["s3"].arn
}

resource "aws_wafv2_web_acl_logging_configuration" "cf_waf_logging" {
  log_destination_configs = [aws_cloudwatch_log_group.cf_waf_logs.arn]
  resource_arn            = aws_wafv2_web_acl.cloudfront_waf.arn
}
