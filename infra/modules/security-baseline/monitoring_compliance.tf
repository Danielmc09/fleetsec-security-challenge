resource "aws_sns_topic" "security_alerts" {
  name              = "${var.project_name}-security-alerts-${var.environment}"
  kms_master_key_id = aws_kms_key.service_cmk["s3"].arn
}

resource "aws_cloudwatch_log_group" "cloudtrail_logs" {
  name              = "/aws/cloudtrail/${var.project_name}-${var.environment}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service_cmk["s3"].arn
}

resource "aws_iam_role" "cloudtrail_cw_role" {
  name = "${var.project_name}-cloudtrail-cw-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "cloudtrail_cw_policy" {
  name = "${var.project_name}-cloudtrail-cw-policy"
  role = aws_iam_role.cloudtrail_cw_role.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.cloudtrail_logs.arn}:*"
    }]
  })
}

resource "aws_cloudtrail" "fleetsec_trail" {
  name                          = "${var.project_name}-org-trail-${var.environment}"
  s3_bucket_name                = aws_s3_bucket.audit_logs_worm.id
  include_global_service_events = true
  is_multi_region_trail         = true
  enable_log_file_validation    = true
  kms_key_id                    = aws_kms_key.service_cmk["s3"].arn
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.cloudtrail_logs.arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.cloudtrail_cw_role.arn
}

locals {
  cis_metric_alarms = {
    root_login = {
      pattern     = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
      description = "Alerta CIS 3.3: Inicio de sesion con cuenta Root"
    }
    iam_changes = {
      pattern     = "{ ($.eventName = DeleteGroupPolicy) || ($.eventName = DeleteRolePolicy) || ($.eventName = DeleteUserPolicy) || ($.eventName = PutGroupPolicy) || ($.eventName = PutRolePolicy) || ($.eventName = PutUserPolicy) || ($.eventName = CreatePolicy) || ($.eventName = DeletePolicy) || ($.eventName = AttachRolePolicy) || ($.eventName = AttachUserPolicy) || ($.eventName = CreateLoginProfile) }"
      description = "Alerta CIS 3.4: Cambios en politicas o usuarios IAM"
    }
    sg_changes = {
      pattern     = "{ ($.eventName = AuthorizeSecurityGroupIngress) || ($.eventName = AuthorizeSecurityGroupEgress) || ($.eventName = RevokeSecurityGroupIngress) || ($.eventName = RevokeSecurityGroupEgress) || ($.eventName = CreateSecurityGroup) || ($.eventName = DeleteSecurityGroup) }"
      description = "Alerta CIS 3.10: Cambios en Security Groups"
    }
    disable_key_rotation = {
      pattern     = "{ ($.eventSource = kms.amazonaws.com) && (($.eventName = DisableKey) || ($.eventName = ScheduleKeyDeletion) || ($.eventName = DisableKeyRotation)) }"
      description = "Alerta CIS 3.7: Deshabilitacion o eliminacion de CMK KMS"
    }
  }
}

resource "aws_cloudwatch_log_metric_filter" "cis_filters" {
  for_each       = local.cis_metric_alarms
  name           = "${var.project_name}-${each.key}-filter"
  pattern        = each.value.pattern
  log_group_name = aws_cloudwatch_log_group.cloudtrail_logs.name

  metric_transformation {
    name      = "${var.project_name}_${each.key}_count"
    namespace = "FleetSec/SecurityMetrics"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "cis_alarms" {
  for_each            = local.cis_metric_alarms
  alarm_name          = "${var.project_name}-${each.key}-alarm"
  alarm_description   = each.value.description
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = "${var.project_name}_${each.key}_count"
  namespace           = "FleetSec/SecurityMetrics"
  period              = 300
  statistic           = "Sum"
  threshold           = 1
  alarm_actions       = [aws_sns_topic.security_alerts.arn]
}

resource "aws_iam_role" "config_role" {
  name = "${var.project_name}-aws-config-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "config.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "config_role_managed" {
  role       = aws_iam_role.config_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWS_ConfigRole"
}

resource "aws_config_configuration_recorder" "fleetsec_recorder" {
  name     = "${var.project_name}-config-recorder"
  role_arn = aws_iam_role.config_role.arn

  recording_group {
    all_supported                 = true
    include_global_resource_types = true
  }
}

resource "aws_config_delivery_channel" "fleetsec_delivery" {
  name           = "${var.project_name}-config-delivery"
  s3_bucket_name = aws_s3_bucket.audit_logs_worm.id
  depends_on     = [aws_config_configuration_recorder.fleetsec_recorder]
}

resource "aws_config_configuration_recorder_status" "fleetsec_recorder_status" {
  name       = aws_config_configuration_recorder.fleetsec_recorder.name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.fleetsec_delivery]
}

locals {
  config_managed_rules = {
    "cloudtrail-enabled"               = "CLOUD_TRAIL_ENABLED"
    "encrypted-volumes"                = "ENCRYPTED_VOLUMES"
    "guardduty-enabled-centralized"    = "GUARDDUTY_ENABLED_CENTRALIZED"
    "s3-bucket-public-read-prohibited" = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    "iam-password-policy"              = "IAM_PASSWORD_POLICY"
    "root-account-mfa-enabled"         = "ROOT_ACCOUNT_MFA_ENABLED"
    "iam-root-access-key-check"        = "IAM_ROOT_ACCESS_KEY_CHECK"
  }
}

resource "aws_config_config_rule" "baseline_rules" {
  for_each = local.config_managed_rules
  name     = "${var.project_name}-${each.key}"

  source {
    owner             = "AWS"
    source_identifier = each.value
  }

  depends_on = [aws_config_configuration_recorder_status.fleetsec_recorder_status]
}

# GuardDuty single-region (us-east-1): Floci (emulador AWS local usado en este repo) no soporta
# multiples providers/regiones, por lo que no se agrega un detector multi-region real aqui para
# no romper `terraform validate` contra Floci. Ver docs/adr/ADR-006-alcance-guardduty-securityhub.md.
resource "aws_guardduty_detector" "fleetsec_gd" {
  enable = true
}

resource "aws_guardduty_detector_feature" "s3_protection" {
  detector_id = aws_guardduty_detector.fleetsec_gd.id
  name        = "S3_DATA_EVENTS"
  status      = "ENABLED"
}

resource "aws_guardduty_detector_feature" "malware_protection" {
  detector_id = aws_guardduty_detector.fleetsec_gd.id
  name        = "EBS_MALWARE_PROTECTION"
  status      = "ENABLED"
}

resource "aws_cloudwatch_event_rule" "guardduty_high_findings" {
  name        = "${var.project_name}-guardduty-high-findings"
  description = "Enruta hallazgos GuardDuty HIGH/CRITICAL (>= 7.0) a SNS"
  event_pattern = jsonencode({
    source      = ["aws.guardduty"]
    detail-type = ["GuardDuty Finding"]
    detail = {
      severity = [{ numeric = [">=", 7] }]
    }
  })
}

resource "aws_cloudwatch_event_target" "guardduty_to_sns" {
  rule      = aws_cloudwatch_event_rule.guardduty_high_findings.name
  target_id = "SendToSecuritySNS"
  arn       = aws_sns_topic.security_alerts.arn
}

resource "aws_securityhub_account" "fleetsec_sh" {}

resource "aws_securityhub_standards_subscription" "fsbp" {
  standards_arn = "arn:aws:securityhub:${data.aws_region.current.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.fleetsec_sh]
}

resource "aws_securityhub_standards_subscription" "cis_v14" {
  standards_arn = "arn:aws:securityhub:${data.aws_region.current.region}::standards/cis-aws-foundations-benchmark/v/1.4.0"
  depends_on    = [aws_securityhub_account.fleetsec_sh]
}
