data "aws_region" "current" {}

# Política de contraseñas IAM: 14 chars, rotación 90 días, sin reutilización de últimas 24
resource "aws_iam_account_password_policy" "fleetsec_strict" {
  minimum_password_length        = 14
  require_lowercase_characters   = true
  require_uppercase_characters   = true
  require_numbers                = true
  require_symbols                = true
  allow_users_to_change_password = true
  max_password_age               = 90
  password_reuse_prevention      = 24
}

# CMKs por servicio (RDS, S3, ECS) con rotación anual y sin Principal AWS "*"
locals {
  kms_services = toset(["rds", "s3", "ecs"])
}

resource "aws_kms_key" "service_cmk" {
  for_each                = local.kms_services
  description             = "FleetSec ${each.key} CMK con rotación anual"
  enable_key_rotation     = true
  rotation_period_in_days = 365
  deletion_window_in_days = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "EnableRootAccountManagement"
        Effect = "Allow"
        Principal = {
          AWS = "arn:aws:iam::${var.aws_account_id}:root"
        }
        Action   = "kms:*"
        Resource = "*"
      },
      {
        Sid    = "AllowScopedServiceUsage"
        Effect = "Allow"
        Principal = {
          Service = "${each.key}.amazonaws.com"
        }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:DescribeKey"
        ]
        Resource = "*"
      }
    ]
  })

  tags = {
    Name        = "${var.project_name}-${each.key}-cmk-${var.environment}"
    Environment = var.environment
  }
}

resource "aws_kms_alias" "service_cmk_alias" {
  for_each      = local.kms_services
  name          = "alias/${var.project_name}-${each.key}-${var.environment}"
  target_key_id = aws_kms_key.service_cmk[each.key].key_id
}

# Rol IAM de ejecución y tarea ECS con permisos mínimos (sin AdministratorAccess ni "*")
data "aws_iam_policy_document" "ecs_task_assume_role" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "ecs_telemetry_task_role" {
  name               = "${var.project_name}-ecs-telemetry-task-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_task_assume_role.json
}

# Log group de la tarea ECS, cifrado con la CMK "ecs" (deja la clave en uso real, no huérfana)
resource "aws_cloudwatch_log_group" "ecs_telemetry_logs" {
  name              = "/ecs/${var.project_name}-telemetry-${var.environment}"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service_cmk["ecs"].arn
}

# Password del master user de RDS, generado y guardado solo en el secreto (nunca en el state plano del .tf)
resource "random_password" "rds" {
  length           = 32
  special          = true
  override_special = "!#$%&*()-_=+[]{}<>:?"
}

# Secreto RDS en Secrets Manager con rotación de 30 días
resource "aws_secretsmanager_secret" "rds_credentials" {
  name                    = "${var.project_name}/${var.environment}/rds-credentials"
  kms_key_id              = aws_kms_key.service_cmk["rds"].arn
  recovery_window_in_days = 30
}

resource "aws_secretsmanager_secret_version" "rds_credentials" {
  secret_id = aws_secretsmanager_secret.rds_credentials.id
  secret_string = jsonencode({
    username = var.db_master_username
    password = random_password.rds.result
  })
}

resource "aws_secretsmanager_secret_rotation" "rds_rotation" {
  secret_id = aws_secretsmanager_secret.rds_credentials.id
  rotation_rules {
    automatically_after_days = 30
  }
}

data "aws_iam_policy_document" "ecs_secret_read_policy" {
  statement {
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret"
    ]
    resources = [aws_secretsmanager_secret.rds_credentials.arn]
  }
}

resource "aws_iam_role_policy" "ecs_telemetry_secret_access" {
  name   = "${var.project_name}-ecs-rds-secret-read"
  role   = aws_iam_role.ecs_telemetry_task_role.id
  policy = data.aws_iam_policy_document.ecs_secret_read_policy.json
}
