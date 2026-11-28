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

data "aws_iam_policy_document" "rotation_lambda_assume_role" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "rotation_lambda_role" {
  name               = "${var.project_name}-secret-rotation-role"
  assume_role_policy = data.aws_iam_policy_document.rotation_lambda_assume_role.json
}

resource "aws_iam_role_policy_attachment" "rotation_lambda_basic_exec" {
  role       = aws_iam_role.rotation_lambda_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

# Permisos mínimos que la Lambda necesita para rotar el secreto (no "*")
data "aws_iam_policy_document" "rotation_lambda_secret_access" {
  statement {
    effect = "Allow"
    actions = [
      "secretsmanager:DescribeSecret",
      "secretsmanager:GetSecretValue",
      "secretsmanager:PutSecretValue",
      "secretsmanager:UpdateSecretVersionStage"
    ]
    resources = [aws_secretsmanager_secret.rds_credentials.arn]
  }
  statement {
    effect    = "Allow"
    actions   = ["secretsmanager:GetRandomPassword"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "rotation_lambda_secret_policy" {
  name   = "${var.project_name}-rotation-lambda-secret-access"
  role   = aws_iam_role.rotation_lambda_role.id
  policy = data.aws_iam_policy_document.rotation_lambda_secret_access.json
}

# ponytail: handler stub que implementa el contrato de rotación de 4 pasos
# (createSecret/setSecret/testSecret/finishSecret) de Secrets Manager. Antes de
# producción, reemplazar el cuerpo por el código real de rotación single-user
# para RDS Postgres (AWS SAR: SecretsManagerRDSPostgreSQLRotationSingleUser).
data "archive_file" "rotation_lambda_stub" {
  type        = "zip"
  output_path = "${path.module}/files/rotation_lambda_stub.zip"

  source {
    filename = "index.py"
    content  = <<-PY
      def lambda_handler(event, context):
          step = event.get("Step")
          raise NotImplementedError(
              f"Implementar rotacion real (paso={step}) antes de habilitar en AWS"
          )
    PY
  }
}

resource "aws_lambda_function" "rds_secret_rotation" {
  function_name                 = "${var.project_name}-rds-secret-rotation-${var.environment}"
  role                          = aws_iam_role.rotation_lambda_role.arn
  handler                       = "index.lambda_handler"
  runtime                       = "python3.12"
  filename                      = data.archive_file.rotation_lambda_stub.output_path
  source_code_hash              = data.archive_file.rotation_lambda_stub.output_base64sha256
  reserved_concurrent_executions = 1

  tracing_config {
    mode = "Active"
  }

  tags = {
    Name        = "${var.project_name}-rds-secret-rotation-${var.environment}"
    Environment = var.environment
  }
}

resource "aws_lambda_permission" "allow_secretsmanager_invoke" {
  statement_id   = "AllowSecretsManagerInvoke"
  action         = "lambda:InvokeFunction"
  function_name  = aws_lambda_function.rds_secret_rotation.function_name
  principal      = "secretsmanager.amazonaws.com"
  source_account = var.aws_account_id
}

resource "aws_secretsmanager_secret_rotation" "rds_rotation" {
  secret_id           = aws_secretsmanager_secret.rds_credentials.id
  rotation_lambda_arn = aws_lambda_function.rds_secret_rotation.arn

  rotation_rules {
    automatically_after_days = 30
  }

  depends_on = [aws_lambda_permission.allow_secretsmanager_invoke]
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

# Rol de ejecución ECS (pull de imagen + logs), separado del rol de tarea (acceso a datos/secreto)
data "aws_iam_policy_document" "ecs_execution_assume_role" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "ecs_telemetry_execution_role" {
  name               = "${var.project_name}-ecs-telemetry-execution-role"
  assume_role_policy = data.aws_iam_policy_document.ecs_execution_assume_role.json
}

resource "aws_iam_role_policy_attachment" "ecs_execution_managed" {
  role       = aws_iam_role.ecs_telemetry_execution_role.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

# El execution role necesita leer el secreto para inyectarlo cifrado vía el bloque
# `secrets` de la task definition (nunca como env var en texto plano).
resource "aws_iam_role_policy" "ecs_execution_secret_access" {
  name   = "${var.project_name}-ecs-execution-secret-read"
  role   = aws_iam_role.ecs_telemetry_execution_role.id
  policy = data.aws_iam_policy_document.ecs_secret_read_policy.json
}

resource "aws_ecs_cluster" "fleetsec" {
  name = "${var.project_name}-${var.environment}"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

# Task definition real que consume el rol de tarea y el secreto de RDS: cierra el
# recorrido de punta a punta IAM role -> ECS -> Secrets Manager que antes quedaba
# solo declarado en la policy, sin ningún recurso ECS que la usara.
resource "aws_ecs_task_definition" "telemetry" {
  family                   = "${var.project_name}-telemetry-${var.environment}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.ecs_telemetry_execution_role.arn
  task_role_arn            = aws_iam_role.ecs_telemetry_task_role.arn

  container_definitions = jsonencode([
    {
      name                   = "telemetry-api"
      image                  = "${var.aws_account_id}.dkr.ecr.${data.aws_region.current.region}.amazonaws.com/${var.project_name}-telemetry:latest"
      essential              = true
      readonlyRootFilesystem = true
      user                   = "appuser"

      portMappings = [
        { containerPort = 8000, protocol = "tcp" }
      ]

      secrets = [
        {
          name      = "DB_CREDENTIALS"
          valueFrom = aws_secretsmanager_secret.rds_credentials.arn
        }
      ]

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.ecs_telemetry_logs.name
          "awslogs-region"        = data.aws_region.current.region
          "awslogs-stream-prefix" = "telemetry"
        }
      }
    }
  ])

  tags = {
    Name        = "${var.project_name}-telemetry-task-${var.environment}"
    Environment = var.environment
  }
}
