# VPC en 2 AZs con 3 capas: public / app / data
resource "aws_vpc" "fleetsec_vpc" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name        = "${var.project_name}-vpc-${var.environment}"
    Environment = var.environment
  }
}

resource "aws_subnet" "public" {
  count                   = length(var.azs)
  vpc_id                  = aws_vpc.fleetsec_vpc.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 4, count.index)
  availability_zone       = var.azs[count.index]
  map_public_ip_on_launch = false

  tags = {
    Name = "${var.project_name}-public-${var.azs[count.index]}"
    Tier = "public"
  }
}

resource "aws_subnet" "app" {
  count             = length(var.azs)
  vpc_id            = aws_vpc.fleetsec_vpc.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 4, count.index + 4)
  availability_zone = var.azs[count.index]

  tags = {
    Name = "${var.project_name}-app-${var.azs[count.index]}"
    Tier = "app"
  }
}

resource "aws_subnet" "data" {
  count             = length(var.azs)
  vpc_id            = aws_vpc.fleetsec_vpc.id
  cidr_block        = cidrsubnet(var.vpc_cidr, 4, count.index + 8)
  availability_zone = var.azs[count.index]

  tags = {
    Name = "${var.project_name}-data-${var.azs[count.index]}"
    Tier = "data"
  }
}

# Routing: pública -> IGW, app -> NAT (una por AZ), data -> aislada sin salida a internet
resource "aws_internet_gateway" "fleetsec_igw" {
  vpc_id = aws_vpc.fleetsec_vpc.id

  tags = {
    Name = "${var.project_name}-igw-${var.environment}"
  }
}

resource "aws_eip" "nat" {
  count  = length(var.azs)
  domain = "vpc"

  tags = {
    Name = "${var.project_name}-nat-eip-${var.azs[count.index]}"
  }
}

resource "aws_nat_gateway" "fleetsec_nat" {
  count         = length(var.azs)
  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id

  tags = {
    Name = "${var.project_name}-nat-${var.azs[count.index]}"
  }

  depends_on = [aws_internet_gateway.fleetsec_igw]
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.fleetsec_vpc.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.fleetsec_igw.id
  }

  tags = {
    Name = "${var.project_name}-public-rt"
  }
}

resource "aws_route_table_association" "public" {
  count          = length(var.azs)
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "app" {
  count  = length(var.azs)
  vpc_id = aws_vpc.fleetsec_vpc.id

  route {
    cidr_block     = "0.0.0.0/0"
    nat_gateway_id = aws_nat_gateway.fleetsec_nat[count.index].id
  }

  tags = {
    Name = "${var.project_name}-app-rt-${var.azs[count.index]}"
  }
}

resource "aws_route_table_association" "app" {
  count          = length(var.azs)
  subnet_id      = aws_subnet.app[count.index].id
  route_table_id = aws_route_table.app[count.index].id
}

# Data queda en la route table default de la VPC (solo rutas locales): sin IGW ni NAT asociados,
# por lo tanto sin salida a internet, acorde al aislamiento que ya impone data_tier_nacl.
resource "aws_default_route_table" "fleetsec_data_default" {
  default_route_table_id = aws_vpc.fleetsec_vpc.default_route_table_id

  tags = {
    Name = "${var.project_name}-data-rt-aislada"
  }
}

resource "aws_route_table_association" "data" {
  count          = length(var.azs)
  subnet_id      = aws_subnet.data[count.index].id
  route_table_id = aws_default_route_table.fleetsec_data_default.id
}

# NACL restrictiva en subred data: solo tráfico PostgreSQL (5432) desde subred app
resource "aws_network_acl" "data_tier_nacl" {
  vpc_id     = aws_vpc.fleetsec_vpc.id
  subnet_ids = aws_subnet.data[*].id

  ingress {
    protocol   = "tcp"
    rule_no    = 100
    action     = "allow"
    cidr_block = cidrsubnet(var.vpc_cidr, 4, 4)
    from_port  = 5432
    to_port    = 5432
  }

  ingress {
    protocol   = "tcp"
    rule_no    = 110
    action     = "allow"
    cidr_block = cidrsubnet(var.vpc_cidr, 4, 5)
    from_port  = 5432
    to_port    = 5432
  }

  egress {
    protocol   = "tcp"
    rule_no    = 100
    action     = "allow"
    cidr_block = var.vpc_cidr
    from_port  = 1024
    to_port    = 65535
  }

  tags = {
    Name = "${var.project_name}-data-nacl"
  }
}

# Security Groups: ALB permite solo 80/443; App permite solo desde ALB; DB permite solo desde App
resource "aws_security_group" "alb_sg" {
  name        = "${var.project_name}-alb-sg"
  description = "Permite unicamente HTTP/HTTPS hacia el balanceador"
  vpc_id      = aws_vpc.fleetsec_vpc.id

  ingress {
    description = "HTTP ingress"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  ingress {
    description = "HTTPS ingress"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    description = "Egress hacia capa app"
    from_port   = 8000
    to_port     = 8000
    protocol    = "tcp"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_security_group" "ecs_app_sg" {
  name        = "${var.project_name}-ecs-app-sg"
  description = "Permite trafico solo desde ALB SG"
  vpc_id      = aws_vpc.fleetsec_vpc.id

  ingress {
    description     = "Trafico desde ALB"
    from_port       = 8000
    to_port         = 8000
    protocol        = "tcp"
    security_groups = [aws_security_group.alb_sg.id]
  }

  egress {
    description = "Egress controlado VPC"
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = [var.vpc_cidr]
  }
}

resource "aws_security_group" "rds_data_sg" {
  name        = "${var.project_name}-rds-data-sg"
  description = "Permite PostgreSQL 5432 unicamente desde ECS App SG"
  vpc_id      = aws_vpc.fleetsec_vpc.id

  ingress {
    description     = "PostgreSQL desde capa app"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [aws_security_group.ecs_app_sg.id]
  }
}

# S3 Block Public Access a nivel de cuenta
resource "aws_s3_account_public_access_block" "fleetsec_account_block" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# Bucket de datos / telemetría con SSE-KMS (CMK s3), versionado y lifecycle a Glacier a 180 días
resource "aws_s3_bucket" "telemetry_data" {
  bucket        = "${var.project_name}-telemetry-data-${var.aws_account_id}"
  force_destroy = false
}

resource "aws_s3_bucket_versioning" "telemetry_versioning" {
  bucket = aws_s3_bucket.telemetry_data.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "telemetry_sse" {
  bucket = aws_s3_bucket.telemetry_data.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.service_cmk["s3"].arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "telemetry_lifecycle" {
  bucket = aws_s3_bucket.telemetry_data.id
  rule {
    id     = "transition-glacier-180d"
    status = "Enabled"
    transition {
      days          = 180
      storage_class = "GLACIER"
    }
  }
}

# Bucket de logs inmutables con Object Lock COMPLIANCE
resource "aws_s3_bucket" "audit_logs_worm" {
  bucket        = "${var.project_name}-audit-logs-worm-${var.aws_account_id}"
  object_lock_enabled = true
}

resource "aws_s3_bucket_versioning" "audit_logs_versioning" {
  bucket = aws_s3_bucket.audit_logs_worm.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_object_lock_configuration" "audit_logs_lock" {
  bucket = aws_s3_bucket.audit_logs_worm.id
  rule {
    default_retention {
      mode = "COMPLIANCE"
      days = 365
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "audit_logs_sse" {
  bucket = aws_s3_bucket.audit_logs_worm.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.service_cmk["s3"].arn
    }
  }
}

# Object Lock sigue aplicando sobre el objeto aunque cambie de storage class
resource "aws_s3_bucket_lifecycle_configuration" "audit_logs_lifecycle" {
  bucket = aws_s3_bucket.audit_logs_worm.id
  rule {
    id     = "transition-glacier-180d"
    status = "Enabled"
    transition {
      days          = 180
      storage_class = "GLACIER"
    }
  }
}

# VPC Flow Logs -> S3 + CloudWatch Logs
resource "aws_cloudwatch_log_group" "vpc_flow_logs_cw" {
  name              = "/aws/vpc/${var.project_name}-${var.environment}-flow-logs"
  retention_in_days = 365
  kms_key_id        = aws_kms_key.service_cmk["s3"].arn
}

# Rol dedicado para VPC Flow Logs -> CloudWatch (least-privilege, igual patron que cloudtrail_cw_role)
data "aws_iam_policy_document" "vpc_flow_log_assume_role" {
  statement {
    effect = "Allow"
    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
    actions = ["sts:AssumeRole"]
  }
}

resource "aws_iam_role" "vpc_flow_log_role" {
  name               = "${var.project_name}-vpc-flow-log-role"
  assume_role_policy = data.aws_iam_policy_document.vpc_flow_log_assume_role.json
}

data "aws_iam_policy_document" "vpc_flow_log_policy" {
  statement {
    effect = "Allow"
    actions = [
      "logs:CreateLogGroup",
      "logs:CreateLogStream",
      "logs:PutLogEvents"
    ]
    resources = ["${aws_cloudwatch_log_group.vpc_flow_logs_cw.arn}:*"]
  }
}

resource "aws_iam_role_policy" "vpc_flow_log_cw_access" {
  name   = "${var.project_name}-vpc-flow-log-cw-access"
  role   = aws_iam_role.vpc_flow_log_role.id
  policy = data.aws_iam_policy_document.vpc_flow_log_policy.json
}

resource "aws_flow_log" "vpc_flow_to_s3" {
  log_destination      = aws_s3_bucket.audit_logs_worm.arn
  log_destination_type = "s3"
  traffic_type         = "ALL"
  vpc_id               = aws_vpc.fleetsec_vpc.id
}

resource "aws_flow_log" "vpc_flow_to_cw" {
  iam_role_arn         = aws_iam_role.vpc_flow_log_role.arn
  log_destination      = aws_cloudwatch_log_group.vpc_flow_logs_cw.arn
  traffic_type         = "ALL"
  vpc_id               = aws_vpc.fleetsec_vpc.id
}

# RDS PostgreSQL Multi-AZ, cifrado CMK, sin endpoint público, backups 7 días, ssl=1 y log_connections=1
resource "aws_db_subnet_group" "fleetsec_data_subnets" {
  name       = "${var.project_name}-data-subnet-group"
  subnet_ids = aws_subnet.data[*].id
}

resource "aws_db_parameter_group" "fleetsec_pg_hardened" {
  name   = "${var.project_name}-pg16-hardened"
  family = "postgres16"

  parameter {
    name  = "ssl"
    value = "1"
  }

  parameter {
    name  = "log_connections"
    value = "1"
  }
}

resource "aws_db_instance" "fleetsec_rds" {
  identifier              = "${var.project_name}-db-${var.environment}"
  engine                  = "postgres"
  engine_version          = "16.4"
  instance_class          = "db.r6g.large"
  allocated_storage       = 100
  storage_encrypted       = true
  kms_key_id              = aws_kms_key.service_cmk["rds"].arn
  multi_az                = true
  publicly_accessible     = false
  db_subnet_group_name    = aws_db_subnet_group.fleetsec_data_subnets.name
  vpc_security_group_ids  = [aws_security_group.rds_data_sg.id]
  parameter_group_name    = aws_db_parameter_group.fleetsec_pg_hardened.name
  db_name                 = var.db_name
  username                = var.db_master_username
  password                = random_password.rds.result
  backup_retention_period = 7
  skip_final_snapshot     = false
  final_snapshot_identifier = "${var.project_name}-db-final-${var.environment}"
}

# Bucket de access logs para ALB y CloudFront (SSE-S3: ambos servicios de logging exigen
# encriptacion por defecto de la cuenta/AWS, no un CMK propio con policy restrictiva)
resource "aws_s3_bucket" "alb_cloudfront_logs" {
  bucket        = "${var.project_name}-edge-access-logs-${var.aws_account_id}"
  force_destroy = false
}

resource "aws_s3_bucket_versioning" "alb_cloudfront_logs_versioning" {
  bucket = aws_s3_bucket.alb_cloudfront_logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "alb_cloudfront_logs_sse" {
  bucket = aws_s3_bucket.alb_cloudfront_logs.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "alb_cloudfront_logs_lifecycle" {
  bucket = aws_s3_bucket.alb_cloudfront_logs.id
  rule {
    id     = "transition-glacier-180d"
    status = "Enabled"
    transition {
      days          = 180
      storage_class = "GLACIER"
    }
  }
}

resource "aws_s3_bucket_public_access_block" "alb_cloudfront_logs_block" {
  bucket                  = aws_s3_bucket.alb_cloudfront_logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# ponytail: entrega de logs de CloudFront via ACL de canonical user (awslogsdelivery) requiere
# Object Ownership en modo ObjectWriter/BucketOwnerPreferred, fuera de alcance de este modulo.
data "aws_elb_service_account" "main" {}

resource "aws_s3_bucket_policy" "alb_logs_policy" {
  bucket = aws_s3_bucket.alb_cloudfront_logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AllowALBAccessLogDelivery"
        Effect    = "Allow"
        Principal = { AWS = data.aws_elb_service_account.main.arn }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.alb_cloudfront_logs.arn}/alb-logs/*"
      }
    ]
  })
}

# Application Load Balancer en subredes publicas, protegido por WAF v2 regional
resource "aws_lb" "fleetsec_alb" {
  name                       = "${var.project_name}-alb-${var.environment}"
  internal                   = false
  load_balancer_type         = "application"
  subnets                    = aws_subnet.public[*].id
  security_groups            = [aws_security_group.alb_sg.id]
  drop_invalid_header_fields = true
  enable_deletion_protection = true

  access_logs {
    bucket  = aws_s3_bucket.alb_cloudfront_logs.id
    prefix  = "alb-logs"
    enabled = true
  }

  depends_on = [aws_s3_bucket_policy.alb_logs_policy]

  tags = {
    Name        = "${var.project_name}-alb-${var.environment}"
    Environment = var.environment
  }
}
