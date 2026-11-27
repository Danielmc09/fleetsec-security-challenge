variable "project_name" {
  type        = string
  default     = "fleetsec"
  description = "Prefijo de recursos para FleetSec S.A.S."
}

variable "environment" {
  type        = string
  default     = "prod"
  description = "Entorno de despliegue"
}

variable "vpc_cidr" {
  type        = string
  default     = "10.0.0.0/16"
}

variable "azs" {
  type        = list(string)
  default     = ["us-east-1a", "us-east-1b"]
}

variable "db_master_username" {
  type        = string
  default     = "fleetsec_admin"
}

variable "db_name" {
  type        = string
  default     = "fleetsec_telemetry"
}

variable "aws_account_id" {
  type        = string
  default     = "123456789012"
  description = "ID de cuenta AWS para ARNs y nombres de buckets"
}
