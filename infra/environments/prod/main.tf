provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_metadata_api_check     = true
  skip_requesting_account_id  = true

  endpoints {
    iam            = "http://localhost:4566"
    kms            = "http://localhost:4566"
    secretsmanager = "http://localhost:4566"
    s3             = "http://localhost:4566"
    ec2            = "http://localhost:4566"
    rds            = "http://localhost:4566"
    logs           = "http://localhost:4566"
    cloudtrail     = "http://localhost:4566"
    config         = "http://localhost:4566"
    guardduty      = "http://localhost:4566"
    securityhub    = "http://localhost:4566"
    sns            = "http://localhost:4566"
    wafv2          = "http://localhost:4566"
    lambda         = "http://localhost:4566"
    ecs            = "http://localhost:4566"
  }
}

module "security_baseline" {
  source = "../../modules/security-baseline"
}
