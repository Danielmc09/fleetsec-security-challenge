resource "aws_wafv2_ip_set" "vpn_allowlist" {
  name               = "${var.project_name}-vpn-allowlist-${var.environment}"
  description        = "IPs estaticas de VPN corporativas autorizadas para excepcion de geo-bloqueo"
  scope              = "REGIONAL"
  ip_address_version = "IPV4"
  addresses          = ["198.51.100.10/32"]
}

resource "aws_wafv2_web_acl" "alb_waf" {
  name        = "${var.project_name}-alb-waf-${var.environment}"
  description = "WAF v2 Regional para ALB de FleetSec"
  scope       = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "AllowCorporateVPN"
    priority = 0

    action {
      allow {}
    }

    statement {
      ip_set_reference_statement {
        arn = aws_wafv2_ip_set.vpn_allowlist.arn
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-allow-vpn"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "GeoRestrictAllowedCountries"
    priority = 1

    action {
      block {}
    }

    statement {
      not_statement {
        statement {
          geo_match_statement {
            country_codes = ["CO", "PE", "US"]
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-geo-restrict"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AuthRateLimit1000Per5Min"
    priority = 2

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit              = 1000
        aggregate_key_type = "IP"

        scope_down_statement {
          byte_match_statement {
            search_string         = "/auth"
            positional_constraint = "STARTS_WITH"

            field_to_match {
              uri_path {}
            }

            text_transformation {
              priority = 0
              type     = "LOWERCASE"
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-auth-ratelimit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesSQLiRuleSet"
    priority = 10

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-sqli-rules"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesKnownBadInputsRuleSet"
    priority = 20

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-bad-inputs"
      sampled_requests_enabled   = true
    }
  }

  # Requerido junto con KnownBadInputsRuleSet para mitigacion Log4Shell (CKV2_AWS_76)
  rule {
    name     = "AWSManagedRulesAnonymousIpList"
    priority = 25

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesAnonymousIpList"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-anonymous-ip"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "AWSManagedRulesCommonRuleSet"
    priority = 30

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"

        rule_action_override {
          name = "SizeRestrictions_BODY"
          action_to_use {
            count {}
          }
        }

        rule_action_override {
          name = "NoUserAgent_HEADER"
          action_to_use {
            count {}
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-common-rules"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.project_name}-alb-waf"
    sampled_requests_enabled   = true
  }
}

resource "aws_wafv2_ip_set" "vpn_allowlist_cloudfront" {
  name               = "${var.project_name}-vpn-allowlist-cf-${var.environment}"
  description        = "IPs estaticas de VPN corporativas autorizadas para excepcion de geo-bloqueo (scope CLOUDFRONT)"
  scope              = "CLOUDFRONT"
  ip_address_version = "IPV4"
  addresses          = ["198.51.100.10/32"]
}

resource "aws_wafv2_web_acl" "cloudfront_waf" {
  name        = "${var.project_name}-cloudfront-waf-${var.environment}"
  description = "WAF v2 CloudFront en borde para FleetSec"
  scope       = "CLOUDFRONT"

  default_action {
    allow {}
  }

  rule {
    name     = "CloudFrontAllowCorporateVPN"
    priority = 0

    action {
      allow {}
    }

    statement {
      ip_set_reference_statement {
        arn = aws_wafv2_ip_set.vpn_allowlist_cloudfront.arn
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-cf-allow-vpn"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "CloudFrontGeoRestrict"
    priority = 1

    action {
      block {}
    }

    statement {
      not_statement {
        statement {
          geo_match_statement {
            country_codes = ["CO", "PE", "US"]
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-cf-geo-restrict"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "CloudFrontSQLiBlock"
    priority = 10

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesSQLiRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-cf-sqli"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "CloudFrontKnownBadInputsBlock"
    priority = 20

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesKnownBadInputsRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-cf-bad-inputs"
      sampled_requests_enabled   = true
    }
  }

  # Requerido junto con KnownBadInputsRuleSet para mitigacion Log4Shell (CKV2_AWS_47)
  rule {
    name     = "CloudFrontAnonymousIpList"
    priority = 22

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesAnonymousIpList"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-cf-anonymous-ip"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "CloudFrontAuthRateLimit1000Per5Min"
    priority = 25

    action {
      block {}
    }

    statement {
      rate_based_statement {
        limit              = 1000
        aggregate_key_type = "IP"

        scope_down_statement {
          byte_match_statement {
            search_string         = "/auth"
            positional_constraint = "STARTS_WITH"

            field_to_match {
              uri_path {}
            }

            text_transformation {
              priority = 0
              type     = "LOWERCASE"
            }
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-cf-auth-ratelimit"
      sampled_requests_enabled   = true
    }
  }

  rule {
    name     = "CloudFrontCommonRuleSet"
    priority = 30

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"

        rule_action_override {
          name = "SizeRestrictions_BODY"
          action_to_use {
            count {}
          }
        }

        rule_action_override {
          name = "NoUserAgent_HEADER"
          action_to_use {
            count {}
          }
        }
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.project_name}-cf-common-rules"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.project_name}-cf-waf"
    sampled_requests_enabled   = true
  }
}

# Conecta el Web ACL regional al ALB real (antes era una regla sin recurso protegido)
resource "aws_wafv2_web_acl_association" "alb" {
  resource_arn = aws_lb.fleetsec_alb.arn
  web_acl_arn  = aws_wafv2_web_acl.alb_waf.arn
}

# Policy administrada por AWS con cabeceras de seguridad (HSTS, X-Content-Type-Options, etc.)
data "aws_cloudfront_response_headers_policy" "security_headers" {
  name = "Managed-SecurityHeadersPolicy"
}

# Distribucion CloudFront minima frente al ALB, con el Web ACL de borde conectado
resource "aws_cloudfront_distribution" "fleetsec_cdn" {
  enabled             = true
  is_ipv6_enabled     = true
  comment             = "${var.project_name}-cdn-${var.environment}"
  web_acl_id          = aws_wafv2_web_acl.cloudfront_waf.arn
  price_class         = "PriceClass_100"
  default_root_object = "index.html"

  origin {
    domain_name = aws_lb.fleetsec_alb.dns_name
    origin_id   = "alb-origin"

    custom_origin_config {
      http_port              = 80
      https_port              = 443
      origin_protocol_policy = "http-only"
      origin_ssl_protocols    = ["TLSv1.2"]
    }
  }

  default_cache_behavior {
    allowed_methods           = ["GET", "HEAD", "OPTIONS"]
    cached_methods             = ["GET", "HEAD"]
    target_origin_id           = "alb-origin"
    viewer_protocol_policy     = "redirect-to-https"
    compress                   = true
    response_headers_policy_id = data.aws_cloudfront_response_headers_policy.security_headers.id

    forwarded_values {
      query_string = true
      cookies {
        forward = "none"
      }
    }
  }

  # Mismos paises permitidos que el WAF regional (CO/PE/US); doble capa de defensa
  restrictions {
    geo_restriction {
      restriction_type = "whitelist"
      locations        = ["CO", "PE", "US"]
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
    minimum_protocol_version       = "TLSv1.2_2021"
  }

  # ponytail: entrega de logs via ACL de canonical user, no Object Ownership real configurado aqui.
  logging_config {
    bucket          = "${aws_s3_bucket.alb_cloudfront_logs.bucket_domain_name}"
    prefix          = "cloudfront-logs/"
    include_cookies = false
  }

  tags = {
    Name        = "${var.project_name}-cdn-${var.environment}"
    Environment = var.environment
  }
}
