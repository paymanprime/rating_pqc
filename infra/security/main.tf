# The security account: the log archive (organisation trail and probe flow
# logs, retention-locked), threat detection administered for the whole
# organisation, the organisation access analyser, and alerts on high-severity
# findings. Workload accounts cannot change any of it.

locals {
  cfg        = jsondecode(file("${path.module}/../config.json"))
  ids        = local.cfg.accounts
  primary    = local.cfg.primary_region
  log_bucket = "pqr-log-archive-${local.ids.security}"
  secondary  = [for r in local.cfg.allowed_regions : r if r != local.primary]
}

provider "aws" {
  region = local.primary

  default_tags {
    tags = {
      stack = "security"
    }
  }
}

data "aws_caller_identity" "this" {}

resource "aws_kms_key" "logs" {
  description         = "Organisation trail and flow logs"
  enable_key_rotation = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.ids.security}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "CloudTrailEncrypt"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = ["kms:GenerateDataKey*", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { StringLike = { "kms:EncryptionContext:aws:cloudtrail:arn" = "arn:aws:cloudtrail:*:${local.ids.management}:trail/*" } }
      },
      {
        Sid       = "FlowLogDelivery"
        Effect    = "Allow"
        Principal = { Service = "delivery.logs.amazonaws.com" }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceAccount" = [local.ids.probe, local.ids.app, local.ids.sandbox] } }
      },
    ]
  })
}

resource "aws_kms_alias" "logs" {
  name          = "alias/logs"
  target_key_id = aws_kms_key.logs.key_id
}

module "log_archive" {
  source           = "../modules/secure_bucket"
  name             = local.log_bucket
  kms_key_arn      = aws_kms_key.logs.arn
  object_lock_days = 400

  extra_policy_statements = [
    {
      Sid       = "CloudTrailAclCheck"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:GetBucketAcl"
      Resource  = "arn:aws:s3:::${local.log_bucket}"
      Condition = { StringLike = { "aws:SourceArn" = "arn:aws:cloudtrail:*:${local.ids.management}:trail/org-trail" } }
    },
    {
      Sid       = "CloudTrailWrite"
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::${local.log_bucket}/AWSLogs/*"
      Condition = { StringLike = { "aws:SourceArn" = "arn:aws:cloudtrail:*:${local.ids.management}:trail/org-trail" } }
    },
    {
      Sid       = "FlowLogsAclCheck"
      Effect    = "Allow"
      Principal = { Service = "delivery.logs.amazonaws.com" }
      Action    = "s3:GetBucketAcl"
      Resource  = "arn:aws:s3:::${local.log_bucket}"
      Condition = { StringEquals = { "aws:SourceAccount" = [local.ids.probe, local.ids.app, local.ids.sandbox] } }
    },
    {
      Sid       = "FlowLogsWrite"
      Effect    = "Allow"
      Principal = { Service = "delivery.logs.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::${local.log_bucket}/flow-logs/AWSLogs/*"
      Condition = { StringEquals = { "aws:SourceAccount" = [local.ids.probe, local.ids.app, local.ids.sandbox] } }
    },
  ]
}

resource "aws_guardduty_detector" "this" {
  for_each = toset(local.cfg.allowed_regions)
  region   = each.value
  enable   = true
}

# Second phase: once the management account has delegated threat detection
# and the access analyser to this account.
resource "aws_guardduty_organization_configuration" "this" {
  for_each                         = local.cfg.security_delegated ? toset(local.cfg.allowed_regions) : toset([])
  region                           = each.value
  detector_id                      = aws_guardduty_detector.this[each.value].id
  auto_enable_organization_members = "ALL"
}

resource "aws_accessanalyzer_analyzer" "org" {
  count         = local.cfg.security_delegated ? 1 : 0
  analyzer_name = "organisation"
  type          = "ORGANIZATION"
}

# Used for planned changes to the security services; the baseline guardrail
# exempts this role and no other.
resource "aws_iam_role" "org_security_admin" {
  name                 = "org-security-admin"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.ids.security}:root" }
      Action    = "sts:AssumeRole"
      Condition = { ArnLike = { "aws:PrincipalArn" = "arn:aws:iam::${local.ids.security}:role/aws-reserved/sso.amazonaws.com/*/AWSReservedSSO_Admin_*" } }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "org_security_admin" {
  role       = aws_iam_role.org_security_admin.name
  policy_arn = "arn:aws:iam::aws:policy/AdministratorAccess"
}

# High-severity findings (7 and above) from every region reach all three
# people: secondary regions forward to the primary region's event bus.
resource "aws_sns_topic" "findings" {
  name              = "threat-findings"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "findings" {
  for_each  = toset(local.cfg.alerts.immediate)
  topic_arn = aws_sns_topic.findings.arn
  protocol  = "email"
  endpoint  = each.value
}

resource "aws_sns_topic_policy" "findings" {
  arn = aws_sns_topic.findings.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = aws_sns_topic.findings.arn
    }]
  })
}

locals {
  finding_pattern = jsonencode({
    source        = ["aws.guardduty"]
    "detail-type" = ["GuardDuty Finding"]
    detail        = { severity = [{ numeric = [">=", 7] }] }
  })
}

resource "aws_cloudwatch_event_rule" "findings" {
  for_each      = toset(local.cfg.allowed_regions)
  region        = each.value
  name          = "guardduty-high-severity"
  event_pattern = local.finding_pattern
}

resource "aws_cloudwatch_event_target" "findings_sns" {
  rule      = aws_cloudwatch_event_rule.findings[local.primary].name
  target_id = "sns"
  arn       = aws_sns_topic.findings.arn
}

resource "aws_iam_role" "forward_events" {
  name = "forward-findings-to-primary"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "events.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "forward_events" {
  name = "put-events-primary"
  role = aws_iam_role.forward_events.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "events:PutEvents"
      Resource = "arn:aws:events:${local.primary}:${local.ids.security}:event-bus/default"
    }]
  })
}

resource "aws_cloudwatch_event_target" "findings_forward" {
  for_each  = toset(local.secondary)
  region    = each.value
  rule      = aws_cloudwatch_event_rule.findings[each.value].name
  target_id = "primary-bus"
  arn       = "arn:aws:events:${local.primary}:${local.ids.security}:event-bus/default"
  role_arn  = aws_iam_role.forward_events.arn
}

module "account_defaults" {
  source  = "../modules/account_defaults"
  regions = local.cfg.allowed_regions
}

output "log_bucket" {
  value = module.log_archive.id
}

output "logs_key_arn" {
  value = aws_kms_key.logs.arn
}
