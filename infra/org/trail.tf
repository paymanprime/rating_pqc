# Second phase (security_delegated = true, after the security stack exists):
# the organisation trail into the security account's log archive, the
# delegated administrators for threat detection and the access analyser, and
# the alarms on root use, Admin use and changes to guardrails, Identity
# Center or the trail.

locals {
  phase2      = local.cfg.security_delegated
  security_id = local.accounts.security
  app_id      = local.accounts.app
  log_bucket  = "pqr-log-archive-${local.security_id}"
  logs_key    = "arn:aws:kms:${local.cfg.primary_region}:${local.security_id}:alias/logs"

  # Write data events on the buckets whose integrity matters.
  data_buckets = [for b in ["refdata", "denylist", "evidence"] : "arn:aws:s3:::pqr-${b}-${local.app_id}/"]

  alarms = {
    root-activity = {
      pattern = "{ $.userIdentity.type = \"Root\" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != \"AwsServiceEvent\" }"
      purpose = "Root sign-in or root API call in any account"
    }
    admin-used = {
      pattern = "{ $.userIdentity.sessionContext.sessionIssuer.userName = \"AWSReservedSSO_Admin_*\" && $.readOnly IS FALSE }"
      purpose = "Admin permission set used"
    }
    guardrail-change = {
      pattern = "{ ($.eventSource = \"organizations.amazonaws.com\") && ($.eventName = \"CreatePolicy\" || $.eventName = \"UpdatePolicy\" || $.eventName = \"DeletePolicy\" || $.eventName = \"AttachPolicy\" || $.eventName = \"DetachPolicy\") }"
      purpose = "Change to guardrail policies"
    }
    identity-center-change = {
      pattern = "{ ($.eventSource = \"sso.amazonaws.com\" || $.eventSource = \"identitystore.amazonaws.com\") && $.readOnly IS FALSE }"
      purpose = "Change to Identity Center"
    }
    trail-change = {
      pattern = "{ ($.eventSource = \"cloudtrail.amazonaws.com\") && ($.eventName = \"StopLogging\" || $.eventName = \"DeleteTrail\" || $.eventName = \"UpdateTrail\" || $.eventName = \"PutEventSelectors\") }"
      purpose = "Change to the organisation trail"
    }
  }
}

resource "aws_sns_topic" "alerts" {
  name              = "security-alerts"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "alerts" {
  for_each  = toset(local.cfg.alerts.immediate)
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = each.value
}

resource "aws_cloudwatch_log_group" "trail" {
  count             = local.phase2 ? 1 : 0
  name              = "org-trail"
  retention_in_days = 90
}

resource "aws_iam_role" "trail_logs" {
  count = local.phase2 ? 1 : 0
  name  = "org-trail-to-cloudwatch"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "cloudtrail.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "trail_logs" {
  count = local.phase2 ? 1 : 0
  name  = "write-org-trail-logs"
  role  = aws_iam_role.trail_logs[0].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.trail[0].arn}:*"
    }]
  })
}

resource "aws_cloudtrail" "org" {
  count                         = local.phase2 ? 1 : 0
  name                          = "org-trail"
  s3_bucket_name                = local.log_bucket
  kms_key_id                    = local.logs_key
  is_organization_trail         = true
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
  cloud_watch_logs_group_arn    = "${aws_cloudwatch_log_group.trail[0].arn}:*"
  cloud_watch_logs_role_arn     = aws_iam_role.trail_logs[0].arn

  advanced_event_selector {
    name = "Management events, read and write"

    field_selector {
      field  = "eventCategory"
      equals = ["Management"]
    }
  }

  advanced_event_selector {
    name = "Write data events on reference data, deny list and evidence"

    field_selector {
      field  = "eventCategory"
      equals = ["Data"]
    }

    field_selector {
      field  = "resources.type"
      equals = ["AWS::S3::Object"]
    }

    field_selector {
      field  = "readOnly"
      equals = ["false"]
    }

    field_selector {
      field       = "resources.ARN"
      starts_with = local.data_buckets
    }
  }

  depends_on = [aws_iam_role_policy.trail_logs]
}

resource "aws_cloudwatch_log_metric_filter" "alarm" {
  for_each       = local.phase2 ? local.alarms : {}
  name           = each.key
  log_group_name = aws_cloudwatch_log_group.trail[0].name
  pattern        = each.value.pattern

  metric_transformation {
    name      = each.key
    namespace = "PQR/Security"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "alarm" {
  for_each            = local.phase2 ? local.alarms : {}
  alarm_name          = each.key
  alarm_description   = each.value.purpose
  namespace           = "PQR/Security"
  metric_name         = each.key
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 1
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]

  depends_on = [aws_cloudwatch_log_metric_filter.alarm]
}

resource "aws_organizations_delegated_administrator" "security_phase2" {
  for_each = local.phase2 ? toset(["access-analyzer.amazonaws.com", "guardduty.amazonaws.com"]) : toset([])

  account_id        = local.security_id
  service_principal = each.value
}

resource "aws_guardduty_organization_admin_account" "security" {
  for_each         = local.phase2 ? toset(local.cfg.allowed_regions) : toset([])
  region           = each.value
  admin_account_id = local.security_id

  depends_on = [aws_organizations_delegated_administrator.security_phase2]
}
