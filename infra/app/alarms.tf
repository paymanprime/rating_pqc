# Operational alarms (Stage 0 plan, alarms table): reference data without a
# good run for 48 hours, the deny list not published for 12 hours, opt-out
# requests waiting more than eight hours, email reputation, and dead letters.

variable "refdata_stale_hours" {
  description = "Hours without a good run before the freshness alarm fires; lowered temporarily for test A-19."
  type        = number
  default     = 48
}

resource "aws_sns_topic" "ops" {
  name              = "ops-alerts"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "ops" {
  for_each  = toset(local.cfg.alerts.immediate)
  topic_arn = aws_sns_topic.ops.arn
  protocol  = "email"
  endpoint  = each.value
}

# The jobs publish HoursSinceGoodRun on every run (daily). One daily period
# keeps the alarm within CloudWatch's one-day evaluation limit; a day with no
# run at all is missing data, which counts as failure.
resource "aws_cloudwatch_metric_alarm" "refdata_stale" {
  for_each            = toset(["chrome_root_store", "ccadb", "cdn_ranges"])
  alarm_name          = "refdata-stale-${each.value}"
  alarm_description   = "No good ${each.value} run for ${var.refdata_stale_hours} hours; the last good copy stays in force"
  namespace           = "PQR/Refdata"
  metric_name         = "HoursSinceGoodRun"
  dimensions          = { Source = each.value }
  statistic           = "Maximum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = var.refdata_stale_hours
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

resource "aws_cloudwatch_metric_alarm" "denylist_not_published" {
  alarm_name          = "denylist-not-published-12h"
  alarm_description   = "Deny list older than 12 hours at the publisher; probe hosts stop at 24"
  namespace           = "PQR/Conduct"
  metric_name         = "DenyListPublished"
  statistic           = "Sum"
  period              = 3600
  evaluation_periods  = 12
  datapoints_to_alarm = 12
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

resource "aws_cloudwatch_metric_alarm" "optout_waiting" {
  alarm_name          = "optout-request-waiting-8h"
  alarm_description   = "An opt-out request has waited more than eight hours"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateAgeOfOldestMessage"
  dimensions          = { QueueName = "optout-intake" }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 28800
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

resource "aws_cloudwatch_metric_alarm" "dead_letters" {
  for_each            = local.queues
  alarm_name          = "dead-letters-${each.key}"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = "${each.key}-dlq" }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

# Half of AWS's guidance: bounces under 5%, complaints under 0.1%.
resource "aws_cloudwatch_metric_alarm" "ses" {
  for_each = {
    bounce    = { metric = "Reputation.BounceRate", threshold = 0.025 }
    complaint = { metric = "Reputation.ComplaintRate", threshold = 0.0005 }
  }

  alarm_name          = "email-${each.key}-rate"
  namespace           = "AWS/SES"
  metric_name         = each.value.metric
  statistic           = "Average"
  period              = 3600
  evaluation_periods  = 1
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

module "account_defaults" {
  source  = "../modules/account_defaults"
  regions = local.cfg.allowed_regions
}
