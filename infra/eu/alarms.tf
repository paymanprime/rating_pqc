# The EU stack's alarms: the free check's and monitoring's (the worker
# reports the same metrics here, in this region), the queues, the database,
# its replication slot, the residency guard, and email reputation.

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

resource "aws_sns_topic" "info" {
  name              = "ops-information"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "info" {
  for_each  = toset(local.cfg.alerts.immediate)
  topic_arn = aws_sns_topic.info.arn
  protocol  = "email"
  endpoint  = each.value
}

locals {
  topics = { ops = aws_sns_topic.ops.arn, info = aws_sns_topic.info.arn }

  metric_alarms = {
    check-over-45-minutes = { metric = "ChecksOver45Minutes", stat = "Maximum", period = 60, periods = 1, threshold = 0, op = "GreaterThanThreshold", topic = "ops", about = "EU: a check is more than 45 minutes past verification" }
    failed-checks         = { metric = "FailedChecksLastHour", stat = "Maximum", period = 60, periods = 1, threshold = 2, op = "GreaterThanThreshold", topic = "ops", about = "EU: more than two failed checks in an hour" }
    probe-retries         = { metric = "ProbeGroupsRetriedPercent", stat = "Maximum", period = 3600, periods = 1, threshold = 10, op = "GreaterThanThreshold", topic = "info", about = "EU: more than 10% of probe groups retried in an hour" }
    record-check-failed   = { metric = "RecordCheckFailuresLastHour", stat = "Maximum", period = 300, periods = 1, threshold = 0, op = "GreaterThanThreshold", topic = "info", about = "EU: a handshake record failed the offline checker" }
    monitor-send-failures = { metric = "MonitorSendFailures", stat = "Sum", period = 300, periods = 3, threshold = 0, op = "GreaterThanThreshold", topic = "ops", about = "EU: monitoring groups have failed to send for 15 minutes (docs/runbooks/monitoring.md)" }
    # Stage 5: the hourly residency guard (monitor.KindResidencyGuard).
    residency-violation = { metric = "ResidencyViolations", stat = "Maximum", period = 3600, periods = 1, threshold = 0, op = "GreaterThanThreshold", topic = "ops", about = "EU: the residency guard found a violation (docs/runbooks/residency.md)" }
  }

  dead_letter_queues = {
    results-events     = aws_sqs_queue.results_events_dlq.name
    conversion-results = aws_sqs_queue.conversion_results_dlq.name
    ses-events         = aws_sqs_queue.ses_events_dlq.name
  }
}

resource "aws_cloudwatch_metric_alarm" "metric" {
  for_each            = local.metric_alarms
  alarm_name          = "eu-${each.key}"
  alarm_description   = each.value.about
  namespace           = "PQR/FreeCheck"
  metric_name         = each.value.metric
  statistic           = each.value.stat
  period              = each.value.period
  evaluation_periods  = each.value.periods
  threshold           = each.value.threshold
  comparison_operator = each.value.op
  treat_missing_data  = "notBreaching"
  alarm_actions       = [local.topics[each.value.topic]]
}

resource "aws_cloudwatch_metric_alarm" "dead_letters" {
  for_each            = local.dead_letter_queues
  alarm_name          = "eu-dead-letters-${each.key}"
  alarm_description   = "EU: a message reached the ${each.key} dead-letter queue"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = each.value }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

resource "aws_cloudwatch_metric_alarm" "results_events_age" {
  alarm_name          = "eu-results-events-older-than-10-minutes"
  alarm_description   = "EU: probe results are not being ingested"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateAgeOfOldestMessage"
  dimensions          = { QueueName = aws_sqs_queue.results_events.name }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 600
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

resource "aws_cloudwatch_metric_alarm" "db" {
  for_each = {
    cpu     = { metric = "CPUUtilization", stat = "Average", periods = 3, threshold = 80, op = "GreaterThanThreshold", about = "EU: database CPU above 80% for 15 minutes" }
    storage = { metric = "FreeStorageSpace", stat = "Minimum", periods = 1, threshold = 4 * 1024 * 1024 * 1024, op = "LessThanThreshold", about = "EU: database storage above 80% (under 4 GB of 20 free)" }
    # A replication slot the other stack stopped reading keeps WAL here: an
    # outage of the peering or the US subscription (docs/runbooks/residency.md).
    replication-slot = { metric = "OldestReplicationSlotLag", stat = "Maximum", periods = 3, threshold = 1024 * 1024 * 1024, op = "GreaterThanThreshold", about = "EU: the US subscription is more than 1 GB behind" }
  }

  alarm_name          = "eu-database-${each.key}"
  alarm_description   = each.value.about
  namespace           = "AWS/RDS"
  metric_name         = each.value.metric
  dimensions          = { DBInstanceIdentifier = aws_db_instance.this.identifier }
  statistic           = each.value.stat
  period              = 300
  evaluation_periods  = each.value.periods
  threshold           = each.value.threshold
  comparison_operator = each.value.op
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.info.arn]
}

resource "aws_cloudwatch_metric_alarm" "ses" {
  for_each = {
    bounce    = { metric = "Reputation.BounceRate", threshold = 0.025 }
    complaint = { metric = "Reputation.ComplaintRate", threshold = 0.0005 }
  }

  alarm_name          = "eu-email-${each.key}-rate"
  namespace           = "AWS/SES"
  metric_name         = each.value.metric
  statistic           = "Average"
  period              = 3600
  evaluation_periods  = 1
  threshold           = each.value.threshold
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}
