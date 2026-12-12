# Directory sync in the EU stack, as in the US (infra/app/stage6.tf): the
# worker polls the broker for this stack's tenants (dsync_routes), and these
# alarms watch it.

# More than a fifth of a tenant's people removed at once: removals are held
# and on call looks now (docs/runbooks/directory-sync.md).
resource "aws_cloudwatch_metric_alarm" "dsync_paused" {
  alarm_name          = "dsync-removals-paused"
  alarm_description   = "A tenant's directory removed more than a fifth of its people at once; removals are held (docs/runbooks/directory-sync.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "DsyncPaused"
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

# Differences from the directory's listing two nights running: events are
# being lost.
resource "aws_cloudwatch_metric_alarm" "dsync_drift" {
  alarm_name          = "dsync-drift"
  alarm_description   = "A directory differed from our users two nights running: events are being lost (docs/runbooks/directory-sync.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "DsyncDriftNights"
  statistic           = "Maximum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = 2
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

# The poll runs each minute; ten minutes without one breaks the five-minute
# promise (T-2).
resource "aws_cloudwatch_metric_alarm" "dsync_poll_stopped" {
  count               = local.eu.workos_client_id != "" ? 1 : 0
  alarm_name          = "dsync-poll-stopped"
  alarm_description   = "No directory events read for ten minutes (docs/runbooks/directory-sync.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "DsyncPolls"
  statistic           = "SampleCount"
  period              = 300
  evaluation_periods  = 2
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

resource "aws_cloudwatch_metric_alarm" "dsync_tenant_failures" {
  alarm_name          = "dsync-tenant-failures"
  alarm_description   = "A tenant's directory events failed to apply; tonight's comparison repairs them (docs/runbooks/directory-sync.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "DsyncTenantFailures"
  statistic           = "Maximum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.info.arn]
}
