# Stage 6 operations in the EU stack. The front's availability is checked
# from the US stack (Route 53's metrics live in us-east-1: infra/app/
# stage6.tf); freshness is this stack's own.
resource "aws_cloudwatch_metric_alarm" "freshness" {
  alarm_name          = "freshness-below-99-5"
  alarm_description   = "Fewer than 99.5% of monitored endpoints observed within 26 hours for three hours (docs/runbooks/availability.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "ObservedWithin26hPercent"
  statistic           = "Minimum"
  period              = 3600
  evaluation_periods  = 3
  threshold           = 99.5
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}
