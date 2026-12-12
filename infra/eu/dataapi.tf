# The data API in the EU stack, as in the US (infra/app/stage6.tf): served
# by the web service under /data/ for platforms registered in this stack;
# the worker sends this stack's usage to the same Stripe meter.

locals {
  onprem_env = { PQR_ONPREM_IMAGE = lookup(local.stage6, "onprem_image", "") }
  meter_env = {
    PQR_STRIPE_METER_EVENT = lookup(local.stage6, "stripe_meter_event", "")
    PQR_STRIPE_METER_ID    = lookup(local.stage6, "stripe_meter_id", "")
  }
}

resource "aws_cloudwatch_metric_alarm" "meter_unsent" {
  alarm_name          = "meter-batch-unsent"
  alarm_description   = "A data API usage batch has not reached Stripe for 12 hours (docs/runbooks/data-api.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "MeterOldestUnsentHours"
  statistic           = "Maximum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 12
  comparison_operator = "GreaterThanOrEqualToThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}
