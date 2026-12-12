# The EU stack's queues: its own probe-jobs queue in each probe region, read
# by the probe hosts' EU probers (infra/probe: prober-eu), which write to
# this stack's results bucket; the results events from that bucket; the
# sandbox's conversion reports; and email events.

# ---------------------------------------------------------------- probe jobs

# "-eu" in the name: the US stack's probe-jobs.fifo is in the same regions of
# the same account. A probe is public measurement, so an EU tenant's
# suppliers are still probed from all three regions (plan, "Probes").
resource "aws_sqs_queue" "probe_jobs_dlq" {
  for_each                  = local.probe_regs
  region                    = each.value
  name                      = "probe-jobs-eu-dlq.fifo"
  fifo_queue                = true
  sqs_managed_sse_enabled   = true
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "probe_jobs" {
  for_each                   = local.probe_regs
  region                     = each.value
  name                       = "probe-jobs-eu.fifo"
  fifo_queue                 = true
  deduplication_scope        = "messageGroup"
  fifo_throughput_limit      = "perMessageGroupId"
  sqs_managed_sse_enabled    = true
  visibility_timeout_seconds = 300
  message_retention_seconds  = 3600

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.probe_jobs_dlq[each.key].arn
    maxReceiveCount     = 5
  })
}

resource "aws_sqs_queue_policy" "probe_jobs" {
  for_each  = local.probe_regs
  region    = each.value
  queue_url = aws_sqs_queue.probe_jobs[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "ProbersTakeGroups"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
      Action    = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility", "sqs:GetQueueAttributes"]
      Resource  = aws_sqs_queue.probe_jobs[each.key].arn
      Condition = { ArnLike = { "aws:PrincipalArn" = [local.probe_prober_role] } }
    }]
  })
}

# ---------------------------------------------------------------- results events

resource "aws_sqs_queue" "results_events_dlq" {
  name                      = "results-events-dlq"
  sqs_managed_sse_enabled   = true
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "results_events" {
  name                       = "results-events"
  sqs_managed_sse_enabled    = true
  visibility_timeout_seconds = 120
  message_retention_seconds  = 86400

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.results_events_dlq.arn
    maxReceiveCount     = 5
  })
}

resource "aws_sqs_queue_policy" "results_events" {
  queue_url = aws_sqs_queue.results_events.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "ResultsBucketEvents"
      Effect    = "Allow"
      Principal = { Service = "s3.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.results_events.arn
      Condition = {
        ArnEquals    = { "aws:SourceArn" = module.results_bucket.arn }
        StringEquals = { "aws:SourceAccount" = local.app }
      }
    }]
  })
}

# ---------------------------------------------------------------- conversion reports

resource "aws_sqs_queue" "conversion_results_dlq" {
  name                      = "conversion-results-dlq"
  kms_master_key_id         = aws_kms_key.converted.arn
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "conversion_results" {
  name                              = "conversion-results"
  kms_master_key_id                 = aws_kms_key.converted.arn
  kms_data_key_reuse_period_seconds = 3600
  visibility_timeout_seconds        = 120
  message_retention_seconds         = 1209600

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.conversion_results_dlq.arn
    maxReceiveCount     = 5
  })
}

resource "aws_sqs_queue_policy" "conversion_results" {
  queue_url = aws_sqs_queue.conversion_results.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "SandboxConverterReports"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.sandbox}:root" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.conversion_results.arn
      Condition = { ArnEquals = { "aws:PrincipalArn" = local.sandbox_convert } }
    }]
  })
}

# ---------------------------------------------------------------- email events

resource "aws_sqs_queue" "ses_events_dlq" {
  name                      = "ses-events-dlq"
  kms_master_key_id         = aws_kms_key.app_data.arn
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "ses_events" {
  name                              = "ses-events"
  kms_master_key_id                 = aws_kms_key.app_data.arn
  kms_data_key_reuse_period_seconds = 3600
  visibility_timeout_seconds        = 60
  message_retention_seconds         = 1209600

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.ses_events_dlq.arn
    maxReceiveCount     = 5
  })
}

resource "aws_sns_topic" "ses_events" {
  name              = "ses-events"
  kms_master_key_id = aws_kms_key.app_data.arn
}

resource "aws_sqs_queue_policy" "ses_events" {
  queue_url = aws_sqs_queue.ses_events.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "FromSESEventsTopic"
      Effect    = "Allow"
      Principal = { Service = "sns.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.ses_events.arn
      Condition = { ArnEquals = { "aws:SourceArn" = aws_sns_topic.ses_events.arn } }
    }]
  })
}

resource "aws_sns_topic_subscription" "ses_events" {
  topic_arn            = aws_sns_topic.ses_events.arn
  protocol             = "sqs"
  endpoint             = aws_sqs_queue.ses_events.arn
  raw_message_delivery = true
}
