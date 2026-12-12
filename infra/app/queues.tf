# Queues: probe jobs (from Stage 1), opt-out intake and email events. Each has
# a dead-letter queue; all are encrypted with the app-data key.

locals {
  queues = {
    "probe-jobs"    = { visibility = 300, retention = 345600 }
    "optout-intake" = { visibility = 300, retention = 1209600 }
    "ses-events"    = { visibility = 60, retention = 1209600 }
  }

  queue_senders = {
    "probe-jobs"    = { principals = [local.probe_prober_role, local.probe_host_role], actions = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility"] }
    "optout-intake" = { principals = [local.probe_responder_role], actions = ["sqs:SendMessage"] }
  }
}

resource "aws_sqs_queue" "dlq" {
  for_each                  = local.queues
  name                      = "${each.key}-dlq"
  kms_master_key_id         = aws_kms_key.app_data.arn
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "this" {
  for_each                          = local.queues
  name                              = each.key
  kms_master_key_id                 = aws_kms_key.app_data.arn
  kms_data_key_reuse_period_seconds = 3600
  visibility_timeout_seconds        = each.value.visibility
  message_retention_seconds         = each.value.retention

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.dlq[each.key].arn
    maxReceiveCount     = 5
  })
}

resource "aws_sqs_queue_policy" "cross_account" {
  for_each  = local.queue_senders
  queue_url = aws_sqs_queue.this[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "ProbeAccountRoles"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
      Action    = each.value.actions
      Resource  = aws_sqs_queue.this[each.key].arn
      Condition = { ArnLike = { "aws:PrincipalArn" = each.value.principals } }
    }]
  })
}

resource "aws_sqs_queue_policy" "ses_events" {
  queue_url = aws_sqs_queue.this["ses-events"].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "FromSESEventsTopic"
      Effect    = "Allow"
      Principal = { Service = "sns.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.this["ses-events"].arn
      Condition = { ArnEquals = { "aws:SourceArn" = aws_sns_topic.ses_events.arn } }
    }]
  })
}

output "queue_urls" {
  value = { for k, q in aws_sqs_queue.this : k => q.id }
}
