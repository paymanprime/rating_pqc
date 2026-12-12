# Stage 3: the database login roles' credentials, supplier uploads and their
# conversion, campaign mail, and the signer's single sign-on.
#
# Credentials: web and worker connect as pqr_app (the web service's grading
# queue as pqr_grader); only the migrate container and the admin task get
# the master user. ECS injects every password through the execution role,
# so no task role can read a database secret. The two role passwords are
# generated at apply time (an ephemeral value, written write-only), never
# stored in state; bump db_role_password_version to rotate them.
#
# Uploads: a presigned POST from the web service puts each file in the
# quarantine bucket, encrypted under a key that only the sandbox account's
# converter may decrypt. The bucket's events go to the sandbox's queue; the
# converter writes page images and text to the converted bucket and reports
# to the conversion-results queue, which the worker reads.

locals {
  sandbox            = local.production ? local.ids.sandbox : local.ids.staging
  sandbox_convert    = "arn:aws:iam::${local.sandbox}:role/convert-task"
  sandbox_events_arn = "arn:aws:sqs:${local.primary}:${local.sandbox}:convert-events"
  db_roles           = toset(["pqr_app", "pqr_grader", "pqr_replication"]) # Stage 5: the replication role
  staff              = lookup(local.cfg, "staff_sso", { issuer = "", client_id = "", emails = [] })
  staff_on           = local.staff.issuer != ""
}

variable "db_role_password_version" {
  description = "Bump to generate and store new pqr_app, pqr_grader and pqr_replication passwords; the next deploy's migrate step sets them. A new pqr_replication password also needs the EU subscription altered (docs/runbooks/residency.md)."
  type        = number
  default     = 1
}

# ---------------------------------------------------------------- database roles

ephemeral "aws_secretsmanager_random_password" "db_role" {
  for_each            = local.db_roles
  password_length     = 40
  exclude_punctuation = true
}

resource "aws_secretsmanager_secret" "db_role" {
  for_each   = local.db_roles
  name       = "db/${each.key}"
  kms_key_id = aws_kms_key.app_data.arn
}

resource "aws_secretsmanager_secret_version" "db_role" {
  for_each                 = local.db_roles
  secret_id                = aws_secretsmanager_secret.db_role[each.key].id
  secret_string_wo         = ephemeral.aws_secretsmanager_random_password.db_role[each.key].random_password
  secret_string_wo_version = var.db_role_password_version
}

# The signer's OpenID Connect client secret, set by hand (manual steps).
resource "aws_secretsmanager_secret" "staff_sso" {
  name       = "staff-sso-client-secret"
  kms_key_id = aws_kms_key.app_data.arn
}

resource "aws_iam_role_policy" "execution_secrets" {
  name = "inject-secrets"
  role = aws_iam_role.execution.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = concat([local.db_secret_arn, aws_secretsmanager_secret.staff_sso.arn], [for s in aws_secretsmanager_secret.db_role : s.arn])
    }]
  })
}

locals {
  # Per container: plain variables and injected secrets.
  # Stage 5: the migrate step and the admin task also set this stack's
  # identity (PQR_STACK) and the replication role's password.
  db_master_env = { PQR_DB_USER = aws_db_instance.this.username, PQR_STACK = "us" }
  db_master_secrets = {
    PQR_DB_PASSWORD             = "${local.db_secret_arn}:password::"
    PQR_DB_APP_PASSWORD         = aws_secretsmanager_secret.db_role["pqr_app"].arn
    PQR_DB_GRADER_PASSWORD      = aws_secretsmanager_secret.db_role["pqr_grader"].arn
    PQR_DB_REPLICATION_PASSWORD = aws_secretsmanager_secret.db_role["pqr_replication"].arn
  }
  container_db = {
    migrate = { env = local.db_master_env, secrets = local.db_master_secrets }
    admin   = { env = local.db_master_env, secrets = local.db_master_secrets }
    worker  = { env = { PQR_DB_USER = "pqr_app" }, secrets = { PQR_DB_PASSWORD = aws_secretsmanager_secret.db_role["pqr_app"].arn } }
    web = {
      env = merge({ PQR_DB_USER = "pqr_app" }, local.staff_on ? {
        PQR_DB_GRADER_USER  = "pqr_grader"
        PQR_STAFF_ISSUER    = local.staff.issuer
        PQR_STAFF_CLIENT_ID = local.staff.client_id
        PQR_STAFF_EMAILS    = join(",", local.staff.emails)
        # Stage 4: V3's outside graders, confined to the blind view.
        PQR_STAFF_V3_GRADERS = join(",", lookup(local.staff, "v3_graders", []))
        # Stage 5: the evidence analysts, who grade the queue.
        PQR_STAFF_ANALYSTS = join(",", lookup(local.staff, "analysts", []))
      } : {})
      secrets = merge({ PQR_DB_PASSWORD = aws_secretsmanager_secret.db_role["pqr_app"].arn }, local.staff_on ? {
        PQR_DB_GRADER_PASSWORD  = aws_secretsmanager_secret.db_role["pqr_grader"].arn
        PQR_STAFF_CLIENT_SECRET = aws_secretsmanager_secret.staff_sso.arn
      } : {})
    }
  }
}

# ---------------------------------------------------------------- keys for uploads

# The quarantine key: the web service may encrypt with it (a presigned POST
# makes S3 ask for a data key as the signer), the sandbox's converter alone
# may decrypt. The account's administrators manage the key but are not given
# decryption, so no role in this account can read an original.
resource "aws_kms_key" "quarantine" {
  description         = "Supplier uploads in quarantine: decryptable only by the sandbox converter"
  enable_key_rotation = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountManagesButCannotDecrypt"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.app}:root" }
        Action = ["kms:Create*", "kms:Describe*", "kms:Enable*", "kms:List*", "kms:Put*", "kms:Update*", "kms:Revoke*", "kms:Disable*",
        "kms:Get*", "kms:Delete*", "kms:TagResource", "kms:UntagResource", "kms:ScheduleKeyDeletion", "kms:CancelKeyDeletion"]
        Resource = "*"
      },
      {
        Sid       = "WebServiceEncrypts"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.app}:root" }
        Action    = ["kms:GenerateDataKey", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { ArnEquals = { "aws:PrincipalArn" = aws_iam_role.freecheck["web"].arn } }
      },
      {
        Sid       = "SandboxConverterDecrypts"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.sandbox}:root" }
        Action    = ["kms:Decrypt", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { ArnEquals = { "aws:PrincipalArn" = local.sandbox_convert } }
      },
    ]
  })
}

resource "aws_kms_alias" "quarantine" {
  name          = "alias/quarantine"
  target_key_id = aws_kms_key.quarantine.key_id
}

# Converted pages and the conversion results: the converter encrypts, the
# application decrypts.
resource "aws_kms_key" "converted" {
  description         = "Converted page images and text, and the conversion results queue"
  enable_key_rotation = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.app}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "SandboxConverterEncrypts"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.sandbox}:root" }
        Action    = ["kms:GenerateDataKey", "kms:Encrypt", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { ArnEquals = { "aws:PrincipalArn" = local.sandbox_convert } }
      },
    ]
  })
}

resource "aws_kms_alias" "converted" {
  name          = "alias/converted"
  target_key_id = aws_kms_key.converted.key_id
}

# ---------------------------------------------------------------- buckets

# Originals: nobody but the converter reads them, by bucket policy as well
# as by key. Kept two years for disputes, then deleted.
module "quarantine_bucket" {
  source          = "../modules/secure_bucket"
  name            = "pqr-quarantine-${local.app}"
  kms_key_arn     = aws_kms_key.quarantine.arn
  expire_days     = 730
  noncurrent_days = 1

  extra_policy_statements = [
    {
      Sid       = "OnlyTheConverterReads"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:GetObjectVersion"]
      Resource  = "arn:aws:s3:::pqr-quarantine-${local.app}/*"
      Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.sandbox_convert } }
    },
    {
      Sid       = "ConverterReadsUploads"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.sandbox}:root" }
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::pqr-quarantine-${local.app}/uploads/*"
      Condition = { ArnEquals = { "aws:PrincipalArn" = local.sandbox_convert } }
    },
    {
      Sid       = "UploadsOnlyUnderTheQuarantineKey"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::pqr-quarantine-${local.app}/*"
      Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.quarantine.arn } }
    },
  ]
}

module "converted_bucket" {
  source          = "../modules/secure_bucket"
  name            = "pqr-converted-${local.app}"
  kms_key_arn     = aws_kms_key.converted.arn
  expire_days     = 730
  noncurrent_days = 1

  extra_policy_statements = [{
    Sid       = "ConverterWritesPages"
    Effect    = "Allow"
    Principal = { AWS = "arn:aws:iam::${local.sandbox}:root" }
    Action    = "s3:PutObject"
    Resource  = "arn:aws:s3:::pqr-converted-${local.app}/pages/*"
    Condition = { ArnEquals = { "aws:PrincipalArn" = local.sandbox_convert } }
  }]
}

# The browser posts straight to the bucket from the portal's origin.
resource "aws_s3_bucket_cors_configuration" "quarantine" {
  bucket = module.quarantine_bucket.id

  cors_rule {
    allowed_methods = ["POST"]
    allowed_origins = ["https://${local.site}"]
    allowed_headers = ["*"]
    max_age_seconds = 600
  }
}

# Events to the sandbox's queue, once the sandbox stack has created it (the
# queue's policy must exist before S3 accepts the destination).
resource "aws_s3_bucket_notification" "quarantine" {
  count  = local.production && lookup(local.cfg, "sandbox_applied", false) ? 1 : 0
  bucket = module.quarantine_bucket.id

  queue {
    queue_arn     = local.sandbox_events_arn
    events        = ["s3:ObjectCreated:*"]
    filter_prefix = "uploads/"
  }
}

# ---------------------------------------------------------------- queues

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

# ---------------------------------------------------------------- campaign mail

# Campaigns and reminders go from their own address and configuration set;
# bounces and complaints reach the worker through the existing events topic.
resource "aws_sesv2_configuration_set" "campaigns" {
  configuration_set_name = "campaigns"

  delivery_options {
    tls_policy = "REQUIRE"
  }

  reputation_options {
    reputation_metrics_enabled = true
  }

  sending_options {
    sending_enabled = true
  }
}

resource "aws_sesv2_configuration_set_event_destination" "campaigns" {
  configuration_set_name = aws_sesv2_configuration_set.campaigns.configuration_set_name
  event_destination_name = "to-queue"

  event_destination {
    enabled              = true
    matching_event_types = ["BOUNCE", "COMPLAINT", "REJECT"]

    sns_destination {
      topic_arn = aws_sns_topic.ses_events.arn
    }
  }
}

# ---------------------------------------------------------------- task permissions and settings

locals {
  stage3_policies = {
    web = [
      { Effect = "Allow", Action = "s3:PutObject", Resource = "${module.quarantine_bucket.arn}/uploads/*" },
      { Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:DescribeKey"], Resource = aws_kms_key.quarantine.arn },
      { Effect = "Allow", Action = "s3:GetObject", Resource = "${module.converted_bucket.arn}/pages/*" },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.converted.arn },
      {
        Effect    = "Allow"
        Action    = "ses:SendEmail"
        Resource  = ["arn:aws:ses:${local.primary}:${local.app}:identity/${local.site}", aws_sesv2_configuration_set.campaigns.arn]
        Condition = { StringEquals = { "ses:FromAddress" = "requests@${local.site}" } }
      },
    ]
    worker = [
      { Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility"], Resource = [aws_sqs_queue.conversion_results.arn, aws_sqs_queue.this["ses-events"].arn] },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.converted.arn },
      {
        Effect    = "Allow"
        Action    = "ses:SendEmail"
        Resource  = ["arn:aws:ses:${local.primary}:${local.app}:identity/${local.site}", aws_sesv2_configuration_set.campaigns.arn]
        Condition = { StringEquals = { "ses:FromAddress" = "requests@${local.site}" } }
      },
    ]
  }

  stage3_env = {
    PQR_QUARANTINE_BUCKET        = module.quarantine_bucket.id
    PQR_QUARANTINE_KMS_KEY       = aws_kms_key.quarantine.arn
    PQR_CONVERTED_BUCKET         = module.converted_bucket.id
    PQR_CONVERSION_RESULTS_QUEUE = aws_sqs_queue.conversion_results.url
    PQR_SES_EVENTS_QUEUE         = aws_sqs_queue.this["ses-events"].url
    PQR_CAMPAIGN_FROM            = "requests@${local.site}"
    PQR_CAMPAIGN_CONFIG_SET      = aws_sesv2_configuration_set.campaigns.configuration_set_name
  }
}

resource "aws_iam_role_policy" "stage3" {
  for_each = local.stage3_policies
  name     = "stage3"
  role     = aws_iam_role.freecheck[each.key].id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value
  })
}

output "stage3" {
  value = {
    quarantine_bucket  = module.quarantine_bucket.id
    converted_bucket   = module.converted_bucket.id
    quarantine_key     = aws_kms_key.quarantine.arn
    converted_key      = aws_kms_key.converted.arn
    conversion_results = aws_sqs_queue.conversion_results.url
  }
}

# ---------------------------------------------------------------- alarms

# A conversion report the worker could not apply five times: the upload stays
# "converting" until someone looks (docs/runbooks/conversion.md).
resource "aws_cloudwatch_metric_alarm" "conversion_results_dead_letters" {
  alarm_name          = "dead-letters-conversion-results"
  alarm_description   = "A conversion report reached the dead-letter queue (docs/runbooks/conversion.md)"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.conversion_results_dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

# Monitoring jobs that could not be sent to a region's queue for 15 minutes:
# they stay planned and expire at the end of their day
# (docs/runbooks/monitoring.md).
resource "aws_cloudwatch_metric_alarm" "monitor_send_failures" {
  alarm_name          = "monitor-send-failures-15m"
  alarm_description   = "Monitoring groups have failed to send for 15 minutes (docs/runbooks/monitoring.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "MonitorSendFailures"
  statistic           = "Sum"
  period              = 300
  evaluation_periods  = 3
  datapoints_to_alarm = 3
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}
