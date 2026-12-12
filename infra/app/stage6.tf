# Stage 6: the Enterprise tier (R4).
#
# The audit log's hourly checkpoints are signed by the signing service with
# the ML-DSA-65 export key, under its own context, and with an Ed25519 key
# beside it, for verifiers that do not yet read ML-DSA (auditlog, the
# published verifier, accepts either). Only the signing service may sign
# with either key. The web service publishes both public halves in
# /export-keys.json.
#
# The worker delivers each Enterprise tenant's new records daily to a bucket
# of the tenant's own, in another account: it may put objects under
# pqr-audit/ in buckets outside this account and nowhere else outside it.
# The customer's bucket policy admits it under the tenant's own prefix only
# (the audit screen shows the statement), so naming another organisation's
# bucket delivers nothing.
#
# Directory sync polls the broker's Events API from the worker, whose HTTPS
# egress is already open, with the single sign-on API key; its alarms are
# below. The data API is served by the web service under /data/; the
# worker sends its usage to Stripe hourly.

locals {
  stage6 = merge({
    audit_key_label    = "pqr-audit-ed25519-2027"
    eu_audit_key_label = "pqr-audit-ed25519-eu-2027"
    retired_audit_keys = []
    stripe_meter_event = ""
    stripe_meter_id    = ""
    onprem_image       = ""
  }, lookup(local.cfg, "stage6", {}))

  # The EU stack's key, by alias, once that stack exists: a moved tenant's
  # older checkpoints were signed there.
  eu_audit_keys = local.eu_applied ? [{ label = local.stage6.eu_audit_key_label, key = "arn:aws:kms:${local.s5.eu.region}:${local.app}:alias/${local.stage6.eu_audit_key_label}" }] : []
  audit_keys    = concat([{ label = local.stage6.audit_key_label, key = aws_kms_key.audit.arn }], local.eu_audit_keys, local.stage6.retired_audit_keys)

  stage6_policies = {
    web = concat([
      { Effect = "Allow", Action = "kms:GetPublicKey", Resource = concat([aws_kms_key.audit.arn], [for k in local.stage6.retired_audit_keys : k.key]) },
      ], local.eu_applied ? [{
        Effect    = "Allow"
        Action    = "kms:GetPublicKey"
        Resource  = "arn:aws:kms:${local.s5.eu.region}:${local.app}:key/*"
        Condition = { "ForAnyValue:StringEquals" = { "kms:ResourceAliases" = "alias/${local.stage6.eu_audit_key_label}" } }
    }] : [])
    worker = [
      {
        Effect    = "Allow"
        Action    = "s3:PutObject"
        Resource  = "arn:aws:s3:::*/pqr-audit/*"
        Condition = { StringNotEquals = { "s3:ResourceAccount" = local.app } }
      },
    ]
  }

  stage6_env = {
    web = {
      PQR_AUDIT_ED25519_KEYS  = jsonencode(local.audit_keys)
      PQR_AUDIT_DELIVERY_ROLE = aws_iam_role.freecheck["worker"].arn
      PQR_ONPREM_IMAGE        = local.stage6.onprem_image
    }
    # The data API's metering: Stripe's meter (its key is in the secret).
    worker = {
      PQR_STRIPE_METER_EVENT = local.stage6.stripe_meter_event
      PQR_STRIPE_METER_ID    = local.stage6.stripe_meter_id
    }
    admin = {
      PQR_STRIPE_METER_EVENT = local.stage6.stripe_meter_event
      PQR_STRIPE_METER_ID    = local.stage6.stripe_meter_id
    }
  }
}

# ---------------------------------------------------------------- the checkpoint key

resource "aws_kms_key" "audit" {
  description              = "Ed25519: signs audit-log checkpoints beside ML-DSA-65 (${local.stage6.audit_key_label})"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_EDWARDS25519"
  deletion_window_in_days  = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministrationThroughIAM"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.app}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "OnlyTheSigningServiceSigns"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = "kms:Sign"
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = [aws_iam_role.packsigner.arn] } }
      },
    ]
  })
}

resource "aws_kms_alias" "audit" {
  name          = "alias/${local.stage6.audit_key_label}"
  target_key_id = aws_kms_key.audit.key_id
}

resource "aws_iam_role_policy" "packsigner_audit" {
  name = "sign-audit"
  role = aws_iam_role.packsigner.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["kms:Sign", "kms:GetPublicKey"], Resource = aws_kms_key.audit.arn }]
  })
}

resource "aws_iam_role_policy" "stage6" {
  for_each = local.stage6_policies
  name     = "stage6"
  role     = aws_iam_role.freecheck[each.key].id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value
  })
}

# ---------------------------------------------------------------- alarms

# A chain that fails the nightly check is an incident (docs/runbooks/audit.md).
resource "aws_cloudwatch_metric_alarm" "audit_chain_broken" {
  alarm_name          = "audit-chain-broken"
  alarm_description   = "An audit chain failed its nightly check, or a checkpoint no longer matches its chain (docs/runbooks/audit.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "AuditChainsBroken"
  statistic           = "Maximum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

# The hourly job reports how many heads it signed, zero included: three
# hours without a report means checkpoints have stopped.
resource "aws_cloudwatch_metric_alarm" "audit_checkpoints_stopped" {
  count               = local.packsigner_on ? 1 : 0
  alarm_name          = "audit-checkpoints-stopped"
  alarm_description   = "No audit checkpoint run for three hours (docs/runbooks/audit.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "AuditCheckpoints"
  statistic           = "SampleCount"
  period              = 3600
  evaluation_periods  = 3
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

resource "aws_cloudwatch_metric_alarm" "audit_delivery_failed" {
  alarm_name          = "audit-delivery-failed"
  alarm_description   = "A daily delivery to a customer's bucket failed; the screen shows the customer why (docs/runbooks/audit.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "AuditDeliveriesFailed"
  statistic           = "Maximum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.info.arn]
}

# ---------------------------------------------------------------- directory sync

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
  count               = local.stage4.workos_client_id != "" ? 1 : 0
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

# ---------------------------------------------------------------- the on-premises verifier

# Operators pull the bundle from a public registry, as suppliers pull the
# evidence container (stage4.tf), and verify our signature offline.
resource "aws_ecrpublic_repository" "onprem" {
  repository_name = "pqr-onprem"

  catalog_data {
    description   = "Runs a signed batch of TLS challenges from PQC supplier ratings inside your network, for endpoints we cannot reach"
    about_text    = "Verify it offline first (cosign verify --key pqr.pub --offline --local-image). It connects only to the addresses in the batch and writes a hash-chained run log for you to read and upload. Source: https://github.com/paymanprime/rating_pqc (cmd/pqr-onprem)."
    usage_text    = "docker run --rm -v $PWD:/w IMAGE run -batch /w/batch.json -sig /w/batch.sig -keys /w/export-keys.json -out /w/run.jsonl"
    architectures = ["ARM 64", "x86-64"]
  }
}

# ---------------------------------------------------------------- availability (A-1, X-10)

# Enterprise availability is measured from outside: Route 53 checks each
# stack's front every 30 seconds from several regions, through the web
# task to the database (/healthz/deep). 99.9% a month allows about 44
# minutes down. Two burn-rate alerts: an hour at 14.4 times the month's
# rate pages at once; six hours at six times pages too; a day at the
# month's rate tells the team. Route 53's metrics live in us-east-1, as
# this stack does.
locals {
  health_sites = merge({ us = local.site }, local.eu_applied ? { eu = local.eu_site } : {})
  burn = {
    fast  = { period = 3600, healthy = 100 - 14.4 * 0.1, topic = aws_sns_topic.ops.arn, about = "an hour at 14.4 times the month's error budget" }
    slow  = { period = 21600, healthy = 100 - 6 * 0.1, topic = aws_sns_topic.ops.arn, about = "six hours at six times the month's error budget" }
    daily = { period = 86400, healthy = 99.9, topic = aws_sns_topic.info.arn, about = "a day below 99.9%" }
  }
  burn_alarms = { for p in setproduct(keys(local.health_sites), keys(local.burn)) : "${p[0]}-${p[1]}" => { site = p[0], burn = p[1] } }
}

resource "aws_route53_health_check" "front" {
  for_each          = local.health_sites
  fqdn              = each.value
  port              = 443
  type              = "HTTPS"
  resource_path     = "/healthz/deep"
  request_interval  = 30
  failure_threshold = 3
  measure_latency   = true
  enable_sni        = true
  tags              = { Name = "front-${each.key}" }
}

resource "aws_cloudwatch_metric_alarm" "availability" {
  for_each            = local.burn_alarms
  alarm_name          = "availability-${each.key}"
  alarm_description   = "${upper(each.value.site)} front: ${local.burn[each.value.burn].about} (docs/runbooks/availability.md)"
  namespace           = "AWS/Route53"
  metric_name         = "HealthCheckPercentageHealthy"
  dimensions          = { HealthCheckId = aws_route53_health_check.front[each.value.site].id }
  statistic           = "Average"
  period              = local.burn[each.value.burn].period
  evaluation_periods  = 1
  threshold           = local.burn[each.value.burn].healthy
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [local.burn[each.value.burn].topic]
}

# Freshness at 4,000 suppliers (G-1, X-11): 99.5% of endpoints observed
# within 26 hours, reported hourly by the worker.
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

# ---------------------------------------------------------------- the data API

# A usage batch unsent for 12 hours: Stripe refuses a repeated identifier
# for 24, so it must go before then (docs/runbooks/data-api.md).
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

output "stage6" {
  value = {
    audit_key       = aws_kms_key.audit.arn
    audit_delivery  = aws_iam_role.freecheck["worker"].arn
    onprem_registry = aws_ecrpublic_repository.onprem.repository_uri
    health_checks   = { for k, h in aws_route53_health_check.front : k => h.id }
  }
}
