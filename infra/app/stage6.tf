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

locals {
  stage6 = merge({
    audit_key_label    = "pqr-audit-ed25519-2027"
    eu_audit_key_label = "pqr-audit-ed25519-eu-2027"
    retired_audit_keys = []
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

output "stage6" {
  value = {
    audit_key      = aws_kms_key.audit.arn
    audit_delivery = aws_iam_role.freecheck["worker"].arn
  }
}
