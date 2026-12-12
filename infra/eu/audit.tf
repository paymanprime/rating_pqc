# Stage 6 in the EU stack, as in the US (infra/app/stage6.tf): this stack's
# Ed25519 key signs its tenants' audit checkpoints beside the EU export key;
# the web service publishes both stacks' keys (a moved tenant's older
# checkpoints were signed in the US); the worker delivers to customers'
# buckets in other accounts under pqr-audit/ only.

locals {
  stage6         = lookup(local.cfg, "stage6", {})
  audit_label    = lookup(local.stage6, "eu_audit_key_label", "pqr-audit-ed25519-eu-2027")
  us_audit_label = lookup(local.stage6, "audit_key_label", "pqr-audit-ed25519-2027")

  audit_keys = concat([
    { label = local.audit_label, key = aws_kms_key.audit.arn },
    { label = local.us_audit_label, key = data.aws_kms_alias.us_audit.target_key_arn },
  ], lookup(local.stage6, "retired_audit_keys", []))
}

data "aws_kms_alias" "us_audit" {
  region = local.us_region
  name   = "alias/${local.us_audit_label}"
}

resource "aws_kms_key" "audit" {
  description              = "Ed25519: signs EU audit-log checkpoints beside ML-DSA-65 (${local.audit_label})"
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
  name          = "alias/${local.audit_label}"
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

resource "aws_iam_role_policy" "audit" {
  for_each = {
    web = [{ Effect = "Allow", Action = "kms:GetPublicKey", Resource = [for k in local.audit_keys : k.key] }]
    worker = [{
      Effect    = "Allow"
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::*/pqr-audit/*"
      Condition = { StringNotEquals = { "s3:ResourceAccount" = local.app } }
    }]
  }
  name = "audit"
  role = aws_iam_role.service[each.key].id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value
  })
}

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
