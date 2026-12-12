# Stage 5: the US stack's side of residency (plan, "European deployment" and
# "Infrastructure and cost").
#
# - Logical replication with the EU stack (infra/eu): the parameter is on
#   (freecheck.tf), the replication role's password is a secret the migrate
#   step sets (stage3.tf), and the database admits the EU database's subnets
#   on 5432 over the peering connection the EU stack makes, once active.
# - Backups: 14 days of point-in-time recovery, copied to us-west-2 (SOC-26).
# - Routing: PQR_REGION=us, and the EU stack's address once it takes
#   tenants (stage5.eu.live); the US skips targets the EU probed in the last
#   36 hours once replication runs (stage5.defer_to_eu).
# - The EU stack manages the image registry's replication to eu-central-1
#   (infra/eu/main.tf), as it must create the repositories first.

locals {
  s5         = local.cfg.stage5
  eu_applied = local.s5.eu.applied

  # The EU stack's database subnets (infra/eu: local.db_cidrs).
  eu_db_cidrs = [for i in [20, 21] : cidrsubnet(local.s5.eu.vpc_cidr, 8, i)]

  # The peering connection the EU stack made, once it is active; null before.
  eu_peering = one(data.aws_vpc_peering_connections.eu.ids)

  eu_site = "eu.${local.domain}"

  # The EU stack's export key, by alias (stage4.tf publishes it).
  eu_export_keys = local.eu_applied ? [{ label = local.s5.eu.export_key_label, key = "arn:aws:kms:${local.s5.eu.region}:${local.app}:alias/${local.s5.eu.export_key_label}" }] : []

  stage5_env = merge({
    PQR_REGION   = "us"
    PQR_MTC_PLAN = local.s5.mtc_plan ? "true" : ""
    PQR_DEFER_TO = local.s5.defer_to_eu ? "eu" : ""
    }, local.s5.eu.live ? {
    PQR_REGION_URLS = "us=https://${local.site},eu=https://${local.eu_site}"
  } : {})

  # The admin task subscribes to the EU stack's publication as the EU
  # replication role (admin residency subscribe -name from_eu).
  stage5_task_env = {
    # Double grading's weekly review goes to the signer, C.
    worker = { PQR_GRADING_ALERTS = local.cfg.people.c.email }
    admin = local.eu_applied ? {
      PQR_REPLICATION_PEER_HOST   = data.aws_db_instance.eu[0].address
      PQR_REPLICATION_PEER_SECRET = data.aws_secretsmanager_secret.eu_replication[0].arn
    } : {}
  }
}

data "aws_vpc_peering_connections" "eu" {
  filter {
    name   = "tag:Name"
    values = ["pqr-us-eu"]
  }

  filter {
    name   = "status-code"
    values = ["active"]
  }
}

data "aws_db_instance" "eu" {
  count                  = local.eu_applied ? 1 : 0
  region                 = local.s5.eu.region
  db_instance_identifier = "pqr-eu"
}

data "aws_secretsmanager_secret" "eu_replication" {
  count  = local.eu_applied ? 1 : 0
  region = local.s5.eu.region
  name   = "db/pqr_replication"
}

# ---------------------------------------------------------------- the database

resource "aws_vpc_security_group_ingress_rule" "db_from_eu" {
  for_each          = local.eu_peering == null ? toset([]) : toset(local.eu_db_cidrs)
  security_group_id = aws_security_group.db.id
  description       = "PostgreSQL from the EU stack's database subnet ${each.value} (replication role only)"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
}

resource "aws_vpc_security_group_egress_rule" "db_to_eu" {
  for_each          = local.eu_peering == null ? toset([]) : toset(local.eu_db_cidrs)
  security_group_id = aws_security_group.db.id
  description       = "PostgreSQL to the EU stack's database (this stack's subscription)"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
}

# A tenant move's copy runs in this stack's admin task and writes to the EU
# database (docs/runbooks/eu-migration.md).
resource "aws_vpc_security_group_egress_rule" "admin_to_eu_db" {
  for_each          = local.eu_peering == null ? toset([]) : toset(local.eu_db_cidrs)
  security_group_id = aws_security_group.freecheck["admin"].id
  description       = "PostgreSQL to the EU stack's database (tenant moves)"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
}

# Backups and point-in-time recovery copied to the second US region, under a
# key there.
resource "aws_kms_key" "backup" {
  region              = local.s5.us.backup_region
  description         = "US stack: database backup copies in ${local.s5.us.backup_region}"
  enable_key_rotation = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountAdministration"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.app}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

resource "aws_kms_alias" "backup" {
  region        = local.s5.us.backup_region
  name          = "alias/us-backup"
  target_key_id = aws_kms_key.backup.key_id
}

resource "aws_db_instance_automated_backups_replication" "this" {
  region                 = local.s5.us.backup_region
  source_db_instance_arn = aws_db_instance.this.arn
  kms_key_id             = aws_kms_key.backup.arn
  retention_period       = 14
}

# ---------------------------------------------------------------- the admin task

# The subscription reads the EU replication role's password, under the EU
# stack's key.
resource "aws_iam_role_policy" "stage5_admin" {
  count = local.eu_applied ? 1 : 0
  name  = "stage5"
  role  = aws_iam_role.freecheck["admin"].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = data.aws_secretsmanager_secret.eu_replication[0].arn },
      # Tenant moves to the EU (admin tenant move copy -to-secret): the EU
      # database's master secret, which RDS manages, and no other.
      {
        Effect    = "Allow"
        Action    = "secretsmanager:GetSecretValue"
        Resource  = "arn:aws:secretsmanager:${local.s5.eu.region}:${local.app}:secret:rds!db-*"
        Condition = { StringEquals = { "secretsmanager:ResourceTag/aws:rds:primaryDBInstanceArn" = "arn:aws:rds:${local.s5.eu.region}:${local.app}:db:pqr-eu" } }
      },
      {
        Effect    = "Allow"
        Action    = "kms:Decrypt"
        Resource  = "arn:aws:kms:${local.s5.eu.region}:${local.app}:key/*"
        Condition = { "ForAnyValue:StringEquals" = { "kms:ResourceAliases" = "alias/app-data" } }
      },
    ]
  })
}

# The restore drill (X-10, docs/runbooks/restore-drill.md): admin drill
# compare reads the master secret RDS makes for the restored instance, which
# the runbook names pqr-drill-*, and no other RDS secret.
resource "aws_iam_role_policy" "drill_admin" {
  name = "drill"
  role = aws_iam_role.freecheck["admin"].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "secretsmanager:GetSecretValue"
      Resource  = "arn:aws:secretsmanager:${local.primary}:${local.app}:secret:rds!db-*"
      Condition = { StringLike = { "secretsmanager:ResourceTag/aws:rds:primaryDBInstanceArn" = "arn:aws:rds:${local.primary}:${local.app}:db:pqr-drill-*" } }
    }]
  })
}

# ---------------------------------------------------------------- alarms

resource "aws_cloudwatch_metric_alarm" "residency_violation" {
  alarm_name          = "residency-violation"
  alarm_description   = "The residency guard found a violation (docs/runbooks/residency.md)"
  namespace           = "PQR/FreeCheck"
  metric_name         = "ResidencyViolations"
  statistic           = "Maximum"
  period              = 3600
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

resource "aws_cloudwatch_metric_alarm" "replication_slot" {
  alarm_name          = "database-replication-slot"
  alarm_description   = "The EU subscription is more than 1 GB behind; WAL is kept here until it catches up (docs/runbooks/residency.md)"
  namespace           = "AWS/RDS"
  metric_name         = "OldestReplicationSlotLag"
  dimensions          = { DBInstanceIdentifier = aws_db_instance.this.identifier }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 3
  threshold           = 1024 * 1024 * 1024
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.info.arn]
}

output "stage5" {
  value = {
    eu_peering = local.eu_peering
    eu_applied = local.eu_applied
  }
}
