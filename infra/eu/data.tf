# The EU stack's data: PostgreSQL 17 with logical replication on, the login
# roles' credentials, the application secret, and the buckets. Automated
# backups are copied to eu-west-1 under a key there (SOC-26: 14 days); the
# buckets hold EU tenants' data and stay in this region.

# ---------------------------------------------------------------- database

resource "aws_db_subnet_group" "this" {
  name       = "pqr-eu"
  subnet_ids = aws_subnet.db[*].id
}

resource "aws_security_group" "db" {
  name        = "database"
  description = "PostgreSQL: from this stack's tasks, and the US stack's database for replication"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_ingress_rule" "db" {
  for_each                     = merge(aws_security_group.service, { agent = aws_security_group.agent })
  security_group_id            = aws_security_group.db.id
  description                  = "PostgreSQL from ${each.key}"
  referenced_security_group_id = each.value.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

# Replication, both ways: the US subscription connects in from the US
# database's subnets (where a tenant move's copy also runs), and this one out
# to the US database.
resource "aws_vpc_security_group_ingress_rule" "db_from_us" {
  for_each          = toset(local.us_private_cidrs)
  security_group_id = aws_security_group.db.id
  description       = "PostgreSQL from the US stack's private subnet ${each.value}"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
}

resource "aws_vpc_security_group_egress_rule" "db_to_us" {
  for_each          = toset(local.us_private_cidrs)
  security_group_id = aws_security_group.db.id
  description       = "PostgreSQL to the US stack's database (this stack's subscription)"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 5432
  to_port           = 5432
}

resource "aws_db_parameter_group" "this" {
  name   = "pqr-eu-postgres17"
  family = "postgres17"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  parameter {
    name  = "log_min_duration_statement"
    value = "2000"
  }

  # Stage 5: logical replication of obs and directory with the US stack.
  parameter {
    name         = "rds.logical_replication"
    value        = "1"
    apply_method = "pending-reboot"
  }

  parameter {
    name         = "max_logical_replication_workers"
    value        = "8"
    apply_method = "pending-reboot"
  }
}

data "aws_iam_policy_document" "rds_monitoring_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["monitoring.rds.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "rds_monitoring" {
  name               = "rds-monitoring-eu"
  assume_role_policy = data.aws_iam_policy_document.rds_monitoring_trust.json
}

resource "aws_iam_role_policy_attachment" "rds_monitoring" {
  role       = aws_iam_role.rds_monitoring.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}

resource "aws_db_instance" "this" {
  identifier                          = "pqr-eu"
  engine                              = "postgres"
  engine_version                      = "17"
  instance_class                      = local.production ? "db.t4g.small" : "db.t4g.micro"
  allocated_storage                   = 20
  max_allocated_storage               = 50
  storage_type                        = "gp3"
  storage_encrypted                   = true
  kms_key_id                          = aws_kms_key.app_data.arn
  db_name                             = "pqr"
  username                            = "pqr_admin"
  manage_master_user_password         = true
  master_user_secret_kms_key_id       = aws_kms_key.app_data.arn
  db_subnet_group_name                = aws_db_subnet_group.this.name
  vpc_security_group_ids              = [aws_security_group.db.id]
  parameter_group_name                = aws_db_parameter_group.this.name
  publicly_accessible                 = false
  multi_az                            = local.production
  backup_retention_period             = 14
  copy_tags_to_snapshot               = true
  deletion_protection                 = true
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "pqr-eu-final"
  auto_minor_version_upgrade          = true
  iam_database_authentication_enabled = true
  enabled_cloudwatch_logs_exports     = ["postgresql", "upgrade"]
  performance_insights_enabled        = true
  performance_insights_kms_key_id     = aws_kms_key.app_data.arn
  monitoring_interval                 = 60
  monitoring_role_arn                 = aws_iam_role.rds_monitoring.arn
}

# Backups and point-in-time recovery copied to the second EU region.
resource "aws_db_instance_automated_backups_replication" "this" {
  region                 = local.backup
  source_db_instance_arn = aws_db_instance.this.arn
  kms_key_id             = aws_kms_key.backup.arn
  retention_period       = 14
}

# ---------------------------------------------------------------- secrets

locals {
  db_secret_arn = aws_db_instance.this.master_user_secret[0].secret_arn
  db_roles      = toset(["pqr_app", "pqr_grader", "pqr_replication"])
  staff         = lookup(local.cfg, "staff_sso", { issuer = "", client_id = "", emails = [] })
  staff_on      = local.staff.issuer != ""
}

variable "db_role_password_version" {
  description = "Bump to generate and store new passwords for pqr_app, pqr_grader and pqr_replication; the next deploy's migrate step sets them. A new pqr_replication password also needs the US subscription altered (docs/runbooks/residency.md)."
  type        = number
  default     = 1
}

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

# token_key, csrf_key and turnstile_secret, set by hand as in the US stack;
# this stack's keys are its own (docs/stage5/manual-steps.md).
resource "aws_secretsmanager_secret" "app" {
  name       = "pqr-app"
  kms_key_id = aws_kms_key.app_data.arn
}

resource "aws_secretsmanager_secret_policy" "app" {
  secret_arn = aws_secretsmanager_secret.app.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlyTheServicesRead"
      Effect    = "Deny"
      Principal = "*"
      Action    = "secretsmanager:GetSecretValue"
      Resource  = "*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = [for r in aws_iam_role.service : r.arn] } }
    }]
  })
}

# The certificate-search key, for free checks started here: its own copy.
resource "aws_secretsmanager_secret" "certspotter" {
  name       = "certspotter-api-key"
  kms_key_id = aws_kms_key.app_data.arn
}

resource "aws_secretsmanager_secret_policy" "certspotter" {
  secret_arn = aws_secretsmanager_secret.certspotter.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlyTheWorkerReads"
      Effect    = "Deny"
      Principal = "*"
      Action    = "secretsmanager:GetSecretValue"
      Resource  = "*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = [aws_iam_role.service["worker"].arn] } }
    }]
  })
}

# The signer's single sign-on client secret for this stack's address.
resource "aws_secretsmanager_secret" "staff_sso" {
  name       = "staff-sso-client-secret"
  kms_key_id = aws_kms_key.app_data.arn
}

# ---------------------------------------------------------------- buckets

# Every bucket's name carries "-eu": bucket names are global.
module "reports_bucket" {
  source          = "../modules/secure_bucket"
  name            = "pqr-reports-eu-${local.app}"
  kms_key_arn     = aws_kms_key.app_data.arn
  expire_days     = 30
  noncurrent_days = 1
}

module "site_cert_bucket" {
  source      = "../modules/secure_bucket"
  name        = "pqr-site-cert-eu-${local.app}"
  kms_key_arn = aws_kms_key.app_data.arn
}

module "evidence_bucket" {
  source           = "../modules/secure_bucket"
  name             = "pqr-evidence-eu-${local.app}"
  kms_key_arn      = aws_kms_key.app_data.arn
  object_lock_days = 400
}

module "exports_bucket" {
  source          = "../modules/secure_bucket"
  name            = "pqr-exports-eu-${local.app}"
  kms_key_arn     = aws_kms_key.app_data.arn
  expire_days     = 400
  noncurrent_days = 1
}

# Probe results for this stack's monitoring, from the probe hosts' EU
# probers: write-only for them, as in the US.
module "results_bucket" {
  source          = "../modules/secure_bucket"
  name            = "pqr-results-eu-${local.app}"
  kms_key_arn     = aws_kms_key.app_data.arn
  expire_days     = 30
  noncurrent_days = 1

  extra_policy_statements = [
    {
      Sid       = "ProbesWriteOnly"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
      Action    = "s3:PutObject"
      Resource  = ["arn:aws:s3:::pqr-results-eu-${local.app}/results/*", "arn:aws:s3:::pqr-results-eu-${local.app}/records/*"]
      Condition = { ArnLike = { "aws:PrincipalArn" = [local.probe_prober_role] } }
    },
    {
      Sid       = "RecordsUnderTheApplicationKey"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::pqr-results-eu-${local.app}/records/*"
      Condition = { StringNotEqualsIfExists = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.app_data.arn } }
    },
    {
      Sid       = "RecordsEncryptedWithKMS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::pqr-results-eu-${local.app}/records/*"
      Condition = { StringNotEqualsIfExists = { "s3:x-amz-server-side-encryption" = "aws:kms" } }
    },
    {
      Sid       = "RecordsWrittenOnce"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::pqr-results-eu-${local.app}/records/*"
      Condition = { Null = { "s3:if-none-match" = "true" } }
    },
  ]
}

resource "aws_s3_bucket_notification" "results" {
  bucket = module.results_bucket.id

  queue {
    queue_arn     = aws_sqs_queue.results_events.arn
    events        = ["s3:ObjectCreated:*"]
    filter_prefix = "results/groups/"
    filter_suffix = ".json"
  }

  queue {
    queue_arn     = aws_sqs_queue.results_events.arn
    events        = ["s3:ObjectCreated:*"]
    filter_prefix = "results/monitor/"
    filter_suffix = ".json"
  }

  depends_on = [aws_sqs_queue_policy.results_events]
}

# ---------------------------------------------------------------- uploads

# As in the US: the web service may encrypt with the quarantine key, the
# sandbox's EU converter alone may decrypt; the converter encrypts pages
# under the converted key, which the application decrypts.
resource "aws_kms_key" "quarantine" {
  description         = "EU supplier uploads in quarantine: decryptable only by the sandbox's EU converter"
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
        Condition = { ArnEquals = { "aws:PrincipalArn" = aws_iam_role.service["web"].arn } }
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

resource "aws_kms_key" "converted" {
  description         = "EU converted page images and text, and the conversion results queue"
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

module "quarantine_bucket" {
  source          = "../modules/secure_bucket"
  name            = "pqr-quarantine-eu-${local.app}"
  kms_key_arn     = aws_kms_key.quarantine.arn
  expire_days     = 730
  noncurrent_days = 1

  extra_policy_statements = [
    {
      Sid       = "OnlyTheConverterReads"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:GetObject", "s3:GetObjectVersion"]
      Resource  = "arn:aws:s3:::pqr-quarantine-eu-${local.app}/*"
      Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.sandbox_convert } }
    },
    {
      Sid       = "ConverterReadsUploads"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.sandbox}:root" }
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::pqr-quarantine-eu-${local.app}/uploads/*"
      Condition = { ArnEquals = { "aws:PrincipalArn" = local.sandbox_convert } }
    },
    {
      Sid       = "UploadsOnlyUnderTheQuarantineKey"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::pqr-quarantine-eu-${local.app}/*"
      Condition = { StringNotEquals = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.quarantine.arn } }
    },
  ]
}

module "converted_bucket" {
  source          = "../modules/secure_bucket"
  name            = "pqr-converted-eu-${local.app}"
  kms_key_arn     = aws_kms_key.converted.arn
  expire_days     = 730
  noncurrent_days = 1

  extra_policy_statements = [{
    Sid       = "ConverterWritesPages"
    Effect    = "Allow"
    Principal = { AWS = "arn:aws:iam::${local.sandbox}:root" }
    Action    = "s3:PutObject"
    Resource  = "arn:aws:s3:::pqr-converted-eu-${local.app}/pages/*"
    Condition = { ArnEquals = { "aws:PrincipalArn" = local.sandbox_convert } }
  }]
}

resource "aws_s3_bucket_cors_configuration" "quarantine" {
  bucket = module.quarantine_bucket.id

  cors_rule {
    allowed_methods = ["POST"]
    allowed_origins = ["https://${local.site}"]
    allowed_headers = ["*"]
    max_age_seconds = 600
  }
}

# Events to the sandbox's EU queue, once its EU workspace exists
# (stage5.eu.applied, after the sandbox's "eu" workspace is applied).
resource "aws_s3_bucket_notification" "quarantine" {
  count  = local.production && local.eu.applied ? 1 : 0
  bucket = module.quarantine_bucket.id

  queue {
    queue_arn     = "arn:aws:sqs:${local.region}:${local.sandbox}:convert-events"
    events        = ["s3:ObjectCreated:*"]
    filter_prefix = "uploads/"
  }
}
