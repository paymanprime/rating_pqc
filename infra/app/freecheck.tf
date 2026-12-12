# Stage 1: the free check (plan, "Infrastructure added in Stage 1"). The
# database, the web and worker services, the Network Load Balancer that
# passes TCP through to our own TLS, the reports bucket, one FIFO probe-jobs
# queue per probe region, the results-events queue fed by S3, the
# application secret, the site certificate's renewal and the alarms.

locals {
  site       = local.domain
  probe_regs = local.cfg.probe_regions # short name => region

  fc_images = {
    web    = lookup(var.images, "web", "")
    worker = lookup(var.images, "worker", "")
    admin  = lookup(var.images, "admin", "")
  }

  # Our own address space: never a probe target.
  refuse_prefixes = join(",", concat([aws_vpc.this.cidr_block, local.cfg.stage5.eu.vpc_cidr], local.cfg.probe_vpc_cidrs))
}

provider "aws" {
  alias    = "probe_region"
  for_each = local.cfg.probe_regions
  region   = each.value

  default_tags {
    tags = {
      stack = "app"
    }
  }
}

# ---------------------------------------------------------------- queues

# One FIFO queue per probe region. The message group is the destination
# address, so one probe host at a time works on an address in a region and
# its rate limiter sees all traffic to it. A group past its deadline is
# useless, so messages live an hour.
resource "aws_sqs_queue" "probe_jobs_dlq" {
  for_each                  = local.probe_regs
  provider                  = aws.probe_region[each.key]
  name                      = "probe-jobs-dlq.fifo"
  fifo_queue                = true
  sqs_managed_sse_enabled   = true
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "probe_jobs" {
  for_each                   = local.probe_regs
  provider                   = aws.probe_region[each.key]
  name                       = "probe-jobs.fifo"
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
  provider  = aws.probe_region[each.key]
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

# Stage 2: a Cloudflare API token with Radar read access, for V1(b)'s
# cross-check ("admin v1b radar"). M sets its value (manual steps); only the
# admin task may read it.
resource "aws_secretsmanager_secret" "radar" {
  name       = "radar-api-token"
  kms_key_id = aws_kms_key.app_data.arn
}

resource "aws_secretsmanager_secret_policy" "radar" {
  secret_arn = aws_secretsmanager_secret.radar.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlyAdminReads"
      Effect    = "Deny"
      Principal = "*"
      Action    = "secretsmanager:GetSecretValue"
      Resource  = "*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = [aws_iam_role.freecheck["admin"].arn] } }
    }]
  })
}

# Stage 2: the release candidate's queue per probe region, for the
# regression panel's A/B runs. Only the admin task sends to it.
resource "aws_sqs_queue" "probe_jobs_candidate_dlq" {
  for_each                  = local.probe_regs
  provider                  = aws.probe_region[each.key]
  name                      = "probe-jobs-candidate-dlq.fifo"
  fifo_queue                = true
  sqs_managed_sse_enabled   = true
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "probe_jobs_candidate" {
  for_each                   = local.probe_regs
  provider                   = aws.probe_region[each.key]
  name                       = "probe-jobs-candidate.fifo"
  fifo_queue                 = true
  deduplication_scope        = "messageGroup"
  fifo_throughput_limit      = "perMessageGroupId"
  sqs_managed_sse_enabled    = true
  visibility_timeout_seconds = 300
  message_retention_seconds  = 3600

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.probe_jobs_candidate_dlq[each.key].arn
    maxReceiveCount     = 5
  })
}

resource "aws_sqs_queue_policy" "probe_jobs_candidate" {
  for_each  = local.probe_regs
  provider  = aws.probe_region[each.key]
  queue_url = aws_sqs_queue.probe_jobs_candidate[each.key].id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "CandidateTakesGroups"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
      Action    = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility", "sqs:GetQueueAttributes"]
      Resource  = aws_sqs_queue.probe_jobs_candidate[each.key].arn
      Condition = { ArnLike = { "aws:PrincipalArn" = [local.probe_prober_role] } }
    }]
  })
}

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

# Each group's result object raises an event; transcripts and the lab's
# roots do not.
resource "aws_s3_bucket_notification" "results" {
  bucket = module.results_bucket.id

  queue {
    queue_arn     = aws_sqs_queue.results_events.arn
    events        = ["s3:ObjectCreated:*"]
    filter_prefix = "results/groups/"
    filter_suffix = ".json"
  }

  # Stage 3: monitoring's results, onto the same queue.
  queue {
    queue_arn     = aws_sqs_queue.results_events.arn
    events        = ["s3:ObjectCreated:*"]
    filter_prefix = "results/monitor/"
    filter_suffix = ".json"
  }

  depends_on = [aws_sqs_queue_policy.results_events]
}

# ---------------------------------------------------------------- buckets and secrets

# Report files: requester data, deleted with the check on day 30 by the purge
# job; the lifecycle rule is the backstop.
module "reports_bucket" {
  source          = "../modules/secure_bucket"
  name            = "pqr-reports-${local.app}"
  kms_key_arn     = aws_kms_key.app_data.arn
  expire_days     = 30
  noncurrent_days = 1
}

module "site_cert_bucket" {
  source      = "../modules/secure_bucket"
  name        = "pqr-site-cert-${local.app}"
  kms_key_arn = aws_kms_key.app_data.arn
}

# token_key and csrf_key (32 random bytes each, base64; "admin keys" prints
# fresh ones) and turnstile_secret. Set by hand: docs/stage1/manual-steps.md.
resource "aws_secretsmanager_secret" "app" {
  name       = "pqr-app"
  kms_key_id = aws_kms_key.app_data.arn
}

resource "aws_secretsmanager_secret_policy" "app" {
  secret_arn = aws_secretsmanager_secret.app.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlyTheFreeCheckReads"
      Effect    = "Deny"
      Principal = "*"
      Action    = "secretsmanager:GetSecretValue"
      Resource  = "*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = [for r in aws_iam_role.freecheck : r.arn] } }
    }]
  })
}

# ---------------------------------------------------------------- database

resource "aws_db_subnet_group" "this" {
  name       = "pqr"
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_security_group" "db" {
  name        = "database"
  description = "PostgreSQL: from the free-check tasks only"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_ingress_rule" "db" {
  for_each                     = aws_security_group.freecheck
  security_group_id            = aws_security_group.db.id
  description                  = "PostgreSQL from ${each.key}"
  referenced_security_group_id = each.value.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_db_parameter_group" "this" {
  name   = "pqr-postgres17"
  family = "postgres17"

  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }

  parameter {
    name  = "log_min_duration_statement"
    value = "2000"
  }

  # Stage 5: logical replication of obs and directory with the EU stack.
  # Static parameters: they take effect at the next reboot (manual steps).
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
  name               = "rds-monitoring"
  assume_role_policy = data.aws_iam_policy_document.rds_monitoring_trust.json
}

resource "aws_iam_role_policy_attachment" "rds_monitoring" {
  role       = aws_iam_role.rds_monitoring.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}

# PostgreSQL 17, two zones from R1 (Stage 3) in production, encrypted with
# the application key. Stage 5 (SOC-26): 14 days of point-in-time recovery,
# copied to a second region (stage5.tf). The master password is managed by
# RDS in Secrets Manager.
resource "aws_db_instance" "this" {
  identifier                          = "pqr"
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
  multi_az                            = local.production # Stage 3 is R1: two zones in production
  backup_retention_period             = 14
  copy_tags_to_snapshot               = true
  deletion_protection                 = true
  skip_final_snapshot                 = false
  final_snapshot_identifier           = "pqr-final"
  auto_minor_version_upgrade          = true
  iam_database_authentication_enabled = true
  enabled_cloudwatch_logs_exports     = ["postgresql", "upgrade"]
  performance_insights_enabled        = true
  performance_insights_kms_key_id     = aws_kms_key.app_data.arn
  monitoring_interval                 = 60
  monitoring_role_arn                 = aws_iam_role.rds_monitoring.arn
}

# ---------------------------------------------------------------- roles

locals {
  db_secret_arn = aws_db_instance.this.master_user_secret[0].secret_arn

  fc_common = [
    # Stage 3: no task role reads a database secret; ECS injects the
    # credentials (stage3.tf).
    { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.app.arn },
    { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.app_data.arn },
    { Effect = "Allow", Action = "cloudwatch:PutMetricData", Resource = "*", Condition = { StringEquals = { "cloudwatch:namespace" = "PQR/FreeCheck" } } },
  ]

  fc_send_mail = {
    Effect    = "Allow"
    Action    = "ses:SendEmail"
    Resource  = ["arn:aws:ses:${local.primary}:${local.app}:identity/${local.site}", aws_sesv2_configuration_set.reports.arn]
    Condition = { StringLike = { "ses:FromAddress" = "*@${local.site}" } }
  }

  fc_policies = {
    web = concat(local.fc_common, [
      local.fc_send_mail,
      { Effect = "Allow", Action = "s3:GetObject", Resource = ["${module.reports_bucket.arn}/reports/*", "${module.site_cert_bucket.arn}/site/*"] },
    ])
    worker = concat(local.fc_common, [
      local.fc_send_mail,
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.certspotter.arn },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], Resource = "${module.reports_bucket.arn}/reports/*" },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:DeleteObject"], Resource = "${module.results_bucket.arn}/results/*" },
      # Stage 2: the checker job reads handshake records but never writes
      # them; the report renderer may not read shadow results (U-14).
      { Effect = "Allow", Action = "s3:GetObject", Resource = "${module.results_bucket.arn}/records/*" },
      { Effect = "Deny", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${module.results_bucket.arn}/results-shadow/*" },
      { Effect = "Deny", Action = ["s3:PutObject", "s3:DeleteObject"], Resource = "${module.results_bucket.arn}/records/*" },
      { Effect = "Allow", Action = "s3:GetObject", Resource = ["${module.refdata_bucket.arn}/refdata/*", "${module.denylist_bucket.arn}/denylist/signed.json"] },
      { Effect = "Allow", Action = "kms:GetPublicKey", Resource = aws_kms_key.signing["denylist-signing"].arn },
      { Effect = "Allow", Action = "sqs:SendMessage", Resource = [for q in aws_sqs_queue.probe_jobs : q.arn] },
      { Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility"], Resource = aws_sqs_queue.results_events.arn },
    ])
    # Stage 2: the regression panel and V1(b) run as one-off admin tasks.
    # They send shadow groups to the probe queues and read results-shadow/,
    # which the worker (the report renderer) may not.
    # Stage 1 probers take only version 1 groups, whose results land under
    # results/groups/; the panel's first-use baseline reads those, and only
    # under panel run IDs (internal/tools/panel.RunIDPrefix).
    admin = concat(local.fc_common, [
      { Effect = "Allow", Action = "sqs:SendMessage", Resource = concat([for q in aws_sqs_queue.probe_jobs : q.arn], [for q in aws_sqs_queue.probe_jobs_candidate : q.arn]) },
      { Effect = "Allow", Action = "s3:GetObject", Resource = ["${module.results_bucket.arn}/results-shadow/*", "${module.results_bucket.arn}/results/groups/*/00000000-*"] },
      # V1(b)'s sampled hosts for the probe hosts, the Radar results, and the
      # tools' own working files (internal/tools/files).
      { Effect = "Allow", Action = "s3:PutObject", Resource = ["${module.results_bucket.arn}/results-shadow/v1b-input/*", "${module.results_bucket.arn}/results-shadow/v1b/*/radar.json", "${module.results_bucket.arn}/results-shadow/admin/*"] },
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.radar.arn },
      { Effect = "Allow", Action = "s3:ListBucket", Resource = module.results_bucket.arn, Condition = { StringLike = { "s3:prefix" = ["results-shadow/*", "results/groups/*/00000000-*"] } } },
    ])
  }

  fc_tasks = {
    web    = { cpu = 512, memory = 1024, command = [], ports = [8443, 8080] }
    worker = { cpu = 1024, memory = 2048, command = [], ports = [] }
    admin  = { cpu = 256, memory = 512, command = ["migrate"], ports = [] }
  }

  fc_env = {
    AWS_REGION                = local.primary
    PQR_BASE_URL              = "https://${local.site}"
    PQR_SITE_HOST             = local.site
    PQR_APP_SECRET_ID         = aws_secretsmanager_secret.app.arn
    PQR_DB_HOST               = aws_db_instance.this.address
    PQR_DB_NAME               = aws_db_instance.this.db_name
    PQR_REPORTS_BUCKET        = module.reports_bucket.id
    PQR_RESULTS_BUCKET        = module.results_bucket.id
    PQR_REFDATA_BUCKET        = module.refdata_bucket.id
    PQR_DENYLIST_BUCKET       = module.denylist_bucket.id
    PQR_DENYLIST_KEY_ID       = aws_kms_key.signing["denylist-signing"].arn
    PQR_MAIL_FROM             = "check@${local.site}"
    PQR_SES_CONFIG_SET        = aws_sesv2_configuration_set.reports.configuration_set_name
    PQR_METRICS_NAMESPACE     = "PQR/FreeCheck"
    PQR_PROBE_QUEUES          = jsonencode({ for k, q in aws_sqs_queue.probe_jobs : local.probe_regs[k] => q.url })
    PQR_CANDIDATE_QUEUES      = jsonencode({ for k, q in aws_sqs_queue.probe_jobs_candidate : local.probe_regs[k] => q.url })
    PQR_PROBE_REGIONS         = join(",", values(local.probe_regs))
    PQR_RESULTS_EVENTS_QUEUE  = aws_sqs_queue.results_events.url
    PQR_CERTSPOTTER_SECRET_ID = aws_secretsmanager_secret.certspotter.arn
    PQR_RADAR_SECRET_ID       = aws_secretsmanager_secret.radar.arn
    PQR_CT_PLAN               = "large"
    PQR_TYPST                 = "/var/run/ko/typst"
    PQR_LAB_ANCHORS_KEY       = "results/lab/anchors.pem"
    PQR_CANARY_LAB_DOMAIN     = "lab.${local.cfg.scanner_zone}"
    PQR_CANARY_EMAIL          = "canary@${local.site}"
    PQR_REFUSE_PREFIXES       = local.refuse_prefixes
    PQR_TURNSTILE_SITE_KEY    = local.cfg.turnstile_site_key
    PQR_SCANNER_INFO_URL      = "https://${local.cfg.scanner_zone}/"
    PQR_CONTACT_EMAIL         = local.cfg.contacts.scanning
    PQR_CERT_BUCKET           = module.site_cert_bucket.id
    PQR_CERT_CHAIN_KEY        = "site/fullchain.pem"
    PQR_CERT_KEY_KEY          = "site/privkey.pem"
  }
}

resource "aws_iam_role" "freecheck" {
  for_each           = local.fc_policies
  name               = "${each.key}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy" "freecheck" {
  for_each = local.fc_policies
  name     = "task"
  role     = aws_iam_role.freecheck[each.key].id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value
  })
}

resource "aws_cloudwatch_log_group" "freecheck" {
  for_each          = local.fc_tasks
  name              = "/pqr/${each.key}"
  retention_in_days = 400
}

# ---------------------------------------------------------------- network

resource "aws_security_group" "nlb" {
  name        = "front"
  description = "Network Load Balancer: HTTPS and HTTP in, to the web tasks"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_ingress_rule" "nlb" {
  for_each          = { https = 443, http = 80 }
  security_group_id = aws_security_group.nlb.id
  description       = "${upper(each.key)} from anyone"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = each.value
  to_port           = each.value
}

resource "aws_vpc_security_group_egress_rule" "nlb" {
  for_each                     = { https = 8443, http = 8080 }
  security_group_id            = aws_security_group.nlb.id
  description                  = "To the web tasks (${each.key})"
  referenced_security_group_id = aws_security_group.freecheck["web"].id
  ip_protocol                  = "tcp"
  from_port                    = each.value
  to_port                      = each.value
}

resource "aws_security_group" "freecheck" {
  for_each    = local.fc_tasks
  name        = "${each.key}-task"
  description = "Free check ${each.key}: HTTPS out, PostgreSQL to the database"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_egress_rule" "freecheck_https" {
  for_each          = aws_security_group.freecheck
  security_group_id = each.value.id
  description       = "HTTPS to AWS APIs, certificate search and Turnstile"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "freecheck_db" {
  for_each                     = aws_security_group.freecheck
  security_group_id            = each.value.id
  description                  = "PostgreSQL"
  referenced_security_group_id = aws_security_group.db.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_vpc_security_group_ingress_rule" "web_from_nlb" {
  for_each                     = { https = 8443, http = 8080 }
  security_group_id            = aws_security_group.freecheck["web"].id
  description                  = "From the load balancer (${each.key}, PROXY protocol v2)"
  referenced_security_group_id = aws_security_group.nlb.id
  ip_protocol                  = "tcp"
  from_port                    = each.value
  to_port                      = each.value
}

# TCP passthrough: the web tasks terminate TLS with our own groups and
# certificate, and the PROXY v2 header gives them the client's address.
resource "aws_lb" "front" {
  name                             = "pqr-front"
  load_balancer_type               = "network"
  subnets                          = aws_subnet.public[*].id
  security_groups                  = [aws_security_group.nlb.id]
  enable_deletion_protection       = true
  enable_cross_zone_load_balancing = true
}

resource "aws_lb_target_group" "web" {
  for_each             = { https = 8443, http = 8080 }
  name                 = "pqr-web-${each.key}"
  port                 = each.value
  protocol             = "TCP"
  target_type          = "ip"
  vpc_id               = aws_vpc.this.id
  proxy_protocol_v2    = true
  deregistration_delay = 30

  health_check {
    protocol = "TCP"
  }
}

resource "aws_lb_listener" "front" {
  for_each          = { https = 443, http = 80 }
  load_balancer_arn = aws_lb.front.arn
  port              = each.value
  protocol          = "TCP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web[each.key].arn
  }
}

resource "aws_route53_record" "site" {
  zone_id = aws_route53_zone.product.zone_id
  name    = local.site
  type    = "A"

  alias {
    name                   = aws_lb.front.dns_name
    zone_id                = aws_lb.front.zone_id
    evaluate_target_health = true
  }
}

# ---------------------------------------------------------------- services

resource "aws_ecs_task_definition" "freecheck" {
  for_each                 = { for k, t in local.fc_tasks : k => t if local.fc_images[k] != "" }
  family                   = each.key
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = each.value.cpu
  memory                   = each.value.memory
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.freecheck[each.key].arn

  runtime_platform {
    cpu_architecture        = "ARM64"
    operating_system_family = "LINUX"
  }

  volume {
    name = "tmp"
  }

  # Web and worker tasks first run the migrations (idempotent, under an
  # advisory lock) in a short init container from the admin image, so the
  # schema is always in place before the code that needs it starts.
  container_definitions = jsonencode(concat(
    each.key != "admin" && local.fc_images["admin"] != "" ? [{
      name                   = "migrate"
      image                  = local.fc_images["admin"]
      command                = ["migrate"]
      essential              = false
      readonlyRootFilesystem = true
      environment            = [for k, v in merge(local.fc_env, local.stage3_env, local.stage5_env, local.container_db["migrate"].env) : { name = k, value = v }]
      secrets                = [for k, v in local.container_db["migrate"].secrets : { name = k, valueFrom = v }]

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.freecheck["admin"].name
          "awslogs-region"        = local.primary
          "awslogs-stream-prefix" = "migrate-${each.key}"
        }
      }
    }] : [],
    [{
      name                   = each.key
      image                  = local.fc_images[each.key]
      command                = each.value.command
      essential              = true
      readonlyRootFilesystem = true
      environment            = [for k, v in merge(local.fc_env, local.stage3_env, lookup(local.stage4_env, each.key, {}), local.stage5_env, lookup(local.stage5_task_env, each.key, {}), lookup(local.stage6_env, each.key, {}), local.container_db[each.key].env) : { name = k, value = v }]
      secrets                = [for k, v in local.container_db[each.key].secrets : { name = k, valueFrom = v }]
      mountPoints            = [{ sourceVolume = "tmp", containerPath = "/tmp", readOnly = false }]
      portMappings           = [for p in each.value.ports : { containerPort = p, protocol = "tcp" }]
      dependsOn              = each.key != "admin" && local.fc_images["admin"] != "" ? [{ containerName = "migrate", condition = "SUCCESS" }] : null
      healthCheck = each.key == "worker" ? {
        command  = ["CMD", "/ko-app/worker", "health"]
        interval = 30
        retries  = 3
        timeout  = 5
      } : null

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.freecheck[each.key].name
          "awslogs-region"        = local.primary
          "awslogs-stream-prefix" = each.key
        }
      }
    }],
  ))
}

resource "aws_ecs_service" "web" {
  count                             = local.fc_images["web"] == "" ? 0 : 1
  name                              = "web"
  cluster                           = aws_ecs_cluster.app.id
  task_definition                   = aws_ecs_task_definition.freecheck["web"].arn
  desired_count                     = local.production ? 2 : 1
  launch_type                       = "FARGATE"
  health_check_grace_period_seconds = 60
  propagate_tags                    = "SERVICE"
  # Stage 6 (A-1): a deploy starts the new tasks before it drains the old
  # ones (30 seconds' deregistration delay; the task finishes its requests
  # on SIGTERM), so a deploy is not downtime.
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200

  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.freecheck["web"].id]
    assign_public_ip = false
  }

  dynamic "load_balancer" {
    for_each = { https = 8443, http = 8080 }

    content {
      target_group_arn = aws_lb_target_group.web[load_balancer.key].arn
      container_name   = "web"
      container_port   = load_balancer.value
    }
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  depends_on = [aws_lb_listener.front]
}

resource "aws_ecs_service" "worker" {
  count           = local.fc_images["worker"] == "" ? 0 : 1
  name            = "worker"
  cluster         = aws_ecs_cluster.app.id
  task_definition = aws_ecs_task_definition.freecheck["worker"].arn
  desired_count   = local.production ? 2 : 1
  launch_type     = "FARGATE"
  propagate_tags  = "SERVICE"

  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.freecheck["worker"].id]
    assign_public_ip = false
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
}

# ---------------------------------------------------------------- alarms

resource "aws_sns_topic" "info" {
  name              = "ops-information"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "info" {
  for_each  = toset(local.cfg.alerts.immediate)
  topic_arn = aws_sns_topic.info.arn
  protocol  = "email"
  endpoint  = each.value
}

# Endpoints sent to review go to C, the cryptography owner.
resource "aws_sns_topic" "review" {
  name              = "endpoint-review"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "review" {
  topic_arn = aws_sns_topic.review.arn
  protocol  = "email"
  endpoint  = local.cfg.people.c.email
}

locals {
  # Stage 1 plan, table "Alarms added in Stage 1".
  fc_alarms = {
    check-over-45-minutes = { metric = "ChecksOver45Minutes", stat = "Maximum", period = 60, periods = 1, threshold = 0, op = "GreaterThanThreshold", topic = "ops", about = "A check is more than 45 minutes past verification" }
    failed-checks         = { metric = "FailedChecksLastHour", stat = "Maximum", period = 60, periods = 1, threshold = 2, op = "GreaterThanThreshold", topic = "ops", about = "More than two failed checks in an hour" }
    canary-failed         = { metric = "CanaryFailed", stat = "Maximum", period = 3600, periods = 1, threshold = 1, op = "GreaterThanOrEqualToThreshold", topic = "ops", about = "The hourly canary failed" }
    canary-class-changed  = { metric = "CanaryClassChanged", stat = "Maximum", period = 3600, periods = 1, threshold = 1, op = "GreaterThanOrEqualToThreshold", topic = "ops", about = "A canary endpoint changed class" }
    ct-budget-low         = { metric = "CTWholeDomainBudgetLeftPercent", stat = "Minimum", period = 300, periods = 1, threshold = 20, op = "LessThanThreshold", topic = "info", about = "Under 20% of this hour's whole-domain certificate-search budget left" }
    probe-retries         = { metric = "ProbeGroupsRetriedPercent", stat = "Maximum", period = 3600, periods = 1, threshold = 10, op = "GreaterThanThreshold", topic = "ops_same_day", about = "More than 10% of probe groups retried in an hour" }
    endpoint-review       = { metric = "EndpointsAwaitingReview", stat = "Maximum", period = 300, periods = 1, threshold = 0, op = "GreaterThanThreshold", topic = "review", about = "An endpoint is waiting for a person's review" }
    # Stage 2: every handshake record is checked within the hour; a failure
    # is a capture bug, or a server that misbehaves in a way worth knowing.
    record-check-failed = { metric = "RecordCheckFailuresLastHour", stat = "Maximum", period = 300, periods = 1, threshold = 0, op = "GreaterThanThreshold", topic = "ops_same_day", about = "A handshake record failed the offline checker" }
    records-unchecked   = { metric = "RecordsUncheckedAfterAnHour", stat = "Maximum", period = 300, periods = 2, threshold = 0, op = "GreaterThanThreshold", topic = "ops_same_day", about = "A handshake record was not checked within an hour" }
  }

  topics = { ops = aws_sns_topic.ops.arn, ops_same_day = aws_sns_topic.info.arn, info = aws_sns_topic.info.arn, review = aws_sns_topic.review.arn }
}

resource "aws_cloudwatch_metric_alarm" "freecheck" {
  for_each            = local.fc_alarms
  alarm_name          = each.key
  alarm_description   = each.value.about
  namespace           = "PQR/FreeCheck"
  metric_name         = each.value.metric
  statistic           = each.value.stat
  period              = each.value.period
  evaluation_periods  = each.value.periods
  threshold           = each.value.threshold
  comparison_operator = each.value.op
  treat_missing_data  = "notBreaching"
  alarm_actions       = [local.topics[each.value.topic]]
}

resource "aws_cloudwatch_metric_alarm" "results_events_age" {
  alarm_name          = "results-events-older-than-10-minutes"
  alarm_description   = "Probe results are not being ingested"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateAgeOfOldestMessage"
  dimensions          = { QueueName = aws_sqs_queue.results_events.name }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 1
  threshold           = 600
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

resource "aws_cloudwatch_metric_alarm" "results_events_dead_letters" {
  alarm_name          = "results-events-dead-letters"
  alarm_description   = "A results event failed five times"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.results_events_dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

resource "aws_cloudwatch_metric_alarm" "siteverify_errors" {
  alarm_name          = "siteverify-errors-over-5-percent"
  alarm_description   = "Turnstile's Siteverify is failing; the form refuses checks while it does"
  comparison_operator = "GreaterThanThreshold"
  evaluation_periods  = 1
  threshold           = 5
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.ops.arn]

  metric_query {
    id          = "pct"
    expression  = "100 * errors / MAX([requests, 1])"
    label       = "Siteverify errors (%)"
    return_data = true
  }

  metric_query {
    id = "errors"

    metric {
      namespace   = "PQR/FreeCheck"
      metric_name = "SiteverifyErrors"
      period      = 300
      stat        = "Sum"
    }
  }

  metric_query {
    id = "requests"

    metric {
      namespace   = "PQR/FreeCheck"
      metric_name = "SiteverifyRequests"
      period      = 300
      stat        = "Sum"
    }
  }
}

resource "aws_cloudwatch_metric_alarm" "db_cpu" {
  alarm_name          = "database-cpu-over-80"
  alarm_description   = "Database CPU above 80% for 15 minutes"
  namespace           = "AWS/RDS"
  metric_name         = "CPUUtilization"
  dimensions          = { DBInstanceIdentifier = aws_db_instance.this.identifier }
  statistic           = "Average"
  period              = 300
  evaluation_periods  = 3
  threshold           = 80
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.info.arn]
}

resource "aws_cloudwatch_metric_alarm" "db_storage" {
  alarm_name          = "database-storage-over-80"
  alarm_description   = "Database storage above 80% (under 4 GB of 20 free)"
  namespace           = "AWS/RDS"
  metric_name         = "FreeStorageSpace"
  dimensions          = { DBInstanceIdentifier = aws_db_instance.this.identifier }
  statistic           = "Minimum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 4 * 1024 * 1024 * 1024
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.info.arn]
}

# ---------------------------------------------------------------- outputs

output "front_dns_name" {
  value = aws_lb.front.dns_name
}

output "database_endpoint" {
  value = aws_db_instance.this.address
}

output "probe_job_queues" {
  value = { for k, q in aws_sqs_queue.probe_jobs : local.probe_regs[k] => q.url }
}

output "admin_task_definition" {
  value = try(aws_ecs_task_definition.freecheck["admin"].arn, "")
}

# ---------------------------------------------------------------- Stage 2 dashboard

# The distribution of P4 classes and drop findings across the last day's free
# checks, and the record checker (Stage 2 plan, "Infrastructure and pipeline
# changes", Dashboards). Panel and V1(b) results are release records in the
# repository (docs/stage2/), not metrics.
resource "aws_cloudwatch_dashboard" "probe_set" {
  dashboard_name = "pqr-probe-set-r01"
  dashboard_body = jsonencode({
    widgets = [
      {
        type = "metric", x = 0, y = 0, width = 12, height = 6
        properties = {
          title   = "P4 classes, endpoints classified in the last day", region = local.primary, stat = "Maximum", period = 300, view = "timeSeries"
          metrics = [for c in ["pq-required", "retries-for-hybrid", "prefers-hybrid", "client-led", "classical-first", "no-hybrid", "inconclusive"] : ["PQR/FreeCheck", "EndpointsLastDay.P4.${c}"]]
        }
      },
      {
        type = "metric", x = 12, y = 0, width = 12, height = 6
        properties = {
          title   = "Drop test, endpoints classified in the last day", region = local.primary, stat = "Maximum", period = 300, view = "timeSeries"
          metrics = [for f in ["none", "split", "pq_lost", "inconclusive", "not_measured"] : ["PQR/FreeCheck", "EndpointsLastDay.Drop.${f}"]]
        }
      },
      {
        type = "metric", x = 0, y = 6, width = 12, height = 6
        properties = {
          title   = "Handshake records: failed and overdue checks", region = local.primary, stat = "Maximum", period = 300, view = "timeSeries"
          metrics = [["PQR/FreeCheck", "RecordCheckFailuresLastHour"], ["PQR/FreeCheck", "RecordsUncheckedAfterAnHour"]]
        }
      },
    ]
  })
}
