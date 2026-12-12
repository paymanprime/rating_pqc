# The EU stack's container service: the web service behind a Network Load
# Balancer at eu.<domain> (TCP passthrough to our own TLS, as in the US), the
# worker, the admin task (migrations, the residency guard, tenant moves),
# the extraction agent and the site certificate's renewal. The same images
# as the US stack, from this region's registry; the settings differ in the
# region (PQR_REGION=eu), the buckets, queues and keys, and in reading the
# US stack's deny list and reference data, which hold no tenant data.

locals {
  svc_images = {
    web    = lookup(local.images, "web", "")
    worker = lookup(local.images, "worker", "")
    admin  = lookup(local.images, "admin", "")
  }

  svc_tasks = {
    web    = { cpu = 512, memory = 1024, command = [], ports = [8443, 8080] }
    worker = { cpu = 1024, memory = 2048, command = [], ports = [] }
    admin  = { cpu = 256, memory = 512, command = ["migrate"], ports = [] }
  }

  us_bucket = {
    refdata  = "pqr-refdata-${local.app}"
    denylist = "pqr-denylist-${local.app}"
    results  = "pqr-results-${local.app}"
  }

  # Region routing (region.Parse): this stack, and every stack's address.
  region_urls = "us=https://${local.root},eu=https://${local.site}"

  # The export keys /export-keys.json lists: this stack's, then the US
  # stack's (a moved tenant's older packs are signed with it), then any
  # retired ones.
  export_keys = concat([
    { label = local.eu.export_key_label, key = aws_kms_key.export.arn },
    { label = local.us_export_label, key = data.aws_kms_alias.us_export.target_key_arn },
  ], lookup(local.stage4, "retired_export_keys", []))

  common_env = {
    AWS_REGION                   = local.region
    PQR_REGION                   = "eu"
    PQR_REGION_URLS              = local.region_urls
    PQR_BASE_URL                 = "https://${local.site}"
    PQR_SITE_HOST                = local.site
    PQR_APP_SECRET_ID            = aws_secretsmanager_secret.app.arn
    PQR_DB_HOST                  = aws_db_instance.this.address
    PQR_DB_NAME                  = aws_db_instance.this.db_name
    PQR_REPORTS_BUCKET           = module.reports_bucket.id
    PQR_RESULTS_BUCKET           = module.results_bucket.id
    PQR_REFDATA_BUCKET           = local.us_bucket.refdata
    PQR_DENYLIST_BUCKET          = local.us_bucket.denylist
    PQR_DENYLIST_KEY_ID          = data.aws_kms_alias.us["denylist-signing"].target_key_arn
    PQR_LAB_ANCHORS_BUCKET       = local.us_bucket.results
    PQR_LAB_ANCHORS_KEY          = "results/lab/anchors.pem"
    PQR_MAIL_FROM                = "check@${local.site}"
    PQR_SES_CONFIG_SET           = aws_sesv2_configuration_set.reports.configuration_set_name
    PQR_METRICS_NAMESPACE        = "PQR/FreeCheck"
    PQR_PROBE_QUEUES             = jsonencode({ for k, q in aws_sqs_queue.probe_jobs : local.probe_regs[k] => q.url })
    PQR_PROBE_REGIONS            = join(",", values(local.probe_regs))
    PQR_RESULTS_EVENTS_QUEUE     = aws_sqs_queue.results_events.url
    PQR_CERTSPOTTER_SECRET_ID    = aws_secretsmanager_secret.certspotter.arn
    PQR_CT_PLAN                  = "large"
    PQR_TYPST                    = "/var/run/ko/typst"
    PQR_CANARY_LAB_DOMAIN        = "lab.${local.cfg.scanner_zone}"
    PQR_CANARY_EMAIL             = "canary@${local.site}"
    PQR_REFUSE_PREFIXES          = join(",", concat([local.cidr, local.us_cidr], local.cfg.probe_vpc_cidrs))
    PQR_TURNSTILE_SITE_KEY       = local.cfg.turnstile_site_key
    PQR_SCANNER_INFO_URL         = "https://${local.cfg.scanner_zone}/"
    PQR_CONTACT_EMAIL            = local.cfg.contacts.scanning
    PQR_CERT_BUCKET              = module.site_cert_bucket.id
    PQR_CERT_CHAIN_KEY           = "site/fullchain.pem"
    PQR_CERT_KEY_KEY             = "site/privkey.pem"
    PQR_QUARANTINE_BUCKET        = module.quarantine_bucket.id
    PQR_QUARANTINE_KMS_KEY       = aws_kms_key.quarantine.arn
    PQR_CONVERTED_BUCKET         = module.converted_bucket.id
    PQR_CONVERSION_RESULTS_QUEUE = aws_sqs_queue.conversion_results.url
    PQR_SES_EVENTS_QUEUE         = aws_sqs_queue.ses_events.url
    PQR_CAMPAIGN_FROM            = "requests@${local.site}"
    PQR_CAMPAIGN_CONFIG_SET      = aws_sesv2_configuration_set.campaigns.configuration_set_name
    PQR_EXPORTS_BUCKET           = module.exports_bucket.id
    PQR_EVIDENCE_IMAGE           = lookup(local.stage4, "evidence_image", "")
    # Stage 5: weekly MTC probes, once the code point is known (config.json).
    PQR_MTC_PLAN = local.cfg.stage5.mtc_plan ? "true" : ""
  }

  svc_env = {
    web = merge({
      PQR_EXPORT_KEYS         = jsonencode(local.export_keys)
      PQR_AUDIT_ED25519_KEYS  = jsonencode(local.audit_keys)
      PQR_AUDIT_DELIVERY_ROLE = aws_iam_role.service["worker"].arn
      PQR_ONPREM_IMAGE        = local.onprem_env.PQR_ONPREM_IMAGE
      }, local.eu.workos_client_id != "" ? {
      PQR_WORKOS_CLIENT_ID = local.eu.workos_client_id
    } : {})
    worker = merge({
      PQR_DISPUTE_ALERTS = local.cfg.contacts.security
      PQR_GRADING_ALERTS = local.cfg.people.c.email
      }, local.meter_env, local.packsigner_on ? {
      PQR_EXPORT_SIGNER_FUNCTION = aws_lambda_function.packsigner[0].function_name
    } : {})
    # The admin task subscribes to the US stack's publication as the US
    # replication role (admin residency subscribe -name from_us).
    admin = merge({
      PQR_REPLICATION_PEER_HOST   = data.aws_db_instance.us.address
      PQR_REPLICATION_PEER_SECRET = data.aws_secretsmanager_secret.us_replication.arn
    }, local.meter_env)
  }

  # Credentials, injected by ECS through the execution role: the migrate
  # container and the admin task get the master user, and set this stack
  # (PQR_STACK) and the login roles' passwords; the services get pqr_app.
  db_master = {
    env = { PQR_DB_USER = aws_db_instance.this.username, PQR_STACK = "eu" }
    secrets = {
      PQR_DB_PASSWORD             = "${local.db_secret_arn}:password::"
      PQR_DB_APP_PASSWORD         = aws_secretsmanager_secret.db_role["pqr_app"].arn
      PQR_DB_GRADER_PASSWORD      = aws_secretsmanager_secret.db_role["pqr_grader"].arn
      PQR_DB_REPLICATION_PASSWORD = aws_secretsmanager_secret.db_role["pqr_replication"].arn
    }
  }

  container_db = {
    migrate = local.db_master
    admin   = local.db_master
    worker  = { env = { PQR_DB_USER = "pqr_app" }, secrets = { PQR_DB_PASSWORD = aws_secretsmanager_secret.db_role["pqr_app"].arn } }
    web = {
      env = merge({ PQR_DB_USER = "pqr_app" }, local.staff_on ? {
        PQR_DB_GRADER_USER   = "pqr_grader"
        PQR_STAFF_ISSUER     = local.staff.issuer
        PQR_STAFF_CLIENT_ID  = local.eu.staff_client_id != "" ? local.eu.staff_client_id : local.staff.client_id
        PQR_STAFF_EMAILS     = join(",", local.staff.emails)
        PQR_STAFF_V3_GRADERS = join(",", lookup(local.staff, "v3_graders", []))
        PQR_STAFF_ANALYSTS   = join(",", lookup(local.staff, "analysts", []))
      } : {})
      secrets = merge({ PQR_DB_PASSWORD = aws_secretsmanager_secret.db_role["pqr_app"].arn }, local.staff_on ? {
        PQR_DB_GRADER_PASSWORD  = aws_secretsmanager_secret.db_role["pqr_grader"].arn
        PQR_STAFF_CLIENT_SECRET = aws_secretsmanager_secret.staff_sso.arn
      } : {})
    }
  }
}

# ---------------------------------------------------------------- roles

resource "aws_ecs_cluster" "app" {
  name = "app"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

data "aws_iam_policy_document" "ecs_tasks_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name               = "task-execution-eu"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role_policy" "execution" {
  name = "decrypt-and-inject"
  role = aws_iam_role.execution.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.app_data.arn },
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = concat([local.db_secret_arn, aws_secretsmanager_secret.staff_sso.arn], [for s in aws_secretsmanager_secret.db_role : s.arn]) },
    ]
  })
}

locals {
  svc_common = [
    { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.app.arn },
    { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.app_data.arn },
    { Effect = "Allow", Action = "cloudwatch:PutMetricData", Resource = "*", Condition = { StringEquals = { "cloudwatch:namespace" = "PQR/FreeCheck" } } },
  ]

  send_mail = [for from in ["check", "requests"] : {
    Effect    = "Allow"
    Action    = "ses:SendEmail"
    Resource  = ["arn:aws:ses:${local.region}:${local.app}:identity/${local.site}", from == "check" ? aws_sesv2_configuration_set.reports.arn : aws_sesv2_configuration_set.campaigns.arn]
    Condition = { StringEquals = { "ses:FromAddress" = "${from}@${local.site}" } }
  }]

  drill_secret = {
    Effect    = "Allow"
    Action    = "secretsmanager:GetSecretValue"
    Resource  = "arn:aws:secretsmanager:${local.region}:${local.app}:secret:rds!db-*"
    Condition = { StringLike = { "secretsmanager:ResourceTag/aws:rds:primaryDBInstanceArn" = "arn:aws:rds:${local.region}:${local.app}:db:pqr-drill-*" } }
  }

  # The US stack's tenant-free data: the signed deny list and its key, the
  # reference data, and the lab's published roots.
  us_reads = [
    { Effect = "Allow", Action = "s3:GetObject", Resource = ["arn:aws:s3:::${local.us_bucket.refdata}/refdata/*", "arn:aws:s3:::${local.us_bucket.denylist}/denylist/signed.json", "arn:aws:s3:::${local.us_bucket.results}/results/lab/*"] },
    { Effect = "Allow", Action = "kms:Decrypt", Resource = data.aws_kms_alias.us["app-data"].target_key_arn },
    { Effect = "Allow", Action = "kms:GetPublicKey", Resource = data.aws_kms_alias.us["denylist-signing"].target_key_arn },
  ]

  svc_policies = {
    web = concat(local.svc_common, local.send_mail, local.us_reads, [
      { Effect = "Allow", Action = "s3:GetObject", Resource = ["${module.reports_bucket.arn}/reports/*", "${module.site_cert_bucket.arn}/site/*", "${module.converted_bucket.arn}/pages/*", "${module.exports_bucket.arn}/exports/*"] },
      { Effect = "Allow", Action = "s3:PutObject", Resource = "${module.quarantine_bucket.arn}/uploads/*" },
      { Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:DescribeKey"], Resource = aws_kms_key.quarantine.arn },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.converted.arn },
      { Effect = "Allow", Action = "kms:GetPublicKey", Resource = [for k in local.export_keys : k.key] },
    ])
    worker = concat(local.svc_common, local.send_mail, local.us_reads, [
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.certspotter.arn },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], Resource = "${module.reports_bucket.arn}/reports/*" },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:DeleteObject"], Resource = "${module.results_bucket.arn}/results/*" },
      { Effect = "Allow", Action = "s3:GetObject", Resource = "${module.results_bucket.arn}/records/*" },
      { Effect = "Deny", Action = ["s3:PutObject", "s3:DeleteObject"], Resource = "${module.results_bucket.arn}/records/*" },
      { Effect = "Allow", Action = ["s3:PutObject", "s3:GetObject"], Resource = "${module.exports_bucket.arn}/exports/*" },
      { Effect = "Allow", Action = "sqs:SendMessage", Resource = [for q in aws_sqs_queue.probe_jobs : q.arn] },
      { Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility"], Resource = [aws_sqs_queue.results_events.arn, aws_sqs_queue.conversion_results.arn, aws_sqs_queue.ses_events.arn] },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.converted.arn },
    ], local.packsigner_on ? [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.packsigner[0].arn }] : [])
    # Migrations, the residency guard and subscription, tenant moves and
    # method notices. The subscription reads the US replication role's
    # password, under the US stack's key. The restore drill (X-10) reads the
    # master secret RDS makes for a drill instance (pqr-drill-*), and only
    # that one.
    admin = concat(local.svc_common, [
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = data.aws_secretsmanager_secret.us_replication.arn },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = data.aws_kms_alias.us["app-data"].target_key_arn },
      local.drill_secret,
      # The admin tools' working files (internal/tools/files): the drill's
      # point, between "drill point" and "drill compare".
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${module.results_bucket.arn}/results-shadow/admin/*" },
    ])
  }
}

# Keyed by the static task list: the policies name keys (the quarantine
# key's) whose own policies name these roles.
resource "aws_iam_role" "service" {
  for_each           = local.svc_tasks
  name               = "${each.key}-task-eu"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy" "service" {
  for_each = local.svc_policies
  name     = "task"
  role     = aws_iam_role.service[each.key].id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value
  })
}

resource "aws_cloudwatch_log_group" "service" {
  for_each          = local.svc_tasks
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
  referenced_security_group_id = aws_security_group.service["web"].id
  ip_protocol                  = "tcp"
  from_port                    = each.value
  to_port                      = each.value
}

resource "aws_security_group" "service" {
  for_each    = local.svc_tasks
  name        = "${each.key}-task"
  description = "EU ${each.key}: HTTPS out, PostgreSQL to the database"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_egress_rule" "service_https" {
  for_each          = aws_security_group.service
  security_group_id = each.value.id
  description       = "HTTPS to AWS APIs, certificate search, webhooks and Turnstile"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "service_db" {
  for_each                     = aws_security_group.service
  security_group_id            = each.value.id
  description                  = "PostgreSQL"
  referenced_security_group_id = aws_security_group.db.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_vpc_security_group_ingress_rule" "web_from_nlb" {
  for_each                     = { https = 8443, http = 8080 }
  security_group_id            = aws_security_group.service["web"].id
  description                  = "From the load balancer (${each.key}, PROXY protocol v2)"
  referenced_security_group_id = aws_security_group.nlb.id
  ip_protocol                  = "tcp"
  from_port                    = each.value
  to_port                      = each.value
}

resource "aws_lb" "front" {
  name                             = "pqr-front-eu"
  load_balancer_type               = "network"
  subnets                          = aws_subnet.public[*].id
  security_groups                  = [aws_security_group.nlb.id]
  enable_deletion_protection       = true
  enable_cross_zone_load_balancing = true
}

resource "aws_lb_target_group" "web" {
  for_each             = { https = 8443, http = 8080 }
  name                 = "pqr-web-eu-${each.key}"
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
  zone_id = data.aws_route53_zone.product.zone_id
  name    = local.site
  type    = "A"

  alias {
    name                   = aws_lb.front.dns_name
    zone_id                = aws_lb.front.zone_id
    evaluate_target_health = true
  }
}

# ---------------------------------------------------------------- services

resource "aws_ecs_task_definition" "service" {
  for_each                 = { for k, t in local.svc_tasks : k => t if local.svc_images[k] != "" }
  family                   = each.key
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = each.value.cpu
  memory                   = each.value.memory
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.service[each.key].arn

  runtime_platform {
    cpu_architecture        = "ARM64"
    operating_system_family = "LINUX"
  }

  volume {
    name = "tmp"
  }

  # As in the US: the migrations run first, in a short init container; it
  # also sets this stack's identity and runs the residency guard, so a
  # violation stops the deploy here (Stage 5 plan, "Deployment").
  container_definitions = jsonencode(concat(
    each.key != "admin" && local.svc_images["admin"] != "" ? [{
      name                   = "migrate"
      image                  = local.svc_images["admin"]
      command                = ["migrate"]
      essential              = false
      readonlyRootFilesystem = true
      environment            = [for k, v in merge(local.common_env, local.container_db["migrate"].env) : { name = k, value = v }]
      secrets                = [for k, v in local.container_db["migrate"].secrets : { name = k, valueFrom = v }]

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.service["admin"].name
          "awslogs-region"        = local.region
          "awslogs-stream-prefix" = "migrate-${each.key}"
        }
      }
    }] : [],
    [{
      name                   = each.key
      image                  = local.svc_images[each.key]
      command                = each.value.command
      essential              = true
      readonlyRootFilesystem = true
      environment            = [for k, v in merge(local.common_env, lookup(local.svc_env, each.key, {}), local.container_db[each.key].env) : { name = k, value = v }]
      secrets                = [for k, v in local.container_db[each.key].secrets : { name = k, valueFrom = v }]
      mountPoints            = [{ sourceVolume = "tmp", containerPath = "/tmp", readOnly = false }]
      portMappings           = [for p in each.value.ports : { containerPort = p, protocol = "tcp" }]
      dependsOn              = each.key != "admin" && local.svc_images["admin"] != "" ? [{ containerName = "migrate", condition = "SUCCESS" }] : null
      healthCheck = each.key == "worker" ? {
        command  = ["CMD", "/ko-app/worker", "health"]
        interval = 30
        retries  = 3
        timeout  = 5
      } : null

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.service[each.key].name
          "awslogs-region"        = local.region
          "awslogs-stream-prefix" = each.key
        }
      }
    }],
  ))
}

resource "aws_ecs_service" "web" {
  count                             = local.svc_images["web"] == "" ? 0 : 1
  name                              = "web"
  cluster                           = aws_ecs_cluster.app.id
  task_definition                   = aws_ecs_task_definition.service["web"].arn
  desired_count                     = local.production ? 2 : 1
  launch_type                       = "FARGATE"
  health_check_grace_period_seconds = 60
  propagate_tags                    = "SERVICE"
  # Stage 6 (A-1): new tasks start before the old ones drain.
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200

  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.service["web"].id]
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
  count           = local.svc_images["worker"] == "" ? 0 : 1
  name            = "worker"
  cluster         = aws_ecs_cluster.app.id
  task_definition = aws_ecs_task_definition.service["worker"].arn
  desired_count   = local.production ? 2 : 1
  launch_type     = "FARGATE"
  propagate_tags  = "SERVICE"

  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.service["worker"].id]
    assign_public_ip = false
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
}

output "front_dns_name" {
  value = aws_lb.front.dns_name
}

output "database_endpoint" {
  value = aws_db_instance.this.address
}

output "admin_task_definition" {
  value = try(aws_ecs_task_definition.service["admin"].arn, "")
}

output "probe_job_queues" {
  value = { for k, q in aws_sqs_queue.probe_jobs : local.probe_regs[k] => q.url }
}
