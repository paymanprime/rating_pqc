# Scheduled Fargate tasks: reference data daily at 06:00 UTC, the deny-list
# publisher every five minutes, and the certificate-search smoke job on demand
# under the discovery role.

resource "aws_ecs_cluster" "app" {
  name = "app"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "task" {
  for_each          = toset(["refdata", "denylist", "discovery", "sitecert"])
  name              = "/pqr/${each.value}"
  retention_in_days = 400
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
  name               = "task-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_iam_role_policy" "execution_kms" {
  name = "decrypt-registry"
  role = aws_iam_role.execution.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "kms:Decrypt"
      Resource = aws_kms_key.app_data.arn
    }]
  })
}

locals {
  task_policies = {
    refdata = [
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = "${module.refdata_bucket.arn}/refdata/*" },
      { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.app_data.arn },
      { Effect = "Allow", Action = "cloudwatch:PutMetricData", Resource = "*", Condition = { StringEquals = { "cloudwatch:namespace" = "PQR/Refdata" } } },
    ]
    denylist = [
      { Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility"], Resource = aws_sqs_queue.this["optout-intake"].arn },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], Resource = "${module.denylist_bucket.arn}/denylist/*" },
      { Effect = "Allow", Action = ["kms:Sign", "kms:GetPublicKey"], Resource = aws_kms_key.signing["denylist-signing"].arn },
      { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.app_data.arn },
      { Effect = "Allow", Action = "cloudwatch:PutMetricData", Resource = "*", Condition = { StringEquals = { "cloudwatch:namespace" = "PQR/Conduct" } } },
    ]
    discovery = [
      { Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.certspotter.arn },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.app_data.arn },
    ]
    # Stage 1: the site certificate, renewed like the scanner's (DNS-01 in
    # the product zone, TXT records named _acme-challenge only).
    sitecert = [
      {
        Effect   = "Allow"
        Action   = "route53:ChangeResourceRecordSets"
        Resource = aws_route53_zone.product.arn
        Condition = {
          "ForAllValues:StringLike"   = { "route53:ChangeResourceRecordSetsNormalizedRecordNames" = ["_acme-challenge.*"] }
          "ForAllValues:StringEquals" = { "route53:ChangeResourceRecordSetsRecordTypes" = ["TXT"] }
        }
      },
      { Effect = "Allow", Action = "route53:GetChange", Resource = "arn:aws:route53:::change/*" },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = ["${module.site_cert_bucket.arn}/site/*", "${module.site_cert_bucket.arn}/acme/*"] },
      { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.app_data.arn },
    ]
  }

  tasks = {
    refdata = {
      image    = var.images["refdata"]
      role     = "refdata"
      command  = ["run", "-source", "all"]
      schedule = "cron(0 6 * * ? *)"
      env      = { REFDATA_BUCKET = module.refdata_bucket.id, REFDATA_USER_AGENT = "pqr-refdata/1 (+https://${local.cfg.scanner_zone}/)" }
    }
    denylist = {
      image    = var.images["denylist"]
      role     = "denylist"
      command  = ["publish"]
      schedule = "rate(5 minutes)"
      env      = { DENYLIST_BUCKET = module.denylist_bucket.id, OPTOUT_QUEUE_URL = aws_sqs_queue.this["optout-intake"].id, DENYLIST_KMS_KEY = "alias/denylist-signing" }
    }
    sitecert = {
      image    = lookup(var.images, "certrenew", "")
      role     = "sitecert"
      command  = []
      schedule = "cron(41 3 * * ? *)"
      env = {
        CERT_BUCKET  = module.site_cert_bucket.id
        CERT_PREFIX  = "site"
        SCAN_ZONE_ID = aws_route53_zone.product.zone_id
        CERT_NAMES   = local.cfg.domain
        ACME_CONTACT = "mailto:${local.cfg.contacts.security}"
      }
    }
    ctsmoke = {
      image    = var.images["ctsmoke"]
      role     = "discovery"
      command  = ["-domains", "/dev/null"]
      schedule = ""
      env      = { CERTSPOTTER_SECRET_ID = aws_secretsmanager_secret.certspotter.name }
    }
  }

  defined_tasks = { for k, t in local.tasks : k => t if t.image != "" }
}

resource "aws_iam_role" "task" {
  for_each           = local.task_policies
  name               = "${each.key}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy" "task" {
  for_each = local.task_policies
  name     = "task"
  role     = aws_iam_role.task[each.key].id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value
  })
}

resource "aws_ecs_task_definition" "this" {
  for_each                 = local.defined_tasks
  family                   = each.key
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task[each.value.role].arn

  runtime_platform {
    cpu_architecture        = "ARM64"
    operating_system_family = "LINUX"
  }

  container_definitions = jsonencode([{
    name                   = each.key
    image                  = each.value.image
    command                = each.value.command
    essential              = true
    readonlyRootFilesystem = true
    environment            = [for k, v in merge(each.value.env, { AWS_REGION = local.primary }) : { name = k, value = v }]

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.task[each.value.role].name
        "awslogs-region"        = local.primary
        "awslogs-stream-prefix" = each.key
      }
    }
  }])
}

resource "aws_iam_role" "scheduler" {
  name = "scheduler-run-tasks"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = local.app } }
    }]
  })
}

resource "aws_iam_role_policy" "scheduler" {
  name = "run-tasks"
  role = aws_iam_role.scheduler.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Action    = "ecs:RunTask"
        Resource  = "*"
        Condition = { ArnEquals = { "ecs:cluster" = aws_ecs_cluster.app.arn } }
      },
      {
        Effect   = "Allow"
        Action   = "iam:PassRole"
        Resource = concat([aws_iam_role.execution.arn], [for r in aws_iam_role.task : r.arn])
      },
    ]
  })
}

resource "aws_scheduler_schedule" "this" {
  for_each            = { for k, t in local.defined_tasks : k => t if t.schedule != "" }
  name                = each.key
  schedule_expression = each.value.schedule

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_ecs_cluster.app.arn
    role_arn = aws_iam_role.scheduler.arn

    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.this[each.key].arn_without_revision
      launch_type         = "FARGATE"

      network_configuration {
        subnets          = aws_subnet.private[*].id
        security_groups  = [aws_security_group.tasks.id]
        assign_public_ip = false
      }
    }

    retry_policy {
      maximum_retry_attempts = 2
    }
  }
}
