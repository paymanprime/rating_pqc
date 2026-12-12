# The site certificate for eu.<domain>, renewed daily like the US one (DNS-01
# in the product zone, TXT records under this name's _acme-challenge only),
# into this stack's certificate bucket, which the web service reads.

resource "aws_cloudwatch_log_group" "sitecert" {
  name              = "/pqr/sitecert"
  retention_in_days = 400
}

resource "aws_iam_role" "sitecert" {
  name               = "sitecert-task-eu"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy" "sitecert" {
  name = "task"
  role = aws_iam_role.sitecert.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "route53:ChangeResourceRecordSets"
        Resource = data.aws_route53_zone.product.arn
        Condition = {
          "ForAllValues:StringEquals" = {
            "route53:ChangeResourceRecordSetsNormalizedRecordNames" = ["_acme-challenge.${local.site}"]
            "route53:ChangeResourceRecordSetsRecordTypes"           = ["TXT"]
          }
        }
      },
      { Effect = "Allow", Action = "route53:GetChange", Resource = "arn:aws:route53:::change/*" },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = ["${module.site_cert_bucket.arn}/site/*", "${module.site_cert_bucket.arn}/acme/*"] },
      { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.app_data.arn },
    ]
  })
}

resource "aws_ecs_task_definition" "sitecert" {
  count                    = lookup(local.images, "certrenew", "") == "" ? 0 : 1
  family                   = "sitecert"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.sitecert.arn

  runtime_platform {
    cpu_architecture        = "ARM64"
    operating_system_family = "LINUX"
  }

  container_definitions = jsonencode([{
    name                   = "sitecert"
    image                  = local.images["certrenew"]
    essential              = true
    readonlyRootFilesystem = true
    environment = [for k, v in {
      AWS_REGION   = local.region
      CERT_BUCKET  = module.site_cert_bucket.id
      CERT_PREFIX  = "site"
      SCAN_ZONE_ID = data.aws_route53_zone.product.zone_id
      CERT_NAMES   = local.site
      ACME_CONTACT = "mailto:${local.cfg.contacts.security}"
    } : { name = k, value = v }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.sitecert.name
        "awslogs-region"        = local.region
        "awslogs-stream-prefix" = "sitecert"
      }
    }
  }])
}

resource "aws_iam_role" "scheduler" {
  name = "scheduler-run-tasks-eu"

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
        Resource = [aws_iam_role.execution.arn, aws_iam_role.sitecert.arn]
      },
    ]
  })
}

resource "aws_scheduler_schedule" "sitecert" {
  count               = length(aws_ecs_task_definition.sitecert)
  name                = "sitecert"
  schedule_expression = "cron(47 3 * * ? *)"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_ecs_cluster.app.arn
    role_arn = aws_iam_role.scheduler.arn

    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.sitecert[0].arn_without_revision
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
