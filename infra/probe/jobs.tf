# The daily certificate renewal (Fargate, us-east-1), health checks on every
# in-use probe name, and the alarms that go with them.

resource "aws_cloudwatch_log_group" "certrenew" {
  name              = "/pqr/certrenew"
  retention_in_days = 400
}

resource "aws_security_group" "jobs" {
  name        = "probe-jobs"
  description = "Scheduled jobs in the probe account: HTTPS out only"
  vpc_id      = module.use1.vpc_id
}

resource "aws_vpc_security_group_egress_rule" "jobs_https" {
  security_group_id = aws_security_group.jobs.id
  description       = "Let's Encrypt and AWS APIs"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_ecs_task_definition" "certrenew" {
  count                    = var.images["certrenew"] == "" ? 0 : 1
  family                   = "certrenew"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 256
  memory                   = 512
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.certrenew.arn

  runtime_platform {
    cpu_architecture        = "ARM64"
    operating_system_family = "LINUX"
  }

  container_definitions = jsonencode([{
    name                   = "certrenew"
    image                  = var.images["certrenew"]
    essential              = true
    readonlyRootFilesystem = true
    environment = [
      { name = "AWS_REGION", value = "us-east-1" },
      { name = "CERT_BUCKET", value = local.cert_bucket },
      { name = "SCAN_ZONE_ID", value = aws_route53_zone.scan.zone_id },
      { name = "CERT_NAMES", value = join(",", local.names) },
      { name = "ACME_CONTACT", value = "mailto:${local.cfg.contacts.security}" },
    ]

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.certrenew.name
        "awslogs-region"        = "us-east-1"
        "awslogs-stream-prefix" = "certrenew"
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
      Condition = { StringEquals = { "aws:SourceAccount" = local.probe } }
    }]
  })
}

resource "aws_iam_role_policy" "scheduler" {
  name = "run-certrenew"
  role = aws_iam_role.scheduler.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "ecs:RunTask", Resource = "*", Condition = { ArnEquals = { "ecs:cluster" = module.use1.cluster_arn } } },
      { Effect = "Allow", Action = "iam:PassRole", Resource = [aws_iam_role.execution.arn, aws_iam_role.certrenew.arn] },
    ]
  })
}

resource "aws_scheduler_schedule" "certrenew" {
  count               = var.images["certrenew"] == "" ? 0 : 1
  name                = "certrenew"
  schedule_expression = "cron(30 5 * * ? *)"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = module.use1.cluster_arn
    role_arn = aws_iam_role.scheduler.arn

    ecs_parameters {
      task_definition_arn = aws_ecs_task_definition.certrenew[0].arn_without_revision
      launch_type         = "FARGATE"

      network_configuration {
        subnets          = module.use1.public_subnet_ids
        security_groups  = [aws_security_group.jobs.id]
        assign_public_ip = true
      }
    }
  }
}

resource "aws_sns_topic" "ops" {
  name              = "ops-alerts"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "ops" {
  for_each  = toset(local.cfg.alerts.immediate)
  topic_arn = aws_sns_topic.ops.arn
  protocol  = "email"
  endpoint  = each.value
}

# Responder failing three health checks on any host.
resource "aws_route53_health_check" "responder" {
  for_each          = { for a in local.in_use : a.name => a }
  fqdn              = each.key
  port              = 443
  type              = "HTTPS"
  resource_path     = "/healthz"
  failure_threshold = 3
  request_interval  = 30
  enable_sni        = true

  tags = {
    Name = each.key
  }
}

resource "aws_cloudwatch_metric_alarm" "responder" {
  for_each            = aws_route53_health_check.responder
  alarm_name          = "responder-${each.key}"
  namespace           = "AWS/Route53"
  metric_name         = "HealthCheckStatus"
  dimensions          = { HealthCheckId = each.value.id }
  statistic           = "Minimum"
  period              = 60
  evaluation_periods  = 2
  threshold           = 1
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}

resource "aws_cloudwatch_metric_alarm" "scanner_cert" {
  alarm_name          = "scanner-certificate-14-days"
  alarm_description   = "Scanner certificate within 14 days of expiry"
  namespace           = "PQR/Conduct"
  metric_name         = "ScannerCertDaysLeft"
  statistic           = "Minimum"
  period              = 86400
  evaluation_periods  = 1
  threshold           = 14
  comparison_operator = "LessThanThreshold"
  treat_missing_data  = "breaching"
  alarm_actions       = [aws_sns_topic.ops.arn]
}
