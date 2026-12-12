# The sandbox account (Stage 3 plan, "Uploads"): supplier uploads are opened
# here and nowhere else. The converter runs as a Fargate service in private
# subnets with no route out: no internet or NAT gateway (the organisation's
# sandbox-isolation policy forbids creating one), only VPC endpoints for S3,
# SQS, KMS, the image registry and CloudWatch Logs, each limited by policy to
# what the converter needs. It reads the quarantine bucket's events from its
# own queue, decrypts originals with the quarantine key (no one else can),
# writes page images and text to the application's converted bucket, and
# reports to the application's results queue.
#
# Apply this stack before the app stack's quarantine notification: set
# sandbox_applied in config.json afterwards (docs/stage3/manual-steps.md).

locals {
  cfg     = jsondecode(file("${path.module}/../config.json"))
  ids     = local.cfg.accounts
  app     = local.ids.app
  sandbox = local.ids.sandbox

  # Stage 5: the workspace "eu" is the EU stack's converter, in eu-central-1:
  # EU suppliers' uploads are opened in the EU. Global names (IAM roles,
  # buckets) carry "-eu"; the image is the EU registry's replica.
  eu      = terraform.workspace == "eu"
  primary = local.eu ? local.cfg.stage5.eu.region : local.cfg.primary_region
  sfx     = local.eu ? "-eu" : ""
  cidr    = local.eu ? "10.61.0.0/16" : "10.60.0.0/16"

  quarantine_bucket = "pqr-quarantine${local.sfx}-${local.app}"
  converted_bucket  = "pqr-converted${local.sfx}-${local.app}"
  results_queue_arn = "arn:aws:sqs:${local.primary}:${local.app}:conversion-results"
  results_queue_url = "https://sqs.${local.primary}.amazonaws.com/${local.app}/conversion-results"
  log_archive_arn   = "arn:aws:s3:::pqr-log-archive-${local.ids.security}"
  registry_us       = "${local.app}.dkr.ecr.${local.cfg.primary_region}.amazonaws.com"
  registry          = "${local.app}.dkr.ecr.${local.primary}.amazonaws.com"
  convert_image     = local.eu && !local.cfg.stage5.eu.applied ? "" : replace(var.images["convert"], local.registry_us, local.registry)
}

provider "aws" {
  region = local.primary

  default_tags {
    tags = {
      stack = "sandbox"
    }
  }
}

variable "images" {
  description = "The converter's image by digest, set by the deploy job. Empty leaves the service undefined."
  type        = map(string)
  default     = { convert = "" }
}

data "aws_availability_zones" "this" {
  state = "available"
}

# ---------------------------------------------------------------- network

resource "aws_vpc" "this" {
  cidr_block           = local.cidr
  enable_dns_support   = true
  enable_dns_hostnames = true # private DNS for the interface endpoints
}

resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_subnet" "private" {
  count                   = 2
  vpc_id                  = aws_vpc.this.id
  cidr_block              = cidrsubnet(local.cidr, 8, count.index)
  availability_zone       = data.aws_availability_zones.this.names[count.index]
  map_public_ip_on_launch = false
}

# The only routes are the VPC's own and the S3 gateway endpoint's.
resource "aws_route_table" "private" {
  vpc_id = aws_vpc.this.id
}

resource "aws_route_table_association" "private" {
  count          = 2
  subnet_id      = aws_subnet.private[count.index].id
  route_table_id = aws_route_table.private.id
}

resource "aws_flow_log" "this" {
  vpc_id                   = aws_vpc.this.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "${local.log_archive_arn}/flow-logs/"
  max_aggregation_interval = 600
}

resource "aws_security_group" "convert" {
  name        = "convert"
  description = "The converter: HTTPS to the VPC endpoints only"
  vpc_id      = aws_vpc.this.id
}

resource "aws_security_group" "endpoints" {
  name        = "endpoints"
  description = "Interface endpoints: HTTPS from the converter"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_egress_rule" "convert_endpoints" {
  security_group_id            = aws_security_group.convert.id
  description                  = "Interface endpoints"
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  referenced_security_group_id = aws_security_group.endpoints.id
}

resource "aws_vpc_security_group_egress_rule" "convert_s3" {
  security_group_id = aws_security_group.convert.id
  description       = "S3 through the gateway endpoint"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
}

resource "aws_vpc_security_group_ingress_rule" "endpoints" {
  security_group_id            = aws_security_group.endpoints.id
  description                  = "From the converter"
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
  referenced_security_group_id = aws_security_group.convert.id
}

# DNS: the VPC's resolver would answer any public name, which is a way out.
# The DNS Firewall answers AWS's own names (the endpoints) and nothing else.
resource "aws_route53_resolver_firewall_domain_list" "aws" {
  name    = "aws-services"
  domains = ["amazonaws.com.", "*.amazonaws.com."]
}

resource "aws_route53_resolver_firewall_domain_list" "everything" {
  name    = "everything"
  domains = ["*"]
}

resource "aws_route53_resolver_firewall_rule_group" "sandbox" {
  name = "sandbox"
}

resource "aws_route53_resolver_firewall_rule" "allow_aws" {
  name                    = "allow-aws-services"
  action                  = "ALLOW"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.aws.id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.sandbox.id
  priority                = 100
}

resource "aws_route53_resolver_firewall_rule" "block_rest" {
  name                    = "block-everything-else"
  action                  = "BLOCK"
  block_response          = "NXDOMAIN"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.everything.id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.sandbox.id
  priority                = 200
}

resource "aws_route53_resolver_firewall_rule_group_association" "sandbox" {
  name                   = "sandbox"
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.sandbox.id
  priority               = 101
  vpc_id                 = aws_vpc.this.id
}

# If the firewall fails, queries fail too.
resource "aws_route53_resolver_firewall_config" "sandbox" {
  resource_id        = aws_vpc.this.id
  firewall_fail_open = "DISABLED"
}

# S3: the quarantine bucket to read, the converted bucket to write, and the
# registry's layer bucket. Nothing else, whoever asks.
resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${local.primary}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "arn:aws:s3:::${local.quarantine_bucket}/uploads/*" },
      { Effect = "Allow", Principal = "*", Action = "s3:PutObject", Resource = "arn:aws:s3:::${local.converted_bucket}/pages/*" },
      { Effect = "Allow", Principal = "*", Action = "s3:GetObject", Resource = "arn:aws:s3:::prod-${local.primary}-starport-layer-bucket/*" },
    ]
  })
}

locals {
  interface_endpoints = {
    sqs     = "sqs"
    kms     = "kms"
    logs    = "logs"
    ecr_api = "ecr.api"
    ecr_dkr = "ecr.dkr"
  }
}

resource "aws_vpc_endpoint" "interface" {
  for_each            = local.interface_endpoints
  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${local.primary}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true

  # The queues and keys are named; the registry and logs are limited to this
  # account's principals.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = each.key == "sqs" ? [
      { Effect = "Allow", Principal = "*", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility"], Resource = aws_sqs_queue.events.arn },
      { Effect = "Allow", Principal = "*", Action = "sqs:SendMessage", Resource = local.results_queue_arn },
      ] : each.key == "kms" ? [
      { Effect = "Allow", Principal = "*", Action = ["kms:Decrypt", "kms:GenerateDataKey", "kms:Encrypt", "kms:DescribeKey"], Resource = "arn:aws:kms:${local.primary}:${local.app}:key/*" },
      ] : [
      { Effect = "Allow", Principal = "*", Action = "*", Resource = "*", Condition = { StringEquals = { "aws:PrincipalAccount" = local.sandbox } } },
    ]
  })
}

# ---------------------------------------------------------------- queue

# The quarantine bucket's events, in this account. SQS-managed encryption,
# so S3 in the application account can deliver without a key grant.
resource "aws_sqs_queue" "events_dlq" {
  name                      = "convert-events-dlq"
  sqs_managed_sse_enabled   = true
  message_retention_seconds = 1209600
}

resource "aws_sqs_queue" "events" {
  name                       = "convert-events"
  sqs_managed_sse_enabled    = true
  visibility_timeout_seconds = 600
  message_retention_seconds  = 1209600

  redrive_policy = jsonencode({
    deadLetterTargetArn = aws_sqs_queue.events_dlq.arn
    maxReceiveCount     = 3
  })
}

resource "aws_sqs_queue_policy" "events" {
  queue_url = aws_sqs_queue.events.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "FromTheQuarantineBucket"
      Effect    = "Allow"
      Principal = { Service = "s3.amazonaws.com" }
      Action    = "sqs:SendMessage"
      Resource  = aws_sqs_queue.events.arn
      Condition = {
        ArnEquals    = { "aws:SourceArn" = "arn:aws:s3:::${local.quarantine_bucket}" }
        StringEquals = { "aws:SourceAccount" = local.app }
      }
    }]
  })
}

# ---------------------------------------------------------------- roles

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
  name               = "task-execution${local.sfx}"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy" "execution" {
  name = "pull-and-log"
  role = aws_iam_role.execution.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "ecr:GetAuthorizationToken", Resource = "*" },
      { Effect = "Allow", Action = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"], Resource = "arn:aws:ecr:${local.primary}:${local.app}:repository/pqr/convert" },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = "arn:aws:kms:${local.primary}:${local.app}:key/*" },
      { Effect = "Allow", Action = ["logs:CreateLogStream", "logs:PutLogEvents"], Resource = "${aws_cloudwatch_log_group.convert.arn}:*" },
    ]
  })
}

resource "aws_iam_role" "convert" {
  name               = "convert-task${local.sfx}"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy" "convert" {
  name = "convert"
  role = aws_iam_role.convert.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility"], Resource = aws_sqs_queue.events.arn },
      { Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::${local.quarantine_bucket}/uploads/*" },
      { Effect = "Allow", Action = "s3:PutObject", Resource = "arn:aws:s3:::${local.converted_bucket}/pages/*" },
      { Effect = "Allow", Action = "sqs:SendMessage", Resource = local.results_queue_arn },
      # Which keys, and for what, is fixed by the application account's key
      # policies: the quarantine key to decrypt, the converted key to encrypt.
      { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey", "kms:Encrypt", "kms:DescribeKey"], Resource = "arn:aws:kms:${local.primary}:${local.app}:key/*" },
    ]
  })
}

# ---------------------------------------------------------------- service

resource "aws_ecs_cluster" "this" {
  name = "sandbox"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_cloudwatch_log_group" "convert" {
  name              = "/pqr/convert"
  retention_in_days = 400
}

locals {
  convert_env = {
    AWS_REGION                   = local.primary
    PQR_CONVERT_QUEUE            = aws_sqs_queue.events.url
    PQR_QUARANTINE_BUCKET        = local.quarantine_bucket
    PQR_CONVERTED_BUCKET         = local.converted_bucket
    PQR_CONVERSION_RESULTS_QUEUE = local.results_queue_url
    # Stage 4: Word, Excel and PowerPoint files, by LibreOffice in the image,
    # with macros off (convert/office.go).
    PQR_SOFFICE = "/usr/bin/soffice"
  }

  # The service converts; netcheck is the one-off acceptance task (U-03):
  # it must fail to reach anything outside the sandbox.
  convert_tasks = {
    convert  = []
    netcheck = ["netcheck"]
  }
}

resource "aws_ecs_task_definition" "convert" {
  for_each                 = local.convert_image == "" ? {} : local.convert_tasks
  family                   = each.key == "convert" ? "convert" : "convert-netcheck"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 1024
  memory                   = 4096 # Stage 4: LibreOffice runs under a 3 GiB address-space limit
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.convert.arn

  runtime_platform {
    cpu_architecture        = "ARM64"
    operating_system_family = "LINUX"
  }

  volume {
    name = "tmp"
  }

  container_definitions = jsonencode([{
    name                   = "convert"
    image                  = local.convert_image
    command                = each.value
    essential              = true
    readonlyRootFilesystem = true
    user                   = "65532:65532"
    environment            = [for k, v in local.convert_env : { name = k, value = v }]
    mountPoints            = [{ sourceVolume = "tmp", containerPath = "/tmp", readOnly = false }]

    linuxParameters = {
      capabilities       = { drop = ["ALL"] }
      initProcessEnabled = true
    }

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.convert.name
        "awslogs-region"        = local.primary
        "awslogs-stream-prefix" = each.key
      }
    }
  }])
}

resource "aws_ecs_service" "convert" {
  count           = local.convert_image == "" ? 0 : 1
  name            = "convert"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.convert["convert"].arn
  desired_count   = 1
  launch_type     = "FARGATE"
  propagate_tags  = "SERVICE"

  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.convert.id]
    assign_public_ip = false
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
}

# ---------------------------------------------------------------- alarms

# A key of the sandbox's own for the alarm topic: CloudWatch cannot publish
# to a topic under the AWS-managed key.
resource "aws_kms_key" "alarms" {
  description         = "Sandbox alarm topic"
  enable_key_rotation = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.sandbox}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "CloudWatchPublishes"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceAccount" = local.sandbox } }
      },
    ]
  })
}

resource "aws_sns_topic" "alarms" {
  name              = "sandbox-alarms"
  kms_master_key_id = aws_kms_key.alarms.arn
}

resource "aws_sns_topic_subscription" "alarms" {
  for_each  = toset(local.cfg.alerts.immediate)
  topic_arn = aws_sns_topic.alarms.arn
  protocol  = "email"
  endpoint  = each.value
}

resource "aws_cloudwatch_metric_alarm" "dead_letters" {
  alarm_name          = "convert-dead-letters"
  alarm_description   = "An upload failed conversion three times: see /pqr/convert and docs/runbooks/conversion.md"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateNumberOfMessagesVisible"
  dimensions          = { QueueName = aws_sqs_queue.events_dlq.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 0
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alarms.arn]
}

resource "aws_cloudwatch_metric_alarm" "backlog" {
  alarm_name          = "convert-backlog"
  alarm_description   = "Uploads have waited over 15 minutes for conversion"
  namespace           = "AWS/SQS"
  metric_name         = "ApproximateAgeOfOldestMessage"
  dimensions          = { QueueName = aws_sqs_queue.events.name }
  statistic           = "Maximum"
  period              = 300
  evaluation_periods  = 1
  threshold           = 900
  comparison_operator = "GreaterThanThreshold"
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alarms.arn]
}

output "netcheck" {
  description = "Run the acceptance check (U-03): it must exit 0, meaning nothing outside the sandbox answered."
  value       = "aws ecs run-task --cluster sandbox --launch-type FARGATE --task-definition convert-netcheck --network-configuration 'awsvpcConfiguration={subnets=[${join(",", aws_subnet.private[*].id)}],securityGroups=[${aws_security_group.convert.id}],assignPublicIp=DISABLED}'"
}
