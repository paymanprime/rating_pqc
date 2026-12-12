# The responder as an ECS daemon on every probe host, in host network mode so
# it answers on the host's own addresses (ports 80 and 443).

terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

variable "cluster_arn" {
  type = string
}

variable "image" {
  description = "Image by digest; empty leaves the service undefined."
  type        = string
}

variable "config_json" {
  type = string
}

variable "task_role_arn" {
  type = string
}

variable "short" {
  type = string
}

data "aws_region" "this" {}

resource "aws_cloudwatch_log_group" "responder" {
  name              = "/pqr/responder"
  retention_in_days = 400
}

resource "aws_ecs_task_definition" "responder" {
  count                    = var.image == "" ? 0 : 1
  family                   = "responder"
  requires_compatibilities = ["EC2"]
  network_mode             = "host"
  task_role_arn            = var.task_role_arn

  container_definitions = jsonencode([{
    name                   = "responder"
    image                  = var.image
    essential              = true
    memory                 = 128
    readonlyRootFilesystem = true
    environment = [
      { name = "RESPONDER_CONFIG", value = var.config_json },
      { name = "AWS_REGION", value = data.aws_region.this.region },
    ]

    healthCheck = {
      command  = ["CMD", "/ko-app/responder", "-healthcheck", "http://127.0.0.1:80/healthz"]
      interval = 30
      retries  = 3
      timeout  = 5
    }

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.responder.name
        "awslogs-region"        = data.aws_region.this.region
        "awslogs-stream-prefix" = "responder-${var.short}"
      }
    }
  }])
}

resource "aws_ecs_service" "responder" {
  count               = var.image == "" ? 0 : 1
  name                = "responder"
  cluster             = var.cluster_arn
  task_definition     = aws_ecs_task_definition.responder[0].arn
  launch_type         = "EC2"
  scheduling_strategy = "DAEMON"
}
