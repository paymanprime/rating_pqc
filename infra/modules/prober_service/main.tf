# The prober as an ECS daemon on every probe host, in host network mode so
# its connections leave from the host's own Elastic IP: the address our
# reverse DNS and responder identify.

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

variable "task_role_arn" {
  type = string
}

variable "short" {
  type = string
}

variable "env" {
  description = "Environment, without AWS_REGION, which is the service's own region."
  type        = map(string)
}

data "aws_region" "this" {}

resource "aws_cloudwatch_log_group" "prober" {
  name              = "/pqr/prober"
  retention_in_days = 400
}

resource "aws_ecs_task_definition" "prober" {
  count                    = var.image == "" ? 0 : 1
  family                   = "prober"
  requires_compatibilities = ["EC2"]
  network_mode             = "host"
  task_role_arn            = var.task_role_arn

  container_definitions = jsonencode([{
    name                   = "prober"
    image                  = var.image
    essential              = true
    memory                 = 768
    readonlyRootFilesystem = true
    environment            = [for k, v in merge(var.env, { AWS_REGION = data.aws_region.this.region }) : { name = k, value = v }]

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.prober.name
        "awslogs-region"        = data.aws_region.this.region
        "awslogs-stream-prefix" = "prober-${var.short}"
      }
    }
  }])
}

resource "aws_ecs_service" "prober" {
  count               = var.image == "" ? 0 : 1
  name                = "prober"
  cluster             = var.cluster_arn
  task_definition     = aws_ecs_task_definition.prober[0].arn
  launch_type         = "EC2"
  scheduling_strategy = "DAEMON"
}
