# The prober as an ECS daemon on every probe host, in host network mode so
# its connections leave from the host's own Elastic IP: the address our
# reverse DNS and responder identify. Stage 2 adds a second instance, the
# release candidate for the regression panel, and V1(b)'s one-off task, both
# from the same address.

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

variable "name" {
  description = "Service, task family and log group name: prober, or prober-candidate for the regression panel."
  type        = string
  default     = "prober"
}

variable "memory" {
  description = "Hard memory limit (MB). A t4g.small probe host holds the prober (768), the candidate (512) and V1(b) (256)."
  type        = number
  default     = 768
}

variable "v1b" {
  description = "Also define V1(b)'s one-off task (\"prober v1b\"), started by hand with ecs run-task."
  type        = bool
  default     = false
}

variable "env" {
  description = "Environment, without AWS_REGION, which is the service's own region."
  type        = map(string)
}

data "aws_region" "this" {}

resource "aws_cloudwatch_log_group" "prober" {
  name              = "/pqr/${var.name}"
  retention_in_days = 400
}

resource "aws_ecs_task_definition" "prober" {
  count                    = var.image == "" ? 0 : 1
  family                   = var.name
  requires_compatibilities = ["EC2"]
  network_mode             = "host"
  task_role_arn            = var.task_role_arn

  container_definitions = jsonencode([{
    name                   = var.name
    image                  = var.image
    essential              = true
    memory                 = var.memory
    readonlyRootFilesystem = true
    environment            = [for k, v in merge(var.env, { AWS_REGION = data.aws_region.this.region }) : { name = k, value = v }]

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.prober.name
        "awslogs-region"        = data.aws_region.this.region
        "awslogs-stream-prefix" = "${var.name}-${var.short}"
      }
    }
  }])
}

resource "aws_ecs_service" "prober" {
  count               = var.image == "" ? 0 : 1
  name                = var.name
  cluster             = var.cluster_arn
  task_definition     = aws_ecs_task_definition.prober[0].arn
  launch_type         = "EC2"
  scheduling_strategy = "DAEMON"
}

# V1(b) (Stage 2 plan, "Field agreement"): P1a and the image's static OpenSSL
# against each sampled host from this host's address, under the prober's
# deny list and limiter. No service: docs/stage2/manual-steps.md starts it
# with ecs run-task and a command override naming the run and phase.
resource "aws_ecs_task_definition" "v1b" {
  count                    = var.image == "" || !var.v1b ? 0 : 1
  family                   = "prober-v1b"
  requires_compatibilities = ["EC2"]
  network_mode             = "host"
  task_role_arn            = var.task_role_arn

  container_definitions = jsonencode([{
    name                   = "v1b"
    image                  = var.image
    essential              = true
    memory                 = 256
    readonlyRootFilesystem = true
    command                = ["v1b"]
    environment            = [for k, v in merge(var.env, { AWS_REGION = data.aws_region.this.region }) : { name = k, value = v } if k != "PQR_PROBE_QUEUE_URL"]

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.prober.name
        "awslogs-region"        = data.aws_region.this.region
        "awslogs-stream-prefix" = "v1b-${var.short}"
      }
    }
  }])
}
