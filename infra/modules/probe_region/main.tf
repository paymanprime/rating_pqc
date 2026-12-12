# One probe region: a VPC with two public subnets and nothing else, the probe
# security group, flow logs, six Elastic IPs that are our scanner identity
# (forward A record first, then reverse DNS), two hosts with no SSH key and
# IMDSv2 only, and the ECS cluster the hosts join.

terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

variable "short" {
  description = "Short region name used in host names, e.g. use1."
  type        = string
}

variable "cidr" {
  type = string
}

variable "scan_zone_id" {
  type = string
}

variable "scan_zone_name" {
  type = string
}

variable "ami" {
  description = "ECS-optimised Amazon Linux 2023 (arm64), pinned in infra/probe/amis.json and refreshed by a weekly pull request."
  type        = string
}

variable "instance_type" {
  type    = string
  default = "t4g.small"
}

variable "address_count" {
  type    = number
  default = 6
}

variable "host_count" {
  type    = number
  default = 2
}

variable "flow_log_bucket_arn" {
  type = string
}

variable "host_instance_profile" {
  type = string
}

data "aws_region" "this" {}

data "aws_availability_zones" "this" {
  state = "available"
}

resource "aws_vpc" "this" {
  cidr_block           = var.cidr
  enable_dns_support   = true
  enable_dns_hostnames = true

  tags = {
    Name = "probe-${var.short}"
  }
}

resource "aws_default_security_group" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id
}

resource "aws_subnet" "public" {
  count             = 2
  vpc_id            = aws_vpc.this.id
  cidr_block        = cidrsubnet(var.cidr, 8, count.index)
  availability_zone = data.aws_availability_zones.this.names[count.index]

  tags = {
    Name = "probe-${var.short}-${count.index}"
  }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.this.id
  }
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_flow_log" "this" {
  vpc_id                   = aws_vpc.this.id
  traffic_type             = "ALL"
  log_destination_type     = "s3"
  log_destination          = "${var.flow_log_bucket_arn}/flow-logs/"
  max_aggregation_interval = 600
}

# Nothing else is allowed in or out (Stage 0 plan, probe-host security group).
resource "aws_security_group" "probe" {
  name        = "probe-host"
  description = "Probe hosts: responder in; handshakes, issuer fetches and AWS APIs out"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.probe.id
  description       = "Responder: probe description file, scanner page, opt-out form"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_ingress_rule" "http" {
  security_group_id = aws_security_group.probe.id
  description       = "Redirect to HTTPS"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.probe.id
  description       = "TLS handshakes to supplier endpoints; AWS APIs; CA endpoints"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "http" {
  security_group_id = aws_security_group.probe.id
  description       = "Issuer certificate fetches, always through the address guard"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
}

resource "aws_vpc_security_group_egress_rule" "dns" {
  for_each          = toset(["udp", "tcp"])
  security_group_id = aws_security_group.probe.id
  description       = "Name resolution through the VPC resolver only"
  cidr_ipv4         = "${cidrhost(var.cidr, 2)}/32"
  ip_protocol       = each.value
  from_port         = 53
  to_port           = 53
}

# Stage 3: monitoring's SSH and mail probes, and endpoints a buyer declared on
# other ports. Every connection still passes the guard (deny list, private
# and reserved ranges) on the name and on the address the kernel connects to.
resource "aws_vpc_security_group_egress_rule" "monitoring" {
  for_each = {
    ssh  = [22, 22]
    smtp = [25, 25]
    high = [1024, 65535]
  }
  security_group_id = aws_security_group.probe.id
  description       = "Monitoring: SSH, mail, and declared endpoints on high ports"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = each.value[0]
  to_port           = each.value[1]
}

# Stage 3: the VPC's resolver validates DNSSEC, so the DNSKEY probe's AD bit
# means something.
resource "aws_route53_resolver_dnssec_config" "this" {
  resource_id = aws_vpc.this.id
}

resource "aws_ecs_cluster" "this" {
  name = "probe-${var.short}"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_instance" "probe" {
  count                  = var.host_count
  ami                    = var.ami
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public[count.index % 2].id
  vpc_security_group_ids = [aws_security_group.probe.id]
  iam_instance_profile   = var.host_instance_profile
  monitoring             = true
  ebs_optimized          = true

  user_data = <<-EOT
    #!/bin/bash
    cat >> /etc/ecs/ecs.config <<CONF
    ECS_CLUSTER=${aws_ecs_cluster.this.name}
    ECS_ENABLE_TASK_IAM_ROLE=true
    ECS_ENABLE_TASK_IAM_ROLE_NETWORK_HOST=true
    ECS_AWSVPC_BLOCK_IMDS=true
    CONF
  EOT

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    encrypted   = true
    volume_size = 20
    volume_type = "gp3"
  }

  tags = {
    Name = format("p%02d.%s.%s", count.index + 1, var.short, var.scan_zone_name)
  }
}

# Our identity: never released by a plan. Two of six are attached now; four
# are held for R1's monitoring fleet. All are published from the first day.
resource "aws_eip" "probe" {
  count  = var.address_count
  domain = "vpc"

  tags = {
    Name = format("p%02d.%s.%s", count.index + 1, var.short, var.scan_zone_name)
  }

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_route53_record" "probe_a" {
  count   = var.address_count
  zone_id = var.scan_zone_id
  name    = aws_eip.probe[count.index].tags.Name
  type    = "A"
  ttl     = 300
  records = [aws_eip.probe[count.index].public_ip]
}

# Reverse DNS needs the forward record first, and locks the address to the
# account until the PTR is removed.
resource "aws_eip_domain_name" "probe_ptr" {
  count         = var.address_count
  allocation_id = aws_eip.probe[count.index].allocation_id
  domain_name   = aws_route53_record.probe_a[count.index].fqdn
}

resource "aws_eip_association" "host" {
  count         = var.host_count
  allocation_id = aws_eip.probe[count.index].allocation_id
  instance_id   = aws_instance.probe[count.index].id
}

output "addresses" {
  value = [for i, e in aws_eip.probe : {
    name   = e.tags.Name
    ip     = e.public_ip
    region = data.aws_region.this.region
    in_use = i < var.host_count
  }]
}

output "cluster_arn" {
  value = aws_ecs_cluster.this.arn
}

output "cluster_name" {
  value = aws_ecs_cluster.this.name
}

output "public_subnet_ids" {
  value = aws_subnet.public[*].id
}

output "vpc_id" {
  value = aws_vpc.this.id
}

output "resolver" {
  description = "The VPC's resolver, host:port: the DNSKEY probe asks it"
  value       = "${cidrhost(var.cidr, 2)}:53"
}
