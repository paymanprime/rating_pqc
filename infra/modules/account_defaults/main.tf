# Account defaults in every account and region: the account-level S3
# public-access block, disk encryption by default, and instance metadata
# tokens required by default. The baseline guardrail stops workload accounts
# from switching any of them off.

terraform {
  required_providers {
    aws = {
      source = "hashicorp/aws"
    }
  }
}

variable "regions" {
  type = list(string)
}

resource "aws_s3_account_public_access_block" "this" {
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_ebs_encryption_by_default" "this" {
  for_each = toset(var.regions)
  region   = each.value
  enabled  = true
}

resource "aws_ec2_instance_metadata_defaults" "this" {
  for_each                    = toset(var.regions)
  region                      = each.value
  http_tokens                 = "required"
  http_put_response_hop_limit = 1
}
