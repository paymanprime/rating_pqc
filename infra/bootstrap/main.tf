# Bootstrap, applied once by hand from the management account with a one-hour
# Admin session (docs/stage0/manual-steps.md, step B). It creates the state
# bucket and key that every other stack uses, the GitHub OIDC provider, and the
# ci-plan and ci-apply roles in the management account and, once their IDs are
# in config.json, in each member account through OrganizationAccountAccessRole.
# After the first apply, its own state moves into the bucket (backend.tf).

terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }
}

locals {
  cfg            = jsondecode(file("${path.module}/../config.json"))
  placeholder    = ["000000000000", "111111111111", "222222222222", "333333333333", "444444444444", "555555555555"]
  members        = { for k, v in local.cfg.accounts : k => v if k != "management" && !contains(local.placeholder, v) }
  member_roles   = { for k, v in local.members : k => v if !contains(lookup(local.cfg, "retire_ci_roles", []), k) }
  member_ids     = [for k, v in local.cfg.accounts : v if k != "management"]
  ci_role_arns   = [for id in values(local.cfg.accounts) : "arn:aws:iam::${id}:role/ci-*"]
  management     = local.cfg.accounts.management
  primary_region = local.cfg.primary_region
}

provider "aws" {
  region = local.primary_region

  default_tags {
    tags = {
      stack = "bootstrap"
    }
  }
}

provider "aws" {
  alias    = "member"
  for_each = local.members
  region   = local.primary_region

  assume_role {
    role_arn = "arn:aws:iam::${each.value}:role/OrganizationAccountAccessRole"
  }

  default_tags {
    tags = {
      stack = "bootstrap"
    }
  }
}

data "aws_caller_identity" "this" {}

resource "aws_kms_key" "state" {
  description             = "OpenTofu state encryption (all stacks)"
  enable_key_rotation     = true
  deletion_window_in_days = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.this.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "CIRolesOfOurAccounts"
        Effect    = "Allow"
        Principal = { AWS = "*" }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:PrincipalAccount" = values(local.cfg.accounts) }
          ArnLike      = { "aws:PrincipalArn" = local.ci_role_arns }
        }
      }
    ]
  })
}

resource "aws_kms_alias" "state" {
  name          = "alias/tofu-state"
  target_key_id = aws_kms_key.state.key_id
}

module "state_bucket" {
  source      = "../modules/secure_bucket"
  name        = local.cfg.state_bucket
  kms_key_arn = aws_kms_key.state.arn

  extra_policy_statements = [
    {
      Sid       = "MemberCIRolesStateObjects"
      Effect    = "Allow"
      Principal = { AWS = "*" }
      Action    = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"]
      Resource  = ["arn:aws:s3:::${local.cfg.state_bucket}", "arn:aws:s3:::${local.cfg.state_bucket}/*"]
      Condition = {
        StringEquals = { "aws:PrincipalAccount" = local.member_ids }
        ArnLike      = { "aws:PrincipalArn" = local.ci_role_arns }
      }
    }
  ]
}

module "ci_management" {
  source           = "../modules/ci_roles"
  github           = local.cfg.github
  state_bucket_arn = module.state_bucket.arn
  state_key_arn    = aws_kms_key.state.arn
}

# To retire an account's CI roles, list it in config.json "retire_ci_roles"
# and apply (its provider stays until the roles are gone), then remove it.
module "ci_member" {
  source           = "../modules/ci_roles"
  for_each         = local.member_roles
  github           = local.cfg.github
  state_bucket_arn = module.state_bucket.arn
  state_key_arn    = aws_kms_key.state.arn

  providers = {
    aws = aws.member[each.key]
  }
}

output "state_key_arn" {
  value = aws_kms_key.state.arn
}

output "ci_roles" {
  value = merge(
    { management = [module.ci_management.plan_role_arn, module.ci_management.apply_role_arn] },
    { for k, m in module.ci_member : k => [m.plan_role_arn, m.apply_role_arn] }
  )
}
