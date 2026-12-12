# Stage 5: the EU stack (plan, "European deployment" and "Infrastructure and
# cost"). European tenants live here, in eu-central-1, on their own KMS keys,
# PostgreSQL, buckets, queues, secrets and container service. Only public
# observations (schema obs) and the region directory (schema directory)
# cross to the US stack, by logical replication over VPC peering, as the
# replication role, which can read nothing else. Backups are copied to a
# second EU region (eu-west-1), never to the US.
#
# It is the US stack (infra/app) with the region-specific parts only: the
# account-wide resources (the product zone, the image registry and its
# signing key, the deny list and reference data, the probe hosts' candidate
# queues, V1(b)'s tools) stay in the US stack, and this one reads the deny
# list, the reference data and the zone from there. Names that are global
# (IAM roles) carry "-eu". Like the US stack, the workspace "staging" builds
# the staging account's EU stack, under eu.staging.<domain>.
#
# Apply order: the US stack first (it owns the zone and the database this one
# subscribes to), then this one. Its first apply builds the infrastructure
# without images and turns on the registry's replication into this region;
# then set stage5.eu.applied in config.json: the next build's images are
# replicated here and run, the probe hosts get their EU probers, the
# sandbox's EU converter starts, and the US stack publishes this stack's
# export key and can subscribe to its database (docs/stage5/manual-steps.md).
# The US stack's half of the peering (routes and database rules) follows the
# connection's state by itself.

locals {
  cfg        = jsondecode(file("${path.module}/../config.json"))
  ids        = local.cfg.accounts
  eu         = local.cfg.stage5.eu
  region     = local.eu.region
  us_region  = local.cfg.primary_region
  backup     = local.eu.backup_region
  env        = terraform.workspace == "staging" ? "staging" : "production"
  production = local.env == "production"
  app        = local.production ? local.ids.app : local.ids.staging
  probe      = local.production ? local.ids.probe : local.ids.staging
  sandbox    = local.production ? local.ids.sandbox : local.ids.staging
  root       = local.production ? local.cfg.domain : "staging.${local.cfg.domain}"
  site       = "eu.${local.root}"
  cidr       = local.eu.vpc_cidr
  us_cidr    = local.cfg.stage5.us.vpc_cidr
  db_cidrs   = [for i in [20, 21] : cidrsubnet(local.cidr, 8, i)]
  # The US stack's private subnets, where its database and admin task run
  # (a tenant move's copy connects from there).
  us_private_cidrs = [for i in [10, 11] : cidrsubnet(local.us_cidr, 8, i)]
  probe_regs       = local.cfg.probe_regions

  # The US stack's export key's label (infra/app/stage4.tf).
  stage4          = lookup(local.cfg, "stage4", {})
  us_export_label = lookup(local.stage4, "export_key_label", "pqr-export-2027")

  # Roles elsewhere that the grants name (account as principal, the role
  # pinned with aws:PrincipalArn, so grants can be written before the roles).
  probe_prober_role = "arn:aws:iam::${local.probe}:role/prober-task"
  sandbox_convert   = "arn:aws:iam::${local.sandbox}:role/convert-task-eu"
  sandbox_execution = "arn:aws:iam::${local.ids.sandbox}:role/task-execution-eu"

  # Images are built and signed once, in the US registry, and replicated here
  # (infra/app: aws_ecr_replication_configuration). The same digest, in this
  # region's registry.
  # Until stage5.eu.applied, the stack is built without images: replication
  # copies only images pushed after it is turned on (by this stack's first
  # apply), so the first images here come from the build after that.
  registry_us = "${local.ids.app}.dkr.ecr.${local.us_region}.amazonaws.com"
  registry    = "${local.ids.app}.dkr.ecr.${local.region}.amazonaws.com"
  images      = { for k, v in var.images : k => local.eu.applied ? replace(v, local.registry_us, local.registry) : "" }
}

provider "aws" {
  region = local.region

  default_tags {
    tags = {
      stack = "eu"
    }
  }
}

variable "images" {
  description = "Image references by digest in the US registry (registry/repo@sha256:...), set by the deploy job; the EU registry's copy of each is used. An empty value leaves that task undefined."
  type        = map(string)

  default = {
    certrenew  = ""
    web        = ""
    worker     = ""
    admin      = ""
    agent      = ""
    packsigner = ""
  }
}

data "aws_caller_identity" "this" {}

# ---------------------------------------------------------------- the US stack, read

# The product zone (Route 53 is global) and the US stack's shared, tenant-free
# data: the signed deny list, the reference data, and the keys that verify
# and decrypt them.
data "aws_route53_zone" "product" {
  name = local.root
}

data "aws_kms_alias" "us" {
  for_each = toset(["app-data", "denylist-signing"])
  region   = local.us_region
  name     = "alias/${each.value}"
}

data "aws_kms_alias" "us_export" {
  region = local.us_region
  name   = "alias/${local.us_export_label}"
}

data "aws_vpc" "us" {
  region = local.us_region

  tags = {
    Name = "app"
  }
}

data "aws_db_instance" "us" {
  region                 = local.us_region
  db_instance_identifier = "pqr"
}

# The US replication role's password, which this stack's subscription uses.
data "aws_secretsmanager_secret" "us_replication" {
  region = local.us_region
  name   = "db/pqr_replication"
}

# ---------------------------------------------------------------- keys

resource "aws_kms_key" "app_data" {
  description         = "EU stack: buckets, queues, secrets, the database and the replicated images"
  enable_key_rotation = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministration"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.app}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "ProbersWriteResults"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { ArnLike = { "aws:PrincipalArn" = [local.probe_prober_role] } }
      },
      {
        Sid       = "StagingAndSandboxPullImages"
        Effect    = "Allow"
        Principal = { AWS = ["arn:aws:iam::${local.ids.staging}:root", "arn:aws:iam::${local.ids.sandbox}:root"] }
        Action    = ["kms:Decrypt", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { ArnEquals = { "aws:PrincipalArn" = ["arn:aws:iam::${local.ids.staging}:role/task-execution-eu", local.sandbox_execution] } }
      },
      {
        Sid       = "ServicesInThisAccount"
        Effect    = "Allow"
        Principal = { Service = ["sns.amazonaws.com", "events.amazonaws.com", "ses.amazonaws.com"] }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = { StringEquals = { "aws:SourceAccount" = local.app } }
      },
    ]
  })
}

resource "aws_kms_alias" "app_data" {
  name          = "alias/app-data"
  target_key_id = aws_kms_key.app_data.key_id
}

# The copies of the database's backups in eu-west-1 are encrypted under a key
# there; it never leaves the EU.
resource "aws_kms_key" "backup" {
  region              = local.backup
  description         = "EU stack: database backup copies in ${local.backup}"
  enable_key_rotation = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountAdministration"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.app}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

resource "aws_kms_alias" "backup" {
  region        = local.backup
  name          = "alias/eu-backup"
  target_key_id = aws_kms_key.backup.key_id
}

# ---------------------------------------------------------------- replicated images

# The images this region runs, replicated from the US registry (production
# only: staging pulls production's, as in the US). The repositories are
# declared here, before replication is turned on, so each has this region's
# key and the US repositories' policy; replication then copies every image
# pushed to the US repository, signatures included, under the same digest.
locals {
  eu_repos = toset(["web", "worker", "admin", "agent", "packsigner", "certrenew", "convert"])
  pull     = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
}

resource "aws_ecr_repository" "this" {
  for_each             = local.production ? local.eu_repos : toset([])
  name                 = "pqr/${each.value}"
  image_tag_mutability = "IMMUTABLE"

  image_scanning_configuration {
    scan_on_push = true
  }

  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.app_data.arn
  }
}

resource "aws_ecr_repository_policy" "this" {
  for_each   = aws_ecr_repository.this
  repository = each.value.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      # Replication writes with ecr:ReplicateImage; nobody but ci-apply (the
      # one-off copy in docs/stage5/manual-steps.md) pushes.
      {
        Sid       = "PushOnlyFromCIApply"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["ecr:PutImage", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload"]
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::${local.app}:role/ci-apply" } }
      },
      {
        Sid       = "StagingPulls"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.ids.staging}:root" }
        Action    = local.pull
      },
      {
        Sid       = "SandboxPullsTheConverter"
        Effect    = each.key == "convert" ? "Allow" : "Deny"
        Principal = { AWS = "arn:aws:iam::${local.ids.sandbox}:root" }
        Action    = local.pull
      },
      {
        Sid       = "LambdaPullsTheSigningService"
        Effect    = each.key == "packsigner" ? "Allow" : "Deny"
        Principal = { Service = "lambda.amazonaws.com" }
        Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        Condition = { StringEquals = { "aws:SourceAccount" = [local.ids.app, local.ids.staging] } }
      },
    ]
  })
}

# The US registry's replication rule (a setting of the registry in
# us-east-1), managed here so that it names only repositories that exist.
resource "aws_ecr_replication_configuration" "eu" {
  count  = local.production ? 1 : 0
  region = local.us_region

  replication_configuration {
    rule {
      destination {
        region      = local.region
        registry_id = local.app
      }

      dynamic "repository_filter" {
        for_each = local.eu_repos

        content {
          filter      = "pqr/${repository_filter.value}"
          filter_type = "PREFIX_MATCH"
        }
      }
    }
  }

  depends_on = [aws_ecr_repository_policy.this]
}

# ---------------------------------------------------------------- outputs

output "site" {
  value = local.site
}

output "registry" {
  value = local.registry
}
