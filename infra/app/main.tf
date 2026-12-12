# The application account (production): the product domain and email, the
# queues and buckets the probe hosts use across accounts, the image registry,
# the signing keys, and the scheduled reference-data and deny-list tasks.
#
# Stage 3: the same stack, in the workspace "staging", builds the staging
# account: production-shaped and smaller, under staging.<domain>, with
# synthetic tenants. It pulls production's signed images and has no probe
# hosts or sandbox of its own: its probe and sandbox grants name its own
# account, where no such role exists (docs/stage3/decisions.md).

locals {
  cfg        = jsondecode(file("${path.module}/../config.json"))
  ids        = local.cfg.accounts
  primary    = local.cfg.primary_region
  env        = terraform.workspace == "staging" ? "staging" : "production"
  production = local.env == "production"
  app        = local.production ? local.ids.app : local.ids.staging
  probe      = local.production ? local.ids.probe : local.ids.staging
  domain     = local.production ? local.cfg.domain : "staging.${local.cfg.domain}"

  # Roles in the probe account that the cross-account grants name. Grants use
  # the account as principal and pin the role with aws:PrincipalArn, so they
  # can be written before the roles exist.
  probe_host_role      = "arn:aws:iam::${local.probe}:role/probe-host"
  probe_responder_role = "arn:aws:iam::${local.probe}:role/responder-task"
  probe_prober_role    = "arn:aws:iam::${local.probe}:role/prober-task"
  probe_lab_role       = "arn:aws:iam::${local.probe}:role/lab-task"
}

provider "aws" {
  region = local.primary

  default_tags {
    tags = {
      stack = "app"
    }
  }
}

variable "images" {
  description = "Image references by digest (registry/repo@sha256:...), set by the deploy job. An empty value leaves that task undefined."
  type        = map(string)

  default = {
    refdata   = ""
    denylist  = ""
    ctsmoke   = ""
    certrenew = ""
    web       = ""
    worker    = ""
    admin     = ""
    # Stage 4
    agent      = ""
    packsigner = ""
  }
}

data "aws_caller_identity" "this" {}

# ---------------------------------------------------------------- keys

resource "aws_kms_key" "app_data" {
  description         = "Buckets, queues and secrets; later the database"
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
        Sid       = "ProbeRolesUseForQueuesAndObjects"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { ArnLike = { "aws:PrincipalArn" = [local.probe_host_role, local.probe_responder_role, local.probe_prober_role, local.probe_lab_role, "arn:aws:iam::${local.probe}:role/task-execution"] } }
      },
      {
        Sid       = "StagingPullsImages"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.ids.staging}:root" }
        Action    = ["kms:Decrypt", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { ArnEquals = { "aws:PrincipalArn" = "arn:aws:iam::${local.ids.staging}:role/task-execution" } }
      },
      {
        Sid       = "SandboxPullsImages"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.ids.sandbox}:root" }
        Action    = ["kms:Decrypt", "kms:DescribeKey"]
        Resource  = "*"
        Condition = { ArnEquals = { "aws:PrincipalArn" = "arn:aws:iam::${local.ids.sandbox}:role/task-execution" } }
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

# Asymmetric signing keys. Rotation is a new key and a newly published public
# key, so automatic rotation does not apply.
resource "aws_kms_key" "signing" {
  for_each                 = toset(["image-signing", "denylist-signing"])
  description              = "ECDSA P-384 ${each.value}"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ECC_NIST_P384"
  deletion_window_in_days  = 30

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdministrationThroughIAM"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.app}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AnyoneInTheOrganisationMayReadThePublicKey"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
        Action    = ["kms:GetPublicKey", "kms:DescribeKey"]
        Resource  = "*"
      },
    ]
  })
}

resource "aws_kms_alias" "signing" {
  for_each      = aws_kms_key.signing
  name          = "alias/${each.key}"
  target_key_id = each.value.key_id
}

# ---------------------------------------------------------------- buckets

module "refdata_bucket" {
  source      = "../modules/secure_bucket"
  name        = "pqr-refdata-${local.app}"
  kms_key_arn = aws_kms_key.app_data.arn
}

module "denylist_bucket" {
  source      = "../modules/secure_bucket"
  name        = "pqr-denylist-${local.app}"
  kms_key_arn = aws_kms_key.app_data.arn

  extra_policy_statements = [{
    Sid       = "ProbeHostsReadTheSignedList"
    Effect    = "Allow"
    Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
    Action    = "s3:GetObject"
    Resource  = "arn:aws:s3:::pqr-denylist-${local.app}/denylist/signed.json"
    Condition = { ArnLike = { "aws:PrincipalArn" = [local.probe_host_role, local.probe_prober_role] } }
  }]
}

# Probe results: the probers may only put objects under results/ and can
# read nothing; the lab host may only put its published roots. Results and
# transcripts are requester data: gone after 30 days, versions after one.
module "results_bucket" {
  source          = "../modules/secure_bucket"
  name            = "pqr-results-${local.app}"
  kms_key_arn     = aws_kms_key.app_data.arn
  expire_days     = 30
  noncurrent_days = 1

  extra_policy_statements = [
    {
      Sid       = "ProbesWriteOnly"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
      Action    = "s3:PutObject"
      Resource = [
        "arn:aws:s3:::pqr-results-${local.app}/results/*",
        "arn:aws:s3:::pqr-results-${local.app}/results-shadow/*", # Stage 2: regression panel and V1(b)
        "arn:aws:s3:::pqr-results-${local.app}/records/*",        # Stage 2: handshake records
      ]
      Condition = { ArnLike = { "aws:PrincipalArn" = [local.probe_prober_role] } }
    },
    # Stage 2 (U-14): a handshake record is encrypted with the application key
    # (the bucket default; a request naming another key or another kind of
    # encryption is refused) and written once.
    {
      Sid       = "RecordsUnderTheApplicationKey"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::pqr-results-${local.app}/records/*"
      Condition = { StringNotEqualsIfExists = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = aws_kms_key.app_data.arn } }
    },
    {
      Sid       = "RecordsEncryptedWithKMS"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::pqr-results-${local.app}/records/*"
      Condition = { StringNotEqualsIfExists = { "s3:x-amz-server-side-encryption" = "aws:kms" } }
    },
    {
      Sid       = "RecordsWrittenOnce"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::pqr-results-${local.app}/records/*"
      Condition = { Null = { "s3:if-none-match" = "true" } }
    },
    # Stage 2: V1(b) runs on the probe hosts and reads its sampled hosts.
    {
      Sid       = "ProbesReadV1bInputs"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
      Action    = "s3:GetObject"
      Resource  = "arn:aws:s3:::pqr-results-${local.app}/results-shadow/v1b-input/*"
      Condition = { ArnLike = { "aws:PrincipalArn" = [local.probe_prober_role] } }
    },
    {
      Sid       = "LabPublishesItsRoots"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
      Action    = "s3:PutObject"
      Resource  = "arn:aws:s3:::pqr-results-${local.app}/results/lab/*"
      Condition = { ArnLike = { "aws:PrincipalArn" = [local.probe_lab_role] } }
    },
  ]
}

module "evidence_bucket" {
  source           = "../modules/secure_bucket"
  name             = "pqr-evidence-${local.app}"
  kms_key_arn      = aws_kms_key.app_data.arn
  object_lock_days = 400
}

# ---------------------------------------------------------------- registry

resource "aws_ecr_repository" "this" {
  # The registry is production's; staging pulls from it.
  for_each             = local.production ? toset(["responder", "refdata", "denylist", "certrenew", "ctsmoke", "web", "worker", "admin", "prober", "lab", "convert", "agent", "packsigner"]) : toset([])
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

# Only ci-apply pushes; the probe account's hosts and tasks may pull.
resource "aws_ecr_repository_policy" "this" {
  for_each   = aws_ecr_repository.this
  repository = each.value.name

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PushOnlyFromCIApply"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["ecr:PutImage", "ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload"]
        Condition = { ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::${local.app}:role/ci-apply" } }
      },
      {
        Sid       = "ProbeAccountPulls"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
        Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
      },
      # Stage 3: staging's tasks pull production's images.
      {
        Sid       = "StagingPulls"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${local.ids.staging}:root" }
        Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
      },
      # Stage 3: the sandbox pulls the converter's image, and only that.
      {
        Sid       = "SandboxPullsTheConverter"
        Effect    = each.key == "convert" ? "Allow" : "Deny"
        Principal = { AWS = "arn:aws:iam::${local.ids.sandbox}:root" }
        Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer", "ecr:BatchCheckLayerAvailability"]
      },
      # Stage 4: Lambda pulls the signing service's image, here and in staging.
      {
        Sid       = "LambdaPullsTheSigningService"
        Effect    = each.key == "packsigner" ? "Allow" : "Deny"
        Principal = { Service = "lambda.amazonaws.com" }
        Action    = ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]
        Condition = { StringEquals = { "aws:SourceAccount" = [local.app, local.ids.staging] } }
      },
    ]
  })
}

# ---------------------------------------------------------------- secrets

# The certificate-search key. Its value is set by hand (M and P together,
# docs/stage0/manual-steps.md); only the discovery role and, from Stage 1, the
# worker can read it.
resource "aws_secretsmanager_secret" "certspotter" {
  name       = "certspotter-api-key"
  kms_key_id = aws_kms_key.app_data.arn
}

resource "aws_secretsmanager_secret_policy" "certspotter" {
  secret_arn = aws_secretsmanager_secret.certspotter.arn

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "OnlyDiscoveryReads"
      Effect    = "Deny"
      Principal = "*"
      Action    = "secretsmanager:GetSecretValue"
      Resource  = "*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = [aws_iam_role.task["discovery"].arn, aws_iam_role.freecheck["worker"].arn] } }
    }]
  })
}

output "denylist_signing_key_arn" {
  value = aws_kms_key.signing["denylist-signing"].arn
}

output "image_signing_key_arn" {
  value = aws_kms_key.signing["image-signing"].arn
}

output "registry" {
  value = "${local.app}.dkr.ecr.${local.primary}.amazonaws.com"
}
