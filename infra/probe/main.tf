# The probe account: the only place that opens connections to suppliers, and
# denied any kind of database by policy. The scanner zone, the hosts and
# their addresses in two regions, the responder, and the scanner certificate.

locals {
  # Stage 5: a third prober per host (the EU stack's, prober-eu) beside the
  # production prober, the candidate and the responder needs 4 GiB.
  host_type = local.cfg.stage5.eu.applied ? "t4g.medium" : "t4g.small"

  cfg   = jsondecode(file("${path.module}/../config.json"))
  amis  = jsondecode(file("${path.module}/amis.json"))
  ids   = local.cfg.accounts
  probe = local.ids.probe
  app   = local.ids.app

  optout_queue_arn = "arn:aws:sqs:${local.cfg.primary_region}:${local.app}:optout-intake"
  optout_queue_url = "https://sqs.${local.cfg.primary_region}.amazonaws.com/${local.app}/optout-intake"
  log_archive_arn  = "arn:aws:s3:::pqr-log-archive-${local.ids.security}"
  cert_bucket      = "pqr-scanner-cert-${local.probe}"
}

variable "images" {
  description = "Image references by digest, set by the deploy job."
  type        = map(string)

  default = {
    responder = ""
    certrenew = ""
    prober    = ""
    lab       = ""
  }
}

provider "aws" {
  region = "us-east-1"

  default_tags {
    tags = {
      stack = "probe"
    }
  }
}

provider "aws" {
  alias  = "use1"
  region = "us-east-1"

  default_tags {
    tags = {
      stack = "probe"
    }
  }
}

provider "aws" {
  alias  = "usw2"
  region = "us-west-2"

  default_tags {
    tags = {
      stack = "probe"
    }
  }
}

# Stage 3: eu-central-1, the third monitoring region.
provider "aws" {
  alias  = "euc1"
  region = "eu-central-1"

  default_tags {
    tags = {
      stack = "probe"
    }
  }
}

resource "aws_route53_zone" "scan" {
  name = local.cfg.scanner_zone
}

# ---------------------------------------------------------------- roles

data "aws_iam_policy_document" "ec2_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

data "aws_iam_policy_document" "ecs_tasks_trust" {
  statement {
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "probe_host" {
  name               = "probe-host"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_role_policy_attachment" "probe_host" {
  for_each = toset([
    "arn:aws:iam::aws:policy/service-role/AmazonEC2ContainerServiceforEC2Role",
    "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore",
  ])

  role       = aws_iam_role.probe_host.name
  policy_arn = each.value
}

resource "aws_iam_instance_profile" "probe_host" {
  name = "probe-host"
  role = aws_iam_role.probe_host.name
}

# The responder may put a message on the opt-out queue and read the scanner
# certificate; nothing else.
resource "aws_iam_role" "responder" {
  name               = "responder-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy" "responder" {
  name = "responder"
  role = aws_iam_role.responder.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "sqs:SendMessage", Resource = local.optout_queue_arn },
      { Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = "arn:aws:kms:${local.cfg.primary_region}:${local.app}:key/*", Condition = { "ForAnyValue:StringEquals" = { "kms:ResourceAliases" = "alias/app-data" } } },
      { Effect = "Allow", Action = "s3:GetObject", Resource = "${module.cert_bucket.arn}/scanner/*" },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.probe_tls.arn },
    ]
  })
}

resource "aws_iam_role" "certrenew" {
  name               = "certrenew-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

# DNS permission limited to TXT records named _acme-challenge in the scanner
# zone.
resource "aws_iam_role_policy" "certrenew" {
  name = "certrenew"
  role = aws_iam_role.certrenew.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "route53:ChangeResourceRecordSets"
        Resource = aws_route53_zone.scan.arn
        Condition = {
          "ForAllValues:StringLike"   = { "route53:ChangeResourceRecordSetsNormalizedRecordNames" = ["_acme-challenge.*"] }
          "ForAllValues:StringEquals" = { "route53:ChangeResourceRecordSetsRecordTypes" = ["TXT"] }
        }
      },
      { Effect = "Allow", Action = "route53:GetChange", Resource = "arn:aws:route53:::change/*" },
      { Effect = "Allow", Action = ["s3:GetObject", "s3:PutObject"], Resource = ["${module.cert_bucket.arn}/scanner/*", "${module.cert_bucket.arn}/acme/*"] },
      { Effect = "Allow", Action = ["kms:Decrypt", "kms:GenerateDataKey"], Resource = aws_kms_key.probe_tls.arn },
      { Effect = "Allow", Action = "cloudwatch:PutMetricData", Resource = "*", Condition = { StringEquals = { "cloudwatch:namespace" = "PQR/Conduct" } } },
    ]
  })
}

resource "aws_iam_role" "execution" {
  name               = "task-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

# ---------------------------------------------------------------- certificate

resource "aws_kms_key" "probe_tls" {
  description         = "Scanner certificate bucket"
  enable_key_rotation = true

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountAdministrationThroughIAM"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${local.probe}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

resource "aws_kms_alias" "probe_tls" {
  name          = "alias/probe-tls"
  target_key_id = aws_kms_key.probe_tls.key_id
}

module "cert_bucket" {
  source      = "../modules/secure_bucket"
  name        = local.cert_bucket
  kms_key_arn = aws_kms_key.probe_tls.arn
}

# ---------------------------------------------------------------- regions

module "use1" {
  source                = "../modules/probe_region"
  short                 = "use1"
  instance_type         = local.host_type
  cidr                  = "10.50.0.0/16"
  scan_zone_id          = aws_route53_zone.scan.zone_id
  scan_zone_name        = local.cfg.scanner_zone
  ami                   = local.amis["us-east-1"]
  flow_log_bucket_arn   = local.log_archive_arn
  host_instance_profile = aws_iam_instance_profile.probe_host.name

  providers = {
    aws = aws.use1
  }
}

module "usw2" {
  source                = "../modules/probe_region"
  short                 = "usw2"
  instance_type         = local.host_type
  cidr                  = "10.51.0.0/16"
  scan_zone_id          = aws_route53_zone.scan.zone_id
  scan_zone_name        = local.cfg.scanner_zone
  ami                   = local.amis["us-west-2"]
  flow_log_bucket_arn   = local.log_archive_arn
  host_instance_profile = aws_iam_instance_profile.probe_host.name

  providers = {
    aws = aws.usw2
  }
}

module "euc1" {
  source                = "../modules/probe_region"
  short                 = "euc1"
  instance_type         = local.host_type
  cidr                  = "10.52.0.0/16"
  scan_zone_id          = aws_route53_zone.scan.zone_id
  scan_zone_name        = local.cfg.scanner_zone
  ami                   = local.amis["eu-central-1"]
  flow_log_bucket_arn   = local.log_archive_arn
  host_instance_profile = aws_iam_instance_profile.probe_host.name

  providers = {
    aws = aws.euc1
  }
}

locals {
  addresses = concat(module.use1.addresses, module.usw2.addresses, module.euc1.addresses)
  in_use    = [for a in local.addresses : a if a.in_use]
  names     = concat([local.cfg.scanner_zone], [for a in local.addresses : a.name])

  responder_config = jsonencode(merge(jsondecode(file("${path.module}/../../deploy/scanner/scanner.json")), {
    addresses        = local.addresses
    optout_queue_url = local.optout_queue_url
    cert             = { bucket = local.cert_bucket, chain_key = "scanner/fullchain.pem", key_key = "scanner/privkey.pem" }
  }))
}

# The scanner page's name points at the in-use probe addresses, so the hosts
# identify themselves.
resource "aws_route53_record" "scanner_page" {
  zone_id = aws_route53_zone.scan.zone_id
  name    = local.cfg.scanner_zone
  type    = "A"
  ttl     = 300
  records = [for a in local.in_use : a.ip]
}

module "responder_use1" {
  source        = "../modules/responder_service"
  short         = "use1"
  cluster_arn   = module.use1.cluster_arn
  image         = var.images["responder"]
  config_json   = local.responder_config
  task_role_arn = aws_iam_role.responder.arn

  providers = {
    aws = aws.use1
  }
}

module "responder_usw2" {
  source        = "../modules/responder_service"
  short         = "usw2"
  cluster_arn   = module.usw2.cluster_arn
  image         = var.images["responder"]
  config_json   = local.responder_config
  task_role_arn = aws_iam_role.responder.arn

  providers = {
    aws = aws.usw2
  }
}

module "responder_euc1" {
  source        = "../modules/responder_service"
  short         = "euc1"
  cluster_arn   = module.euc1.cluster_arn
  image         = var.images["responder"]
  config_json   = local.responder_config
  task_role_arn = aws_iam_role.responder.arn

  providers = {
    aws = aws.euc1
  }
}

module "account_defaults" {
  source  = "../modules/account_defaults"
  regions = local.cfg.allowed_regions
}

output "scan_zone_name_servers" {
  description = "Copy into infra/config.json (scan_zone_name_servers) so the app stack delegates the scanner zone."
  value       = aws_route53_zone.scan.name_servers
}

output "addresses" {
  value = local.addresses
}

output "cert_names" {
  value = join(",", local.names)
}
