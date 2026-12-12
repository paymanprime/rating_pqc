# Stage 1 in the probe account: the prober daemon on every probe host and the
# lab host (plan, "Infrastructure added in Stage 1" and "Lab").

locals {
  app_region   = local.cfg.primary_region
  lab_domain   = "lab.${local.cfg.scanner_zone}"
  app_data_key = "arn:aws:kms:${local.app_region}:${local.app}:key/*"

  # V1(b) runs from the release candidate's image while there is one (its
  # mode is new in Stage 2), otherwise from production's.
  v1b_on_production = lookup(var.images, "prober-candidate", "") == ""

  prober_env = merge({
    PQR_APP_REGION      = local.app_region
    PQR_RESULTS_BUCKET  = "pqr-results-${local.app}"
    PQR_DENYLIST_BUCKET = "pqr-denylist-${local.app}"
    PQR_DENYLIST_KEY_ID = "arn:aws:kms:${local.app_region}:${local.app}:alias/denylist-signing"
    PQR_REFUSE_PREFIXES = join(",", concat([local.cfg.stage5.us.vpc_cidr, local.cfg.stage5.eu.vpc_cidr], local.cfg.probe_vpc_cidrs))
    PQR_SCANNER_ZONE    = local.cfg.scanner_zone
    }, local.cfg.stage5.mtc != "" ? {
    # Stage 5: MTC detection, once the trust_anchors code point is known.
    PQR_MTC = local.cfg.stage5.mtc
  } : {})

  # Stage 5: the EU stack's probers, beside the US ones on every probe host
  # (so from the same addresses), from the EU stack's queues to its results
  # bucket in eu-central-1. They read the US stack's deny list, as every
  # prober does. They exist once the EU stack does (stage5.eu.applied).
  eu_region  = local.cfg.stage5.eu.region
  eu_results = "pqr-results-eu-${local.app}"
  eu_key     = "arn:aws:kms:${local.eu_region}:${local.app}:key/*"
  prober_eu_env = merge(local.prober_env, {
    PQR_RESULTS_BUCKET = local.eu_results
    PQR_RESULTS_REGION = local.eu_region
    PQR_HEALTH_ADDR    = "127.0.0.1:9102"
  })
  prober_eu_image = local.cfg.stage5.eu.applied ? lookup(var.images, "prober", "") : ""
}

# ---------------------------------------------------------------- prober

# The prober takes groups from its region's queue, reads the signed deny
# list and its public key, and writes results. It can read nothing else and
# reaches no database.
resource "aws_iam_role" "prober" {
  name               = "prober-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy" "prober" {
  name = "prober"
  role = aws_iam_role.prober.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      # Stage 2: the release candidate takes the panel's groups from its own queue.
      { Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility", "sqs:GetQueueAttributes"], Resource = ["arn:aws:sqs:*:${local.app}:probe-jobs.fifo", "arn:aws:sqs:*:${local.app}:probe-jobs-candidate.fifo"] },
      { Effect = "Allow", Action = "s3:PutObject", Resource = "arn:aws:s3:::pqr-results-${local.app}/results/*" },
      # Stage 2: shadow results and handshake records; never read back (U-14).
      { Effect = "Allow", Action = "s3:PutObject", Resource = ["arn:aws:s3:::pqr-results-${local.app}/results-shadow/*", "arn:aws:s3:::pqr-results-${local.app}/records/*"] },
      { Effect = "Deny", Action = "s3:GetObject", Resource = "arn:aws:s3:::pqr-results-${local.app}/records/*" },
      # Stage 2: V1(b)'s sampled hosts, written by the admin task.
      { Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::pqr-results-${local.app}/results-shadow/v1b-input/*" },
      { Effect = "Allow", Action = "s3:GetObject", Resource = "arn:aws:s3:::pqr-denylist-${local.app}/denylist/signed.json" },
      { Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = local.app_data_key, Condition = { "ForAnyValue:StringEquals" = { "kms:ResourceAliases" = "alias/app-data" } } },
      { Effect = "Allow", Action = "kms:GetPublicKey", Resource = local.app_data_key, Condition = { "ForAnyValue:StringEquals" = { "kms:ResourceAliases" = "alias/denylist-signing" } } },
      # Stage 5: the EU stack's queues and results bucket.
      { Effect = "Allow", Action = ["sqs:ReceiveMessage", "sqs:DeleteMessage", "sqs:ChangeMessageVisibility", "sqs:GetQueueAttributes"], Resource = "arn:aws:sqs:*:${local.app}:probe-jobs-eu.fifo" },
      { Effect = "Allow", Action = "s3:PutObject", Resource = ["arn:aws:s3:::${local.eu_results}/results/*", "arn:aws:s3:::${local.eu_results}/records/*"] },
      { Effect = "Deny", Action = "s3:GetObject", Resource = "arn:aws:s3:::${local.eu_results}/records/*" },
      { Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = local.eu_key, Condition = { "ForAnyValue:StringEquals" = { "kms:ResourceAliases" = "alias/app-data" } } },
    ]
  })
}

module "prober_use1" {
  source        = "../modules/prober_service"
  short         = "use1"
  cluster_arn   = module.use1.cluster_arn
  image         = lookup(var.images, "prober", "")
  task_role_arn = aws_iam_role.prober.arn
  env           = merge(local.prober_env, { PQR_PROBE_QUEUE_URL = "https://sqs.us-east-1.amazonaws.com/${local.app}/probe-jobs.fifo", PQR_DNSSEC_RESOLVER = module.use1.resolver })
  v1b           = local.v1b_on_production

  providers = {
    aws = aws.use1
  }
}

module "prober_usw2" {
  source        = "../modules/prober_service"
  short         = "usw2"
  cluster_arn   = module.usw2.cluster_arn
  image         = lookup(var.images, "prober", "")
  task_role_arn = aws_iam_role.prober.arn
  env           = merge(local.prober_env, { PQR_PROBE_QUEUE_URL = "https://sqs.us-west-2.amazonaws.com/${local.app}/probe-jobs.fifo", PQR_DNSSEC_RESOLVER = module.usw2.resolver })
  v1b           = local.v1b_on_production

  providers = {
    aws = aws.usw2
  }
}

module "prober_euc1" {
  source        = "../modules/prober_service"
  short         = "euc1"
  cluster_arn   = module.euc1.cluster_arn
  image         = lookup(var.images, "prober", "")
  task_role_arn = aws_iam_role.prober.arn
  env           = merge(local.prober_env, { PQR_PROBE_QUEUE_URL = "https://sqs.eu-central-1.amazonaws.com/${local.app}/probe-jobs.fifo", PQR_DNSSEC_RESOLVER = module.euc1.resolver })
  v1b           = local.v1b_on_production

  providers = {
    aws = aws.euc1
  }
}

module "prober_eu_use1" {
  source        = "../modules/prober_service"
  short         = "use1"
  name          = "prober-eu"
  memory        = 512
  cluster_arn   = module.use1.cluster_arn
  image         = local.prober_eu_image
  task_role_arn = aws_iam_role.prober.arn
  env           = merge(local.prober_eu_env, { PQR_PROBE_QUEUE_URL = "https://sqs.us-east-1.amazonaws.com/${local.app}/probe-jobs-eu.fifo", PQR_DNSSEC_RESOLVER = module.use1.resolver })

  providers = {
    aws = aws.use1
  }
}

module "prober_eu_usw2" {
  source        = "../modules/prober_service"
  short         = "usw2"
  name          = "prober-eu"
  memory        = 512
  cluster_arn   = module.usw2.cluster_arn
  image         = local.prober_eu_image
  task_role_arn = aws_iam_role.prober.arn
  env           = merge(local.prober_eu_env, { PQR_PROBE_QUEUE_URL = "https://sqs.us-west-2.amazonaws.com/${local.app}/probe-jobs-eu.fifo", PQR_DNSSEC_RESOLVER = module.usw2.resolver })

  providers = {
    aws = aws.usw2
  }
}

module "prober_eu_euc1" {
  source        = "../modules/prober_service"
  short         = "euc1"
  name          = "prober-eu"
  memory        = 512
  cluster_arn   = module.euc1.cluster_arn
  image         = local.prober_eu_image
  task_role_arn = aws_iam_role.prober.arn
  env           = merge(local.prober_eu_env, { PQR_PROBE_QUEUE_URL = "https://sqs.eu-central-1.amazonaws.com/${local.app}/probe-jobs-eu.fifo", PQR_DNSSEC_RESOLVER = module.euc1.resolver })

  providers = {
    aws = aws.euc1
  }
}

# Stage 2: the release candidate for the regression panel (plan, "The
# regression panel"), beside the production prober on every probe host so
# both probe from the same address. It takes only the panel's shadow groups
# from its own queue. It exists while images["prober-candidate"] is set
# (infra/probe/pins.json): from the candidate freeze until the production
# deploy.
module "prober_candidate_use1" {
  source        = "../modules/prober_service"
  short         = "use1"
  name          = "prober-candidate"
  memory        = 512
  cluster_arn   = module.use1.cluster_arn
  image         = lookup(var.images, "prober-candidate", "")
  task_role_arn = aws_iam_role.prober.arn
  env = merge(local.prober_env, {
    PQR_PROBE_QUEUE_URL = "https://sqs.us-east-1.amazonaws.com/${local.app}/probe-jobs-candidate.fifo"
    PQR_HEALTH_ADDR     = "127.0.0.1:9101"
  })
  v1b = true

  providers = {
    aws = aws.use1
  }
}

module "prober_candidate_usw2" {
  source        = "../modules/prober_service"
  short         = "usw2"
  name          = "prober-candidate"
  memory        = 512
  cluster_arn   = module.usw2.cluster_arn
  image         = lookup(var.images, "prober-candidate", "")
  task_role_arn = aws_iam_role.prober.arn
  env = merge(local.prober_env, {
    PQR_PROBE_QUEUE_URL = "https://sqs.us-west-2.amazonaws.com/${local.app}/probe-jobs-candidate.fifo"
    PQR_HEALTH_ADDR     = "127.0.0.1:9101"
  })
  v1b = true

  providers = {
    aws = aws.usw2
  }
}

# ---------------------------------------------------------------- lab

# One t4g.small in the first region's probe VPC, admitting only the probe
# hosts' addresses. It serves l1 to l12 under the lab domain on 443 and the
# L9 issuer file on 80, and publishes its roots to the results bucket. It
# can be stopped after launch; the canary then fails until it is started.
resource "aws_iam_role" "lab_host" {
  name               = "lab-host"
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
}

resource "aws_iam_role_policy_attachment" "lab_host" {
  for_each = toset([
    "arn:aws:iam::aws:policy/service-role/AmazonEC2ContainerServiceforEC2Role",
    "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore",
  ])

  role       = aws_iam_role.lab_host.name
  policy_arn = each.value
}

resource "aws_iam_instance_profile" "lab_host" {
  name = "lab-host"
  role = aws_iam_role.lab_host.name
}

resource "aws_iam_role" "lab" {
  name               = "lab-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy" "lab" {
  name = "lab"
  role = aws_iam_role.lab.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:PutObject", Resource = "arn:aws:s3:::pqr-results-${local.app}/results/lab/*" },
      { Effect = "Allow", Action = ["kms:GenerateDataKey", "kms:Decrypt"], Resource = local.app_data_key, Condition = { "ForAnyValue:StringEquals" = { "kms:ResourceAliases" = "alias/app-data" } } },
    ]
  })
}

resource "aws_security_group" "lab" {
  provider    = aws.use1
  name        = "lab-host"
  description = "Lab host: HTTPS and HTTP from the probe hosts only; HTTPS out for AWS APIs"
  vpc_id      = module.use1.vpc_id
}

# The probe hosts' addresses, as a prefix list: the entries may be unknown
# until the addresses exist, where a for_each key could not be.
resource "aws_ec2_managed_prefix_list" "probes" {
  provider       = aws.use1
  name           = "probe-addresses"
  address_family = "IPv4"
  max_entries    = 16

  dynamic "entry" {
    for_each = local.addresses

    content {
      cidr        = "${entry.value.ip}/32"
      description = entry.value.name
    }
  }
}

resource "aws_vpc_security_group_ingress_rule" "lab" {
  provider          = aws.use1
  for_each          = { https = 443, http = 80 }
  security_group_id = aws_security_group.lab.id
  description       = "${upper(each.key)} from the probe hosts only"
  prefix_list_id    = aws_ec2_managed_prefix_list.probes.id
  ip_protocol       = "tcp"
  from_port         = each.value
  to_port           = each.value
}

resource "aws_vpc_security_group_egress_rule" "lab" {
  provider          = aws.use1
  security_group_id = aws_security_group.lab.id
  description       = "AWS APIs: ECS, ECR, S3, logs, SSM"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_ecs_cluster" "lab" {
  provider = aws.use1
  name     = "lab"

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

resource "aws_instance" "lab" {
  provider               = aws.use1
  ami                    = local.amis["us-east-1"]
  instance_type          = "t4g.small"
  subnet_id              = module.use1.public_subnet_ids[0]
  vpc_security_group_ids = [aws_security_group.lab.id]
  iam_instance_profile   = aws_iam_instance_profile.lab_host.name
  monitoring             = true
  ebs_optimized          = true

  user_data = <<-EOT
    #!/bin/bash
    mkdir -p /var/lib/pqr-lab && chmod 700 /var/lib/pqr-lab
    cat >> /etc/ecs/ecs.config <<CONF
    ECS_CLUSTER=${aws_ecs_cluster.lab.name}
    ECS_ENABLE_TASK_IAM_ROLE=true
    ECS_ENABLE_TASK_IAM_ROLE_NETWORK_HOST=true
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
    Name = "lab.${local.cfg.scanner_zone}"
  }
}

resource "aws_eip" "lab" {
  provider = aws.use1
  domain   = "vpc"
  instance = aws_instance.lab.id

  tags = {
    Name = "lab.${local.cfg.scanner_zone}"
  }
}

resource "aws_route53_record" "lab" {
  zone_id = aws_route53_zone.scan.zone_id
  name    = "*.${local.lab_domain}"
  type    = "A"
  ttl     = 300
  records = [aws_eip.lab.public_ip]
}

resource "aws_cloudwatch_log_group" "lab" {
  provider          = aws.use1
  name              = "/pqr/lab"
  retention_in_days = 400
}

resource "aws_ecs_task_definition" "lab" {
  provider                 = aws.use1
  count                    = lookup(var.images, "lab", "") == "" ? 0 : 1
  family                   = "lab"
  requires_compatibilities = ["EC2"]
  network_mode             = "host"
  task_role_arn            = aws_iam_role.lab.arn

  volume {
    name      = "state"
    host_path = "/var/lib/pqr-lab"
  }

  container_definitions = jsonencode([{
    name                   = "lab"
    image                  = var.images["lab"]
    command                = ["-domain", local.lab_domain, "-aia-base", "http://aia.${local.lab_domain}", "-state", "/var/lib/pqr-lab/pki.json"]
    essential              = true
    memory                 = 256
    readonlyRootFilesystem = true
    mountPoints            = [{ sourceVolume = "state", containerPath = "/var/lib/pqr-lab", readOnly = false }]
    environment = [
      { name = "AWS_REGION", value = "us-east-1" },
      { name = "PQR_APP_REGION", value = local.app_region },
      { name = "PQR_RESULTS_BUCKET", value = "pqr-results-${local.app}" },
    ]

    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.lab.name
        "awslogs-region"        = "us-east-1"
        "awslogs-stream-prefix" = "lab"
      }
    }
  }])
}

resource "aws_ecs_service" "lab" {
  provider            = aws.use1
  count               = lookup(var.images, "lab", "") == "" ? 0 : 1
  name                = "lab"
  cluster             = aws_ecs_cluster.lab.arn
  task_definition     = aws_ecs_task_definition.lab[0].arn
  launch_type         = "EC2"
  scheduling_strategy = "DAEMON"
}

output "lab_address" {
  value = aws_eip.lab.public_ip
}
