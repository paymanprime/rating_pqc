# Stage 4: verified evidence (R2).
#
# Regulator packs: the worker builds each pack and asks the signing service,
# a Lambda function whose only permission is to sign with the ML-DSA-65
# export key and read its public half, to sign the manifest. The function
# runs in the private subnets with no route but to the KMS endpoint. The web
# service may read the key's public half (for /export-keys.json) and the
# packs; packs are kept 400 days in their own bucket.
#
# The extraction agent runs as its own service whose only route out is to
# the model API (the provider's published address ranges, in config.json);
# the AWS services it needs (images, logs, the converted bucket, KMS) are
# reached through VPC endpoints.
#
# Webhooks go out from the worker, whose HTTPS egress was already open; the
# sender refuses our own and special-purpose addresses after resolution
# (webhook.Client). Single sign-on's broker is reached the same way from
# the web service.

locals {
  stage4 = merge({
    model               = { api = "", url = "", name = "" }
    model_cidrs         = ["160.79.104.0/23", "153.61.224.0/22"]
    model_cidrs_v6      = ["2607:6bc0::/48"]
    workos_client_id    = ""
    export_key_label    = "pqr-export-2027"
    retired_export_keys = []
    evidence_image      = ""
  }, lookup(local.cfg, "stage4", {}))

  agent_on      = local.stage4.model.url != "" && lookup(var.images, "agent", "") != ""
  packsigner_on = lookup(var.images, "packsigner", "") != ""

  # Stage 5: the EU stack's key too, once it exists, so packs from either
  # stack verify against either stack's /export-keys.json.
  export_keys = concat([{ label = local.stage4.export_key_label, key = aws_kms_key.export.arn }], local.eu_export_keys, local.stage4.retired_export_keys)
}

# ---------------------------------------------------------------- the export key and packs

resource "aws_kms_key" "export" {
  description              = "ML-DSA-65: signs regulator-pack manifests (${local.stage4.export_key_label})"
  key_usage                = "SIGN_VERIFY"
  customer_master_key_spec = "ML_DSA_65"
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
        Sid       = "OnlyTheSigningServiceSigns"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = "kms:Sign"
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = [aws_iam_role.packsigner.arn] } }
      },
    ]
  })
}

resource "aws_kms_alias" "export" {
  name          = "alias/${local.stage4.export_key_label}"
  target_key_id = aws_kms_key.export.key_id
}

module "exports_bucket" {
  source          = "../modules/secure_bucket"
  name            = "pqr-exports-${local.app}"
  kms_key_arn     = aws_kms_key.app_data.arn
  expire_days     = 400
  noncurrent_days = 1
}

# ---------------------------------------------------------------- VPC endpoints

resource "aws_security_group" "endpoints" {
  name        = "vpc-endpoints"
  description = "Interface endpoints: HTTPS from the agent and the signing service"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_ingress_rule" "endpoints" {
  for_each                     = { agent = aws_security_group.agent.id, packsigner = aws_security_group.packsigner.id }
  security_group_id            = aws_security_group.endpoints.id
  description                  = "HTTPS from the ${each.key}"
  referenced_security_group_id = each.value
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_endpoint" "interface" {
  for_each            = toset(["kms", "ecr.api", "ecr.dkr", "logs", "secretsmanager"])
  vpc_id              = aws_vpc.this.id
  service_name        = "com.amazonaws.${local.primary}.${each.value}"
  vpc_endpoint_type   = "Interface"
  subnet_ids          = aws_subnet.private[*].id
  security_group_ids  = [aws_security_group.endpoints.id]
  private_dns_enabled = true
}

resource "aws_vpc_endpoint" "s3" {
  vpc_id            = aws_vpc.this.id
  service_name      = "com.amazonaws.${local.primary}.s3"
  vpc_endpoint_type = "Gateway"
  route_table_ids   = [aws_route_table.private.id]
}

# ---------------------------------------------------------------- the signing service

resource "aws_iam_role" "packsigner" {
  name = "packsigner"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "lambda.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "packsigner_vpc" {
  role       = aws_iam_role.packsigner.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
}

resource "aws_iam_role_policy" "packsigner" {
  name = "sign"
  role = aws_iam_role.packsigner.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["kms:Sign", "kms:GetPublicKey"], Resource = aws_kms_key.export.arn },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.app_data.arn },
      { Effect = "Allow", Action = ["xray:PutTraceSegments", "xray:PutTelemetryRecords"], Resource = "*" },
    ]
  })
}

resource "aws_security_group" "packsigner" {
  name        = "packsigner"
  description = "The signing service: HTTPS to the KMS endpoint only"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_egress_rule" "packsigner" {
  security_group_id            = aws_security_group.packsigner.id
  description                  = "HTTPS to the KMS endpoint"
  referenced_security_group_id = aws_security_group.endpoints.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_cloudwatch_log_group" "packsigner" {
  name              = "/aws/lambda/packsigner"
  retention_in_days = 400
}

resource "aws_lambda_function" "packsigner" {
  count                          = local.packsigner_on ? 1 : 0
  function_name                  = "packsigner"
  role                           = aws_iam_role.packsigner.arn
  package_type                   = "Image"
  image_uri                      = var.images["packsigner"]
  architectures                  = ["arm64"]
  memory_size                    = 256
  timeout                        = 30
  reserved_concurrent_executions = 5
  kms_key_arn                    = aws_kms_key.app_data.arn

  environment {
    variables = {
      PQR_EXPORT_KEY       = aws_kms_key.export.arn
      PQR_EXPORT_KEY_LABEL = local.stage4.export_key_label
      # Stage 6: audit checkpoints, Ed25519 beside ML-DSA-65 (stage6.tf).
      PQR_AUDIT_ED25519_KEY   = aws_kms_key.audit.arn
      PQR_AUDIT_ED25519_LABEL = local.stage6.audit_key_label
    }
  }

  vpc_config {
    subnet_ids         = aws_subnet.private[*].id
    security_group_ids = [aws_security_group.packsigner.id]
  }

  tracing_config {
    mode = "Active"
  }

  depends_on = [aws_cloudwatch_log_group.packsigner, aws_iam_role_policy_attachment.packsigner_vpc]
}

# ---------------------------------------------------------------- the extraction agent

# The model API's key, set by hand (docs/stage4/manual-steps.md).
resource "aws_secretsmanager_secret" "model_api" {
  name       = "model-api-key"
  kms_key_id = aws_kms_key.app_data.arn
}

resource "aws_iam_role_policy" "execution_model_secret" {
  name = "inject-model-key"
  role = aws_iam_role.execution.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "secretsmanager:GetSecretValue", Resource = aws_secretsmanager_secret.model_api.arn }]
  })
}

resource "aws_iam_role" "agent" {
  name               = "agent-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

resource "aws_iam_role_policy" "agent" {
  name = "task"
  role = aws_iam_role.agent.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = "s3:GetObject", Resource = ["${module.converted_bucket.arn}/pages/*", "${module.converted_bucket.arn}/structured/*"] },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.converted.arn },
    ]
  })
}

resource "aws_security_group" "agent" {
  name        = "agent-task"
  description = "The extraction agent: the model API, the database and VPC endpoints only"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_egress_rule" "agent_model" {
  for_each          = toset(local.stage4.model_cidrs)
  security_group_id = aws_security_group.agent.id
  description       = "HTTPS to the model API"
  cidr_ipv4         = each.value
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "agent_model_v6" {
  for_each          = toset(local.stage4.model_cidrs_v6)
  security_group_id = aws_security_group.agent.id
  description       = "HTTPS to the model API (IPv6)"
  cidr_ipv6         = each.value
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "agent_endpoints" {
  security_group_id            = aws_security_group.agent.id
  description                  = "HTTPS to the VPC endpoints (images, logs, KMS, secrets)"
  referenced_security_group_id = aws_security_group.endpoints.id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

resource "aws_vpc_security_group_egress_rule" "agent_s3" {
  security_group_id = aws_security_group.agent.id
  description       = "HTTPS to S3 through the gateway endpoint"
  prefix_list_id    = aws_vpc_endpoint.s3.prefix_list_id
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

resource "aws_vpc_security_group_egress_rule" "agent_db" {
  security_group_id            = aws_security_group.agent.id
  description                  = "PostgreSQL"
  referenced_security_group_id = aws_security_group.db.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_vpc_security_group_ingress_rule" "db_from_agent" {
  security_group_id            = aws_security_group.db.id
  description                  = "PostgreSQL from the agent"
  referenced_security_group_id = aws_security_group.agent.id
  ip_protocol                  = "tcp"
  from_port                    = 5432
  to_port                      = 5432
}

resource "aws_cloudwatch_log_group" "agent" {
  name              = "/pqr/agent"
  retention_in_days = 400
}

resource "aws_ecs_task_definition" "agent" {
  count                    = local.agent_on ? 1 : 0
  family                   = "agent"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.agent.arn

  runtime_platform {
    cpu_architecture        = "ARM64"
    operating_system_family = "LINUX"
  }

  container_definitions = jsonencode([{
    name                   = "agent"
    image                  = var.images["agent"]
    essential              = true
    readonlyRootFilesystem = true
    environment = [for k, v in {
      AWS_REGION           = local.primary
      PQR_BASE_URL         = "https://${local.site}"
      PQR_DB_HOST          = aws_db_instance.this.address
      PQR_DB_NAME          = aws_db_instance.this.db_name
      PQR_DB_USER          = "pqr_app"
      PQR_CONVERTED_BUCKET = module.converted_bucket.id
      PQR_MODEL_API        = local.stage4.model.api
      PQR_MODEL_URL        = local.stage4.model.url
      PQR_MODEL_NAME       = local.stage4.model.name
    } : { name = k, value = v }]
    secrets = [
      { name = "PQR_DB_PASSWORD", valueFrom = aws_secretsmanager_secret.db_role["pqr_app"].arn },
      { name = "PQR_MODEL_KEY", valueFrom = aws_secretsmanager_secret.model_api.arn },
    ]
    linuxParameters = { capabilities = { drop = ["ALL"] }, initProcessEnabled = true }
    healthCheck = {
      command  = ["CMD", "/ko-app/agent", "health"]
      interval = 30
      retries  = 3
      timeout  = 5
    }
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.agent.name
        "awslogs-region"        = local.primary
        "awslogs-stream-prefix" = "agent"
      }
    }
  }])
}

resource "aws_ecs_service" "agent" {
  count           = local.agent_on ? 1 : 0
  name            = "agent"
  cluster         = aws_ecs_cluster.app.id
  task_definition = aws_ecs_task_definition.agent[0].arn
  desired_count   = 1
  launch_type     = "FARGATE"
  propagate_tags  = "SERVICE"

  network_configuration {
    subnets          = aws_subnet.private[*].id
    security_groups  = [aws_security_group.agent.id]
    assign_public_ip = false
  }

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
}

# ---------------------------------------------------------------- the supplier's evidence container

# Suppliers pull the signed-handshake container from a public registry.
resource "aws_ecrpublic_repository" "evidence" {
  repository_name = "pqr-evidence"

  catalog_data {
    description   = "Proves a post-quantum key exchange on a private endpoint, for a challenge issued by PQC supplier ratings"
    about_text    = "Run it inside your network against the endpoint named in the challenge; it uploads a signed handshake record. Source: https://github.com/paymanprime/rating_pqc (cmd/pqr-evidence)."
    usage_text    = "docker run --rm IMAGE prove -challenge CHALLENGE -endpoint HOST:PORT"
    architectures = ["ARM 64", "x86-64"]
  }
}

# ---------------------------------------------------------------- the web service and the worker

locals {
  stage4_policies = {
    web = [
      { Effect = "Allow", Action = "kms:GetPublicKey", Resource = concat([aws_kms_key.export.arn], [for k in local.stage4.retired_export_keys : k.key]) },
      # Stage 5: the EU stack's export key, named by its alias.
      {
        Effect    = "Allow"
        Action    = "kms:GetPublicKey"
        Resource  = "arn:aws:kms:${local.cfg.stage5.eu.region}:${local.app}:key/*"
        Condition = { "ForAnyValue:StringEquals" = { "kms:ResourceAliases" = "alias/${local.cfg.stage5.eu.export_key_label}" } }
      },
      { Effect = "Allow", Action = "s3:GetObject", Resource = "${module.exports_bucket.arn}/exports/*" },
    ]
    worker = concat([
      { Effect = "Allow", Action = ["s3:PutObject", "s3:GetObject"], Resource = "${module.exports_bucket.arn}/exports/*" },
      ], local.packsigner_on ? [
      { Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.packsigner[0].arn },
    ] : [])
  }

  stage4_env = {
    web = merge({
      PQR_EXPORTS_BUCKET = module.exports_bucket.id
      PQR_EXPORT_KEYS    = jsonencode(local.export_keys)
      PQR_EVIDENCE_IMAGE = local.stage4.evidence_image
      }, local.stage4.workos_client_id != "" ? {
      PQR_WORKOS_CLIENT_ID = local.stage4.workos_client_id
    } : {})
    worker = merge({
      PQR_EXPORTS_BUCKET = module.exports_bucket.id
      PQR_EVIDENCE_IMAGE = local.stage4.evidence_image
      PQR_DISPUTE_ALERTS = local.cfg.contacts.security
      }, local.packsigner_on ? {
      PQR_EXPORT_SIGNER_FUNCTION = aws_lambda_function.packsigner[0].function_name
    } : {})
  }
}

resource "aws_iam_role_policy" "stage4" {
  for_each = local.stage4_policies
  name     = "stage4"
  role     = aws_iam_role.freecheck[each.key].id

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value
  })
}

output "stage4" {
  value = {
    export_key        = aws_kms_key.export.arn
    exports_bucket    = module.exports_bucket.id
    packsigner        = try(aws_lambda_function.packsigner[0].function_name, "")
    agent             = local.agent_on
    evidence_registry = aws_ecrpublic_repository.evidence.repository_uri
  }
}
