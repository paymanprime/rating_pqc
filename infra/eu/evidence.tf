# Verified evidence in the EU stack, as in the US (infra/app/stage4.tf): the
# signing service signs regulator-pack manifests with this stack's ML-DSA-65
# export key, and the extraction agent reads converted documents. The agent
# calls the model through Amazon Bedrock's EU geographic inference profile,
# so processing stays in the EU (plan, "The model"); it reaches Bedrock, like
# every AWS service it uses, only through this VPC's endpoints.

locals {
  packsigner_on = lookup(local.images, "packsigner", "") != ""
  agent_on      = local.eu.model.name != "" && lookup(local.images, "agent", "") != ""

  # The profile's foundation model (eu.anthropic.x -> anthropic.x), which
  # Bedrock may run in any of the profile's EU destination regions.
  model_id = trimprefix(local.eu.model.name, "eu.")

  bedrock_statements = [
    { Effect = "Allow", Action = "bedrock:InvokeModel", Resource = "arn:aws:bedrock:${local.region}:${local.app}:inference-profile/${local.eu.model.name}" },
    {
      Effect    = "Allow"
      Action    = "bedrock:InvokeModel"
      Resource  = "arn:aws:bedrock:eu-*::foundation-model/${local.model_id}"
      Condition = { StringLike = { "bedrock:InferenceProfileArn" = "arn:aws:bedrock:${local.region}:${local.app}:inference-profile/eu.*" } }
    },
  ]
}

# ---------------------------------------------------------------- the export key

resource "aws_kms_key" "export" {
  description              = "ML-DSA-65: signs EU regulator-pack manifests (${local.eu.export_key_label})"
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
  name          = "alias/${local.eu.export_key_label}"
  target_key_id = aws_kms_key.export.key_id
}

# ---------------------------------------------------------------- the signing service

resource "aws_iam_role" "packsigner" {
  name = "packsigner-eu"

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
  image_uri                      = local.images["packsigner"]
  architectures                  = ["arm64"]
  memory_size                    = 256
  timeout                        = 30
  reserved_concurrent_executions = 5
  kms_key_arn                    = aws_kms_key.app_data.arn

  environment {
    variables = {
      PQR_EXPORT_KEY       = aws_kms_key.export.arn
      PQR_EXPORT_KEY_LABEL = local.eu.export_key_label
      # Stage 6: audit checkpoints, Ed25519 beside ML-DSA-65 (audit.tf).
      PQR_AUDIT_ED25519_KEY   = aws_kms_key.audit.arn
      PQR_AUDIT_ED25519_LABEL = local.audit_label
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

resource "aws_iam_role" "agent" {
  name               = "agent-task-eu"
  assume_role_policy = data.aws_iam_policy_document.ecs_tasks_trust.json
}

# The model only through the EU profile: the profile in this region, and its
# foundation model in EU regions only when called through that profile.
resource "aws_iam_role_policy" "agent" {
  name = "task"
  role = aws_iam_role.agent.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      { Effect = "Allow", Action = "s3:GetObject", Resource = ["${module.converted_bucket.arn}/pages/*", "${module.converted_bucket.arn}/structured/*"] },
      { Effect = "Allow", Action = "kms:Decrypt", Resource = aws_kms_key.converted.arn },
    ], [for st in local.bedrock_statements : st if local.eu.model.name != ""])
  })
}

resource "aws_security_group" "agent" {
  name        = "agent-task"
  description = "The extraction agent: the database and VPC endpoints (Bedrock among them) only"
  vpc_id      = aws_vpc.this.id
}

resource "aws_vpc_security_group_egress_rule" "agent_endpoints" {
  security_group_id            = aws_security_group.agent.id
  description                  = "HTTPS to the VPC endpoints (images, logs, KMS, secrets, Bedrock)"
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
    image                  = local.images["agent"]
    essential              = true
    readonlyRootFilesystem = true
    environment = [for k, v in {
      AWS_REGION           = local.region
      PQR_REGION           = "eu"
      PQR_BASE_URL         = "https://${local.site}"
      PQR_DB_HOST          = aws_db_instance.this.address
      PQR_DB_NAME          = aws_db_instance.this.db_name
      PQR_DB_USER          = "pqr_app"
      PQR_CONVERTED_BUCKET = module.converted_bucket.id
      PQR_MODEL_API        = local.eu.model.api
      PQR_MODEL_NAME       = local.eu.model.name
    } : { name = k, value = v }]
    secrets = [
      { name = "PQR_DB_PASSWORD", valueFrom = aws_secretsmanager_secret.db_role["pqr_app"].arn },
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
        "awslogs-region"        = local.region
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

output "evidence" {
  value = {
    export_key     = aws_kms_key.export.arn
    exports_bucket = module.exports_bucket.id
    packsigner     = try(aws_lambda_function.packsigner[0].function_name, "")
    agent          = local.agent_on
  }
}
