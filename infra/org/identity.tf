# Sign-in through IAM Identity Center with its own directory. WebAuthn-only
# sign-in is an Identity Center setting the API does not expose: set it in the
# console ("Require them to provide a one-time password sent by email" off;
# authenticators: security keys and built-in authenticators only; users
# without a device blocked) and export the settings as evidence (A-02).

data "aws_ssoadmin_instances" "this" {}

locals {
  sso_arn  = tolist(data.aws_ssoadmin_instances.this.arns)[0]
  store_id = tolist(data.aws_ssoadmin_instances.this.identity_store_ids)[0]
  all_ids  = merge(local.member_accounts, { management = local.accounts.management })

  permission_sets = {
    ReadOnly = { duration = "PT8H", managed = ["arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"], description = "View configuration and logs; no secret values or objects" }
    Operator = { duration = "PT4H", managed = ["arn:aws:iam::aws:policy/job-function/ViewOnlyAccess"], description = "Run and stop tasks, read logs, Session Manager to probe hosts" }
    Admin    = { duration = "PT1H", managed = ["arn:aws:iam::aws:policy/AdministratorAccess"], description = "Full administration; every use alerts all three people" }
    Billing  = { duration = "PT4H", managed = ["arn:aws:iam::aws:policy/job-function/Billing"], description = "Billing, budgets and cost reports" }
  }

  # Who holds what, where (Stage 0 plan, permission sets table).
  assignments = merge(
    { for pair in setproduct(["c", "p", "m"], keys(local.all_ids)) : "ReadOnly-${pair[0]}-${pair[1]}" => { set = "ReadOnly", user = pair[0], account = local.all_ids[pair[1]] } },
    { for pair in setproduct(["c", "p"], ["app", "probe"]) : "Operator-${pair[0]}-${pair[1]}" => { set = "Operator", user = pair[0], account = local.all_ids[pair[1]] } },
    { for pair in setproduct(["p", "c"], keys(local.all_ids)) : "Admin-${pair[0]}-${pair[1]}" => { set = "Admin", user = pair[0], account = local.all_ids[pair[1]] } },
    { for u in ["m", "p"] : "Billing-${u}-management" => { set = "Billing", user = u, account = local.accounts.management } },
  )
}

resource "aws_identitystore_user" "person" {
  for_each          = local.cfg.people
  identity_store_id = local.store_id
  display_name      = "${each.value.given} ${each.value.family}"
  user_name         = each.value.email

  name {
    given_name  = each.value.given
    family_name = each.value.family
  }

  emails {
    value   = each.value.email
    primary = true
  }
}

resource "aws_ssoadmin_permission_set" "this" {
  for_each         = local.permission_sets
  name             = each.key
  description      = each.value.description
  instance_arn     = local.sso_arn
  session_duration = each.value.duration
}

resource "aws_ssoadmin_managed_policy_attachment" "this" {
  for_each           = { for k, v in local.permission_sets : k => v.managed[0] }
  instance_arn       = local.sso_arn
  permission_set_arn = aws_ssoadmin_permission_set.this[each.key].arn
  managed_policy_arn = each.value
}

# Operator: tasks, logs and sessions; no IAM, no key administration, no
# guardrail changes, no secret values.
resource "aws_ssoadmin_permission_set_inline_policy" "operator" {
  instance_arn       = local.sso_arn
  permission_set_arn = aws_ssoadmin_permission_set.this["Operator"].arn

  inline_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Tasks"
        Effect   = "Allow"
        Action   = ["ecs:RunTask", "ecs:StopTask", "ecs:UpdateService", "ecs:Describe*", "ecs:List*", "iam:PassRole"]
        Resource = "*"
      },
      {
        Sid      = "Logs"
        Effect   = "Allow"
        Action   = ["logs:Get*", "logs:Describe*", "logs:FilterLogEvents", "logs:StartQuery", "logs:GetQueryResults"]
        Resource = "*"
      },
      {
        Sid      = "Sessions"
        Effect   = "Allow"
        Action   = ["ssm:StartSession", "ssm:TerminateSession", "ssm:ResumeSession", "ssm:DescribeSessions", "ssm:GetConnectionStatus"]
        Resource = "*"
      },
      {
        Sid      = "NoSecretsOrKeys"
        Effect   = "Deny"
        Action   = ["secretsmanager:GetSecretValue", "kms:ScheduleKeyDeletion", "kms:PutKeyPolicy", "iam:Create*", "iam:Put*", "iam:Attach*", "organizations:*"]
        Resource = "*"
      },
    ]
  })
}

# ReadOnly is built on view-only access, which cannot read object contents or
# secret values; the deny makes that explicit.
resource "aws_ssoadmin_permission_set_inline_policy" "readonly" {
  instance_arn       = local.sso_arn
  permission_set_arn = aws_ssoadmin_permission_set.this["ReadOnly"].arn

  inline_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "LogsForInvestigation"
        Effect   = "Allow"
        Action   = ["logs:FilterLogEvents", "logs:GetLogEvents", "logs:StartQuery", "logs:GetQueryResults", "cloudtrail:LookupEvents"]
        Resource = "*"
      },
      {
        Sid      = "NoContents"
        Effect   = "Deny"
        Action   = ["secretsmanager:GetSecretValue", "s3:GetObject", "s3:GetObjectVersion", "kms:Decrypt"]
        Resource = "*"
      },
    ]
  })
}

resource "aws_ssoadmin_account_assignment" "this" {
  for_each           = local.assignments
  instance_arn       = local.sso_arn
  permission_set_arn = aws_ssoadmin_permission_set.this[each.value.set].arn
  principal_id       = aws_identitystore_user.person[each.value.user].user_id
  principal_type     = "USER"
  target_id          = each.value.account
  target_type        = "AWS_ACCOUNT"
}
