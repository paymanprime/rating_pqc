# The organisation: accounts, units, guardrail policies, root-access
# management, delegated administrators and account contacts.

locals {
  cfg      = jsondecode(file("${path.module}/../config.json"))
  accounts = local.cfg.accounts
}

provider "aws" {
  region = local.cfg.primary_region

  default_tags {
    tags = {
      stack = "org"
    }
  }
}

resource "aws_organizations_organization" "this" {
  feature_set          = "ALL"
  enabled_policy_types = ["SERVICE_CONTROL_POLICY"]

  aws_service_access_principals = [
    "access-analyzer.amazonaws.com",
    "account.amazonaws.com",
    "cloudtrail.amazonaws.com",
    "guardduty.amazonaws.com",
    "iam.amazonaws.com",
    "malware-protection.guardduty.amazonaws.com",
    "sso.amazonaws.com",
  ]
}

locals {
  root_id = aws_organizations_organization.this.roots[0].id
}

resource "aws_organizations_organizational_unit" "security" {
  name      = "Security"
  parent_id = local.root_id
}

resource "aws_organizations_organizational_unit" "workloads" {
  name      = "Workloads"
  parent_id = local.root_id
}

resource "aws_organizations_account" "security" {
  name              = "pqr-security"
  email             = local.cfg.account_emails.security
  parent_id         = aws_organizations_organizational_unit.security.id
  role_name         = "OrganizationAccountAccessRole"
  close_on_deletion = false

  lifecycle {
    ignore_changes  = [role_name]
    prevent_destroy = true
  }
}

resource "aws_organizations_account" "app" {
  name              = "pqr-app-prod"
  email             = local.cfg.account_emails.app
  parent_id         = aws_organizations_organizational_unit.workloads.id
  role_name         = "OrganizationAccountAccessRole"
  close_on_deletion = false

  lifecycle {
    ignore_changes  = [role_name]
    prevent_destroy = true
  }
}

resource "aws_organizations_account" "probe" {
  name              = "pqr-probe-prod"
  email             = local.cfg.account_emails.probe
  parent_id         = aws_organizations_organizational_unit.workloads.id
  role_name         = "OrganizationAccountAccessRole"
  close_on_deletion = false

  lifecycle {
    ignore_changes  = [role_name]
    prevent_destroy = true
  }
}

# Stage 3: the sandbox converts supplier uploads with no route out; staging
# rehearses each release on a copy of the app stack.
resource "aws_organizations_account" "sandbox" {
  name              = "pqr-sandbox-prod"
  email             = local.cfg.account_emails.sandbox
  parent_id         = aws_organizations_organizational_unit.workloads.id
  role_name         = "OrganizationAccountAccessRole"
  close_on_deletion = false

  lifecycle {
    ignore_changes  = [role_name]
    prevent_destroy = true
  }
}

resource "aws_organizations_account" "staging" {
  name              = "pqr-staging"
  email             = local.cfg.account_emails.staging
  parent_id         = aws_organizations_organizational_unit.workloads.id
  role_name         = "OrganizationAccountAccessRole"
  close_on_deletion = false

  lifecycle {
    ignore_changes  = [role_name]
    prevent_destroy = true
  }
}

# Guardrail policies (texts in policies/). They limit every principal in the
# attached units, an Admin included.
resource "aws_organizations_policy" "baseline" {
  name        = "baseline"
  description = "No leaving, no root, no IAM users, security services protected"
  type        = "SERVICE_CONTROL_POLICY"
  content     = file("${path.module}/policies/baseline.json")
}

resource "aws_organizations_policy" "regions" {
  name        = "regions"
  description = "Only us-east-1, us-west-2 and eu-central-1"
  type        = "SERVICE_CONTROL_POLICY"
  content     = file("${path.module}/policies/regions.json")
}

resource "aws_organizations_policy" "probe_no_data" {
  name        = "probe-no-data"
  description = "The probe account may hold no database, cache, warehouse, search domain or secret"
  type        = "SERVICE_CONTROL_POLICY"
  content     = file("${path.module}/policies/probe-no-data.json")
}

resource "aws_organizations_policy" "sandbox_isolation" {
  name        = "sandbox-isolation"
  description = "The sandbox account may build no route out of its VPCs and hold no data store or secret"
  type        = "SERVICE_CONTROL_POLICY"
  content     = file("${path.module}/policies/sandbox-isolation.json")
}

resource "aws_organizations_policy_attachment" "baseline" {
  for_each = {
    security  = aws_organizations_organizational_unit.security.id
    workloads = aws_organizations_organizational_unit.workloads.id
  }

  policy_id = aws_organizations_policy.baseline.id
  target_id = each.value
}

resource "aws_organizations_policy_attachment" "regions" {
  policy_id = aws_organizations_policy.regions.id
  target_id = aws_organizations_organizational_unit.workloads.id
}

resource "aws_organizations_policy_attachment" "probe_no_data" {
  for_each = {
    probe   = aws_organizations_account.probe.id
    sandbox = aws_organizations_account.sandbox.id
  }

  policy_id = aws_organizations_policy.probe_no_data.id
  target_id = each.value
}

moved {
  from = aws_organizations_policy_attachment.probe_no_data
  to   = aws_organizations_policy_attachment.probe_no_data["probe"]
}

resource "aws_organizations_policy_attachment" "sandbox_isolation" {
  policy_id = aws_organizations_policy.sandbox_isolation.id
  target_id = aws_organizations_account.sandbox.id
}

# Root-access management: member accounts have no root credentials; a task
# that needs a member root runs as a short privileged session from the
# delegated (security) account.
resource "aws_iam_organizations_features" "root" {
  enabled_features = ["RootCredentialsManagement", "RootSessions"]

  depends_on = [aws_organizations_organization.this]
}

# Root-access management is delegated to the security account. The threat
# detection and access-analyser delegations come in the second phase
# (trail.tf), after the security account has its detectors.
resource "aws_organizations_delegated_administrator" "iam" {
  account_id        = aws_organizations_account.security.id
  service_principal = "iam.amazonaws.com"

  depends_on = [aws_iam_organizations_features.root]
}

# Abuse reports about an account's traffic go to its contacts: security@ for
# security, scanning@ for operations. Both reach two people.
locals {
  member_accounts = {
    security = aws_organizations_account.security.id
    app      = aws_organizations_account.app.id
    probe    = aws_organizations_account.probe.id
    sandbox  = aws_organizations_account.sandbox.id
    staging  = aws_organizations_account.staging.id
  }

  contacts = merge(
    { for k, id in local.member_accounts : "${k}-security" => { account = id, type = "SECURITY", email = local.cfg.contacts.security, name = "Security team" } },
    { for k, id in local.member_accounts : "${k}-operations" => { account = id, type = "OPERATIONS", email = local.cfg.contacts.scanning, name = "Scanning operations" } },
  )
}

resource "aws_account_alternate_contact" "member" {
  for_each               = local.contacts
  account_id             = each.value.account
  alternate_contact_type = each.value.type
  email_address          = each.value.email
  name                   = each.value.name
  title                  = "Team alias"
  phone_number           = "+10000000000"
}

resource "aws_account_alternate_contact" "management" {
  for_each               = { SECURITY = local.cfg.contacts.security, OPERATIONS = local.cfg.contacts.scanning }
  alternate_contact_type = each.key
  email_address          = each.value
  name                   = "Team alias"
  title                  = "Team alias"
  phone_number           = "+10000000000"
}

module "account_defaults" {
  source  = "../modules/account_defaults"
  regions = local.cfg.allowed_regions
}

output "account_ids" {
  description = "Copy into infra/config.json (accounts), then apply bootstrap again for the member CI roles."
  value       = local.member_accounts
}

output "organization_id" {
  value = aws_organizations_organization.this.id
}
