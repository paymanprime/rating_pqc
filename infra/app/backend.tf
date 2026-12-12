terraform {
  required_version = ">= 1.11.0" # Stage 3: ephemeral values and write-only attributes (stage3.tf)

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
  }

  # Bucket and region come from ../backend.hcl; each stack has its own state.
  backend "s3" {
    key = "app/terraform.tfstate"
  }

  # State and plans are encrypted on the client with AES-GCM under a data key
  # from the tofu-state KMS key; a reader of the bucket sees ciphertext.
  encryption {
    key_provider "aws_kms" "state" {
      kms_key_id = local.state_key
      key_spec   = "AES_256"
      region     = "us-east-1"
    }

    method "aes_gcm" "state" {
      keys = key_provider.aws_kms.state
    }

    state {
      method   = method.aes_gcm.state
      enforced = true
    }

    plan {
      method   = method.aes_gcm.state
      enforced = true
    }
  }
}

# The tofu-state key, by alias ARN in the management account, so every
# account's CI role can name it without a variable (saved plans apply without
# extra inputs).
locals {
  state_key = "arn:aws:kms:us-east-1:${jsondecode(file("${path.module}/../config.json")).accounts.management}:alias/tofu-state"
}
