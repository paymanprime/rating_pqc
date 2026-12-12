# Shared backend settings: tofu init -backend-config=../backend.hcl
bucket       = "pqr-tofu-state"
region       = "us-east-1"
use_lockfile = true
encrypt      = true
