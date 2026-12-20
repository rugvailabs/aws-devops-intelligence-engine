terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

variable "account_id" {
  type = string
}
variable "region" {
  type = string
}
variable "project" {
  type = string
}
variable "environment" {
  type = string
}
variable "resource_name" {
  type = string
}
variable "platform" {
  type    = string
  default = "WEB"
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]
  default_tags {
    tags = {
      ADIEProject = var.project
      Environment = var.environment
      ManagedBy   = "ADIE"
    }
  }
}

resource "aws_amplify_app" "app" {
  # No repository/access_token here by design: connecting GitHub requires either a personal
  # access token (a secret this code would then have to carry through Terraform state, which
  # 01-safety.md rules out) or the Amplify Console's own one-time OAuth authorization - the
  # officially documented alternative for exactly this case. That connection stays a guided,
  # human-run console step; everything else (branch auto-build once connected) is pre-wired.
  name                        = var.resource_name
  platform                    = var.platform
  enable_branch_auto_build    = true
  enable_auto_branch_creation = true

  auto_branch_creation_patterns = ["main", "master"]
  auto_branch_creation_config {
    enable_auto_build = true
  }

  lifecycle {
    prevent_destroy = true
  }
}

output "app_id" {
  value = aws_amplify_app.app.id
}
output "default_domain" {
  value = aws_amplify_app.app.default_domain
}
