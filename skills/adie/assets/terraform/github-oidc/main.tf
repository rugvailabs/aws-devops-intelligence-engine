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
variable "repository" {
  type = string
}
variable "github_environment" {
  type = string
}
variable "policy_json" {
  # Exact content the human already reviewed (iam-template's rendered release policy, or an
  # equivalent reviewed document); this module never invents or widens permissions.
  type = string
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

# The OIDC provider for token.actions.githubusercontent.com is shared across every project in
# the account (IAM allows only one per unique URL) and is admin-provisioned once, the same way
# a remote Terraform state bucket is - this module looks it up and fails clearly if it does not
# exist yet, rather than risking a duplicate-provider conflict with other ADIE projects.
data "aws_iam_openid_connect_provider" "github" {
  url = "https://token.actions.githubusercontent.com"
}

resource "aws_iam_role" "release" {
  name                 = var.resource_name
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Federated = data.aws_iam_openid_connect_provider.github.arn }
      Action    = "sts:AssumeRoleWithWebIdentity"
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = "repo:${var.repository}:environment:${var.github_environment}"
        }
      }
    }]
  })
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_iam_role_policy" "release" {
  name   = "${var.resource_name}-release"
  role   = aws_iam_role.release.id
  policy = var.policy_json
}

output "role_arn" {
  value = aws_iam_role.release.arn
}
output "role_name" {
  value = aws_iam_role.release.name
}
output "oidc_provider_arn" {
  value = data.aws_iam_openid_connect_provider.github.arn
}
