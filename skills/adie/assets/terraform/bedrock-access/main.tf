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
variable "model_ids" {
  # Foundation model IDs, e.g. "anthropic.claude-3-5-sonnet-20241022-v2:0" - list current
  # options with: aws bedrock list-foundation-models
  type = list(string)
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

# A standalone, attachable policy - not a role: this grants zero compute and zero access by
# itself. An administrator attaches it to whichever existing execution role (ECS task role,
# Lambda exec role, EC2 instance role) actually needs to call Bedrock, after review, same as
# this project's other IAM-policy-only patterns (github-oidc's policy_json input).
resource "aws_iam_policy" "bedrock_access" {
  name = "${var.resource_name}-bedrock-access"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"]
      Resource = [for id in var.model_ids : "arn:aws:bedrock:${var.region}::foundation-model/${id}"]
    }]
  })
}

output "policy_arn" {
  value = aws_iam_policy.bedrock_access.arn
}
output "policy_name" {
  value = aws_iam_policy.bedrock_access.name
}
