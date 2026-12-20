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
  # Shared resource-name input across adapters; here it names the DynamoDB table.
  type = string
}
variable "hash_key" {
  type = string
}
variable "hash_key_type" {
  type    = string
  default = "S"
}
variable "range_key" {
  type    = string
  default = ""
}
variable "range_key_type" {
  type    = string
  default = "S"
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

resource "aws_dynamodb_table" "app" {
  name         = var.resource_name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = var.hash_key
  range_key    = var.range_key != "" ? var.range_key : null

  attribute {
    name = var.hash_key
    type = var.hash_key_type
  }
  dynamic "attribute" {
    for_each = var.range_key != "" ? [1] : []
    content {
      name = var.range_key
      type = var.range_key_type
    }
  }
  point_in_time_recovery {
    enabled = true
  }
  server_side_encryption {
    enabled = true
  }
  deletion_protection_enabled = true
  lifecycle {
    prevent_destroy = true
  }
}

output "table_name" {
  value = aws_dynamodb_table.app.name
}
output "table_arn" {
  value = aws_dynamodb_table.app.arn
}
