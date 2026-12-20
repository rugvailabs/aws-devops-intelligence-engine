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
variable "vpc_id" {
  type = string
}
variable "private_subnet_ids" {
  # RDS requires a subnet group spanning at least two Availability Zones, even for a
  # single-AZ instance; AWS will reject apply if fewer than two distinct AZs are given.
  type = list(string)
}
variable "app_security_group_id" {
  # The only security group allowed to reach the database (e.g. an ECS task SG).
  # There is deliberately no CIDR-based ingress option: 07-database.md requires
  # "never open 0.0.0.0/0" for database access.
  type = string
}
variable "db_name" {
  type = string
}
variable "engine_version" {
  type    = string
  default = "16"
}
variable "instance_class" {
  type    = string
  default = "db.t4g.micro"
}
variable "allocated_storage" {
  type    = number
  default = 20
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

resource "aws_db_subnet_group" "app" {
  name       = var.resource_name
  subnet_ids = var.private_subnet_ids
}

resource "aws_security_group" "db" {
  name        = "${substr(var.resource_name, 0, 55)}-db"
  description = "ADIE ${var.resource_name} database"
  vpc_id      = var.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "db_from_app" {
  security_group_id            = aws_security_group.db.id
  description                  = "From application security group"
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
  referenced_security_group_id = var.app_security_group_id
}

resource "aws_db_instance" "app" {
  identifier     = var.resource_name
  engine         = "postgres"
  engine_version = var.engine_version
  instance_class = var.instance_class

  allocated_storage = var.allocated_storage
  storage_encrypted = true

  db_name  = var.db_name
  username = "adie_admin"
  # No password attribute: AWS Secrets Manager generates and owns the master password,
  # which never passes through this configuration or appears in Terraform state.
  manage_master_user_password = true

  db_subnet_group_name   = aws_db_subnet_group.app.name
  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = false
  multi_az               = false

  backup_retention_period         = 7
  deletion_protection             = true
  skip_final_snapshot             = false
  final_snapshot_identifier       = "${var.resource_name}-final"
  copy_tags_to_snapshot           = true
  auto_minor_version_upgrade      = true
  performance_insights_enabled    = true
  enabled_cloudwatch_logs_exports = ["postgresql"]

  lifecycle {
    prevent_destroy = true
  }
}

output "db_instance_identifier" {
  value = aws_db_instance.app.identifier
}
output "db_endpoint" {
  value = aws_db_instance.app.endpoint
}
output "db_secret_arn" {
  value = aws_db_instance.app.master_user_secret[0].secret_arn
}
output "db_security_group_id" {
  value = aws_security_group.db.id
}
