terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    mongodbatlas = {
      source  = "mongodb/mongodbatlas"
      version = "~> 1.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }
}

variable "org_id" {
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
variable "atlas_region" {
  # Atlas region name, e.g. US_EAST_1 for us-east-1 (derived mechanically: upper-case,
  # hyphens to underscores).
  type = string
}
variable "allowed_cidr" {
  # No wildcard option by design: 07-database.md requires "never open 0.0.0.0/0" for
  # database access, same stance as rds-postgres's app_security_group_id requirement.
  type = string
}
variable "db_username" {
  type    = string
  default = "adie_admin"
}
variable "db_name" {
  type    = string
  default = "app"
}

provider "mongodbatlas" {
  # Reads MONGODB_ATLAS_PUBLIC_KEY / MONGODB_ATLAS_PRIVATE_KEY from the environment -
  # never written into this configuration or Terraform state.
}

resource "mongodbatlas_project" "app" {
  name   = var.resource_name
  org_id = var.org_id
  tags = {
    ADIEProject = var.project
    Environment = var.environment
    ManagedBy   = "ADIE"
  }
}

# Unlike rds-postgres's AWS-managed master password, the resolved mongodbatlas provider
# version here does not support a write-only password argument (verified: password_wo /
# password_wo_version are rejected by terraform validate on this version), so the generated
# password does end up in Terraform state - exactly why state must stay encrypted/access
# controlled, which verify_state_bucket already requires for any non-development environment.
resource "random_password" "db" {
  length  = 32
  special = false
}

resource "mongodbatlas_advanced_cluster" "app" {
  project_id   = mongodbatlas_project.app.id
  name         = var.resource_name
  cluster_type = "REPLICASET"

  replication_specs {
    region_configs {
      electable_specs {
        instance_size = "M0"
      }
      provider_name         = "TENANT"
      backing_provider_name = "AWS"
      region_name           = var.atlas_region
      priority              = 7
    }
  }
}

resource "mongodbatlas_database_user" "app" {
  username           = var.db_username
  password           = random_password.db.result
  project_id         = mongodbatlas_project.app.id
  auth_database_name = "admin"

  roles {
    role_name     = "readWrite"
    database_name = var.db_name
  }
}

resource "mongodbatlas_project_ip_access_list" "app" {
  project_id = mongodbatlas_project.app.id
  cidr_block = var.allowed_cidr
  comment    = "ADIE ${var.resource_name}"
}

output "project_id" {
  value = mongodbatlas_project.app.id
}
output "cluster_name" {
  value = mongodbatlas_advanced_cluster.app.name
}
output "db_username" {
  value = mongodbatlas_database_user.app.username
}
