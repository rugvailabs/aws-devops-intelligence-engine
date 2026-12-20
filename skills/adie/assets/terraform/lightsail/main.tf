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
variable "bundle_id" {
  # Size/price tier; list current options with: aws lightsail get-bundles
  type    = string
  default = "nano_3_0"
}
variable "blueprint_id" {
  # OS image; list current options with: aws lightsail get-blueprints
  type    = string
  default = "amazon_linux_2"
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

data "aws_availability_zones" "available" {
  state = "available"
  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

resource "aws_lightsail_instance" "app" {
  name              = var.resource_name
  availability_zone = data.aws_availability_zones.available.names[0]
  blueprint_id      = var.blueprint_id
  bundle_id         = var.bundle_id
}

resource "aws_lightsail_instance_public_ports" "app" {
  # No SSH port opened by design - Lightsail's browser-based "Connect using SSH" console
  # feature does not require it; the actual application is deployed separately via that
  # console or a reviewed admin process - this provisions the instance only.
  instance_name = aws_lightsail_instance.app.name
  port_info {
    protocol  = "tcp"
    from_port = 80
    to_port   = 80
  }
  port_info {
    protocol  = "tcp"
    from_port = 443
    to_port   = 443
  }
}

resource "aws_lightsail_static_ip" "app" {
  name = var.resource_name
}

resource "aws_lightsail_static_ip_attachment" "app" {
  static_ip_name = aws_lightsail_static_ip.app.name
  instance_name  = aws_lightsail_instance.app.name
}

output "instance_name" {
  value = aws_lightsail_instance.app.name
}
output "public_ip" {
  value = aws_lightsail_static_ip.app.ip_address
}
