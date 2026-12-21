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
variable "monthly_limit_usd" {
  # The approved monthly planning limit from `init --budget`.
  type = number
}
variable "alert_emails" {
  type = list(string)
}
variable "anomaly_threshold_usd" {
  # Minimum total dollar impact of a detected anomaly before an alert is sent.
  type = number
}
variable "scope" {
  # "account": every cost in this AWS account (works immediately, no Billing setup).
  # "tags": only costs tagged ADIEProject=<project>; REQUIRES the ADIEProject cost-allocation
  # tag to be activated in the Billing console first, otherwise AWS reports $0 for the filter
  # and no alert would ever fire. ADIE's verify step warns when the tag is not active.
  type = string
  validation {
    condition     = contains(["account", "tags"], var.scope)
    error_message = "scope must be \"account\" or \"tags\"."
  }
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

locals {
  tag_scoped = var.scope == "tags"
  # (notification type, percentage of the limit). Alerts only - nothing here ever stops or
  # changes a resource; a budget is a notification, not a spending cap.
  thresholds = [
    { type = "ACTUAL", percent = 80 },
    { type = "ACTUAL", percent = 100 },
    { type = "FORECASTED", percent = 100 },
  ]
}

resource "aws_budgets_budget" "monthly" {
  name         = "${var.resource_name}-monthly"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_limit_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  dynamic "cost_filter" {
    for_each = local.tag_scoped ? [1] : []
    content {
      name = "TagKeyValue"
      # AWS filter format is user:<TagKey>$<TagValue>; join() avoids HCL's "$${" escape.
      values = [join("$", ["user:ADIEProject", var.project])]
    }
  }

  dynamic "notification" {
    for_each = local.thresholds
    content {
      comparison_operator        = "GREATER_THAN"
      threshold                  = notification.value.percent
      threshold_type             = "PERCENTAGE"
      notification_type          = notification.value.type
      subscriber_email_addresses = var.alert_emails
    }
  }
}

resource "aws_ce_anomaly_monitor" "this" {
  name              = "${var.resource_name}-anomaly"
  monitor_type      = local.tag_scoped ? "CUSTOM" : "DIMENSIONAL"
  monitor_dimension = local.tag_scoped ? null : "SERVICE"
  monitor_specification = local.tag_scoped ? jsonencode({
    Tags = {
      Key          = "ADIEProject"
      Values       = [var.project]
      MatchOptions = ["EQUALS"]
    }
  }) : null
}

resource "aws_ce_anomaly_subscription" "this" {
  name = "${var.resource_name}-anomaly"
  # Email subscribers only support DAILY or WEEKLY summaries (IMMEDIATE needs SNS).
  frequency        = "DAILY"
  monitor_arn_list = [aws_ce_anomaly_monitor.this.arn]

  dynamic "subscriber" {
    for_each = toset(var.alert_emails)
    content {
      type    = "EMAIL"
      address = subscriber.value
    }
  }

  threshold_expression {
    dimension {
      key           = "ANOMALY_TOTAL_IMPACT_ABSOLUTE"
      match_options = ["GREATER_THAN_OR_EQUAL"]
      values        = [tostring(var.anomaly_threshold_usd)]
    }
  }
}

output "budget_name" {
  value = aws_budgets_budget.monthly.name
}
output "anomaly_monitor_arn" {
  value = aws_ce_anomaly_monitor.this.arn
}
output "anomaly_subscription_arn" {
  value = aws_ce_anomaly_subscription.this.arn
}
output "scope" {
  value = var.scope
}
