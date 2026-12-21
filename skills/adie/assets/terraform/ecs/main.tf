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
  # Shared resource-name input across adapters; here it names the ECR repo/cluster/service.
  type = string
}
variable "vpc_id" {
  type = string
}
variable "public_subnet_ids" {
  type = list(string)
}
variable "private_subnet_ids" {
  type = list(string)
}
variable "container_port" {
  type    = number
  default = 8080
}
variable "desired_count" {
  type    = number
  default = 1
}
variable "secrets" {
  # Names of app secrets to expose to the container; each becomes one SecureString
  # SSM parameter. Values live only in var.secret_values, never here.
  type    = list(string)
  default = []
}
variable "secret_values" {
  type      = map(string)
  default   = {}
  sensitive = true
}

locals {
  name     = var.resource_name
  alb_name = trimsuffix(substr(local.name, 0, 32), "-")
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

resource "aws_ecr_repository" "app" {
  name                 = local.name
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false
  image_scanning_configuration {
    scan_on_push = true
  }
  encryption_configuration {
    encryption_type = "AES256"
  }
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/ecs/${local.name}"
  retention_in_days = 30
}

resource "aws_iam_role" "execution" {
  name = "${local.name}-execution"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

resource "aws_ssm_parameter" "secrets" {
  for_each = toset(var.secrets)
  name     = "/${local.name}/secrets/${each.value}"
  type     = "SecureString"
  value    = var.secret_values[each.value]
}

resource "aws_iam_role_policy" "execution_secrets" {
  # ssm:GetParameters (plural, not GetParameter) is what the ECS agent is authorized
  # against when resolving container secrets at task start; default AWS-managed SSM
  # KMS key needs no extra kms:Decrypt grant here.
  count = length(var.secrets) > 0 ? 1 : 0
  name  = "${local.name}-secrets"
  role  = aws_iam_role.execution.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "ssm:GetParameters"
      Resource = [for s in aws_ssm_parameter.secrets : s.arn]
    }]
  })
}

resource "aws_iam_role" "task" {
  # Intentionally no policies attached: application-specific permissions (e.g. S3, DynamoDB
  # access) are least-privilege and workload-specific; add them to this role out of band
  # after review, do not widen it here.
  name = "${local.name}-task"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_ecs_cluster" "app" {
  name = local.name
  setting {
    name  = "containerInsights"
    value = "disabled"
  }
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_security_group" "alb" {
  name        = "${local.alb_name}-alb"
  description = "ADIE ${local.name} ALB"
  vpc_id      = var.vpc_id
}

resource "aws_security_group" "tasks" {
  name        = "${local.alb_name}-tasks"
  description = "ADIE ${local.name} tasks"
  vpc_id      = var.vpc_id
}

# Decoupled rule resources (provider v5+): avoids the dependency cycle that inline
# ingress/egress blocks would create when the ALB and task security groups reference
# each other, and lets the ALB's egress stay scoped to the tasks SG instead of 0.0.0.0/0.
resource "aws_vpc_security_group_ingress_rule" "alb_from_internet" {
  security_group_id = aws_security_group.alb.id
  description       = "Public HTTP"
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
  cidr_ipv4         = "0.0.0.0/0"
}
resource "aws_vpc_security_group_egress_rule" "alb_to_tasks" {
  security_group_id            = aws_security_group.alb.id
  description                  = "To tasks"
  from_port                    = var.container_port
  to_port                      = var.container_port
  ip_protocol                  = "tcp"
  referenced_security_group_id = aws_security_group.tasks.id
}
resource "aws_vpc_security_group_ingress_rule" "tasks_from_alb" {
  security_group_id            = aws_security_group.tasks.id
  description                  = "From ALB"
  from_port                    = var.container_port
  to_port                      = var.container_port
  ip_protocol                  = "tcp"
  referenced_security_group_id = aws_security_group.alb.id
}
resource "aws_vpc_security_group_egress_rule" "tasks_egress" {
  # Fargate tasks need egress to pull images (ECR) and ship logs (CloudWatch) via the
  # VPC's NAT gateway or VPC endpoints (admin-provisioned, see 05-infrastructure.md);
  # the exact destinations vary per app, so this stays open rather than guessing.
  security_group_id = aws_security_group.tasks.id
  description       = "Outbound (ECR/CloudWatch/app dependencies via existing VPC egress path)"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_lb" "app" {
  name                       = "${local.alb_name}-alb"
  internal                   = false
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.alb.id]
  subnets                    = var.public_subnet_ids
  drop_invalid_header_fields = true
  enable_deletion_protection = true
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_lb_target_group" "app" {
  name                 = "${local.alb_name}-tg"
  port                 = var.container_port
  protocol             = "HTTP"
  vpc_id               = var.vpc_id
  target_type          = "ip"
  deregistration_delay = 30
  health_check {
    path    = "/"
    matcher = "200-399"
  }
  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.app.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

resource "aws_ecs_task_definition" "app" {
  family                   = local.name
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = "256"
  memory                   = "512"
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn
  container_definitions = jsonencode([merge({
    name      = local.name
    image     = "${aws_ecr_repository.app.repository_url}:bootstrap"
    essential = true
    portMappings = [{
      containerPort = var.container_port
      protocol      = "tcp"
    }]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.app.name
        "awslogs-region"        = var.region
        "awslogs-stream-prefix" = "ecs"
      }
    }
    # merge() keeps zero-secrets output byte-identical to the pre-secrets template.
  }, length(var.secrets) > 0 ? { secrets = [for k, v in aws_ssm_parameter.secrets : { name = k, valueFrom = v.arn }] } : {})])
  lifecycle {
    # deploy() registers new revisions directly via the ECS API (immutable ECR digest per
    # release, same as the static pattern's immutable S3 object versions); Terraform owns
    # the task shape, not which image revision is currently running.
    ignore_changes = [container_definitions]
  }
}

resource "aws_ecs_service" "app" {
  name                   = local.name
  cluster                = aws_ecs_cluster.app.id
  task_definition        = aws_ecs_task_definition.app.arn
  desired_count          = var.desired_count
  launch_type            = "FARGATE"
  enable_execute_command = false
  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.tasks.id]
    assign_public_ip = false
  }
  load_balancer {
    target_group_arn = aws_lb_target_group.app.arn
    container_name   = local.name
    container_port   = var.container_port
  }
  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }
  depends_on = [aws_lb_listener.http]
  lifecycle {
    ignore_changes = [task_definition, desired_count]
  }
}

output "ecr_repository_url" {
  value = aws_ecr_repository.app.repository_url
}
output "ecr_repository_name" {
  value = aws_ecr_repository.app.name
}
output "cluster_name" {
  value = aws_ecs_cluster.app.name
}
output "service_name" {
  value = aws_ecs_service.app.name
}
output "alb_dns_name" {
  value = aws_lb.app.dns_name
}
output "alb_arn" {
  value = aws_lb.app.arn
}
output "target_group_arn" {
  value = aws_lb_target_group.app.arn
}
output "log_group_name" {
  value = aws_cloudwatch_log_group.app.name
}
output "task_family" {
  value = aws_ecs_task_definition.app.family
}
output "execution_role_arn" {
  value = aws_iam_role.execution.arn
}
output "task_role_arn" {
  value = aws_iam_role.task.arn
}
output "task_security_group_id" {
  # Pass this as rds-postgres's app_security_group_id to let this service reach a database.
  value = aws_security_group.tasks.id
}
