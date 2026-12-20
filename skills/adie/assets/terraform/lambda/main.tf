terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.0"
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
variable "runtime" {
  type    = string
  default = "python3.13"
}
variable "handler" {
  type    = string
  default = "bootstrap.handler"
}
variable "memory_size" {
  type    = number
  default = 256
}
variable "timeout" {
  type    = number
  default = 10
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

data "archive_file" "bootstrap" {
  type                    = "zip"
  output_path             = "${path.module}/bootstrap.zip"
  source_content          = "def handler(event, context):\n    return {\"statusCode\": 200, \"body\": \"ADIE bootstrap placeholder - publish a real release.\"}\n"
  source_content_filename = "bootstrap.py"
}

resource "aws_cloudwatch_log_group" "app" {
  name              = "/aws/lambda/${var.resource_name}"
  retention_in_days = 30
}

resource "aws_iam_role" "exec" {
  name = "${var.resource_name}-exec"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "exec_logs" {
  role       = aws_iam_role.exec.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

resource "aws_iam_role_policy_attachment" "exec_xray" {
  role       = aws_iam_role.exec.name
  policy_arn = "arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess"
}

resource "aws_lambda_function" "app" {
  function_name    = var.resource_name
  role             = aws_iam_role.exec.arn
  handler          = var.handler
  runtime          = var.runtime
  memory_size      = var.memory_size
  timeout          = var.timeout
  filename         = data.archive_file.bootstrap.output_path
  source_code_hash = data.archive_file.bootstrap.output_base64sha256
  publish          = true
  depends_on       = [aws_iam_role_policy_attachment.exec_logs, aws_iam_role_policy_attachment.exec_xray, aws_cloudwatch_log_group.app]
  tracing_config {
    mode = "Active"
  }
  lifecycle {
    # deploy() publishes new code directly via the Lambda API and moves the "live" alias
    # to the new version (same role as ECS's task-definition ignore_changes); Terraform
    # owns the function's shape, not which code version is currently live.
    ignore_changes = [filename, source_code_hash]
  }
}

resource "aws_lambda_alias" "live" {
  name             = "live"
  function_name    = aws_lambda_function.app.function_name
  function_version = aws_lambda_function.app.version
  lifecycle {
    ignore_changes = [function_version]
  }
}

resource "aws_apigatewayv2_api" "app" {
  name          = var.resource_name
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "app" {
  api_id                 = aws_apigatewayv2_api.app.id
  integration_type       = "AWS_PROXY"
  integration_method     = "POST"
  integration_uri        = aws_lambda_alias.live.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "root" {
  api_id    = aws_apigatewayv2_api.app.id
  route_key = "ANY /"
  target    = "integrations/${aws_apigatewayv2_integration.app.id}"
}

resource "aws_apigatewayv2_route" "proxy" {
  api_id    = aws_apigatewayv2_api.app.id
  route_key = "ANY /{proxy+}"
  target    = "integrations/${aws_apigatewayv2_integration.app.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.app.id
  name        = "$default"
  auto_deploy = true
}

resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_alias.live.function_name
  qualifier     = aws_lambda_alias.live.name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.app.execution_arn}/*/*"
}

output "function_name" {
  value = aws_lambda_function.app.function_name
}
output "function_arn" {
  value = aws_lambda_function.app.arn
}
output "alias_name" {
  value = aws_lambda_alias.live.name
}
output "api_id" {
  value = aws_apigatewayv2_api.app.id
}
output "api_endpoint" {
  value = aws_apigatewayv2_api.app.api_endpoint
}
output "log_group_name" {
  value = aws_cloudwatch_log_group.app.name
}
output "execution_role_arn" {
  value = aws_iam_role.exec.arn
}
