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
variable "subnet_id" {
  type = string
}
variable "instance_type" {
  type    = string
  default = "t3.micro"
}
variable "root_volume_size" {
  type    = number
  default = 20
}
variable "app_port" {
  type = number
}
variable "app_runtime" {
  type = string
  validation {
    condition     = contains(["node", "python"], var.app_runtime)
    error_message = "app_runtime must be \"node\" or \"python\"."
  }
}
variable "app_entrypoint" {
  type = string
}
variable "secrets" {
  # Names of app secrets to expose to the instance; each becomes one SecureString SSM
  # parameter. Values live only in var.secret_values, never here. Same Terraform-side
  # shape as the ecs pattern's own secrets - verified fresh, not blindly ported, that EC2's
  # *consumption* side genuinely differs: there is no container agent to inject these
  # automatically, so deploy.sh.tpl explicitly fetches and writes them before app start.
  type    = list(string)
  default = []
}
variable "secret_values" {
  type      = map(string)
  default   = {}
  sensitive = true
}
variable "db_endpoint" {
  # "host:port" (aws_db_instance.endpoint's own combined format) of an already-
  # provisioned rds-postgres project this app is linked to. Empty/inert unless
  # db_secret_arn is also set - see resolve_database_link() in adie.py, which reads
  # these from the other project's own inventory/tfvars rather than asking the human
  # to look them up by hand.
  type    = string
  default = ""
}
variable "db_name" {
  type    = string
  default = ""
}
variable "db_secret_arn" {
  type    = string
  default = ""
}
variable "domain_name" {
  type    = string
  default = ""
}
variable "hosted_zone_id" {
  type    = string
  default = ""
}

locals {
  custom_domain = var.domain_name != "" && var.hosted_zone_id != ""
}

locals {
  runtime_check   = var.app_runtime == "node" ? "node" : "python3"
  runtime_package = var.app_runtime == "node" ? "nodejs" : "python3"
  exec_start      = var.app_runtime == "node" ? "/usr/bin/node /opt/app/${var.app_entrypoint}" : "/usr/bin/python3 /opt/app/${var.app_entrypoint}"
  secrets_path    = "/${var.resource_name}/secrets/"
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

resource "aws_security_group" "app" {
  name        = "${var.resource_name}-app"
  description = "ADIE ${var.resource_name} EC2 instance"
  vpc_id      = var.vpc_id
}

resource "aws_vpc_security_group_ingress_rule" "http" {
  security_group_id = aws_security_group.app.id
  description       = "Public HTTP"
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
  cidr_ipv4         = "0.0.0.0/0"
}
resource "aws_vpc_security_group_ingress_rule" "https" {
  security_group_id = aws_security_group.app.id
  description       = "Public HTTPS"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
  cidr_ipv4         = "0.0.0.0/0"
}
resource "aws_vpc_security_group_egress_rule" "egress" {
  # No SSH ingress by design - access is via SSM Session Manager (instance profile below),
  # per 05-infrastructure.md's "restricted SSH or SSM" guidance.
  security_group_id = aws_security_group.app.id
  description       = "Outbound (package installs, SSM, app dependencies)"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_iam_role" "instance" {
  name = "${var.resource_name}-instance"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.instance.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "app" {
  name = "${var.resource_name}-instance"
  role = aws_iam_role.instance.name
}

resource "aws_instance" "app" {
  # Always-current Amazon Linux 2023 AMI, resolved once at creation by AWS (not a stale
  # hardcoded/region-specific AMI ID); the actual application is deployed separately via
  # SSM Run Command or a reviewed admin process - this provisions the instance only.
  ami                     = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
  instance_type           = var.instance_type
  subnet_id               = var.subnet_id
  vpc_security_group_ids  = [aws_security_group.app.id]
  iam_instance_profile    = aws_iam_instance_profile.app.name
  disable_api_termination = true
  ebs_optimized           = true

  root_block_device {
    encrypted   = true
    volume_size = var.root_volume_size
  }
  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_eip" "app" {
  domain   = "vpc"
  instance = aws_instance.app.id
  lifecycle {
    prevent_destroy = true
  }
}

# DNS: a plain A record to the EIP (not an alias - there is no CloudFront/ALB target to
# alias here). Inert unless both domain_name/hosted_zone_id are set, same opt-in shape
# as the static pattern's own custom domain. HTTPS/TLS on a bare EC2 instance needs
# either an ALB (a materially bigger infra addition) or a self-managed cert (Certbot,
# with its own DNS-propagation-ordering and renewal concerns) - deliberately deferred
# this round rather than automated half-reviewed; see docs/ARCHITECTURE.md.
resource "aws_route53_record" "app" {
  count   = local.custom_domain ? 1 : 0
  zone_id = var.hosted_zone_id
  name    = var.domain_name
  type    = "A"
  ttl     = 300
  records = [aws_eip.app.public_ip]
}

# GIndustries gap #16/#17: app deployment onto EC2 was guided-only - this bucket holds
# the hash-pinned release artifact the SSM document below downloads; same hardening as
# the static pattern's own bucket. The instance only ever reads (never writes) here -
# uploads come from the operator's own session, same as every other release artifact.
resource "aws_s3_bucket" "artifacts" {
  bucket        = "${var.resource_name}-artifacts"
  force_destroy = false
  lifecycle {
    prevent_destroy = true
  }
}
resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}
resource "aws_s3_bucket_ownership_controls" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}
resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  versioning_configuration {
    status = "Enabled"
  }
}
resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
resource "aws_iam_role_policy" "instance_artifacts" {
  name = "${var.resource_name}-artifacts"
  role = aws_iam_role.instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = "${aws_s3_bucket.artifacts.arn}/*"
    }]
  })
}

resource "aws_ssm_parameter" "secrets" {
  for_each = toset(var.secrets)
  name     = "${local.secrets_path}${each.value}"
  type     = "SecureString"
  value    = var.secret_values[each.value]
}
resource "aws_iam_role_policy" "instance_secrets" {
  count = length(var.secrets) > 0 ? 1 : 0
  name  = "${var.resource_name}-secrets"
  role  = aws_iam_role.instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["ssm:GetParametersByPath"]
      Resource = "arn:aws:ssm:${var.region}:${var.account_id}:parameter${local.secrets_path}*"
    }]
  })
}
resource "aws_iam_role_policy" "instance_database" {
  # Automatic, auto-inferred database connectivity: the human reviews exactly which
  # secret ARN is being granted (via the normal tf-plan/approve --kind infra review),
  # the lookup itself is automatic - see resolve_database_link() in adie.py.
  count = var.db_secret_arn != "" ? 1 : 0
  name  = "${var.resource_name}-database"
  role  = aws_iam_role.instance.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["secretsmanager:GetSecretValue"]
      Resource = var.db_secret_arn
    }]
  })
}

# Bounded deploy mechanism (never AWS-RunShellScript's free-form commands): every
# parameter is pattern-validated, the script itself is fixed/reviewed content baked in
# at apply time (runtime/entrypoint/port are infra-reviewed, not passed per deploy) -
# only ArtifactKey/ArtifactSha256 vary release to release.
resource "aws_ssm_document" "deploy" {
  name            = "${var.resource_name}-deploy"
  document_type   = "Command"
  document_format = "JSON"
  content = jsonencode({
    schemaVersion = "2.2"
    description   = "ADIE-managed application deploy for ${var.resource_name} - no arbitrary commands; every parameter is pattern-validated."
    parameters = {
      ArtifactKey = {
        type           = "String"
        description    = "S3 key of the reviewed, hash-pinned release artifact."
        allowedPattern = "^[A-Za-z0-9/_.-]{1,500}$"
      }
      ArtifactSha256 = {
        type           = "String"
        description    = "SHA-256 of the artifact; verified before extraction."
        allowedPattern = "^[a-f0-9]{64}$"
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "deployApp"
      inputs = {
        runCommand = split("\n", templatefile("${path.module}/deploy.sh.tpl", {
          artifact_bucket = aws_s3_bucket.artifacts.id
          region          = var.region
          app_port        = var.app_port
          runtime_check   = local.runtime_check
          runtime_package = local.runtime_package
          exec_start      = local.exec_start
          has_secrets     = length(var.secrets) > 0
          secrets_path    = local.secrets_path
          has_db          = var.db_secret_arn != ""
          db_secret_arn   = var.db_secret_arn
          db_endpoint     = var.db_endpoint
          db_name         = var.db_name
        }))
      }
    }]
  })
}

output "instance_id" {
  value = aws_instance.app.id
}
output "public_ip" {
  value = aws_eip.app.public_ip
}
output "security_group_id" {
  value = aws_security_group.app.id
}
output "instance_role_arn" {
  value = aws_iam_role.instance.arn
}
output "artifact_bucket" {
  value = aws_s3_bucket.artifacts.id
}
output "deploy_document_name" {
  value = aws_ssm_document.deploy.name
}
