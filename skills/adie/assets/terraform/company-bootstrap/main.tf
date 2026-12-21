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
variable "trusted_principal_arns" {
  # Admin-supplied, already-existing IAM principals (e.g. an IAM Identity Center
  # permission set's generated role, or an IAM group member's role) that may assume
  # this deployment role. This module never creates or decides who these are - the
  # same boundary the github-oidc pattern's account-level OIDC provider lookup
  # already keeps (looked up, never created; who may use it stays admin-governed).
  type = list(string)
}
variable "boundary_actions" {
  # Derived by prepare_company_bootstrap() from PATTERN_REQUIRED_ACTIONS for the
  # patterns the administrator selected - never hand-typed, so this can't silently
  # drift from what ADIE's own registered patterns actually need.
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

resource "aws_iam_policy" "boundary" {
  name = "${var.resource_name}-boundary"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # The ceiling: nothing outside this list is ever grantable to the role this
        # boundary is attached to, regardless of what its own policy says - that is
        # what makes it a permissions *boundary*, not just another allow statement.
        Sid      = "AllowRegisteredPatternActions"
        Effect   = "Allow"
        Action   = var.boundary_actions
        Resource = "*"
      },
      {
        # Project isolation (ABAC), additive to the statement above: a principal may
        # only apply the ADIEProject/Environment tags that match its own session
        # tags - the same tags verify_*_inventory already reads back for drift
        # detection. Deliberately scoped to only the *TagResource-style actions
        # confirmed to support aws:RequestTag condition keys, not layered onto every
        # action in boundary_actions above - many of those (acm:RequestCertificate,
        # apigateway:POST/GET/PATCH/DELETE, route53:ChangeResourceRecordSets, ...)
        # have no documented resource/request-tag condition support, and a condition
        # referencing an inapplicable context key would silently deny the whole
        # statement for that action rather than just skip the extra restriction.
        # Isolation for those stays the existing naming-convention check alone
        # (adie-{account_id}-{name}-{environment}) - a secondary layer, not ABAC.
        Sid    = "RequireOwnProjectTagWhenTagging"
        Effect = "Allow"
        Action = [
          "ec2:CreateTags", "s3:PutBucketTagging", "dynamodb:TagResource", "ecs:TagResource",
          "ecr:TagResource", "rds:AddTagsToResource", "lambda:TagResource", "cloudfront:TagResource",
          "acm:AddTagsToCertificate", "eks:TagResource", "lightsail:TagResource", "amplify:TagResource",
          "ssm:AddTagsToResource", "elasticloadbalancing:AddTags", "iam:TagRole", "iam:TagPolicy",
        ]
        Resource = "*"
        Condition = {
          StringEquals = {
            "aws:RequestTag/ADIEProject" = "$${aws:PrincipalTag/Project}"
            "aws:RequestTag/Environment" = "$${aws:PrincipalTag/Environment}"
          }
        }
      },
    ]
  })
}

resource "aws_iam_role" "deploy" {
  name                 = var.resource_name
  max_session_duration = 3600
  permissions_boundary = aws_iam_policy.boundary.arn
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = var.trusted_principal_arns }
      Action    = "sts:AssumeRole"
    }]
  })
  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_iam_role_policy" "deploy" {
  name = "${var.resource_name}-policy"
  role = aws_iam_role.deploy.id
  # The role's own attached policy is identical to its boundary, so effective
  # permissions are always exactly the reviewed boundary - never wider, never
  # narrower (the intersection of a role's policy and its boundary is what IAM
  # actually grants; making them equal removes any gap to reason about).
  policy = aws_iam_policy.boundary.policy
}

output "role_arn" {
  value = aws_iam_role.deploy.arn
}
output "boundary_policy_arn" {
  value = aws_iam_policy.boundary.arn
}
