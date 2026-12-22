#!/usr/bin/env python3
"""ADIE local preview: explicit, bounded operations; no arbitrary shell executor."""
from __future__ import annotations
import argparse
import csv
from contextlib import contextmanager
import datetime as dt
import getpass
import hashlib
import io
import json
import mimetypes
import os
from pathlib import Path
import platform
import queue
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
import zipfile

VERSION = "2.0.0-rc22"
ASSETS = Path(__file__).resolve().parents[1] / "assets"
SKIP = {".git", ".adie", "node_modules", ".venv", "venv", "__pycache__", ".next", "dist", "build", "vendor", ".terraform"}
REGION = re.compile(r"^[a-z]{2}(?:-[a-z0-9]+)+-\d+$")
SLUG = re.compile(r"^[a-z][a-z0-9-]{1,29}$")
REPO = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
ACCOUNT = re.compile(r"^\d{12}$")
PROFILE = re.compile(r"^[A-Za-z0-9_.@+=-]{1,128}$")
BUCKET = re.compile(r"^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$")
GITHUB_REMOTE_URL_RE = re.compile(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?$")
RDS_IDENTIFIER = re.compile(r"^[a-zA-Z][a-zA-Z0-9-]{0,62}$")
GIT_BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
COMPANY_ROLE_ARN = re.compile(r"^arn:aws:iam::(\d{12}):role/[A-Za-z0-9+=,.@_-]{1,64}$")
PRINCIPAL_ARN = re.compile(r"^arn:aws:iam::\d{12}:(role|user)/[A-Za-z0-9+=,.@_/-]{1,256}$")
PROTECTED = re.compile(rb"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh[pousr]_[A-Za-z0-9]{20,}\b|\bsk_live_[A-Za-z0-9]+")
# MongoDB Atlas API keys (public: short hex; private: UUID-shaped) deliberately have no
# matching pattern here - both shapes are too generic to regex-match without false
# positives on ordinary, non-secret UUIDs/hex strings elsewhere in Terraform output,
# which would be a worse failure mode than the gap itself. The mitigation is
# architectural instead: store_secret/retrieve_secret/maybe_inject_mongodb_atlas_credentials
# only ever carry the value through clean_env's subprocess environment, never through
# any code path that builds printed/logged text.

def normalize_slug(raw):
    # GIndustries gap #2: an uppercase (or otherwise off-convention) project name was
    # rejected outright with no path forward. Lowercase + collapse any run of characters
    # SLUG doesn't allow into a single hyphen, so "My App!" -> "my-app" instead of a dead
    # end - still refused by validate_config's SLUG check below if truly unfixable (e.g.
    # starts with a digit), which stays a clear, correct refusal, not a silent coercion.
    s = re.sub(r"[^a-z0-9-]+", "-", str(raw).strip().lower()).strip("-")
    return re.sub(r"-{2,}", "-", s)

class Refusal(Exception): pass

def require(ok, msg):
    if not ok: raise Refusal(msg)

def csv_list(value):
    items=[x.strip() for x in str(value).split(",") if x.strip()]
    require(bool(items),"Expected a non-empty comma-separated list.")
    return items

def ddb_key_type(value):
    v=str(value).upper()
    require(v in ("S","N","B"),"DynamoDB key type must be S (string), N (number) or B (binary).")
    return v

def github_repo(value):
    v=str(value)
    require(bool(REPO.fullmatch(v)),"Repository must be exactly owner/repo.")
    return v

def github_env_name(value):
    v=str(value)
    require(bool(re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",v)),"GitHub environment name must be 1-64 chars of letters/digits/._-")
    return v

def atlas_org_id(value):
    v=str(value).lower()
    require(bool(re.fullmatch(r"[0-9a-f]{24}",v)),"MongoDB Atlas org_id must be a 24-character hex ID.")
    return v

def atlas_region_name(value):
    v=str(value).upper().replace("-","_")
    require(bool(re.fullmatch(r"[A-Z]+(?:_[A-Z0-9]+)+",v)),"Invalid Atlas region name.")
    return v

def non_wildcard_cidr(value):
    v=str(value)
    require(bool(re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d{1,2}",v)),"Must be a CIDR block, e.g. 203.0.113.0/24.")
    require(v not in ("0.0.0.0/0","0.0.0.0/1"),"Must not be a wildcard CIDR; 07-database.md requires scoping database access, never 0.0.0.0/0.")
    return v

def non_wildcard_cidr_list(value):
    return [non_wildcard_cidr(x) for x in csv_list(value)]

def bedrock_model_ids(value):
    ids=csv_list(value)
    for m in ids:
        require(bool(re.fullmatch(r"[a-z0-9]+(?:[.\-][a-z0-9:]+)+",m)),f"Invalid Bedrock model ID: {m}")
    return ids

def alert_email_list(value):
    emails=csv_list(value)
    require(len(emails)<=10,"At most 10 alert email addresses are supported (AWS Budgets subscriber limit).")
    for e in emails:
        require(bool(re.fullmatch(r"[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,253}\.[A-Za-z]{2,}",e)),f"Invalid alert email address: {e}")
    return emails

def positive_usd(value):
    try: v=float(value)
    except (TypeError,ValueError): raise Refusal("Expected a positive dollar amount.")
    require(0<v<1e7,"Expected a positive dollar amount below 10,000,000.")
    return v

def cost_alert_scope(value):
    require(value in ("account","tags"),'Scope must be "account" or "tags".')
    return str(value)

def iam_policy_json(value):
    try: doc=json.loads(value)
    except ValueError: raise Refusal("--policy-file does not contain valid JSON.")
    require(doc.get("Version")=="2012-10-17" and isinstance(doc.get("Statement"),list) and bool(doc["Statement"]),
            "Policy must be a standard IAM document with at least one Statement.")
    for s in doc["Statement"]:
        if s.get("Effect")!="Allow": continue
        actions=s.get("Action"); actions=[actions] if isinstance(actions,str) else (actions or [])
        resources=s.get("Resource"); resources=[resources] if isinstance(resources,str) else (resources or [])
        require("*" not in actions and "iam:*" not in actions and "*" not in resources,
                "Policy must not grant a wildcard Action or Resource; scope it to exact ARNs/actions and review again.")
    return json.dumps(doc,sort_keys=True)

SECRET_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

def _parse_secrets_file(value):
    # Shared by the two ecs opt_vars below; never returned/logged as a whole - callers
    # extract only names or only values, per the never-echo-a-secret-value requirement.
    if not value: return {}
    try: doc=json.loads(value)
    except ValueError: raise Refusal("--secrets-file does not contain valid JSON.")
    require(isinstance(doc,dict) and bool(doc) and len(doc)<=20,"--secrets-file must be a non-empty JSON object of at most 20 NAME:value secrets.")
    for k,v in doc.items():
        require(bool(SECRET_NAME.fullmatch(k)),f"Invalid secret name: {k}. Use 1-64 chars of letters/digits/underscore, starting with a letter or underscore.")
        require(isinstance(v,str) and 1<=len(v)<=4096,f"Secret {k!r} must have a non-empty string value under 4096 characters.")
    return doc

def ecs_secret_names(value): return sorted(_parse_secrets_file(value))
def ecs_secret_values(value): return _parse_secrets_file(value)

def pg_identifier(value):
    v=str(value)
    require(bool(re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,62}",v)),"Invalid PostgreSQL identifier: start with a letter, then letters/digits/underscores, max 63 chars.")
    return v

def port_number(value):
    n=int(value)
    require(0<n<65536,"Port must be between 1 and 65535.")
    return n

def ec2_runtime(value):
    v=str(value)
    require(v in ("node","python"),'app_runtime must be "node" or "python".')
    return v

def secretsmanager_arn_or_empty(value):
    v=str(value)
    if not v: return v
    require(bool(re.fullmatch(r"arn:aws:secretsmanager:[a-z0-9-]+:\d{12}:secret:[\w/+=.@-]+",v)),"Invalid Secrets Manager ARN.")
    return v

def ec2_entrypoint(value):
    # Relative path only, no symlink/path-escape tricks - this becomes a fixed,
    # reviewed systemd ExecStart line baked into the SSM deploy document at apply
    # time, never a runtime-supplied command.
    v=str(value)
    require(bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}",v)) and ".." not in v.split("/"),
            "Invalid app_entrypoint: a relative path, no leading slash, no \"..\".")
    return v

def resolve_database_link(value):
    # Automatic, auto-inferred database connectivity (not a manual secret-ARN/endpoint
    # CLI flag): reads an already-provisioned rds-postgres project's own inventory/tfvars
    # directly. The human still reviews exactly which secret ARN gets granted, in the
    # normal tf-plan/approve --kind infra screen - inference removes the lookup, not the
    # disclosure. Refuses clearly if the target isn't an rds-postgres project or isn't
    # provisioned yet, rather than wiring in something that can't possibly be a database.
    other_root=Path(value)
    require(other_root.is_dir() and not other_root.is_symlink(),"--link-database must be an existing project directory.")
    other=Project(other_root)
    require(other.p("plan.json").is_file(),"--link-database project has not been planned yet.")
    require(other.get("plan.json")["pattern"]=="rds-postgres","--link-database must point at an rds-postgres project; no other database pattern is supported yet.")
    require(other.p("inventory.json").is_file(),"--link-database project is not provisioned yet (no inventory.json).")
    inv=other.get("inventory.json")
    tfvars=read_json(other.tf/"values.auto.tfvars.json")
    return {"db_endpoint":inv["db_endpoint"],"db_name":tfvars["db_name"],"db_secret_arn":inv["db_secret_arn"]}

# Pattern adapter registry: each entry wires one architecture pattern to its Terraform
# template, allowed resource types and input variables. Adding a pattern here only makes
# its Terraform wiring reusable by the generic prepare_infra/verify_infra_inputs helpers;
# it does NOT make it executable (see EXECUTABLE_PATTERNS below).
PATTERNS = {
    "static": {
        "template": ASSETS / "terraform/static/main.tf",
        "types": {"aws_s3_bucket", "aws_s3_bucket_public_access_block", "aws_s3_bucket_ownership_controls", "aws_s3_bucket_versioning", "aws_s3_bucket_server_side_encryption_configuration", "aws_cloudfront_origin_access_control", "aws_cloudfront_distribution", "aws_s3_bucket_policy", "aws_acm_certificate", "aws_acm_certificate_validation", "aws_route53_record"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "bucket_name": name},
        "opt_vars": {"spa": (bool, bool, False), "domain_name": (str, str, ""), "hosted_zone_id": (str, str, "")},
        "outputs": ("bucket", "distribution_id", "domain"),
    },
    "ecs": {
        "template": ASSETS / "terraform/ecs/main.tf",
        "types": {"aws_ecr_repository", "aws_cloudwatch_log_group", "aws_iam_role", "aws_iam_role_policy_attachment",
                  "aws_ecs_cluster", "aws_security_group", "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule",
                  "aws_lb", "aws_lb_target_group", "aws_lb_listener", "aws_ecs_task_definition", "aws_ecs_service",
                  "aws_ssm_parameter", "aws_iam_role_policy"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "required_vars": {"vpc_id": (str, str), "public_subnet_ids": (csv_list, list), "private_subnet_ids": (csv_list, list)},
        "opt_vars": {"container_port": (int, int, 8080), "desired_count": (int, int, 1),
                     "secrets": (ecs_secret_names, list, ""), "secret_values": (ecs_secret_values, dict, "")},
        "outputs": ("ecr_repository_url", "ecr_repository_name", "cluster_name", "service_name", "alb_dns_name", "alb_arn", "target_group_arn", "log_group_name", "task_family", "execution_role_arn", "task_role_arn", "task_security_group_id"),
    },
    "dynamodb": {
        "template": ASSETS / "terraform/dynamodb/main.tf",
        "types": {"aws_dynamodb_table"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "required_vars": {"hash_key": (str, str)},
        "opt_vars": {"hash_key_type": (ddb_key_type, str, "S"), "range_key": (str, str, ""), "range_key_type": (ddb_key_type, str, "S")},
        "outputs": ("table_name", "table_arn"),
    },
    "rds-postgres": {
        "template": ASSETS / "terraform/rds-postgres/main.tf",
        "types": {"aws_db_subnet_group", "aws_security_group", "aws_vpc_security_group_ingress_rule", "aws_db_instance"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "required_vars": {"vpc_id": (str, str), "private_subnet_ids": (csv_list, list), "app_security_group_id": (str, str), "db_name": (pg_identifier, str)},
        "opt_vars": {"engine_version": (str, str, "16"), "instance_class": (str, str, "db.t4g.micro"), "allocated_storage": (int, int, 20)},
        "outputs": ("db_instance_identifier", "db_endpoint", "db_secret_arn", "db_security_group_id"),
    },
    "lambda": {
        "template": ASSETS / "terraform/lambda/main.tf",
        "types": {"aws_cloudwatch_log_group", "aws_iam_role", "aws_iam_role_policy_attachment", "aws_lambda_function",
                  "aws_lambda_alias", "aws_apigatewayv2_api", "aws_apigatewayv2_integration", "aws_apigatewayv2_route",
                  "aws_apigatewayv2_stage", "aws_lambda_permission"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "opt_vars": {"runtime": (str, str, "python3.13"), "handler": (str, str, "bootstrap.handler"), "memory_size": (int, int, 256), "timeout": (int, int, 10)},
        "outputs": ("function_name", "function_arn", "alias_name", "api_id", "api_endpoint", "log_group_name", "execution_role_arn"),
    },
    "github-oidc": {
        "template": ASSETS / "terraform/github-oidc/main.tf",
        "types": {"aws_iam_role", "aws_iam_role_policy"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "required_vars": {"repository": (github_repo, str), "github_environment": (github_env_name, str), "policy_json": (iam_policy_json, str)},
        "outputs": ("role_arn", "role_name", "oidc_provider_arn"),
    },
    "ec2": {
        "template": ASSETS / "terraform/ec2/main.tf",
        "extra_templates": {"deploy.sh.tpl": ASSETS / "terraform/ec2/deploy.sh.tpl"},
        "types": {"aws_security_group", "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule",
                  "aws_iam_role", "aws_iam_role_policy_attachment", "aws_iam_role_policy", "aws_iam_instance_profile", "aws_instance", "aws_eip",
                  "aws_s3_bucket", "aws_s3_bucket_public_access_block", "aws_s3_bucket_ownership_controls",
                  "aws_s3_bucket_versioning", "aws_s3_bucket_server_side_encryption_configuration", "aws_ssm_document", "aws_ssm_parameter",
                  "aws_route53_record"},
        "files": {"main.tf", "deploy.sh.tpl", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "required_vars": {"vpc_id": (str, str), "subnet_id": (str, str),
                           "app_port": (port_number, int), "app_runtime": (ec2_runtime, str), "app_entrypoint": (ec2_entrypoint, str)},
        "opt_vars": {"instance_type": (str, str, "t3.micro"), "root_volume_size": (int, int, 20),
                     "secrets": (ecs_secret_names, list, ""), "secret_values": (ecs_secret_values, dict, ""),
                     "db_endpoint": (str, str, ""), "db_name": (str, str, ""), "db_secret_arn": (secretsmanager_arn_or_empty, str, ""),
                     "domain_name": (str, str, ""), "hosted_zone_id": (str, str, "")},
        "outputs": ("instance_id", "public_ip", "security_group_id", "instance_role_arn", "artifact_bucket", "deploy_document_name"),
    },
    "lightsail": {
        "template": ASSETS / "terraform/lightsail/main.tf",
        "types": {"aws_lightsail_instance", "aws_lightsail_instance_public_ports", "aws_lightsail_static_ip", "aws_lightsail_static_ip_attachment"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "opt_vars": {"bundle_id": (str, str, "nano_3_0"), "blueprint_id": (str, str, "amazon_linux_2")},
        "outputs": ("instance_name", "public_ip"),
    },
    "amplify": {
        "template": ASSETS / "terraform/amplify/main.tf",
        "types": {"aws_amplify_app"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "opt_vars": {"platform": (str, str, "WEB")},
        "outputs": ("app_id", "default_domain"),
    },
    "mongodb-atlas": {
        "template": ASSETS / "terraform/mongodb-atlas/main.tf",
        "types": {"mongodbatlas_project", "random_password", "mongodbatlas_advanced_cluster", "mongodbatlas_database_user", "mongodbatlas_project_ip_access_list"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "required_vars": {"org_id": (atlas_org_id, str), "atlas_region": (atlas_region_name, str), "allowed_cidr": (non_wildcard_cidr, str)},
        "opt_vars": {"db_username": (str, str, "adie_admin"), "db_name": (str, str, "app")},
        "outputs": ("project_id", "cluster_name", "db_username"),
    },
    "bedrock-access": {
        "template": ASSETS / "terraform/bedrock-access/main.tf",
        "types": {"aws_iam_policy"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "required_vars": {"model_ids": (bedrock_model_ids, list)},
        "outputs": ("policy_arn", "policy_name"),
    },
    "cost-alerts": {
        "template": ASSETS / "terraform/cost-alerts/main.tf",
        "types": {"aws_budgets_budget", "aws_ce_anomaly_monitor", "aws_ce_anomaly_subscription"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name, "monthly_limit_usd": cfg["monthly_limit"]},
        "required_vars": {"alert_emails": (alert_email_list, list)},
        "opt_vars": {"anomaly_threshold_usd": (positive_usd, float, 25.0), "scope": (cost_alert_scope, str, "account")},
        "outputs": ("budget_name", "anomaly_monitor_arn", "anomaly_subscription_arn", "scope"),
    },
    "eks": {
        "template": ASSETS / "terraform/eks/main.tf",
        "types": {"aws_iam_role", "aws_iam_role_policy_attachment", "aws_eks_cluster", "aws_eks_node_group"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "required_vars": {"subnet_ids": (csv_list, list), "cluster_endpoint_public_access_cidrs": (non_wildcard_cidr_list, list)},
        "opt_vars": {"instance_types": (csv_list, list, "t3.medium"), "desired_size": (int, int, 2), "min_size": (int, int, 1), "max_size": (int, int, 3)},
        "outputs": ("cluster_name", "cluster_arn", "cluster_endpoint", "cluster_security_group_id", "node_group_name"),
    },
    "company-bootstrap": {
        # Administrator-run, once per environment: a reusable least-privilege deployment
        # role + permission boundary so employees never create IAM users/policies per
        # project. Deliberately NOT in EXECUTABLE_PATTERNS below yet - see the comment
        # there. Never called directly from CLI args; always via prepare_company_bootstrap(),
        # which derives trusted_principal_arns/boundary_actions safely before delegating here.
        "template": ASSETS / "terraform/company-bootstrap/main.tf",
        "types": {"aws_iam_policy", "aws_iam_role", "aws_iam_role_policy"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-company-bootstrap-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "required_vars": {"trusted_principal_arns": (csv_list, list), "boundary_actions": (csv_list, list)},
        "outputs": ("role_arn", "boundary_policy_arn"),
    },
    "terraform-state-bootstrap": {
        # Administrator-run, once per environment (GIndustries gap #6): the self-service
        # remote-state prerequisite that was previously missing entirely, forcing either a
        # manual out-of-ADIE bucket creation or a silent downgrade to development/local
        # state. No IAM resources at all - same review category as static's own bucket,
        # not company-bootstrap/github-oidc's higher-scrutiny IAM-creating category.
        "template": ASSETS / "terraform/terraform-state-bootstrap/main.tf",
        "types": {"aws_s3_bucket", "aws_s3_bucket_public_access_block", "aws_s3_bucket_ownership_controls",
                  "aws_s3_bucket_versioning", "aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_policy"},
        "files": {"main.tf", "backend.tf", "values.auto.tfvars.json", ".terraform.lock.hcl"},
        "resource_name": lambda cfg: f"adie-{cfg['account_id']}-tfstate-{cfg['environment']}",
        "fixed_vars": lambda cfg, name: {"account_id": cfg["account_id"], "region": cfg["region"], "project": cfg["name"], "environment": cfg["environment"], "resource_name": name},
        "outputs": ("state_bucket",),
    },
}
# Patterns approved for live execution in this version. A new PATTERNS entry is inert
# (plan/prepare refuse it via assert_plan) until explicitly added here after its own
# review and tests, per AGENTS.md: "never turn a guided path into automatic execution
# without tests and a documented IAM boundary." company-bootstrap's documented IAM
# boundary is derive_boundary_actions()/PATTERN_REQUIRED_ACTIONS (never hand-typed, so
# it can't silently widen), the trust side (trusted_principal_arns) is always admin-
# supplied and never ADIE-decided, and it is gated by the exact same human-typed
# APPROVE INFRA challenge as every other IAM-creating pattern here (github-oidc).
# Two risks remain explicitly unverified pending live sandbox acceptance, same bar as
# every other pattern: not every boundary_actions entry has documented resource/request
# -tag condition-key support (ABAC isolation is additive where it works, naming
# convention alone elsewhere - see company-bootstrap/main.tf's own comment), and
# whether an IAM Identity Center permission set's own ARN or its AWS-generated role ARN
# is the correct trusted_principal_arns shape has not been checked against a real
# Identity Center instance.
EXECUTABLE_PATTERNS = {"static", "ecs", "dynamodb", "rds-postgres", "lambda", "github-oidc", "ec2", "lightsail", "amplify", "mongodb-atlas", "bedrock-access", "eks", "company-bootstrap", "terraform-state-bootstrap", "cost-alerts"}

# Per-pattern IAM actions needed to provision + verify-inventory it, derived directly from
# that pattern's own PATTERNS["types"] resource set (one CreateX/PutX per resource, plus the
# DescribeX/GetX each verify_*_inventory function actually calls). This is a starting,
# reviewed-but-extensible enumeration, not a guarantee of completeness - extend it the same
# way a pattern's own "types"/"required_vars" are extended, whenever a module's resources
# change. preflight_permissions() below uses this to fail fast and clearly before a real
# terraform apply would hit AccessDenied partway through. mongodb-atlas uses the Atlas
# provider's own API-key auth, not AWS IAM at all - deliberately empty, not an oversight.
# Confirmed, recurring methodology gap (GIndustries, CallTheDriver, Kala Nestham, Payroll -
# four independent live deployments each found a DIFFERENT instance of the SAME class of
# missing permission): this registry was built by auditing what ADIE's own Python code
# calls directly via aws() - never systematically verified against what the Terraform AWS
# provider itself calls INTERNALLY for each resource's full lifecycle. Every Create/Put call
# almost always needs a paired read-back action (the provider's own Read, right after
# Create, to populate computed Terraform attributes - e.g. CreateBucket needs ListBucket for
# HeadBucket, CreatePolicy needs GetPolicy+GetPolicyVersion, PutBucketOwnershipControls needs
# GetBucketOwnershipControls, CreateOriginAccessControl needs GetOriginAccessControl), and
# every TagResource-style call on a tagged resource almost always needs its own tag-read-back
# action (ListTagsForResource/ListTagsForCertificate - NOT a Get-style call, confirmed against
# AWS's own documentation per service, never assumed from the service's other action names).
# When adding a NEW Terraform resource to any module, add BOTH halves for it here - verified
# against AWS's own IAM action reference for that exact resource type, not inferred from
# pattern-matching another service's naming convention.
PATTERN_REQUIRED_ACTIONS = {
    "static": ["s3:CreateBucket", "s3:ListBucket", "s3:PutBucketTagging", "s3:GetBucketTagging", "s3:PutBucketPublicAccessBlock", "s3:PutBucketOwnershipControls",
               "s3:GetBucketOwnershipControls",
               "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutBucketPolicy", "s3:GetBucketPolicy",
               "cloudfront:CreateOriginAccessControl", "cloudfront:GetOriginAccessControl", "cloudfront:CreateDistribution",
               "cloudfront:TagResource", "cloudfront:ListTagsForResource", "cloudfront:GetDistribution",
               "acm:RequestCertificate", "acm:DescribeCertificate", "acm:AddTagsToCertificate", "acm:ListTagsForCertificate",
               "route53:ChangeResourceRecordSets", "route53:GetChange", "route53:GetHostedZone", "route53:ListResourceRecordSets", "tag:GetResources"],
    "ecs": ["ecr:CreateRepository", "ecr:TagResource", "ecr:DescribeRepositories", "ecr:DescribeImages", "ecr:ListTagsForResource",
            "logs:CreateLogGroup", "logs:TagLogGroup", "iam:CreateRole", "iam:PutRolePolicy", "iam:AttachRolePolicy",
            "iam:PassRole", "iam:TagRole", "iam:GetRole", "ecs:CreateCluster", "ecs:TagResource", "ecs:DescribeClusters",
            "ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
            "ec2:DescribeSecurityGroups", "ec2:CreateTags", "ec2:DescribeVpcs", "ec2:DescribeSubnets", "ec2:DescribeRouteTables",
            "elasticloadbalancing:CreateLoadBalancer",
            "elasticloadbalancing:CreateTargetGroup", "elasticloadbalancing:CreateListener", "elasticloadbalancing:DescribeLoadBalancers",
            "elasticloadbalancing:AddTags", "ecs:RegisterTaskDefinition", "ecs:CreateService", "ecs:DescribeServices",
            "ecs:DescribeTaskDefinition", "ecs:UpdateService", "ssm:PutParameter", "ssm:GetParameters", "ssm:AddTagsToResource"],
    "dynamodb": ["dynamodb:CreateTable", "dynamodb:DescribeTable", "dynamodb:TagResource", "dynamodb:UpdateContinuousBackups", "dynamodb:ListTagsOfResource"],
    "rds-postgres": ["rds:CreateDBInstance", "rds:CreateDBSubnetGroup", "rds:DescribeDBInstances", "rds:DescribeDBSubnetGroups",
                      "rds:AddTagsToResource", "rds:ListTagsForResource", "ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupIngress",
                      "ec2:DescribeSecurityGroups", "ec2:CreateTags", "ec2:DescribeVpcs", "ec2:DescribeSubnets", "ec2:DescribeRouteTables",
                      "secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret",
                      "rds:StopDBInstance", "rds:StartDBInstance", "rds:CreateDBSnapshot", "rds:RestoreDBInstanceFromDBSnapshot",
                      "rds:DescribeDBSnapshots", "rds:DescribeEvents"],
    "lambda": ["lambda:CreateFunction", "lambda:GetFunction", "lambda:TagResource", "lambda:PublishVersion", "lambda:CreateAlias",
               "lambda:GetAlias", "lambda:UpdateAlias", "lambda:UpdateFunctionCode", "lambda:AddPermission",
               "iam:CreateRole", "iam:GetRole", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:PassRole", "iam:TagRole",
               "logs:CreateLogGroup", "logs:TagLogGroup",
               # API Gateway authorizes IAM principals by HTTP verb, not per-operation action
               # names - apigatewayv2 create/get/update/delete-api/integration/route/stage all
               # map to these four (confirmed via AWS's own API Gateway IAM permissions model).
               "apigateway:POST", "apigateway:GET", "apigateway:PATCH", "apigateway:DELETE"],
    "github-oidc": ["iam:CreateRole", "iam:PutRolePolicy", "iam:TagRole", "iam:GetRole", "iam:GetOpenIDConnectProvider"],
    "ec2": ["ec2:RunInstances", "ec2:CreateSecurityGroup", "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
            "ec2:AllocateAddress", "ec2:AssociateAddress", "ec2:CreateTags", "ec2:DescribeInstances", "ec2:DescribeSecurityGroups",
            "ec2:DescribeVpcs", "ec2:DescribeSubnets", "ec2:DescribeRouteTables",
            "ec2:DescribeAddresses", "ec2:DescribeInstanceStatus", "ec2:StopInstances", "ec2:StartInstances", "ec2:CreateImage",
            "iam:CreateRole", "iam:GetRole", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:PassRole", "iam:CreateInstanceProfile", "iam:AddRoleToInstanceProfile",
            # GIndustries gaps #16/#17: app deployment onto EC2 was guided-only - the
            # artifact bucket + SSM deploy document below are the infra side of closing
            # it; s3:PutObject/ssm:SendCommand/ssm:GetCommandInvocation are what the
            # *operator* needs at release time (the instance's own role is separate,
            # see the Terraform module's aws_iam_role_policy.instance_artifacts).
            "s3:CreateBucket", "s3:ListBucket", "s3:PutBucketPublicAccessBlock", "s3:PutBucketOwnershipControls",
            "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutObject",
            "ssm:CreateDocument", "ssm:DescribeDocument", "ssm:AddTagsToResource", "ssm:SendCommand", "ssm:GetCommandInvocation",
            "ssm:PutParameter", "route53:ChangeResourceRecordSets", "route53:GetChange", "route53:GetHostedZone", "route53:ListResourceRecordSets"],
    "lightsail": ["lightsail:CreateInstances", "lightsail:GetInstance", "lightsail:TagResource", "lightsail:OpenInstancePublicPorts",
                  "lightsail:AllocateStaticIp", "lightsail:AttachStaticIp", "lightsail:StopInstance", "lightsail:StartInstance",
                  "lightsail:CreateInstanceSnapshot", "lightsail:GetInstanceMetricData"],
    "amplify": ["amplify:CreateApp", "amplify:TagResource", "amplify:GetApp"],
    "mongodb-atlas": [],
    # Confirmed live blocker: this pattern had no entry here at all (fell through to the
    # same SKIPPED_NOT_APPLICABLE path as mongodb-atlas's genuinely-empty one), so its own
    # IAM permissions were never declared or checked by preflight_permissions at all.
    # iam:GetPolicyVersion confirmed live: the Terraform AWS provider reads an
    # aws_iam_policy resource back (GetPolicy + GetPolicyVersion) right after CreatePolicy
    # to populate computed state - the exact "Terraform provider-internal call, not just
    # what ADIE's own Python code invokes directly" class of gap already fixed twice this
    # session (rc14 s3:ListBucket/HeadBucket, rc17's correction) for a different resource.
    # iam:GetRolePolicy added proactively, same reasoning, NOT yet independently
    # confirmed live - aws_iam_role_policy.deploy depends on aws_iam_policy.boundary, so
    # Terraform's apply stopped before even attempting that resource; flagged, not assumed.
    "company-bootstrap": ["iam:CreatePolicy", "iam:CreateRole", "iam:PutRolePolicy", "iam:TagPolicy", "iam:TagRole",
                          "iam:GetPolicy", "iam:GetRole", "iam:GetPolicyVersion", "iam:GetRolePolicy"],
    "bedrock-access": ["iam:CreatePolicy", "iam:TagPolicy", "iam:GetPolicy"],
    # Budgets: ViewBudget covers every Describe* the provider's read uses; ModifyBudget covers
    # CreateBudget/CreateNotification/CreateSubscriber. NOT yet confirmed against a live
    # apply (see docs/TEST-RESULTS.md) - a provider-internal call missing here would surface
    # at preflight/apply, the same way company-bootstrap's iam:GetPolicyVersion once did.
    "cost-alerts": ["budgets:ViewBudget", "budgets:ModifyBudget", "budgets:TagResource", "budgets:ListTagsForResource",
                    "ce:CreateAnomalyMonitor", "ce:CreateAnomalySubscription", "ce:GetAnomalyMonitors",
                    "ce:GetAnomalySubscriptions", "ce:TagResource", "ce:ListTagsForResource", "ce:ListCostAllocationTags",
                    "tag:GetResources"],
    "eks": ["eks:CreateCluster", "eks:DescribeCluster", "eks:TagResource", "eks:CreateNodegroup", "eks:DescribeNodegroup",
            "eks:UpdateNodegroupConfig", "iam:CreateRole", "iam:GetRole", "iam:PutRolePolicy", "iam:AttachRolePolicy", "iam:PassRole",
            "iam:TagRole", "ec2:DescribeSubnets", "ec2:DescribeVpcs", "ec2:DescribeRouteTables", "ec2:DescribeSecurityGroups"],
    "terraform-state-bootstrap": ["s3:CreateBucket", "s3:ListBucket", "s3:PutBucketTagging", "s3:PutBucketPublicAccessBlock", "s3:PutBucketOwnershipControls",
                                  "s3:GetBucketOwnershipControls",
                                  "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutBucketPolicy", "s3:GetBucketPolicy",
                                  "s3:GetBucketTagging"],
}
# GIndustries gap #3: discover() (below) calls resourcegroupstaggingapi:GetResources for
# every pattern, not just static - but tag:GetResources was only ever listed for static,
# so preflight could never catch this gap for any other pattern before a real discover()
# call failed with AccessDenied. Every pattern with a non-empty action list needs it;
# mongodb-atlas stays genuinely empty (Atlas's own API-key auth, not AWS IAM at all).
#
# Root-cause fix (company-bootstrap boundary completeness audit): verify_state_bucket -
# called for every pattern whenever a remote state bucket is configured, i.e. every
# staging/production deploy - and verify_static_inventory both call these four read-only
# S3 bucket-inspection actions, but only their *write* counterparts had ever been listed.
# A non-admin employee using only the company-bootstrap-derived boundary would hit
# AccessDenied on their very first staging/production deploy, for every pattern, before
# Terraform even ran. Same universal-injection treatment as tag:GetResources above.
for _action in ("tag:GetResources", "s3:GetBucketPublicAccessBlock", "s3:GetBucketVersioning",
                "s3:GetEncryptionConfiguration", "s3:GetBucketLocation"):
    for _actions in PATTERN_REQUIRED_ACTIONS.values():
        if _actions and _action not in _actions: _actions.append(_action)
del _action, _actions

# Root-cause fix (permission preflight/company-bootstrap completeness: Terraform
# *provider*-internal calls, not just the AWS actions ADIE's own Python code invokes
# directly). The AWS provider's aws_s3_bucket resource calls HeadBucket internally - once
# to confirm create-propagation right after CreateBucket, and again on every subsequent
# plan/refresh for the resource's whole lifetime - which is a separate API call from
# anything ADIE itself ever invokes (_check_s3_bucket_exists uses GetBucketTagging, not
# HeadBucket). Confirmed directly against AWS's own documentation (the HeadBucket API
# reference and the S3 entry in the IAM Service Authorization Reference, both consistent):
# HeadBucket is authorized via the s3:ListBucket permission ONLY - there is no separate
# "s3:HeadBucket" IAM action in AWS's own action catalog at all. An earlier draft of this
# fix also added a literal "s3:HeadBucket" string on the mistaken assumption that some IAM
# tooling recognizes it; corrected after verification, since a non-existent action name
# passed to iam:SimulatePrincipalPolicy comes back implicitly denied for every identity
# (nothing can match an action IAM doesn't register), which would have made
# preflight_permissions spuriously fail this exact check for every identity, including a
# full administrator - the precise false-blocker this mechanism exists to prevent. Added
# individually to the three S3-bucket-creating patterns (static, ec2,
# terraform-state-bootstrap) above, not via the universal-injection loop, since no other
# pattern needs it.
#
# route53:GetChange (kalanestham follow-up): both static and ec2 create aws_route53_record
# resources (confirmed by reading their actual main.tf) - after ChangeResourceRecordSets,
# the Terraform AWS provider waits for the DNS change to propagate by polling GetChange on
# the returned change ID, a separate, provider-internal call from anything ADIE itself
# invokes, and well documented in AWS's own Route53 IAM policy examples for exactly this
# "managed via infrastructure as code" use case. Added to both patterns above.

def preflight_permissions(cfg, pattern):
    # Read-only (iam:SimulatePrincipalPolicy mutates nothing); the real authorization
    # boundary is still AWS IAM itself at apply time - this only fails fast and clearly
    # instead of letting terraform apply hit AccessDenied partway through a deployment.
    actions = PATTERN_REQUIRED_ACTIONS.get(pattern, [])
    if not actions:
        return {"pattern": pattern, "checked_actions": [], "result": "SKIPPED_NOT_APPLICABLE",
                "note": "This pattern has no AWS IAM action list to check (e.g. mongodb-atlas uses its own API-key auth)."}
    ident = identity(cfg)
    # Root-cause fix (onboarding sequence): resolve_company_session now falls back to
    # the base profile rather than blocking (see its own comment) - preflight is the
    # tool that exists specifically to diagnose permission problems, so it must say so
    # plainly whenever that's what's actually going on, in every outcome below,
    # including ALLOWED (a check that happens to pass under the wrong, unintended
    # identity is still worth flagging - it answers "does my base profile have this,"
    # not "does my company role have this").
    session_note = cfg.get("_company_session_error")
    tags = session_tags(cfg)
    context_entries = [f"ContextKeyName=aws:PrincipalTag/{k},ContextKeyValues={v},ContextKeyType=string" for k, v in tags.items()]
    try:
        result = aws(cfg, "iam", "simulate-principal-policy", "--policy-source-arn", ident["arn"],
                     "--action-names", *actions, "--context-entries", *context_entries)
    except Refusal:
        # Fail open on the CHECK itself failing (e.g. this identity lacks
        # iam:SimulatePrincipalPolicy, which isn't guaranteed outside company-bootstrap's
        # boundary) - never turn "preflight now also runs for plain profiles" into a new
        # blocker for every plain-profile project that lacks this one meta-permission.
        # A real permission gap in the simulated actions themselves still fails closed below.
        # Real-world gap: this used to leave the employee with no path forward beyond
        # being told to "ask whoever manages this account" - now proactively discovers
        # an already-approved company role (self-service, no admin needed) or prepares
        # the exact admin request, right at the point someone would otherwise be tempted
        # to hand-edit an IAM policy.
        note = ("Could not run the permission simulation itself (this identity may lack iam:SimulatePrincipalPolicy). "
                "This does not confirm permissions are sufficient - only that this check could not run.")
        if not cfg.get("company_role_arn"):
            discovered = discover_company_role(cfg)
            if discovered:
                note += f" A company deployment role already exists ({discovered}) - run `update --company-role-arn {discovered}` yourself to use it, no administrator action needed."
            else:
                note += (f" No company role found yet. If this identity has administrative permissions itself, run "
                         f"`auto-bootstrap-company --patterns {pattern}` to self-serve; otherwise ask your administrator to run: {company_bootstrap_request(cfg, pattern)}")
        if session_note: note = session_note + " " + note
        return {"pattern": pattern, "checked_actions": actions, "result": "SKIPPED_UNAVAILABLE", "note": note}
    denied = sorted({r["EvalActionName"] for r in result.get("EvaluationResults", []) if r.get("EvalDecision") != "allowed"})
    # GIndustries gaps #4/#5: this used to only run when company_role_arn was set, so a
    # plain-profile project (the common case before company-bootstrap is adopted) got
    # zero pre-apply permission checking - a missing or misscoped manually-attached IAM
    # policy only ever surfaced as a partial `terraform apply` failure. Now runs for any
    # identity; the guidance differs because the fix differs (a boundary vs. a policy).
    if denied:
        # Real-world gap: "contact your administrator" with no concrete next step led to
        # someone hand-editing an IAM policy JSON directly instead of using company-
        # bootstrap, which already existed. Never auto-applied - an administrator still
        # has to run the prepared command themselves, through the unchanged, fully-gated
        # pipeline; an employee is never the one touching an IAM policy.
        if cfg.get("company_role_arn"):
            guidance = f"the deployment role's boundary may not cover this pattern yet - ask your administrator to run: {company_bootstrap_request(cfg, pattern)}"
        else:
            discovered = discover_company_role(cfg)
            if discovered:
                guidance = f"a company deployment role already exists ({discovered}) - run `update --company-role-arn {discovered}` yourself to use it instead of this identity's own permissions, no administrator action needed"
            else:
                guidance = (f"no company role found - if this identity has administrative permissions itself, run "
                           f"`auto-bootstrap-company --patterns {pattern}` to self-serve; otherwise ask your administrator to run: {company_bootstrap_request(cfg, pattern)}")
        raise Refusal((session_note + " " if session_note else "") +
                      f"Preflight refused: missing permission(s) for pattern {pattern!r}: {denied}. Contact your administrator - {guidance}.")
    result_dict = {"pattern": pattern, "checked_actions": actions, "result": "ALLOWED"}
    if session_note: result_dict["note"] = session_note
    return result_dict

def trusted_principal_arn_list(value):
    items = csv_list(value)
    require(0 < len(items) <= 20, "Provide 1-20 trusted principal ARNs.")
    for a in items:
        require(bool(PRINCIPAL_ARN.fullmatch(a)), f"Invalid trusted principal ARN: {a}")
    return items

def company_bootstrap_pattern_list(value):
    names = csv_list(value)
    require(bool(names) and all(n in EXECUTABLE_PATTERNS - {"company-bootstrap"} for n in names),
            "Each pattern must be one of the already-executable product patterns (not company-bootstrap itself).")
    return names

def derive_boundary_actions(pattern_names):
    # Union of exactly what the selected patterns' own registered action lists say they
    # need, plus the read-only actions every company-role session uses regardless of
    # pattern - never hand-typed, so this can't silently drift from
    # PATTERN_REQUIRED_ACTIONS as patterns are added or change.
    # s3:ListBucket (kalanestham, confirmed blocker): maybe_adopt_state_bucket's HeadBucket
    # call runs at the top of every project-scoped command regardless of which patterns
    # this role was bootstrapped for - a role bootstrapped for e.g. dynamodb/ecs alone
    # would never get it from the per-pattern lists, so the state bucket would never
    # auto-adopt for that role on any staging/production deploy, silently, forever.
    actions = set().union(*(PATTERN_REQUIRED_ACTIONS.get(n, []) for n in pattern_names)) | \
              {"sts:GetCallerIdentity", "iam:SimulatePrincipalPolicy", "s3:ListBucket"}
    return sorted(actions)

def discover_company_role(cfg):
    # Real-world gap: company-bootstrap already existed, but an employee had to be
    # handed its role ARN out-of-band by an administrator, with no way to discover it
    # themselves - the exact gap that led to someone manually hand-editing an IAM
    # policy instead of using the already-built, already-reviewed mechanism.
    # Deterministic naming convention (never hand-typed - see company-bootstrap's own
    # resource_name), one read-only iam:GetRole call. Best-effort: returns None on any
    # failure, including an identity that can't even call iam:GetRole on itself - that's
    # itself informative (surfaced separately by preflight), not a reason to raise here.
    try:
        name = f"adie-{cfg['account_id']}-company-bootstrap-{cfg['environment']}"
        role = aws(cfg, "iam", "get-role", "--role-name", name).get("Role", {})
        arn = role.get("Arn", "")
        return arn if COMPANY_ROLE_ARN.fullmatch(arn) else None
    except (Refusal, ValueError, KeyError, AttributeError):
        return None

def company_bootstrap_request(cfg, pattern):
    # Orchestrates only the RECONCILIATION REQUEST, never the fix itself - mandatory
    # administrator authorization is never bypassed. Prepares the exact command an
    # administrator runs themselves, through the unchanged, fully-gated company-
    # bootstrap pipeline (prepare-company-bootstrap -> tf-plan -> approve --kind infra
    # -> provision). An employee never edits an IAM policy by hand.
    ident = identity(cfg)
    arn = ident["arn"]
    if PRINCIPAL_ARN.fullmatch(arn):
        return f"prepare-company-bootstrap --trusted-principal-arns {arn} --patterns {pattern}"
    return (f"this identity's caller ARN ({arn}) is an assumed-role session, not the underlying "
            f"IAM role/user ARN company-bootstrap needs as --trusted-principal-arns (often an IAM "
            f"Identity Center permission set's generated role) - have them supply that underlying "
            f"role ARN, then run prepare-company-bootstrap with it and --patterns {pattern}")

def maybe_adopt_company_role(p, cfg):
    # Root-cause fix (GIndustries + CallTheDriver rc5 finding): company-bootstrap already
    # existed, but nothing automatically "resumed" once an administrator ran it - an
    # employee had to remember to come back and run `update --company-role-arn <arn>`
    # themselves. This runs at the top of every project-scoped command (see main()), so
    # simply re-running the exact command that failed picks up a newly-available role
    # with zero employee action. Never overrides an explicitly-configured role; best-
    # effort, never raises - a failed discovery just means "unchanged," not an error.
    if cfg.get("company_role_arn"):
        return cfg
    discovered = discover_company_role(cfg)
    if not discovered:
        return cfg
    updated = validate_config({**cfg, "company_role_arn": discovered})
    p.save("project.json", updated)
    resync_plan_fingerprint(p, updated)
    p.log("COMPANY_ROLE_AUTO_ADOPTED", role_arn=discovered)
    return updated

def resync_plan_fingerprint(p, cfg):
    # A saved plan's config_fingerprint binds it to the cfg that produced it (drift
    # detection in assert_plan). Auto-adopting a role or a discovered state bucket
    # doesn't change what's being deployed, only how it's authorized/stored - without
    # this, the very next command would hit "Project configuration changed: replan.",
    # turning auto-resume back into a manual step and defeating the point of these fixes.
    try: plan = p.get("plan.json")
    except Refusal: return
    p.save("plan.json", {**plan, "config_fingerprint": fingerprint(cfg)})

S3_HEAD_BUCKET_NOT_FOUND_RE = re.compile(r"NoSuchBucket|\(404\)")
S3_HEAD_BUCKET_FORBIDDEN_RE = re.compile(r"AccessDenied(?:Exception)?|is not authorized to perform|\(403\)")

def maybe_adopt_state_bucket(p, cfg):
    # Root-cause fix (company-bootstrap boundary completeness audit): onboarding_status
    # could already DISCOVER a provisioned state bucket read-only, but nothing ever
    # ADOPTED it into project.json - an employee still had to be manually handed the
    # bucket name for every staging/production project, the exact kind of manual
    # handoff this mechanism exists to eliminate. Deterministic naming (never hand-
    # typed), one read-only s3api head-bucket call. Irrelevant for development (local
    # state is fine there - see 01-safety.md), so skipped entirely when not needed.
    # Never overrides an explicitly-configured bucket; best-effort, never raises - a
    # genuinely missing bucket just means "unchanged," not an error.
    #
    # Root-cause fix (kalanestham, confirmed blocker): `aws()` with its default
    # check=True raises a generic Refusal with no stderr detail at all (deliberately -
    # raw stderr can carry secrets), so the old bare try/except here could not tell
    # "bucket doesn't exist yet" (expected, fine to skip silently) apart from a real
    # permission gap (AccessDenied) - both looked identical: "unchanged," with zero
    # visible signal why auto-adoption never happens. HeadBucket is also a bodyless HEAD
    # call, so AWS can't attach a named error code to it even when it wants to - a real
    # AccessDenied here surfaces as a bare "(403)" status, not the "AccessDenied" text
    # every other S3 call in this file returns; NoSuchBucket is likewise sometimes just
    # "(404)". check=False + these HeadBucket-specific regexes classify the two cases:
    # a conclusive not-found stays silent (the common, expected case); anything else
    # (a permission gap or any other unexpected failure) is now logged, not swallowed.
    if cfg.get("state_bucket") or cfg.get("environment") == "development":
        return cfg
    # Root-cause fix (confirmed gap): terraform-state-bootstrap creates the very bucket
    # this function would otherwise adopt - it always runs as local state for itself
    # (see prepare_infra's own comment on this exact invariant), regardless of the
    # project's declared --environment. Without this guard, the first command run on
    # this same project after its own provision() succeeds would adopt its own just-
    # created bucket into its own project.json; if its .tf directory were ever
    # regenerated afterward, prepare_infra would then wire a REMOTE backend pointing
    # this project's own state at the very bucket it manages - permanently
    # contradicting that invariant rather than permanently preventing it. Best-effort:
    # an unreadable/missing plan.json (e.g. before the project's first `plan` call)
    # just means "pattern not yet known," never an error here.
    try:
        if p.get("plan.json").get("pattern") == "terraform-state-bootstrap":
            return cfg
    except Refusal:
        pass
    name = f"adie-{cfg['account_id']}-tfstate-{cfg['environment']}"
    proc = aws(cfg, "s3api", "head-bucket", "--bucket", name, "--expected-bucket-owner", cfg["account_id"], check=False)
    if proc.returncode != 0:
        stderr = proc.stderr or ""
        if not S3_HEAD_BUCKET_NOT_FOUND_RE.search(stderr):
            reason = "permission denied" if S3_HEAD_BUCKET_FORBIDDEN_RE.search(stderr) else "an unexpected error checking for it"
            p.log("STATE_BUCKET_AUTO_ADOPT_SKIPPED", state_bucket=name, reason=reason)
        return cfg
    updated = validate_config({**cfg, "state_bucket": name})
    p.save("project.json", updated)
    resync_plan_fingerprint(p, updated)
    p.log("STATE_BUCKET_AUTO_ADOPTED", state_bucket=name)
    return updated

def maybe_inject_mongodb_atlas_credentials(p, cfg):
    # Centralized config/auth: the mongodbatlas Terraform provider reads its API key
    # only from MONGODB_ATLAS_PUBLIC_KEY/MONGODB_ATLAS_PRIVATE_KEY in the environment
    # (confirmed by reading the module) - today an employee has to `export` these by
    # hand every session. When this project's planned pattern is mongodb-atlas and
    # credentials were previously stored via set-mongodb-atlas-credentials, retrieve
    # them (best-effort, read-only, never raises - a plan that doesn't exist yet, or
    # credentials never stored, both just mean "unchanged") and carry them as ephemeral
    # cfg fields, exactly like resolve_company_session's own _session_* fields - never
    # persisted to project.json, consumed only by clean_env.
    try: pattern = p.get("plan.json").get("pattern")
    except Refusal: return cfg
    if pattern != "mongodb-atlas": return cfg
    pub = retrieve_secret(p, cfg, "mongodb_atlas_public_key")
    priv = retrieve_secret(p, cfg, "mongodb_atlas_private_key")
    if not (pub and priv): return cfg
    return {**cfg, "_mongodb_atlas_public_key": pub, "_mongodb_atlas_private_key": priv}

def _masked_prompt(label):
    # Masked, interactive, local-only input - the same human-only boundary as
    # approve()'s typed challenge or `aws sso login`'s browser step: this must run in
    # the employee's own terminal session. getpass disables terminal echo (nothing is
    # displayed as it's typed) and never touches the agent's conversation at all - the
    # value exists only in this local process's memory, then inside store_secret's
    # encrypt/store call. Employees must never paste a secret into chat with their
    # agent; this is the alternative that makes that unnecessary.
    value = getpass.getpass(f"{label} (input hidden - never sent to your agent): ")
    require(bool(value), f"No value entered for {label}.")
    return value

def set_mongodb_atlas_credentials(p, cfg, credentials_file):
    # Mirrors the ECS pattern's own --secrets-file convention (_parse_secrets_file):
    # the secret value is read from a file the employee controls, never typed as a
    # literal CLI argument (visible in process listings/shell history). When no file is
    # given, prompts interactively instead (masked, local-only - see _masked_prompt) -
    # lower-friction than requiring a JSON file for a one-time setup step.
    if credentials_file:
        path = Path(credentials_file)
        require(path.is_file() and not path.is_symlink(), "--credentials-file must be an existing, non-symlink file.")
        try: doc = json.loads(path.read_text(encoding="utf-8"))
        except ValueError: raise Refusal("--credentials-file does not contain valid JSON.")
        require(isinstance(doc, dict) and set(doc) == {"public_key", "private_key"},
                "--credentials-file must be a JSON object with exactly 'public_key' and 'private_key'.")
        public_key, private_key = doc["public_key"], doc["private_key"]
    else:
        public_key = _masked_prompt("MongoDB Atlas public key")
        private_key = _masked_prompt("MongoDB Atlas private key")
    for name, value in (("public_key", public_key), ("private_key", private_key)):
        require(isinstance(value, str) and 1 <= len(value) <= 256, f"{name} must be a non-empty string under 256 characters.")
    store_secret(p, cfg, "mongodb_atlas_public_key", public_key)
    store_secret(p, cfg, "mongodb_atlas_private_key", private_key)
    p.stage("MONGODB_ATLAS_CREDENTIALS_STORED")
    return {"status": "stored", "backend": _keychain_backend()}

def remove_mongodb_atlas_credentials(p, cfg):
    delete_secret(p, cfg, "mongodb_atlas_public_key")
    delete_secret(p, cfg, "mongodb_atlas_private_key")
    p.stage("MONGODB_ATLAS_CREDENTIALS_REMOVED")
    return {"status": "removed"}

def set_secret(p, cfg, name, credentials_file):
    # Generalizes the store beyond mongodb-atlas to any single-value "required
    # application secret" ADIE's own local process needs (not one a deployed AWS
    # resource needs - those already belong in AWS-native storage via --secrets-file,
    # see ecs_secret_values/prepare_infra's ec2/ecs secrets-file handling). File content
    # is read as-is and only whitespace-trimmed, not JSON-parsed - a single secret has
    # no structure to validate.
    #
    # name is validated here, up front, even though store_secret would also validate it
    # (via SECRET_NAME/_secret_service_name) - an invalid name must never reach the
    # masked-prompt branch below first. Confirmed live: without this, an invalid name
    # with no --credentials-file blocks on a real, uninterruptible getpass.getpass()
    # call before store_secret's own check ever runs, rather than refusing immediately.
    require(bool(SECRET_NAME.fullmatch(name)), f"Invalid secret name: {name!r}.")
    if credentials_file:
        path = Path(credentials_file)
        require(path.is_file() and not path.is_symlink(), "--credentials-file must be an existing, non-symlink file.")
        value = path.read_text(encoding="utf-8").strip()
    else:
        value = _masked_prompt(f"Value for secret {name!r}")
    store_secret(p, cfg, name, value)
    return {"status": "stored", "name": name, "backend": _keychain_backend()}

def remove_secret(p, cfg, name):
    delete_secret(p, cfg, name)
    return {"status": "removed", "name": name}

COMPANY_BOOTSTRAP_OPERATOR_ACTIONS = ["iam:CreatePolicy", "iam:CreateRole", "iam:PutRolePolicy",
                                       "iam:TagPolicy", "iam:TagRole", "iam:GetPolicy", "iam:GetRole",
                                       # Confirmed live: the Terraform AWS provider reads a policy back
                                       # (GetPolicy+GetPolicyVersion) right after CreatePolicy - without
                                       # this, can_self_bootstrap would have reported "yes, self-sufficient"
                                       # for an identity that was about to hit exactly this failure.
                                       # GetRolePolicy added proactively, same reasoning - not yet
                                       # independently confirmed live (aws_iam_role_policy.deploy depends
                                       # on aws_iam_policy.boundary, so apply never got that far).
                                       "iam:GetPolicyVersion", "iam:GetRolePolicy"]
# Widening an already-provisioned boundary (see widen_company_bootstrap_boundary below) never
# calls CreatePolicy/CreateRole/TagPolicy/TagRole at all - it reads the live policy document,
# prunes old versions, and creates a new default version plus the role's matching inline
# policy. Checking the CREATE-time action set here would validate the wrong permissions
# entirely - passing or failing based on actions this operation never performs, while never
# confirming the identity actually has CreatePolicyVersion/ListPolicyVersions/
# DeletePolicyVersion. A real gap an adversarial design review caught before any code shipped.
WIDEN_BOUNDARY_OPERATOR_ACTIONS = ["iam:GetRole", "iam:GetPolicy", "iam:GetPolicyVersion", "iam:ListPolicyVersions",
                                     "iam:DeletePolicyVersion", "iam:CreatePolicyVersion", "iam:PutRolePolicy"]

def can_self_bootstrap(cfg, boundary_actions, operator_actions=COMPANY_BOOTSTRAP_OPERATOR_ACTIONS):
    # "If the authenticated identity already has sufficient administrative permissions,
    # execute the authorized bootstrap automatically" - read-only iam:SimulatePrincipalPolicy
    # check against what running company-bootstrap itself needs, plus everything the new
    # boundary would grant (AWS itself refuses to create a permissions boundary wider than
    # the creator's own effective permissions at apply time anyway - this just answers the
    # question sooner, clearly). Fails CLOSED here, unlike preflight_permissions' fail-open:
    # "can this identity self-serve" is the exact question being asked, so an inconclusive
    # check must mean "no, ask an administrator," never "assume yes." operator_actions is the
    # set of IAM actions the CALLING operation itself performs - defaults to the original
    # create-time set for auto_bootstrap_company; widen_company_bootstrap_boundary passes its
    # own (see WIDEN_BOUNDARY_OPERATOR_ACTIONS) since it performs entirely different IAM calls.
    ident = identity(cfg)
    actions = sorted(set(operator_actions) | set(boundary_actions))
    try:
        result = aws(cfg, "iam", "simulate-principal-policy", "--policy-source-arn", ident["arn"], "--action-names", *actions)
    except Refusal:
        return False
    denied = {r["EvalActionName"] for r in result.get("EvaluationResults", []) if r.get("EvalDecision") != "allowed"}
    return not denied

def auto_bootstrap_company(p, cfg, patterns):
    # "Execute the authorized bootstrap automatically" when this identity can self-serve -
    # orchestrates PREPARATION up to the one mandatory, human-typed approval challenge,
    # never past it. Collapses plan -> prepare-company-bootstrap -> tf-plan into one call
    # so a sufficiently-privileged identity (often the same person who would otherwise be
    # "the administrator") doesn't have to type three separate commands first. Refuses
    # clearly, with the exact administrator request, if this identity cannot self-serve.
    names = company_bootstrap_pattern_list(patterns)
    actions = derive_boundary_actions(names)
    ident = identity(cfg)
    require(bool(PRINCIPAL_ARN.fullmatch(ident["arn"])),
            "This identity's caller ARN is an assumed-role session, not a plain IAM role/user ARN - "
            "auto-bootstrap needs a durable identity to trust, not a temporary session. Ask an "
            f"administrator to run prepare-company-bootstrap with the underlying role/user ARN and --patterns {names[0]} instead.")
    require(can_self_bootstrap(cfg, actions),
            "This identity does not have sufficient permissions to self-serve company-bootstrap. "
            f"Ask your administrator to run: {company_bootstrap_request(cfg, names[0])}")
    require(not p.tf.exists(), "This project directory already has prepared Terraform; use a fresh, "
            "dedicated project directory for company-bootstrap, same as any administrator-run pattern.")
    plan_args = argparse.Namespace(pattern="company-bootstrap", estimate=0.0, priced_on=now().date().isoformat(),
                                    source="https://calculator.aws/", assumptions="company-bootstrap creates no billable resources - IAM policy/role only.")
    plan = plan_object(cfg, inspect(p.root), plan_args)
    p.save("plan.json", plan); p.stage("PLANNED")
    prepare_company_bootstrap(p, cfg, ident["arn"], ",".join(names))
    return prepare_tf_plan(p, cfg)

def onboarding_status(cfg):
    # "Automatically detects whether the account and environment have completed ADIE
    # onboarding" - read-only, informational only; never gates or changes anything itself.
    role_arn = discover_company_role(cfg)
    state_bucket = f"adie-{cfg['account_id']}-tfstate-{cfg['environment']}"
    state_bucket_found = False
    try:
        aws(cfg, "s3api", "head-bucket", "--bucket", state_bucket, "--expected-bucket-owner", cfg["account_id"])
        state_bucket_found = True
    except Refusal:
        state_bucket_found = False
    result = {"account_id": cfg["account_id"], "environment": cfg["environment"],
              "company_role_discovered": bool(role_arn), "company_role_arn": role_arn,
              "terraform_state_bucket_discovered": state_bucket_found,
              "terraform_state_bucket_name": state_bucket if state_bucket_found else None,
              "onboarded": bool(role_arn),
              "note": "Read-only. 'onboarded' reflects whether a company deployment role was found - "
                      "the permission-blocking prerequisite. The state bucket is separately needed only for "
                      "staging/production, and - like the company role - is auto-adopted into the project "
                      "automatically once discoverable; this just reports status."}
    # Root-cause fix (onboarding sequence): "discoverable by name" and "actually
    # assumable" are different facts - a role this project already adopted
    # (company_role_arn configured) can still fail to assume (trust policy, revocation,
    # propagation delay) even though discover_company_role above still finds it by its
    # deterministic name. Surface that distinction explicitly rather than reporting
    # "onboarded: true" with no hint that deployments are currently blocked anyway.
    if cfg.get("_company_session_error"): result["company_session_error"] = cfg["_company_session_error"]
    return result

def deploy_authorization_parameter_name(cfg):
    return f"/adie/{cfg['account_id']}/{cfg['name']}/{cfg['environment']}/deploy-authorization"

def authorize_deployment(p, cfg, branch, max_age_days=90):
    # Standing authorization for routine CI application releases ONLY - never infra or
    # IAM. Deliberately separate from approve()/checked_review()'s single-use, 60-minute
    # mechanism (see those functions): a standing grant is a different shape, not a
    # weaker version of the per-deployment one. The three GitHub Actions release
    # templates are already structurally incapable of creating IAM principals or
    # touching a resource outside what was baked into the file at render time (verified
    # against release-policy.example.json and the templates themselves) - this record
    # only ever gates whether a CI run is allowed to proceed at all. The SSM parameter it
    # writes is the live source of truth the CI role reads; the local file is audit/
    # status bookkeeping only. Deliberately NOT routed through company-bootstrap's
    # PATTERN_REQUIRED_ACTIONS/boundary (which renders with Resource:"*" for every listed
    # action) - the admin grants ssm:PutParameter/GetParameter/DeleteParameter scoped to
    # this one parameter ARN out of band, same as the CI role's own read-only grant.
    require(bool(GIT_BRANCH.fullmatch(branch)) and ".." not in branch, "Invalid branch name.")
    require(isinstance(max_age_days, int) and 0 < max_age_days <= 365, "max_age_days must be between 1 and 365.")
    pattern = current_pattern(p)
    inv = verify_inventory(p, cfg)
    ident = identity(cfg)
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Authorization requires a human interactive terminal; do not automate or pipe input.")
    fp = fingerprint(inv)
    challenge = f"AUTHORIZE DEPLOY {cfg['account_id']} {branch} {fp[:12]}"
    output({"repository": cfg["repository"], "branch": branch, "pattern": pattern, "environment": cfg["environment"],
            "max_age_days": max_age_days,
            "warning": "This authorizes unattended CI deploys of routine application code pushed to this branch, "
                       "until revoked or expired. It never authorizes infrastructure or IAM changes - those still "
                       "require their own fresh approval every time, unchanged."})
    require(input("Human only: type " + challenge + " : ").strip() == challenge, "Authorization declined.")
    record = {"authorized": True, "repository": cfg["repository"], "branch": branch, "pattern": pattern,
              "inventory_fingerprint": fp, "authorized_by": ident["arn"], "authorized_at": now().isoformat(),
              "max_age_days": max_age_days}
    p.save("deployment-authorization.json", record)
    aws(cfg, "ssm", "put-parameter", "--name", deploy_authorization_parameter_name(cfg),
        "--type", "String", "--overwrite", "--value", json.dumps(record))
    p.log("DEPLOYMENT_AUTHORIZED", branch=branch, pattern=pattern)
    return record

def revoke_deployment_authorization(p, cfg):
    # The safe direction, but kept on the same human-typed-challenge footing as every
    # other AWS mutation in this file, for consistency - never special-cased as a
    # "fast kill switch" without being explicitly asked for one.
    pname = deploy_authorization_parameter_name(cfg)
    try:
        current = json.loads(aws(cfg, "ssm", "get-parameter", "--name", pname)["Parameter"]["Value"])
    except (Refusal, ValueError, KeyError):
        raise Refusal("No standing deployment authorization found to revoke.")
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Revocation requires a human interactive terminal; do not automate or pipe input.")
    challenge = f"REVOKE DEPLOY {cfg['account_id']} {current.get('branch', '')}"
    output({"repository": current.get("repository"), "branch": current.get("branch"), "pattern": current.get("pattern")})
    require(input("Human only: type " + challenge + " : ").strip() == challenge, "Revocation declined.")
    updated = {**current, "authorized": False, "revoked_at": now().isoformat()}
    aws(cfg, "ssm", "put-parameter", "--name", pname, "--type", "String", "--overwrite", "--value", json.dumps(updated))
    try: p.p("deployment-authorization.json").unlink()
    except FileNotFoundError: pass
    p.log("DEPLOYMENT_AUTHORIZATION_REVOKED", branch=current.get("branch"))
    return {"revoked": True, "branch": current.get("branch")}

def deployment_authorization_status(cfg):
    # Read-only, informational only - never gates or mutates anything itself. The SSM
    # parameter is the live source of truth that actually gates CI; this just lets a
    # human inspect it without having to remember the raw aws ssm get-parameter call.
    try:
        record = json.loads(aws(cfg, "ssm", "get-parameter", "--name", deploy_authorization_parameter_name(cfg))["Parameter"]["Value"])
    except (Refusal, ValueError, KeyError):
        return {"found": False, "authorized": False, "note": "No standing deployment authorization found for this project/environment."}
    expired = True
    try:
        age_days = (now() - dt.datetime.fromisoformat(record["authorized_at"])).days
        expired = age_days > record.get("max_age_days", 90)
    except (KeyError, ValueError):
        expired = True
    return {**record, "found": True, "authorized": bool(record.get("authorized")) and not expired, "expired": expired}

def prepare_company_bootstrap(p, cfg, trusted_principal_arns, patterns):
    arns = trusted_principal_arn_list(trusted_principal_arns)
    for arn in arns:
        require(f":{cfg['account_id']}:" in arn, "Trusted principal ARNs must belong to the project's own account.")
    names = company_bootstrap_pattern_list(patterns)
    actions = derive_boundary_actions(names)
    return prepare_infra("company-bootstrap", p, cfg, trusted_principal_arns=",".join(arns), boundary_actions=",".join(actions))

def prepare_terraform_state_bootstrap(p, cfg):
    return prepare_infra("terraform-state-bootstrap", p, cfg)

def now(): return dt.datetime.now(dt.timezone.utc)
def digest(data): return hashlib.sha256(data).hexdigest()
def canonical(obj):
    # Leading-underscore top-level dict keys are session-local/transient (e.g. the temporary
    # credentials resolve_company_session() layers onto cfg) and never part of an object's
    # fingerprinted identity - without this, a routine credential refresh would change
    # fingerprint(cfg) and break every stored config_fingerprint drift check.
    if isinstance(obj, dict): obj = {k: v for k, v in obj.items() if not k.startswith("_")}
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
def fingerprint(obj): return digest(canonical(obj))
def filehash(p):
    require(p.is_file() and not p.is_symlink(), f"Unsafe/missing file: {p.name}")
    h = hashlib.sha256()
    with p.open("rb") as f:
        for block in iter(lambda: f.read(1024*1024), b""): h.update(block)
    return h.hexdigest()

def read_json(p):
    require(p.is_file() and not p.is_symlink(), f"Missing or unsafe file: {p.name}")
    return json.loads(p.read_text(encoding="utf-8"))

def write_json(p, obj):
    p.parent.mkdir(parents=True, exist_ok=True)
    require(not p.is_symlink(), f"Unsafe symlink: {p.name}")
    fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=".adie-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f: json.dump(obj, f, indent=2, sort_keys=True); f.write("\n")
        os.replace(tmp, p)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)

def output(obj): print(json.dumps(obj, indent=2, ensure_ascii=True, sort_keys=True))

def clean_env(config=None):
    # Explicit named profile (or explicit temporary session keys), no ambient static
    # keys, role, region or endpoint overrides.
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith(("AWS_", "TF_", "BOTO_", "GIT_CONFIG_"))}
    if config:
        if config.get("_session_access_key_id"):
            env.update(AWS_ACCESS_KEY_ID=config["_session_access_key_id"], AWS_SECRET_ACCESS_KEY=config["_session_secret_access_key"],
                       AWS_SESSION_TOKEN=config["_session_token"], AWS_REGION=config["region"], AWS_DEFAULT_REGION=config["region"],
                       AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
                       TF_IN_AUTOMATION="1", TF_INPUT="0")
        else:
            env.update(AWS_PROFILE=config["profile"], AWS_REGION=config["region"], AWS_DEFAULT_REGION=config["region"],
                       AWS_PAGER="", AWS_CLI_AUTO_PROMPT="off", AWS_IGNORE_CONFIGURED_ENDPOINT_URLS="true",
                       TF_IN_AUTOMATION="1", TF_INPUT="0")
        # Ephemeral, never persisted to project.json - set by
        # maybe_inject_mongodb_atlas_credentials, mirroring _session_access_key_id above.
        if config.get("_mongodb_atlas_public_key"):
            env.update(MONGODB_ATLAS_PUBLIC_KEY=config["_mongodb_atlas_public_key"],
                       MONGODB_ATLAS_PRIVATE_KEY=config["_mongodb_atlas_private_key"])
    return env

TERRAFORM_BIN_NAME = "terraform.exe" if sys.platform == "win32" else "terraform"
ADIE_BIN_DIR = Path.home() / ".adie" / "bin"

# Fallback install locations, checked only when the tool is not already resolvable via
# PATH. Covers the common "just installed, didn't reopen the terminal" case (PATH
# changes do not apply to an already-open shell) without claiming to solve this for
# every tool - only ones with one official, predictable install location. Cross-platform
# entries first (ADIE's own no-admin bootstrap directory - see bootstrap_terraform() -
# and the common ~/.local/bin convention); Windows-only package-manager locations after.
FALLBACK_TOOL_PATHS = {
    "terraform": [str(ADIE_BIN_DIR / TERRAFORM_BIN_NAME), str(Path.home() / ".local" / "bin" / TERRAFORM_BIN_NAME)],
}
WINDOWS_FALLBACK_TOOL_PATHS = {
    "aws": [r"C:\Program Files\Amazon\AWSCLIV2\aws.exe"],
    # GIndustries gap #8: shutil.which() only sees what's on *this* process's inherited
    # PATH - a Terraform installed via a no-admin-rights method (Scoop or chocolatey) is
    # real and usable but invisible to Git Bash/PowerShell until the terminal is reopened.
    "terraform": [str(Path.home() / "scoop" / "shims" / "terraform.exe"), r"C:\ProgramData\chocolatey\bin\terraform.exe"],
}

def locate_tool(name):
    # Returns (path_or_None, found_on_path). A path with found_on_path=False means the
    # tool exists but subprocess.run still needs the full path to execute it reliably.
    found = shutil.which(name)
    if found: return found, True
    for candidate in FALLBACK_TOOL_PATHS.get(name, []):
        if Path(candidate).is_file(): return candidate, False
    if sys.platform == "win32":
        for candidate in WINDOWS_FALLBACK_TOOL_PATHS.get(name, []):
            if Path(candidate).is_file(): return candidate, False
    return None, False

# --- Local encrypted secret storage, OS secure credential store-backed -----------
# Centralized config/auth: "support encrypted storage of authorized credentials and
# application secrets when necessary, with encryption keys protected by the operating
# system's secure credential store." Concrete, current consumer: the mongodb-atlas
# pattern's own API key/secret - the mongodbatlas Terraform provider reads these only
# from MONGODB_ATLAS_PUBLIC_KEY/MONGODB_ATLAS_PRIVATE_KEY in the environment (confirmed
# by reading the actual Terraform module), so today an employee has to `export` them by
# hand every session - clean_env passes any non-AWS_/TF_/BOTO_/GIT_CONFIG_ ambient var
# through unchanged. AWS credentials are deliberately NOT handled here - they already
# live in the AWS CLI's own profile/SSO/STS machinery ADIE already uses (see
# resolve_company_session); this exists only for a secret that has nowhere else to live.
# Zero-dependency by design (pyproject.toml has no pip deps): shells out to each
# platform's own native credential-store tool rather than adding a package.
#   - macOS: the `security` CLI against the real login Keychain - the value never
#     touches a local file at all.
#   - Linux: `secret-tool` (libsecret/GNOME Keyring), if a secret-service session is
#     actually running - common on a desktop, often absent on a headless server. Refuses
#     clearly rather than silently falling back to plaintext when unavailable.
#   - Windows: no native CLI can read a stored credential back out (cmdkey is write-only
#     from the command line), so this uses .NET DPAPI via PowerShell instead - callable
#     with zero extra install. DPAPI encrypts/decrypts bytes with a key tied to the
#     current Windows user's own logon credentials (CurrentUser scope); that key
#     material is managed by Windows itself, never visible to or exportable by ADIE -
#     matching "encryption keys protected by the operating system" in substance, even
#     though the ciphertext (never the plaintext) is written to a local file under
#     .adie/secrets/ (already fully gitignored). Verified end-to-end against a real
#     PowerShell process in this environment (round-tripped a test value through
#     Protect/Unprotect) - not merely assumed, unlike most platform-specific code in
#     this file; the macOS/Linux backends were not independently verified live.
# The secret's own value is never passed as a literal CLI argument anywhere (visible in
# process listings) - always piped via stdin - and never printed, logged, or included
# in any diagnostic.
def _keychain_backend():
    if sys.platform == "win32": return "windows-dpapi"
    if sys.platform == "darwin" and locate_tool("security")[0]: return "macos-keychain"
    if sys.platform.startswith("linux") and locate_tool("secret-tool")[0]: return "linux-secret-tool"
    return None

def _secret_service_name(cfg, name):
    require(bool(SECRET_NAME.fullmatch(name)), f"Invalid secret name: {name!r}.")
    return f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}-{name}"

_DPAPI_ENCRYPT_SCRIPT = ("Add-Type -AssemblyName System.Security; $plain=[Console]::In.ReadToEnd(); "
                          "$bytes=[System.Text.Encoding]::UTF8.GetBytes($plain); "
                          "$enc=[System.Security.Cryptography.ProtectedData]::Protect($bytes,$null,"
                          "[System.Security.Cryptography.DataProtectionScope]::CurrentUser); "
                          "[Convert]::ToBase64String($enc)")
_DPAPI_DECRYPT_SCRIPT = ("Add-Type -AssemblyName System.Security; $b64=[Console]::In.ReadToEnd().Trim(); "
                          "$dec=[System.Security.Cryptography.ProtectedData]::Unprotect([Convert]::FromBase64String($b64),$null,"
                          "[System.Security.Cryptography.DataProtectionScope]::CurrentUser); "
                          "[System.Text.Encoding]::UTF8.GetString($dec)")

def _run_powershell(script, stdin_value, timeout=30):
    tool, _ = locate_tool("powershell")
    require(tool, "powershell.exe not found; cannot access the Windows credential store.")
    try:
        proc = subprocess.run([tool, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                               input=stdin_value, capture_output=True, text=True, timeout=timeout, env=clean_env())
    except subprocess.TimeoutExpired:
        raise Refusal("Windows credential store operation timed out.")
    require(proc.returncode == 0, "Windows credential store operation failed.")
    return proc.stdout.strip()

def store_secret(p, cfg, name, value):
    require(isinstance(value, str) and 1 <= len(value) <= 4096, "Secret value must be a non-empty string under 4096 characters.")
    # Rotation, not just first-time setup: a value already present for this exact name
    # means this call is replacing it, not creating it - the audit trail should say which
    # happened, since "a secret was rotated" and "a secret was set for the first time" are
    # meaningfully different events to review later. Checked before the write, not after,
    # so the rotation flag reflects what was true going in.
    rotated = retrieve_secret(p, cfg, name) is not None
    service = _secret_service_name(cfg, name)
    backend = _keychain_backend()
    if backend == "macos-keychain":
        run(["security", "add-generic-password", "-a", service, "-s", service, "-w", value, "-U"])
    elif backend == "linux-secret-tool":
        tool, _ = locate_tool("secret-tool")
        proc = subprocess.run([tool, "store", "--label", service, "service", service, "account", service],
                               input=value, text=True, capture_output=True, timeout=30, env=clean_env())
        require(proc.returncode == 0, "secret-tool store failed; is a secret-service session (GNOME Keyring/KWallet) running?")
    elif backend == "windows-dpapi":
        cipher = _run_powershell(_DPAPI_ENCRYPT_SCRIPT, value)
        p.dir.mkdir(mode=0o700, exist_ok=True)
        secrets_dir = p.dir / "secrets"; secrets_dir.mkdir(mode=0o700, exist_ok=True)
        path = secrets_dir / f"{service}.enc"
        require(not path.is_symlink(), "Unsafe secret file symlink.")
        # Employees must never hand-edit this file - it's opaque ciphertext anyway, but
        # marking it read-only is a cheap, real nudge against an accidental edit (e.g. in
        # an editor that autosaves), not just a comment nobody reads. Cleared before
        # overwriting on rotation, since this is the one legitimate way this file changes.
        if path.exists(): path.chmod(0o600)
        path.write_text(cipher, encoding="utf-8")
        path.chmod(0o400)
    else:
        raise Refusal("No OS secure credential store is available on this platform (no macOS Keychain, Linux secret-tool, "
                       "or Windows found) - cannot store this secret locally.")
    p.log("SECRET_ROTATED" if rotated else "SECRET_STORED", name=name)  # never the value

def retrieve_secret(p, cfg, name):
    # Best-effort, read-only: any failure (not found, backend unavailable, decrypt
    # error) returns None rather than raising - a missing secret is a normal, expected
    # state (never stored yet), not a reportable error.
    service = _secret_service_name(cfg, name)
    backend = _keychain_backend()
    if backend == "macos-keychain":
        proc = run(["security", "find-generic-password", "-a", service, "-s", service, "-w"], check=False)
        return proc.stdout.strip() if proc.returncode == 0 and (proc.stdout or "").strip() else None
    if backend == "linux-secret-tool":
        tool, _ = locate_tool("secret-tool")
        if not tool: return None
        proc = subprocess.run([tool, "lookup", "service", service, "account", service],
                               capture_output=True, text=True, timeout=30, env=clean_env())
        return proc.stdout.strip() if proc.returncode == 0 and proc.stdout.strip() else None
    if backend == "windows-dpapi":
        path = p.dir / "secrets" / f"{service}.enc"
        if not path.is_file() or path.is_symlink(): return None
        cipher = path.read_text(encoding="utf-8").strip()
        if not cipher: return None
        try: return _run_powershell(_DPAPI_DECRYPT_SCRIPT, cipher)
        except Refusal: return None
    return None

def delete_secret(p, cfg, name):
    service = _secret_service_name(cfg, name)
    backend = _keychain_backend()
    if backend == "macos-keychain":
        run(["security", "delete-generic-password", "-a", service, "-s", service], check=False)
    elif backend == "linux-secret-tool":
        tool, _ = locate_tool("secret-tool")
        if tool: subprocess.run([tool, "clear", "service", service, "account", service],
                                 capture_output=True, text=True, timeout=30, env=clean_env())
    elif backend == "windows-dpapi":
        path = p.dir / "secrets" / f"{service}.enc"
        if path.is_file() and not path.is_symlink():
            path.chmod(0o600)  # read-only (set by store_secret) blocks unlink on Windows
            path.unlink()
    p.log("SECRET_DELETED", name=name)

# Pinned deliberately (not auto-discovered) - every Terraform module here already
# requires ">= 1.10, < 2.0", so any 1.10.x+ patch satisfies it. Bump only when a newer
# release is specifically verified, same discipline as every other hardcoded version
# fact in this file.
TERRAFORM_BOOTSTRAP_VERSION = "1.10.3"
TERRAFORM_BOOTSTRAP_MAX_BYTES = 200 * 1024 * 1024

def _terraform_release_platform():
    if sys.platform == "win32": os_name = "windows"
    elif sys.platform == "darwin": os_name = "darwin"
    elif sys.platform.startswith("linux"): os_name = "linux"
    else: raise Refusal(f"No automatic Terraform install for this platform ({sys.platform}); "
                         f"download manually from https://releases.hashicorp.com/terraform/ and place the binary in {ADIE_BIN_DIR}.")
    machine = platform.machine().lower()
    if machine in ("amd64", "x86_64"): arch = "amd64"
    elif machine in ("arm64", "aarch64"): arch = "arm64"
    else: raise Refusal(f"No automatic Terraform install for this architecture ({machine!r}); "
                         f"download manually from https://releases.hashicorp.com/terraform/ and place the binary in {ADIE_BIN_DIR}.")
    return os_name, arch

def bootstrap_terraform():
    # GIndustries gap #7: Terraform was missing and the user had no admin rights to
    # install it system-wide. Downloads the official HashiCorp release - releases.
    # hashicorp.com is hardcoded, never user-suppliable - checksum-verified against
    # HashiCorp's own published SHA256SUMS before anything is written, and places only
    # the single binary into a user-owned directory; no admin/sudo needed anywhere. Never
    # executes the downloaded file - only locate_tool()'s existing fallback path (above)
    # picks it up afterward, the same way any pre-installed terraform would be found.
    existing, _ = locate_tool("terraform")
    if existing: return {"status": "ALREADY_PRESENT", "path": existing}
    os_name, arch = _terraform_release_platform()
    version = TERRAFORM_BOOTSTRAP_VERSION
    base = f"https://releases.hashicorp.com/terraform/{version}"
    zip_name = f"terraform_{version}_{os_name}_{arch}.zip"
    with urllib.request.urlopen(f"{base}/terraform_{version}_SHA256SUMS", timeout=30) as resp:
        sums_text = resp.read(1024 * 1024).decode("utf-8", "strict")
    expected = next((parts[0] for line in sums_text.splitlines() if len(parts := line.split()) == 2 and parts[1] == zip_name), None)
    require(expected, f"Could not find a published checksum for {zip_name!r}; download manually from {base}/ and verify yourself.")
    with urllib.request.urlopen(f"{base}/{zip_name}", timeout=120) as resp:
        payload = resp.read(TERRAFORM_BOOTSTRAP_MAX_BYTES + 1)
    require(len(payload) <= TERRAFORM_BOOTSTRAP_MAX_BYTES, "Downloaded file unexpectedly large; refusing.")
    require(digest(payload) == expected, "Checksum mismatch - downloaded file does not match HashiCorp's published SHA256SUMS; refusing to install.")
    with zipfile.ZipFile(io.BytesIO(payload)) as zf:
        require(TERRAFORM_BIN_NAME in zf.namelist(), f"Expected {TERRAFORM_BIN_NAME!r} inside the release archive; refusing to extract an unexpected layout.")
        data = zf.read(TERRAFORM_BIN_NAME)
    ADIE_BIN_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = ADIE_BIN_DIR / TERRAFORM_BIN_NAME
    dest.write_bytes(data)
    if sys.platform != "win32": dest.chmod(0o755)
    return {"status": "INSTALLED", "path": str(dest), "version": version,
            "note": "If this isn't picked up immediately, close and reopen your terminal."}

# Bounded failure recovery: a narrow, recognized-transient class of AWS-side failure
# (throttling, service unavailability, a dropped connection) is retried a small capped
# number of times - never a business-judgment refusal, never any other tool's failure
# (git/terraform keep zero retry, exactly as before - this is opt-in per run() call,
# off by default). stderr is inspected only to classify; never echoed anywhere.
AWS_TRANSIENT_ERROR_RE = re.compile(r"Throttling|RequestLimitExceeded|TooManyRequestsException|"
                                     r"ServiceUnavailable|RequestTimeout|Could not connect to the endpoint URL|"
                                     r"Connection reset by peer")
AWS_TRANSIENT_MAX_RETRIES = 3
AWS_TRANSIENT_BACKOFF_SECONDS = 2

def run(args, cwd=None, config=None, timeout=90, retry_transient=False, check=True):
    tool, _ = locate_tool(args[0])
    require(tool, f"Missing tool: {args[0]}. Run doctor.")
    attempts = AWS_TRANSIENT_MAX_RETRIES+1 if retry_transient else 1
    proc=None
    for attempt in range(attempts):
        try:
            proc = subprocess.run([tool, *args[1:]], cwd=cwd, env=clean_env(config), capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            raise Refusal(f"{args[0]} timed out; reconcile before retrying.")
        if proc.returncode == 0 or attempt == attempts-1 or not AWS_TRANSIENT_ERROR_RE.search(proc.stderr or ""):
            break
        time.sleep(AWS_TRANSIENT_BACKOFF_SECONDS*(attempt+1))
    # check=False returns the raw CompletedProcess so a caller can classify stderr
    # itself (e.g. distinguishing "resource not found" from "access denied") instead
    # of collapsing every failure into one generic Refusal - used only by narrow,
    # read-only diagnostic callers; never printed/echoed raw regardless.
    if not check:
        return proc
    # Do not print raw stderr: it may contain credentials, tokens or customer data.
    require(proc.returncode == 0, f"{args[0]} command failed (code {proc.returncode}). Review sanitized local diagnostics; do not retry blindly.")
    return proc.stdout

def aws(cfg, *args, timeout=90, json_result=True, region=None, check=True):
    # region overrides cfg["region"] only for this call; needed for APIs with a fixed
    # endpoint region (e.g. Pricing API is us-east-1/ap-south-1 only, regardless of the
    # region whose prices are being queried).
    # When a company role session is active (cfg["_session_access_key_id"] set by
    # resolve_company_session), omit --profile entirely: passing a named profile on the
    # command line takes precedence over env-var credentials in botocore's own provider
    # chain, which would silently ignore the temporary session and fall back to the
    # operator's base profile instead.
    base = ["aws"] if cfg.get("_session_access_key_id") else ["aws", "--profile", cfg["profile"]]
    result = run([*base, "--region", region or cfg["region"], "--no-cli-pager", "--output", "json", *args],
                 config=cfg, timeout=timeout, retry_transient=True, check=check)
    if not check: return result
    return json.loads(result) if json_result and result.strip() else ({} if json_result else result)

def identity(cfg):
    try:
        response = aws(cfg, "sts", "get-caller-identity")
    except Refusal:
        # An expired SSO session (or any other auth failure) surfaces here, mid-workflow,
        # not just in the standalone check-credentials diagnostic - give the same
        # auth-method-aware guidance here too, so the human knows the one unavoidable
        # thing to do, and re-running this exact command afterward resumes automatically:
        # nothing about the saved plan/review/approval state is touched by an auth failure.
        method = detect_auth_method(cfg["profile"])
        guidance = AUTH_METHOD_GUIDANCE.get(method, AUTH_METHOD_GUIDANCE["unconfigured"]).format(profile=cfg["profile"])
        raise Refusal(f"Could not verify AWS identity for profile {cfg['profile']!r} ({method}). {guidance} "
                       "Run check-credentials to confirm, then retry this exact command - it resumes automatically from here.")
    require(response.get("Account") == cfg["account_id"], "AWS ACCOUNT MISMATCH: stop; confirm authorized profile.")
    arn = response.get("Arn", "")
    require(arn.startswith(("arn:aws:iam::", "arn:aws:sts::")) and not arn.endswith(":root"), "Only commercial AWS non-root identities supported.")
    require(f":{cfg['account_id']}:" in arn, "Caller ARN/account mismatch.")
    ident = {"account_id":response["Account"], "arn":arn, "region":cfg["region"], "profile":cfg["profile"]}
    # Root-cause fix (onboarding sequence): only claim assumed_role_arn when a session
    # was actually resolved (resolve_company_session sets _session_access_key_id) - a
    # configured but unassumable company_role_arn (resolve_company_session now falls
    # back to the base profile rather than blocking, see its own comment) must never be
    # reported as if the role were actually in effect; arn above already correctly
    # reflects whichever identity sts get-caller-identity actually returned.
    if cfg.get("company_role_arn") and cfg.get("_session_access_key_id"):
        ident["assumed_role_arn"] = cfg["company_role_arn"]; ident["session_tags"] = session_tags(cfg)
    if cfg.get("_company_session_error"):
        ident["company_session_error"] = cfg["_company_session_error"]
    return ident

def validate_config(c):
    require(isinstance(c, dict), "Invalid config.")
    for key, regex in [("name", SLUG), ("account_id", ACCOUNT), ("region", REGION), ("profile", PROFILE), ("repository", REPO)]:
        require(isinstance(c.get(key), str) and regex.fullmatch(c[key]), f"Invalid config: {key}.")
    require(c.get("environment") in ("development","staging","production"), "Invalid environment.")
    require(c.get("mode") in ("new","existing"), "Invalid deployment mode.")
    require(c.get("currency") == "USD", "V1 estimates/limits use USD only.")
    require(type(c.get("monthly_limit")) in (int,float) and 0 < c["monthly_limit"] < 1e7, "Enter a positive approved monthly planning limit (USD).")
    if c.get("state_bucket"):
        require(BUCKET.fullmatch(c["state_bucket"]), "Invalid remote state bucket.")
    if c.get("company_role_arn"):
        m = COMPANY_ROLE_ARN.fullmatch(c["company_role_arn"])
        require(m and m[1] == c["account_id"], "Invalid company_role_arn: must be an IAM role ARN in the project's own account.")
    return c

def session_tags(cfg):
    # ABAC: these become aws:PrincipalTag/Project and aws:PrincipalTag/Environment on the
    # assumed session. cfg["name"]/cfg["environment"] are already tightly validated above
    # (SLUG / fixed 3-value enum), so no extra character validation is needed for STS tags.
    return {"Project": cfg["name"], "Environment": cfg["environment"]}

def deterministic_session_name(cfg, role_arn):
    # AWS session names must be 2-64 chars of [\w+=,.@-]. Kept stable per role+project+
    # environment so a refreshed session reaches an identical caller ARN - checked_review's
    # exact "identity()==identity()" match (see checked_review) depends on this not changing
    # across a routine mid-deployment credential refresh.
    basis = fingerprint({"role_arn": role_arn, "project": cfg["name"], "environment": cfg["environment"]})[:32]
    return f"adie-{basis}"

def near_expiry(expiration, skew_seconds=300):
    try: exp = dt.datetime.fromisoformat(str(expiration).replace("Z", "+00:00"))
    except ValueError: return True
    return (exp - now()).total_seconds() <= skew_seconds

def assume_company_role(cfg, role_arn, duration_seconds=3600):
    # Called with the operator's own base profile credentials (cfg here is never the
    # session-augmented variant) - this is the one place ADIE itself mints temporary
    # credentials, always by assuming an already-admin-created, already-approved role;
    # it never creates, attaches or widens any IAM policy.
    tags = session_tags(cfg)
    tag_args = [f"Key={k},Value={v}" for k, v in tags.items()]
    out = aws(cfg, "sts", "assume-role", "--role-arn", role_arn,
              "--role-session-name", deterministic_session_name(cfg, role_arn),
              "--tags", *tag_args, "--duration-seconds", str(duration_seconds))
    creds = out.get("Credentials", {})
    require(all(k in creds for k in ("AccessKeyId", "SecretAccessKey", "SessionToken", "Expiration")),
            "Malformed sts assume-role response.")
    return creds

def company_identity_session(p, cfg):
    cache_name = "session-cache.json"
    if p.p(cache_name).is_file():
        try: cached = p.get(cache_name)
        except Refusal: cached = None
        if cached and cached.get("config_fingerprint") == fingerprint(cfg) and not near_expiry(cached.get("Expiration")):
            return cached
    creds = assume_company_role(cfg, cfg["company_role_arn"])
    record = {**creds, "config_fingerprint": fingerprint(cfg)}
    p.save(cache_name, record)
    p.log("COMPANY_SESSION_ASSUMED", role_arn=cfg["company_role_arn"], session_tags=session_tags(cfg))
    return record

def resolve_company_session(p, cfg):
    # Single chokepoint, called once per CLI invocation right after cfg is loaded (see
    # main()). Everything downstream keeps passing the same cfg dict exactly as before;
    # it just now carries three private, non-persisted keys when a company role is
    # configured. Projects that never set company_role_arn are byte-for-byte unaffected.
    #
    # Root-cause fix (onboarding sequence, confirmed gap): this used to let a failed
    # sts assume-role call (trust policy not yet propagated, revoked, misconfigured)
    # raise straight through the main() chokepoint - which runs before EVERY project-
    # scoped command's own dispatch, including plan (makes zero AWS calls at all) and
    # preflight/onboarding-status (the literal tools for diagnosing exactly this kind of
    # gap). A broken role assumption made it impossible to even run the commands that
    # would tell you the role assumption was broken. Now best-effort, matching the two
    # sibling calls already on this same chokepoint line (maybe_adopt_company_role/
    # maybe_adopt_state_bucket, both already never-raise) - falls back to the operator's
    # own base profile instead. This is safe, not a weakened boundary: checked_review's
    # own identity(cfg)==identity(cfg)-at-review-time re-check is the actual safeguard
    # at the one point that mutates AWS, independent of this function entirely - a
    # fallback to the base profile here just means whatever runs next accurately sees
    # that profile's own (ordinarily much narrower) permissions, which is the correct
    # diagnostic, not a gap for an unprivileged employee to exploit.
    if not cfg.get("company_role_arn"): return cfg
    try:
        creds = company_identity_session(p, cfg)
    except Refusal:
        p.log("COMPANY_SESSION_ASSUME_FAILED", role_arn=cfg["company_role_arn"])
        return {**cfg, "_company_session_error": f"Could not assume configured company_role_arn {cfg['company_role_arn']!r} "
                                                    "(trust policy, propagation delay, or revocation) - running as the "
                                                    "base profile instead; ask an administrator to confirm the role's "
                                                    "trust policy allows this identity."}
    return {**cfg, "_session_access_key_id": creds["AccessKeyId"], "_session_secret_access_key": creds["SecretAccessKey"],
            "_session_token": creds["SessionToken"]}

def _pid_alive(pid):
    # Informational only - the result only ever changes a refusal MESSAGE, never
    # whether the lock is honored, and never auto-removes anything. Returns True/False
    # only when reasonably confident; None ("could not determine") must never be
    # treated as "confirmed stale" by any caller. No dependency (no psutil in this
    # zero-dependency project) - PID reuse after a long-dead process is an accepted,
    # narrow residual risk of any dependency-free liveness check.
    if sys.platform == "win32":
        try:
            out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/FO", "CSV", "/NH"],
                                  capture_output=True, text=True, timeout=5).stdout
        except Exception:
            return None
        try:
            rows = list(csv.reader(io.StringIO(out)))
        except csv.Error:
            return None
        return any(len(row) >= 2 and row[1] == str(pid) for row in rows)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except Exception:
        return None

class Project:
    def __init__(self, root):
        self.root = Path(root).expanduser().resolve()
        require(self.root.is_dir(), "Project directory does not exist.")
        self.dir = self.root / ".adie"
        require(not self.dir.is_symlink(), "Unsafe .adie symlink.")
        self.tf = self.dir / "terraform-static"
        require(not self.tf.is_symlink(), "Unsafe Terraform directory symlink.")
    @contextmanager
    def lock(self):
        self.dir.mkdir(mode=0o700,exist_ok=True)
        path=self.dir/"operation.lock"
        try: path.mkdir(mode=0o700)
        except FileExistsError:
            detail=""
            try: info=read_json(path/"info.json")
            except Refusal: info={}
            if info.get("pid") is not None:
                alive=_pid_alive(info["pid"])
                who=f" Held by PID {info['pid']} ({info.get('command','unknown command')}), started {info.get('started_at','an unknown time')}."
                if alive is True: detail=who+" That process still appears to be running."
                elif alive is False: detail=who+" That process no longer appears to be running - this looks stale, but an administrator must still manually confirm (no terraform process is actually touching this project) before removing .adie/operation.lock themselves."
                else: detail=who+" Could not determine whether that process is still running."
            raise Refusal("Another operation or stale operation lock exists."+detail+" Reconcile with administrator; never remove it blindly.")
        write_json(path/"info.json",{"pid":os.getpid(),"command":" ".join(sys.argv),"started_at":now().isoformat()})
        try: yield
        finally:
            try: (path/"info.json").unlink()
            except FileNotFoundError: pass
            path.rmdir()
    def p(self,n): return self.dir/n
    def config(self): return validate_config(read_json(self.p("project.json")))
    def save(self,n,obj): write_json(self.p(n),obj)
    def get(self,n): return read_json(self.p(n))
    def log(self, event, **kw):
        # No arbitrary command output, credentials or secret values.
        path=self.p("audit.jsonl")
        require(not path.is_symlink(), "Unsafe audit symlink.")
        prev=""
        if path.is_file():
            lines=[l for l in path.read_text(encoding="utf-8").splitlines() if l.strip()]
            if lines:
                try: prev=json.loads(lines[-1]).get("hash","")
                except ValueError: prev=""
        entry={"at":now().isoformat(),"event":event,**kw,"prev":prev}
        entry["hash"]=fingerprint(entry)
        with path.open("a",encoding="utf-8") as f: f.write(json.dumps(entry,sort_keys=True)+"\n")
    def stage(self,n, **kw):
        self.save("state.json",{"stage":n,"at":now().isoformat(),**kw}); self.log(n,**kw)

def verify_audit_chain(p):
    # Local tamper-evidence only: detects edits/reordering of audit.jsonl, not a substitute for a remote/immutable sink.
    path=p.p("audit.jsonl")
    if not path.is_file(): return {"entries":0,"intact":True}
    prev=""; n=0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip(): continue
        n+=1
        try:
            entry=json.loads(line)
            claimed=entry["hash"]; check={k:v for k,v in entry.items() if k!="hash"}
            ok=entry.get("prev")==prev and fingerprint(check)==claimed
        except (ValueError,KeyError): ok=False
        if not ok: return {"entries":n,"intact":False,"broken_at":n}
        prev=claimed
    return {"entries":n,"intact":True}

DATABASE_LABELS={"MongoDB","PostgreSQL","MySQL","Redis","SQLite"}
INTEGRATION_LABELS={"Stripe","Twilio","SendGrid","Auth0","Firebase","Elasticsearch","AWS SDK","LLM integration"}

def inspect(root):
    found=[]; frameworks=set(); databases=set(); integrations=set(); env_names=set(); count=0; truncated=False
    buckets={"frameworks":frameworks,"databases":databases,"integrations":integrations}
    def bucket_for(label):
        if label in DATABASE_LABELS: return "databases"
        if label in INTEGRATION_LABELS: return "integrations"
        return "frameworks"
    for d, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = sorted(x for x in dirs if x not in SKIP and not x.startswith(".") and not (Path(d)/x).is_symlink())
        for name in sorted(files):
            count+=1
            if count>6000: truncated=True; break
            p=Path(d)/name
            if p.is_symlink(): continue
            rel=p.relative_to(root).as_posix()
            if name in ("package.json","requirements.txt","pyproject.toml","Dockerfile","compose.yml","docker-compose.yml","docker-compose.yaml","serverless.yml","template.yaml","pom.xml","go.mod","Cargo.toml","index.html","Gemfile","composer.json","manage.py","schema.prisma","main.tf","cdk.json","Chart.yaml") or name.startswith(("next.config.","vite.config.")):
                found.append(rel)
                if name=="Dockerfile": frameworks.add("Docker")
                if name=="index.html": frameworks.add("HTML")
                if name.startswith("next.config."): frameworks.add("Next.js")
                if name.startswith("vite.config."): frameworks.add("Vite")
                if name in ("serverless.yml","template.yaml"): frameworks.add("Serverless")
                if name=="manage.py": frameworks.add("Django")
                if name=="pom.xml": frameworks.add("Java")
                if name=="go.mod": frameworks.add("Go")
                if name=="Cargo.toml": frameworks.add("Rust")
                if name=="Gemfile": frameworks.add("Ruby")
                if name=="composer.json": frameworks.add("PHP")
                if name in ("package.json","requirements.txt","pyproject.toml","schema.prisma") and p.stat().st_size<300000:
                    if name=="package.json":
                        try:
                            obj=json.loads(p.read_text(encoding="utf-8"))
                            deps=set(obj.get("dependencies",{}))|set(obj.get("devDependencies",{}))
                            for dep,label in {"next":"Next.js","react":"React","vite":"Vite","express":"Express","@nestjs/core":"NestJS","vue":"Vue","@angular/core":"Angular","mongoose":"MongoDB","mongodb":"MongoDB","pg":"PostgreSQL","mysql2":"MySQL","redis":"Redis",
                                               "stripe":"Stripe","twilio":"Twilio","@sendgrid/mail":"SendGrid","auth0":"Auth0","firebase":"Firebase","@elastic/elasticsearch":"Elasticsearch","aws-sdk":"AWS SDK","@aws-sdk/client-s3":"AWS SDK","openai":"LLM integration"}.items():
                                if dep in deps: buckets[bucket_for(label)].add(label)
                            frameworks.add("Node.js")
                        except (ValueError,TypeError,AttributeError): pass
                    else:
                        s=p.read_text(encoding="utf-8",errors="replace").lower()
                        for needle,label in {"fastapi":"FastAPI","django":"Django","flask":"Flask","torch":"PyTorch","tensorflow":"TensorFlow","psycopg":"PostgreSQL","postgresql":"PostgreSQL","pymongo":"MongoDB","mysql":"MySQL","redis":"Redis","sqlite":"SQLite","openai":"LLM integration","boto3":"AWS SDK",
                                              "stripe":"Stripe","twilio":"Twilio","sendgrid":"SendGrid","auth0":"Auth0","firebase":"Firebase","elasticsearch":"Elasticsearch"}.items():
                            if re.search(r"\b"+needle+r"\b",s): buckets[bucket_for(label)].add(label)
            # Only example-variable NAMES; do not read real .env.
            if name in (".env.example",".env.sample","env.example") and p.stat().st_size<100000:
                for line in p.read_text(encoding="utf-8",errors="replace").splitlines():
                    match=re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=",line)
                    if match: env_names.add(match.group(1))
        if truncated: break
    return {"frameworks":sorted(frameworks),"database_hints":sorted(databases),"integrations":sorted(integrations),"manifest_paths":sorted(found),
            "example_env_names":sorted(env_names),"scan_truncated":truncated,"note":"Heuristic only; verify runtime, ports, workers, storage, build/output, migrations and traffic."}

def recommendation(info):
    f=set(info["frameworks"]); d=set(info["database_hints"])
    if f & {"PyTorch","TensorFlow"}: return ["SageMaker or EC2 GPU for model workloads; benchmark compute", "CPU ECS for lightweight inference if appropriate"]
    if f & {"Serverless"}: return ["Lambda + API Gateway; verify timeout, package size, state and workloads", "ECS if long-running"]
    if f & {"Next.js","FastAPI","Django","Flask","Express","NestJS","Java","Go","Rust","PHP","Ruby","Docker"} or d:
        return ["Containerized ECS Fargate + ALB; managed database where appropriate", "Lightsail/EC2 for small budgets with explicit ops ownership", "Amplify for supported Next.js frontend only"]
    if f & {"HTML","React","Vue","Angular","Vite"}: return ["S3 + CloudFront for verified static output only", "Amplify managed hosting"]
    return ["Unknown runtime: confirm application architecture before recommending services"]

def plan_object(cfg, info, args):
    require(args.estimate >= 0 and args.estimate <= cfg["monthly_limit"], "Estimate exceeds approved planning limit or is invalid.")
    try: date=dt.date.fromisoformat(args.priced_on)
    except ValueError: raise Refusal("Use ISO price evidence date YYYY-MM-DD.")
    require(0 <= (now().date()-date).days <= 30, "Price evidence must be no older than 30 days.")
    require(args.source.startswith(("https://calculator.aws/","https://aws.amazon.com/","https://docs.aws.amazon.com/")),"Use official AWS cost evidence URL.")
    require(len(args.assumptions.strip())>=20,"Record workload assumptions and recurring charges.")
    if args.pattern=="static":
        require(cfg["mode"]=="new", "Existing infrastructure: guided only, no automatic adoption.")
        require(not info["scan_truncated"], "Discovery incomplete; inspect manually.")
        require(not(set(info["frameworks"]) & {"Next.js","FastAPI","Django","Flask","Express","NestJS","Java","Go","PHP","Ruby","Rust","Serverless","Docker","TensorFlow","PyTorch"}) and not info["database_hints"], "Static automatic pattern refused: detected runtime/database. Use guided planning or independently isolate static frontend.")
        require(set(info["frameworks"]) & {"HTML","React","Vite","Vue","Angular"}, "Static output not detected.")
    if args.pattern=="ecs":
        require(cfg["mode"]=="new", "Existing infrastructure: guided only, no automatic adoption.")
        require(not info["scan_truncated"], "Discovery incomplete; inspect manually.")
        require(bool(set(info["frameworks"]) & {"Docker","Next.js","FastAPI","Django","Flask","Express","NestJS","Java","Go","PHP","Ruby","Rust"}),
                "ECS pattern refused: no containerizable server runtime or Dockerfile detected.")
    if args.pattern=="ec2":
        require(cfg["mode"]=="new", "Existing infrastructure: guided only, no automatic adoption.")
        require(not info["scan_truncated"], "Discovery incomplete; inspect manually.")
        require(bool(set(info["frameworks"]) & {"Docker","Next.js","FastAPI","Django","Flask","Express","NestJS","Java","Go","PHP","Ruby","Rust"}),
                "EC2 pattern refused: no server runtime detected; a purely static site should use the static pattern instead.")
    if args.pattern=="lightsail":
        require(cfg["mode"]=="new", "Existing infrastructure: guided only, no automatic adoption.")
        require(not info["scan_truncated"], "Discovery incomplete; inspect manually.")
        require(bool(set(info["frameworks"]) & {"Docker","Next.js","FastAPI","Django","Flask","Express","NestJS","Java","Go","PHP","Ruby","Rust"}),
                "Lightsail pattern refused: no server runtime detected; a purely static site should use the static pattern instead.")
    if args.pattern=="amplify":
        require(cfg["mode"]=="new", "Existing infrastructure: guided only, no automatic adoption.")
        require(not info["scan_truncated"], "Discovery incomplete; inspect manually.")
        require(bool(set(info["frameworks"]) & {"Next.js","HTML","React","Vue","Angular","Vite"}),
                "Amplify pattern refused: no supported frontend framework detected.")
    if args.pattern in ("dynamodb","rds-postgres","lambda","mongodb-atlas","bedrock-access","eks","cost-alerts"):
        require(cfg["mode"]=="new", "Existing infrastructure: guided only, no automatic adoption.")
        require(not info["scan_truncated"], "Discovery incomplete; inspect manually.")
    return {"config_fingerprint":fingerprint(cfg),"pattern":args.pattern,"recommendations":recommendation(info),
            "inspection":info,"cost":{"estimate_usd":args.estimate,"limit_usd":cfg["monthly_limit"],"priced_on":args.priced_on,"source":args.source,"assumptions":args.assumptions,"warning":"Planning estimate, not a cap or verified bill."},"created":now().isoformat()}

def assert_plan(proj,cfg):
    plan=proj.get("plan.json")
    require(plan["config_fingerprint"]==fingerprint(cfg),"Project configuration changed: replan.")
    try: age=(now().date()-dt.date.fromisoformat(plan["cost"]["priced_on"])).days
    except ValueError: raise Refusal("Invalid pricing date.")
    require(0<=age<=30 and 0<=plan["cost"]["estimate_usd"]<=cfg["monthly_limit"],"Cost evidence expired or above limit.")
    require(plan["pattern"] in EXECUTABLE_PATTERNS and cfg["mode"]=="new","No executable path for this plan.")
    return plan

def pattern_spec(pattern):
    require(pattern in PATTERNS,"Unknown deployment pattern.")
    return PATTERNS[pattern]

def template_files(pattern,tf):
    spec=pattern_spec(pattern)
    require(tf.is_dir() and not tf.is_symlink(), "Prepare Terraform first.")
    # Include .terraform.lock.hcl and every root config/variable file; disallow unexpected config from agents.
    extra_templates=spec.get("extra_templates",{})
    files={}
    for p in sorted(tf.iterdir()):
        if p.name.endswith((".tf",".tf.json",".tfvars",".tfvars.json",".hcl")) or p.name in extra_templates:
            require(p.is_file() and not p.is_symlink(),"Unsafe Terraform file.")
            require(p.name in spec["files"] or p.name in extra_templates,"Unexpected Terraform configuration file.")
            files[p.name]=filehash(p)
    require(files.get("main.tf")==filehash(spec["template"]),"Template modified; require administrator review outside V1.")
    for name,source in extra_templates.items():
        require(files.get(name)==filehash(source),f"Template modified: {name!r}; require administrator review outside V1.")
    return files

def tf_run(proj,cfg,*args,timeout=600):
    return run(["terraform","-chdir="+str(proj.tf),*args],config=cfg,timeout=timeout)

def check_changes(doc,allowed_types=None):
    types=allowed_types if allowed_types is not None else set().union(*(spec["types"] for spec in PATTERNS.values()))
    allowed=[]
    for entry in doc.get("resource_changes",[]):
        actions=entry.get("change",{}).get("actions",[])
        if entry.get("mode")=="data":
            require(actions in (["read"],["no-op"]),"Unexpected data action.")
            continue
        require(entry.get("mode")=="managed" and entry.get("type") in types and actions in (["create"],["no-op"]),"Plan contains unsupported change; no deletion, replacement or update allowed.")
        if actions==["create"]: allowed.append(entry["address"])
    require(bool(allowed),"No new resource creation; existing or already applied. Reconcile first.")
    return sorted(allowed)

def backend_text(cfg):
    return ('terraform {\n  backend "s3" {\n'
            +f'    bucket = "{cfg["state_bucket"]}"\n'
            +f'    key = "adie/{cfg["name"]}/{cfg["environment"]}/terraform.tfstate"\n'
            +f'    region = "{cfg["region"]}"\n'
            +'    encrypt = true\n    use_lockfile = true\n'
            +f'    allowed_account_ids = ["{cfg["account_id"]}"]\n'
            +'  }\n}\n')

def verify_state_bucket(cfg):
    if not cfg.get("state_bucket"): return
    b=cfg["state_bucket"]
    args=("--bucket",b,"--expected-bucket-owner",cfg["account_id"])
    block=aws(cfg,"s3api","get-public-access-block",*args).get("PublicAccessBlockConfiguration",{})
    require(all(block.get(k) is True for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")),"State bucket is missing public access controls.")
    require(aws(cfg,"s3api","get-bucket-versioning",*args).get("Status")=="Enabled","State bucket versioning required.")
    encryption=aws(cfg,"s3api","get-bucket-encryption",*args)
    require(bool(encryption.get("ServerSideEncryptionConfiguration",{}).get("Rules")),"State bucket encryption required.")
    loc=aws(cfg,"s3api","get-bucket-location",*args).get("LocationConstraint") or "us-east-1"
    require(loc==cfg["region"],"State bucket must be in configured region.")
    # Admin must independently audit key access and bucket policy.

def prepare_infra(pattern,p,cfg,**opts):
    spec=pattern_spec(pattern)
    assert_plan(p,cfg)
    require(not p.tf.exists(),"Terraform directory already exists; inspect/reconcile, do not overwrite.")
    # GIndustries gap #6: refuse clearly with a concrete next step rather than leaving
    # staging/production silently blocked with no path forward - ask an administrator to
    # either run the terraform-state-bootstrap pattern (see ADMIN-GUIDE.md) or hand over
    # an already-provisioned encrypted remote state bucket. Never silently fall back to
    # development - that's a human workaround this message should prevent. terraform-
    # state-bootstrap itself is exempt: it creates that very bucket, so it cannot be
    # required to already have one - it always runs as local state for itself.
    require(pattern=="terraform-state-bootstrap" or cfg["environment"]=="development" or cfg.get("state_bucket"),
            "Staging/production require an administrator-provisioned encrypted remote state bucket. "
            "Ask your administrator to provision one (see docs/ADMIN-GUIDE.md) and pass it via --state-bucket; "
            "do not switch --environment to development as a workaround.")
    # GIndustries gaps #4/#5 are closed one step later, in prepare_tf_plan() below - that
    # step already requires a working AWS identity unconditionally (identity(cfg) is
    # called there regardless of company_role_arn) and is mandatory before any apply, so
    # running preflight there catches the same problem without making this earlier, purely
    # local preparation step depend on live AWS access too.
    name=spec["resource_name"](cfg)
    require(BUCKET.fullmatch(name),"Generated resource name invalid; use shorter project name.")
    p.tf.mkdir(parents=True)
    shutil.copyfile(spec["template"],p.tf/"main.tf")
    for extra_name,extra_source in spec.get("extra_templates",{}).items():
        shutil.copyfile(extra_source,p.tf/extra_name)
    values=spec["fixed_vars"](cfg,name)
    for key,(cast,typ) in spec.get("required_vars",{}).items():
        require(key in opts and opts[key] not in (None,"",[]),f"Missing required input: {key}.")
        values[key]=cast(opts[key]); require(type(values[key]) is typ,f"Invalid input: {key}.")
    for key,(cast,typ,default) in spec.get("opt_vars",{}).items():
        values[key]=cast(opts.get(key,default)); require(type(values[key]) is typ,f"Invalid input: {key}.")
    write_json(p.tf/"values.auto.tfvars.json",values)
    if cfg.get("state_bucket"):
        # State bucket must already exist, restricted, encrypted and versioned, in target region/account.
        (p.tf/"backend.tf").write_text(backend_text(cfg),encoding="utf-8")
    p.stage(f"{pattern.upper()}_PREPARED",resource_name=name,pattern=pattern)
    return {"terraform_directory":str(p.tf),"bucket":name,"resource_name":name,"state":"remote" if cfg.get("state_bucket") else "local sandbox only"}

def prepare_static(p,cfg,spa,domain_name="",hosted_zone_id=""):
    return prepare_infra("static",p,cfg,spa=spa,domain_name=domain_name,hosted_zone_id=hosted_zone_id)

def verify_infra_inputs(pattern,p,cfg):
    spec=pattern_spec(pattern)
    files=template_files(pattern,p.tf)
    v=read_json(p.tf/"values.auto.tfvars.json")
    name=spec["resource_name"](cfg)
    expected=spec["fixed_vars"](cfg,name)
    required=spec.get("required_vars",{}); optional=spec.get("opt_vars",{})
    require(all(v.get(k)==val for k,val in expected.items()) and set(v)==set(expected)|set(required)|set(optional),"Terraform variables do not match project.")
    require(all(type(v[k]) is t for k,(_,t) in required.items()),"Terraform variables do not match project.")
    require(all(type(v[k]) is t for k,(_,t,_d) in optional.items()),"Terraform variables do not match project.")
    backend=p.tf/"backend.tf"
    require(backend.exists()==bool(cfg.get("state_bucket")),"Backend configuration mismatch.")
    if backend.exists():
        require(backend.read_text(encoding="utf-8")==backend_text(cfg),"Unexpected backend configuration.")
    return files

def verify_tf_inputs(p,cfg):
    return verify_infra_inputs("static",p,cfg)

def prepare_tf_plan(p,cfg):
    plan=assert_plan(p,cfg)
    # Root-cause fix (onboarding sequence): resolve_company_session now falls back to
    # the base profile rather than blocking every command (see its own comment) - but
    # a mutating path must never silently proceed under an unintended fallback identity
    # just because the chokepoint let it through. Refuse clearly here, before a review
    # is ever created under the wrong identity, rather than only discovering this later
    # via checked_review's generic "Identity changed." at provision time.
    if cfg.get("_company_session_error"): raise Refusal(cfg["_company_session_error"])
    ident=identity(cfg); pattern=plan["pattern"]; verify_infra_inputs(pattern,p,cfg)
    # Root-cause fix (GIndustries + CallTheDriver rc5 finding): preflight's result used
    # to be discarded here - a SKIPPED_UNAVAILABLE check looked identical to ALLOWED to
    # whoever ran tf-plan, since neither raised and neither was ever shown. Capture it
    # and surface it in this command's own result, so "the check couldn't even run" is
    # visible immediately, not silently treated as "permissions are fine."
    permission_check=preflight_permissions(cfg,pattern)
    verify_state_bucket(cfg)
    # Centralized config/auth: fail fast and clearly here, before terraform ever runs,
    # rather than letting it fail deep inside a terraform subprocess call with an opaque
    # provider-authentication error - the same "clear guidance before a cryptic failure"
    # standard preflight_permissions already applies to AWS permissions. Checks both the
    # ephemeral cfg field maybe_inject_mongodb_atlas_credentials would have already set
    # (credentials stored locally) and the ambient environment (an employee who still
    # prefers exporting the env vars by hand) - either is sufficient.
    if pattern=="mongodb-atlas" and not (cfg.get("_mongodb_atlas_public_key") or os.environ.get("MONGODB_ATLAS_PUBLIC_KEY")):
        raise Refusal("MongoDB Atlas credentials are not available - run `set-mongodb-atlas-credentials` yourself "
                       "(prompts for the public/private key interactively, input hidden; never paste them into "
                       "chat with your agent) and retry.")
    tf_run(p,cfg,"init","-input=false","-no-color")
    tf_run(p,cfg,"validate","-no-color")
    tf_run(p,cfg,"plan","-input=false","-no-color","-out=approved.tfplan")
    filehash(p.tf/"approved.tfplan")
    doc=json.loads(tf_run(p,cfg,"show","-json","approved.tfplan"))
    changes=check_changes(doc,pattern_spec(pattern)["types"])
    # Root-cause fix (kalanestham, manual resume path): check_changes() above only ever
    # confirms Terraform's OWN state has no record of these resources yet - it says
    # nothing about whether AWS already does, which is exactly what a prior ambiguous
    # apply (AWS created it, Terraform's state never recorded it) leaves out of sync.
    # Catch this here, before a human ever types an approval for a plan that would be
    # refused anyway - provision() re-verifies this again, authoritatively, right before
    # the actual apply, so this is early friendly feedback, not the only guard.
    refusal=_refuse_if_resources_not_confirmed_absent(cfg,set(changes),prior_attempt=apply_attempted_before(p))
    require(refusal is None,refusal or "")
    record={"kind":"infra","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),"files":verify_infra_inputs(pattern,p,cfg),"plan_file_sha256":filehash(p.tf/"approved.tfplan"),"changes":changes,"cost":plan["cost"],"created":now().isoformat()}
    p.save("infra-review.json",record); p.stage("INFRA_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"permission_check":permission_check,
            "warning":"Inspect full plan in trusted terminal; local record is not authorization."}

def safe_relative(p,root):
    rel=p.relative_to(root).as_posix()
    require(not any(part.startswith(".") for part in Path(rel).parts) and not any(ord(c)<32 for c in rel),"Hidden/control-character artifact path rejected.")
    require(not re.search(r"(?i)(?:^|/)(?:credentials|secrets?)(?:[./]|$)|\.(?:pem|key|p12|tfstate|tfplan|sqlite|db|map)$",rel),"Potential sensitive artifact rejected.")
    return rel

def manifest(root,required_entry="index.html"):
    require(root.is_dir() and not root.is_symlink(),"Invalid artifact root.")
    entries={}; total=0
    for d,dirs,files in os.walk(root,followlinks=False):
        for n in dirs:
            path=Path(d)/n; require(not path.is_symlink(),"Artifact symlink rejected."); safe_relative(path,root)
        for n in files:
            path=Path(d)/n; require(path.is_file() and not path.is_symlink(),"Nonregular or symlink artifact rejected.")
            rel=safe_relative(path,root); size=path.stat().st_size; total+=size
            require(size<=25*1024*1024 and total<=250*1024*1024 and len(entries)<5000,"Artifact exceeds V1 size limits.")
            data=path.read_bytes(); require(not PROTECTED.search(data),"Possible credential/private key in artifact; review and rebuild.")
            entries[rel]={"sha256":digest(data),"size":size}
    if required_entry:
        require(required_entry in entries and entries[required_entry]["size"]>0,f"Artifact must contain nonempty {required_entry}.")
    else:
        require(bool(entries),"Artifact must contain at least one file.")
    return dict(sorted(entries.items()))

def artifact_path(p,value):
    raw=Path(value)
    target=(p.root/raw) if not raw.is_absolute() else raw
    require(not target.is_symlink(),"Artifact symlink rejected.")
    for parent in target.parents:
        if parent == p.root: break
        require(not parent.is_symlink(),"Artifact ancestor symlink rejected.")
    target=target.resolve()
    require(target.is_relative_to(p.root) and target!=p.root and not target.is_relative_to(p.dir),"Use a dedicated build-output directory inside project, not its root or .adie.")
    return target

def verify_static_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    b=inv["bucket"]; d=inv["distribution_id"]
    require(b==f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}" and re.fullmatch(r"[A-Z0-9]{5,25}",d),"Unexpected resource identifiers.")
    tags=aws(cfg,"s3api","get-bucket-tagging","--bucket",b,"--expected-bucket-owner",cfg["account_id"])
    tag={t["Key"]:t["Value"] for t in tags.get("TagSet",[])}
    require(tag.get("ADIEProject")==cfg["name"] and tag.get("Environment")==cfg["environment"],"Bucket tags mismatch.")
    block=aws(cfg,"s3api","get-public-access-block","--bucket",b,"--expected-bucket-owner",cfg["account_id"]).get("PublicAccessBlockConfiguration",{})
    require(all(block.get(k) is True for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")),"Public access protection incomplete.")
    version=aws(cfg,"s3api","get-bucket-versioning","--bucket",b,"--expected-bucket-owner",cfg["account_id"])
    require(version.get("Status")=="Enabled","Bucket versioning required.")
    dist=aws(cfg,"cloudfront","get-distribution","--id",d).get("Distribution",{})
    require(dist.get("ARN")==f"arn:aws:cloudfront::{cfg['account_id']}:distribution/{d}","Distribution account mismatch.")
    require(dist.get("DomainName")==inv["domain"] and re.fullmatch(r"[a-z0-9]+\.cloudfront\.net",inv["domain"]),"CloudFront domain mismatch.")
    dc=dist.get("DistributionConfig",{}); origins=dc.get("Origins",{}).get("Items",[])
    require(any(o.get("DomainName","").startswith(b+".s3.") and o.get("OriginAccessControlId") for o in origins),"CloudFront origin mismatch.")
    require(dc.get("Enabled") is True and dist.get("Status")=="Deployed","CloudFront not ready.")
    return inv

def prepare_static_release(p,cfg,artifact):
    plan=assert_plan(p,cfg); ident=identity(cfg); inv=verify_inventory(p,cfg); path=artifact_path(p,artifact)
    files=manifest(path)
    record={"kind":"release","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),"inventory":fingerprint(inv),"artifact":path.relative_to(p.root).as_posix(),"files":files,"cost":plan["cost"],"created":now().isoformat()}
    p.save("release-review.json",record); p.stage("RELEASE_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"warning":"Review artifact for any sensitive content. Publishing replaces matching keys; old keys retained."}

def approve(p,cfg,kind):
    assert_plan(p,cfg); r=p.get(kind+"-review.json"); ident=identity(cfg)
    require(r["config"]==fingerprint(cfg) and r["identity"]==ident,"Review identity or config changed.")
    require(sys.stdin.isatty() and sys.stdout.isatty(),"Approval requires human interactive terminal; do not automate or pipe input.")
    fp=fingerprint(r); challenge=f"APPROVE {kind.upper()} {cfg['account_id']} {fp[:12]}"
    output({"kind":kind,"account":cfg["account_id"],"region":cfg["region"],"environment":cfg["environment"],"cost":r["cost"],"fingerprint":fp,"changes":r.get("changes"),"artifact":r.get("artifact"),"file_count":len(r.get("files",{}))})
    require(input("Human only: type "+challenge+" : ").strip()==challenge,"Approval declined.")
    p.save(kind+"-approval.json",{"review":fp,"approved_at":now().isoformat(),"nonce":secrets.token_hex(16)})
    p.log("LOCAL_APPROVAL_RECORDED",kind=kind,fingerprint=fp)
    if kind=="deploy":
        # One typed challenge covers both the infra plan and the release reviewed
        # alongside it - infra-review.json already exists on disk from prepare_deploy's
        # call to prepare_tf_plan, so its approval can be synthesized immediately; the
        # release approval can only be synthesized later, in deploy_all(), once real
        # inventory exists and the actual release review can be built against it.
        infra_review=p.get("infra-review.json")
        require(fingerprint(infra_review)==r["infra"],"Infra review changed since this deploy was reviewed; prepare-deploy again.")
        infra_fp=fingerprint(infra_review)
        p.save("infra-approval.json",{"review":infra_fp,"approved_at":now().isoformat(),"nonce":secrets.token_hex(16)})
        p.log("LOCAL_APPROVAL_RECORDED",kind="infra",fingerprint=infra_fp)
    return {"approved":kind,"expires_in_minutes":60}

def checked_review(p,cfg,kind):
    plan=assert_plan(p,cfg); r=p.get(kind+"-review.json"); a=p.get(kind+"-approval.json")
    require(r["kind"]==kind and r["config"]==fingerprint(cfg) and r["architecture"]==fingerprint(plan),"Review no longer matches plan/config.")
    require(r["identity"]==identity(cfg),"Identity changed.")
    require(a["review"]==fingerprint(r),"Approval does not match exact review.")
    age=(now()-dt.datetime.fromisoformat(a["approved_at"])).total_seconds()
    require(0<=age<=3600,"Approval expired.")
    return r

def consume(p,kind):
    p.p(kind+"-approval.json").unlink(); p.log("APPROVAL_CONSUMED",kind=kind)

def stop_ecs(p,cfg,inv):
    svc=(aws(cfg,"ecs","describe-services","--cluster",inv["cluster_name"],"--services",inv["service_name"]).get("services") or [{}])[0]
    current=svc.get("desiredCount")
    require(isinstance(current,int),"Could not read current desired count.")
    p.save("lifecycle-state.json",{"pattern":"ecs","desired_count":current})
    aws(cfg,"ecs","update-service","--cluster",inv["cluster_name"],"--service",inv["service_name"],"--desired-count","0")
    return {"stopped":inv["service_name"],"previous_desired_count":current}

def start_ecs(p,cfg,inv):
    require(p.p("lifecycle-state.json").is_file(),"No stop record found; nothing to restart.")
    state=p.get("lifecycle-state.json")
    require(state.get("pattern")=="ecs","Stop record does not match this pattern.")
    n=state["desired_count"]
    aws(cfg,"ecs","update-service","--cluster",inv["cluster_name"],"--service",inv["service_name"],"--desired-count",str(n))
    p.p("lifecycle-state.json").unlink()
    return {"started":inv["service_name"],"restored_desired_count":n}

def scale_ecs(p,cfg,inv,desired_count):
    # desired_count is bound into the reviewed/approved record itself (see prepare_lifecycle),
    # so a human approves this exact target number, not a blank check for "scaling" in general.
    aws(cfg,"ecs","update-service","--cluster",inv["cluster_name"],"--service",inv["service_name"],"--desired-count",str(desired_count))
    return {"scaled":inv["service_name"],"desired_count":desired_count}

def scale_eks(p,cfg,inv,desired_size,min_size,max_size):
    # same reviewed-exact-numbers approach as scale_ecs, but eks needs all three bounds at once.
    aws(cfg,"eks","update-nodegroup-config","--cluster-name",inv["cluster_name"],"--nodegroup-name",inv["node_group_name"],
        "--scaling-config",f"minSize={min_size},maxSize={max_size},desiredSize={desired_size}")
    return {"scaled":inv["node_group_name"],"desired_size":desired_size,"min_size":min_size,"max_size":max_size}

def stop_rds_postgres(p,cfg,inv):
    aws(cfg,"rds","stop-db-instance","--db-instance-identifier",inv["db_instance_identifier"])
    return {"stopping":inv["db_instance_identifier"],
            "warning":"AWS automatically restarts a stopped RDS instance after approximately 7 days."}

def start_rds_postgres(p,cfg,inv):
    aws(cfg,"rds","start-db-instance","--db-instance-identifier",inv["db_instance_identifier"])
    return {"starting":inv["db_instance_identifier"]}

def backup_rds_postgres(p,cfg,inv):
    snap=f"{inv['db_instance_identifier']}-{now().strftime('%Y%m%dt%H%M%Sz')}"
    result=aws(cfg,"rds","create-db-snapshot","--db-instance-identifier",inv["db_instance_identifier"],"--db-snapshot-identifier",snap).get("DBSnapshot",{})
    return {"snapshot_id":result.get("DBSnapshotIdentifier",snap),"status":result.get("Status")}

def restore_rds_postgres(p,cfg,inv,snapshot_identifier,new_instance_identifier):
    # A snapshot restore never mutates the existing instance - AWS always creates a brand new
    # DB instance under new_instance_identifier; the original instance is left untouched.
    source=(aws(cfg,"rds","describe-db-instances","--db-instance-identifier",inv["db_instance_identifier"]).get("DBInstances") or [{}])[0]
    instance_class=source.get("DBInstanceClass"); subnet_group=source.get("DBSubnetGroup",{}).get("DBSubnetGroupName")
    sg_ids=[g["VpcSecurityGroupId"] for g in source.get("VpcSecurityGroups",[])]
    require(instance_class and subnet_group and sg_ids,"Could not read source instance network/class configuration.")
    result=aws(cfg,"rds","restore-db-instance-from-db-snapshot","--db-instance-identifier",new_instance_identifier,
               "--db-snapshot-identifier",snapshot_identifier,"--db-instance-class",instance_class,
               "--db-subnet-group-name",subnet_group,"--vpc-security-group-ids",*sg_ids,"--no-publicly-accessible").get("DBInstance",{})
    return {"restored_instance_identifier":result.get("DBInstanceIdentifier",new_instance_identifier),"status":result.get("DBInstanceStatus"),
            "source_snapshot":snapshot_identifier,
            "warning":"Created a NEW DB instance; the original instance is untouched. Point application config at the new endpoint before decommissioning the old instance."}

def stop_ec2(p,cfg,inv):
    aws(cfg,"ec2","stop-instances","--instance-ids",inv["instance_id"])
    return {"stopping":inv["instance_id"]}

def start_ec2(p,cfg,inv):
    aws(cfg,"ec2","start-instances","--instance-ids",inv["instance_id"])
    return {"starting":inv["instance_id"]}

def backup_ec2(p,cfg,inv):
    name=f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}-{now().strftime('%Y%m%dt%H%M%Sz')}"
    result=aws(cfg,"ec2","create-image","--instance-id",inv["instance_id"],"--name",name,"--no-reboot")
    return {"image_id":result.get("ImageId"),"name":name,
            "warning":"Created with --no-reboot for availability; stop the instance first for a guaranteed filesystem-consistent image."}

def stop_lightsail(p,cfg,inv):
    aws(cfg,"lightsail","stop-instance","--instance-name",inv["instance_name"])
    return {"stopping":inv["instance_name"]}

def start_lightsail(p,cfg,inv):
    aws(cfg,"lightsail","start-instance","--instance-name",inv["instance_name"])
    return {"starting":inv["instance_name"]}

def backup_lightsail(p,cfg,inv):
    snap=f"{inv['instance_name']}-{now().strftime('%Y%m%dt%H%M%Sz')}"
    aws(cfg,"lightsail","create-instance-snapshot","--instance-name",inv["instance_name"],"--instance-snapshot-name",snap)
    return {"snapshot_name":snap}

# Only these patterns have a well-defined, reversible stop/start/scale (and where applicable
# backup/restore) lifecycle at v1. Lambda/DynamoDB/static/Amplify/GitHub-OIDC/MongoDB Atlas/
# Bedrock-access have no equivalent "pause the running resource" operation worth automating yet;
# destroy stays guided-only everywhere per the project's existing no-automatic-destroy invariant -
# deliberately not revisited by the scale/PR additions below. restore does not fit "mutate the
# tracked resource" like stop/start/scale/backup do - it always creates a brand new DB instance -
# but it still belongs in this registry: prepare_lifecycle's identity/inventory/approval binding
# is exactly what a human needs to review before it runs, and inventing a parallel approval path
# for one action would duplicate checked_review for no reason.
LIFECYCLE_ADAPTERS = {
    "ecs": {"stop": stop_ecs, "start": start_ecs, "scale": scale_ecs},
    "rds-postgres": {"stop": stop_rds_postgres, "start": start_rds_postgres, "backup": backup_rds_postgres, "restore": restore_rds_postgres},
    "ec2": {"stop": stop_ec2, "start": start_ec2, "backup": backup_ec2},
    "lightsail": {"stop": stop_lightsail, "start": start_lightsail, "backup": backup_lightsail},
    "eks": {"scale": scale_eks},
}
# Extra reviewed parameters each action's prepare step accepts, bound into the signed/approved
# record itself (not re-suppliable at execute time) so a human approves specific numbers, never
# "scaling" in general. Keyed by action then pattern, since different patterns need different
# numbers for the same action name (ecs scales one count, eks scales three; restore is rds-postgres only).
LIFECYCLE_EXTRA_PARAMS = {
    "scale": {"ecs": {"desired_count"}, "eks": {"desired_size","min_size","max_size"}},
    "restore": {"rds-postgres": {"snapshot_identifier", "new_instance_identifier"}},
}

def lifecycle_extra_params(action,pattern):
    return LIFECYCLE_EXTRA_PARAMS.get(action,{}).get(pattern,set())

def prepare_lifecycle(action,p,cfg,**extra):
    plan=assert_plan(p,cfg); pattern=current_pattern(p)
    require(pattern in LIFECYCLE_ADAPTERS and action in LIFECYCLE_ADAPTERS[pattern],
            f"No {action} lifecycle action implemented for pattern {pattern!r}.")
    require(set(extra)==lifecycle_extra_params(action,pattern),f"Unexpected or missing parameters for {action}.")
    if action=="scale" and pattern=="ecs":
        n=extra["desired_count"]
        require(isinstance(n,int) and 0<=n<=50,"Scale target must be a whole number from 0 to 50; for a larger change, plan infrastructure capacity with your administrator first.")
    elif action=="scale" and pattern=="eks":
        d,mn,mx=extra["desired_size"],extra["min_size"],extra["max_size"]
        require(all(isinstance(x,int) for x in (d,mn,mx)),"Node counts must be whole numbers.")
        require(1<=mn<=d<=mx<=20,"Node counts must satisfy 1<=min<=desired<=max<=20; for a larger cluster, plan capacity with your administrator first.")
    elif action=="restore":
        for k in ("snapshot_identifier","new_instance_identifier"):
            require(bool(RDS_IDENTIFIER.fullmatch(extra[k])),f"Invalid RDS identifier for {k}: start with a letter, then letters/digits/hyphens, max 63 chars.")
    ident=identity(cfg); inv=verify_inventory(p,cfg)
    if action=="restore":
        require(extra["new_instance_identifier"]!=inv["db_instance_identifier"],"New instance identifier must differ from the existing instance; a restore always creates a separate DB instance.")
    record={"kind":action,"identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),
            "inventory":fingerprint(inv),"pattern":pattern,"cost":plan["cost"],"created":now().isoformat(),**extra}
    p.save(action+"-review.json",record); p.stage(action.upper()+"_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record)}

LIFECYCLE_PROGRESS_STAGE = {"stop": "STOPPING", "start": "STARTING", "backup": "BACKING_UP", "scale": "SCALING", "restore": "RESTORING"}
LIFECYCLE_DONE_STAGE = {"stop": "STOPPED", "start": "STARTED", "backup": "BACKED_UP", "scale": "SCALED", "restore": "RESTORED"}

def run_lifecycle(action,p,cfg):
    r=checked_review(p,cfg,action); inv=verify_inventory(p,cfg)
    require(r["inventory"]==fingerprint(inv),"Inventory changed.")
    pattern=r["pattern"]; require(pattern==current_pattern(p),"Plan pattern changed.")
    extra={k:r[k] for k in lifecycle_extra_params(action,pattern)}
    consume(p,action); p.stage(LIFECYCLE_PROGRESS_STAGE[action])
    try:
        result=LIFECYCLE_ADAPTERS[pattern][action](p,cfg,inv,**extra)
        p.stage(LIFECYCLE_DONE_STAGE[action])
        return result
    except Exception:
        p.stage(action.upper()+"_RECONCILE_REQUIRED"); raise

# Root-cause fix (kalanestham real-world deployment: a silent terminal for an unknown
# duration, with no way to tell working/stuck/failed apart): a saved plan is always
# create-only (check_changes() above refuses update/delete/replace outright), so an
# apply attempt that errors before any resource reaches apply_complete has mutated
# nothing - re-applying the identical saved plan from scratch is always safe. Terraform
# itself also independently refuses a stale saved plan ("Saved plan is stale") if real
# state has diverged from what the plan was computed against, so this is defense in
# depth, not the only thing standing between a bad retry and reality - but auto-retry
# is still only ever attempted pre-mutation, never after.
TF_STATE_LOCK_RE = re.compile(r"Error acquiring the state lock")
AWS_CREDENTIAL_EXPIRY_RE = re.compile(r"ExpiredToken(?:Exception)?|RequestExpired|InvalidClientTokenId|"
                                       r"security token included in the request is expired")
PROVISION_STALL_SECONDS = 90

# Root-cause fix (kalanestham real-world deployment: AWS successfully created an S3
# bucket, but Terraform itself reported the create as failed - a known class of
# real-world Terraform/AWS-provider behavior where the API call succeeds server-side
# but the provider's own response handling or a subsequent read fails). The retry logic
# above trusts Terraform's own apply_complete/apply_errored event stream as ground
# truth for "did this mutate anything" - this incident proves that signal can be wrong.
# Before ever concluding a resource is safe to retry, independently ask AWS itself.
# Tri-state, same spirit as _pid_alive: "exists"/"not_found" only when confident;
# "permission_denied"/"check_failed"/"owned_by_other" must never be treated as "safe to
# retry" - an inconclusive or suspicious result is exactly how a blind retry could
# create a conflicting or duplicate resource, the thing this whole check exists to stop.
AWS_ACCESS_DENIED_RE = re.compile(r"AccessDenied(?:Exception)?|UnauthorizedException|is not authorized to perform")
S3_NOT_FOUND_RE = re.compile(r"NoSuchBucket")
IAM_NOT_FOUND_RE = re.compile(r"NoSuchEntity")
GENERIC_NOT_FOUND_RE = re.compile(r"ResourceNotFoundException")
RDS_NOT_FOUND_RE = re.compile(r"DBInstanceNotFound")
LIGHTSAIL_NOT_FOUND_RE = re.compile(r"NotFoundException")

def _tags_match_project(tags, cfg):
    return tags.get("ADIEProject") == cfg["name"] and tags.get("Environment") == cfg["environment"]

def _aws_resource_status(cfg, args, not_found_re):
    proc = aws(cfg, *args, check=False)
    if proc.returncode == 0:
        return {"status": "exists", "body": json.loads(proc.stdout) if proc.stdout.strip() else {}}
    stderr = proc.stderr or ""
    if not_found_re.search(stderr): return {"status": "not_found"}
    if AWS_ACCESS_DENIED_RE.search(stderr): return {"status": "permission_denied"}
    return {"status": "check_failed"}

def _check_s3_bucket_exists(cfg, name):
    result = _aws_resource_status(cfg, ("s3api", "get-bucket-tagging", "--bucket", name, "--expected-bucket-owner", cfg["account_id"]), S3_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    tags = {t["Key"]: t["Value"] for t in result["body"].get("TagSet", [])}
    return {"status": "exists"} if _tags_match_project(tags, cfg) else {"status": "owned_by_other"}

def _check_iam_role_exists(cfg, name):
    result = _aws_resource_status(cfg, ("iam", "get-role", "--role-name", name), IAM_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    tags = {t["Key"]: t["Value"] for t in result["body"].get("Role", {}).get("Tags", [])}
    return {"status": "exists"} if _tags_match_project(tags, cfg) else {"status": "owned_by_other"}

def _check_iam_policy_exists(cfg, name):
    arn = f"arn:aws:iam::{cfg['account_id']}:policy/{name}"
    result = _aws_resource_status(cfg, ("iam", "get-policy", "--policy-arn", arn), IAM_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    tags = {t["Key"]: t["Value"] for t in result["body"].get("Policy", {}).get("Tags", [])}
    return {"status": "exists"} if _tags_match_project(tags, cfg) else {"status": "owned_by_other"}

def _check_dynamodb_table_exists(cfg, name):
    result = _aws_resource_status(cfg, ("dynamodb", "describe-table", "--table-name", name), GENERIC_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    arn = result["body"].get("Table", {}).get("TableArn")
    if not arn: return {"status": "check_failed"}
    tags_result = _aws_resource_status(cfg, ("dynamodb", "list-tags-of-resource", "--resource-arn", arn), GENERIC_NOT_FOUND_RE)
    if tags_result["status"] != "exists": return tags_result
    tags = {t["Key"]: t["Value"] for t in tags_result["body"].get("Tags", [])}
    return {"status": "exists"} if _tags_match_project(tags, cfg) else {"status": "owned_by_other"}

def _check_lambda_function_exists(cfg, name):
    result = _aws_resource_status(cfg, ("lambda", "get-function", "--function-name", name), GENERIC_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    tags = result["body"].get("Tags", {})
    return {"status": "exists"} if _tags_match_project(tags, cfg) else {"status": "owned_by_other"}

def _check_ecr_repository_exists(cfg, name):
    result = _aws_resource_status(cfg, ("ecr", "describe-repositories", "--repository-names", name), GENERIC_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    repos = result["body"].get("repositories") or []
    if not repos: return {"status": "not_found"}
    tags_result = _aws_resource_status(cfg, ("ecr", "list-tags-for-resource", "--resource-arn", repos[0].get("repositoryArn", "")), GENERIC_NOT_FOUND_RE)
    if tags_result["status"] != "exists": return tags_result
    tags = {t["Key"]: t["Value"] for t in tags_result["body"].get("tags", [])}
    return {"status": "exists"} if _tags_match_project(tags, cfg) else {"status": "owned_by_other"}

def _check_ecs_cluster_exists(cfg, name):
    result = _aws_resource_status(cfg, ("ecs", "describe-clusters", "--clusters", name, "--include", "TAGS"), GENERIC_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    clusters = result["body"].get("clusters") or []
    if not clusters: return {"status": "not_found"}
    tags = {t["key"]: t["value"] for t in clusters[0].get("tags", [])}
    return {"status": "exists"} if _tags_match_project(tags, cfg) else {"status": "owned_by_other"}

def _check_rds_instance_exists(cfg, name):
    result = _aws_resource_status(cfg, ("rds", "describe-db-instances", "--db-instance-identifier", name), RDS_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    instances = result["body"].get("DBInstances") or []
    if not instances: return {"status": "not_found"}
    arn = instances[0].get("DBInstanceArn", "")
    tags_result = _aws_resource_status(cfg, ("rds", "list-tags-for-resource", "--resource-name", arn), RDS_NOT_FOUND_RE)
    if tags_result["status"] != "exists": return tags_result
    tags = {t["Key"]: t["Value"] for t in tags_result["body"].get("TagList", [])}
    return {"status": "exists"} if _tags_match_project(tags, cfg) else {"status": "owned_by_other"}

def _check_eks_cluster_exists(cfg, name):
    result = _aws_resource_status(cfg, ("eks", "describe-cluster", "--name", name), GENERIC_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    tags = result["body"].get("cluster", {}).get("tags") or {}
    return {"status": "exists"} if _tags_match_project(tags, cfg) else {"status": "owned_by_other"}

def _check_lightsail_instance_exists(cfg, name):
    result = _aws_resource_status(cfg, ("lightsail", "get-instance", "--instance-name", name), LIGHTSAIL_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    instance = result["body"].get("instance", {})
    tags = {(t.get("key") or t.get("Key")): (t.get("value") if "value" in t else t.get("Value")) for t in instance.get("tags", [])}
    return {"status": "exists"} if _tags_match_project(tags, cfg) else {"status": "owned_by_other"}

BUDGETS_NOT_FOUND_RE = re.compile(r"NotFoundException")

def _tag_list_to_dict(items):
    return {t.get("Key"): t.get("Value") for t in (items or [])}

def _check_budget_exists(cfg, name):
    budget = f"{name}-monthly"
    result = _aws_resource_status(cfg, ("budgets", "describe-budget", "--account-id", cfg["account_id"], "--budget-name", budget), BUDGETS_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    arn = f"arn:aws:budgets::{cfg['account_id']}:budget/{budget}"
    tags_result = _aws_resource_status(cfg, ("budgets", "list-tags-for-resource", "--resource-arn", arn), BUDGETS_NOT_FOUND_RE)
    if tags_result["status"] != "exists": return tags_result
    return {"status": "exists"} if _tags_match_project(_tag_list_to_dict(tags_result["body"].get("ResourceTags")), cfg) else {"status": "owned_by_other"}

def _check_ce_named_resource_exists(cfg, list_args, list_key, name_key, arn_key, wanted_name):
    # Cost Explorer anomaly monitors/subscriptions have no get-by-name call: list, match by
    # exact name. A paginated (incomplete) listing that does not contain the name is
    # inconclusive, never "not_found" - an inconclusive result must never permit a create.
    result = _aws_resource_status(cfg, list_args, GENERIC_NOT_FOUND_RE)
    if result["status"] != "exists": return result
    match = next((x for x in result["body"].get(list_key) or [] if x.get(name_key) == wanted_name), None)
    if match is None:
        return {"status": "check_failed"} if result["body"].get("NextPageToken") else {"status": "not_found"}
    tags_result = _aws_resource_status(cfg, ("ce", "list-tags-for-resource", "--resource-arn", match.get(arn_key, "")), GENERIC_NOT_FOUND_RE)
    if tags_result["status"] != "exists": return tags_result
    return {"status": "exists"} if _tags_match_project(_tag_list_to_dict(tags_result["body"].get("ResourceTags")), cfg) else {"status": "owned_by_other"}

def _check_anomaly_monitor_exists(cfg, name):
    return _check_ce_named_resource_exists(cfg, ("ce", "get-anomaly-monitors"), "AnomalyMonitors", "MonitorName", "MonitorArn", f"{name}-anomaly")

def _check_anomaly_subscription_exists(cfg, name):
    return _check_ce_named_resource_exists(cfg, ("ce", "get-anomaly-subscriptions"), "AnomalySubscriptions", "SubscriptionName", "SubscriptionArn", f"{name}-anomaly")

# Deliberately excludes any Terraform resource type with no AWS-enforced name
# uniqueness and no deterministic, pre-output identifier: aws_instance/aws_eip (no
# unique Name tag in the ec2 module - only generic default_tags; a second RunInstances
# call creates a live, billable SECOND instance with no AWS-side conflict at all),
# aws_apigatewayv2_api (CreateApi is not idempotent on name - a retry can wire up a
# second, fully-functional duplicate API), aws_cloudfront_distribution and
# aws_amplify_app (both have AWS-generated, not deterministic, IDs). For all of these,
# "unknown_type" below NEVER permits automatic retry (see _classify_apply_outcome) -
# absence can only be conclusively verified for a type with a checker; a missing
# completion event is never treated as proof nothing was created.
RESOURCE_EXISTENCE_CHECKS = {
    "aws_s3_bucket": _check_s3_bucket_exists,
    "aws_iam_role": _check_iam_role_exists,
    "aws_iam_policy": _check_iam_policy_exists,
    "aws_dynamodb_table": _check_dynamodb_table_exists,
    "aws_lambda_function": _check_lambda_function_exists,
    "aws_ecr_repository": _check_ecr_repository_exists,
    "aws_ecs_cluster": _check_ecs_cluster_exists,
    "aws_db_instance": _check_rds_instance_exists,
    "aws_eks_cluster": _check_eks_cluster_exists,
    "aws_lightsail_instance": _check_lightsail_instance_exists,
    "aws_budgets_budget": _check_budget_exists,
    "aws_ce_anomaly_monitor": _check_anomaly_monitor_exists,
    "aws_ce_anomaly_subscription": _check_anomaly_subscription_exists,
}

# Types with no existence checker that cannot leave a silent duplicate behind, so an
# existence check would add nothing: either (a) a configuration attachment whose create is
# an idempotent put/attach on a parent that is itself checked or ID-addressed (re-applying
# overwrites the same settings), or (b) a named object whose name AWS (or the provider)
# enforces as unique, so a second create FAILS LOUDLY with "already exists" instead of
# producing a second live resource. Without this classification the proactive pre-apply
# check refused nearly every pattern at the very first tf-plan, because most patterns
# include at least one such type. A new type must be added here, to
# RESOURCE_EXISTENCE_CHECKS, or knowingly left to fail closed - a test enforces that every
# registered pattern type falls in exactly one bucket.
SAFE_WITHOUT_EXISTENCE_CHECK = {
    # (a) idempotent configuration on a parent
    "aws_s3_bucket_versioning", "aws_s3_bucket_public_access_block", "aws_s3_bucket_ownership_controls",
    "aws_s3_bucket_server_side_encryption_configuration", "aws_s3_bucket_policy",
    "aws_iam_role_policy", "aws_iam_role_policy_attachment",
    "aws_vpc_security_group_ingress_rule", "aws_vpc_security_group_egress_rule",
    "aws_apigatewayv2_integration", "aws_apigatewayv2_route", "aws_apigatewayv2_stage",
    "aws_lambda_alias", "aws_lambda_permission", "aws_ecs_task_definition",
    "aws_lightsail_instance_public_ports", "aws_lightsail_static_ip_attachment",
    "aws_acm_certificate_validation", "random_password",
    # (b) AWS/provider-enforced unique name: a second create errors instead of duplicating
    "aws_iam_instance_profile", "aws_security_group", "aws_lb", "aws_lb_target_group", "aws_lb_listener",
    "aws_cloudwatch_log_group", "aws_ssm_parameter", "aws_ssm_document", "aws_db_subnet_group",
    "aws_ecs_service", "aws_eks_node_group", "aws_cloudfront_origin_access_control",
    "aws_lightsail_static_ip", "aws_route53_record", "aws_acm_certificate",
    "mongodbatlas_project", "mongodbatlas_advanced_cluster", "mongodbatlas_database_user",
    "mongodbatlas_project_ip_access_list",
}

# The genuinely unverifiable types: no AWS-enforced name uniqueness and no deterministic
# pre-output identifier (see the comment above RESOURCE_EXISTENCE_CHECKS). A second create
# SUCCEEDS, silently producing a second live, billable resource. These stay fail-closed
# once an apply has been attempted before (see apply_attempted_before).
UNVERIFIABLE_DUPLICATE_RISK_TYPES = {
    "aws_instance", "aws_eip", "aws_apigatewayv2_api", "aws_cloudfront_distribution", "aws_amplify_app",
}

def resource_existence_status(cfg, tf_type, name):
    checker = RESOURCE_EXISTENCE_CHECKS.get(tf_type)
    if checker is not None: return checker(cfg, name)
    if tf_type in SAFE_WITHOUT_EXISTENCE_CHECK: return {"status": "not_applicable"}
    return {"status": "unknown_type"}

def apply_attempted_before(p):
    # True once ADIE has ever started a terraform apply for this project (or local state
    # exists). Only then can Terraform's empty state be out of sync with AWS - the
    # "AWS created it, Terraform never recorded it" case the pre-apply check exists for.
    # On a project's very first apply there is nothing to be out of sync with, so refusing
    # an unverifiable type then is a permanent dead end with no benefit.
    if (p.tf/"terraform.tfstate").exists(): return True
    log=p.p("audit.jsonl")
    if not log.is_file(): return False
    for line in log.read_text(encoding="utf-8").splitlines():
        try: event=json.loads(line).get("event")
        except ValueError: continue
        if event in ("PROVISIONING","PROVISION_RECONCILE_REQUIRED"): return True
    return False

def _refuse_if_resources_not_confirmed_absent(cfg, addresses, prior_attempt=True):
    # Shared by _classify_apply_outcome (reactive - checked after an apply attempt
    # already left these resources unconfirmed) and prepare_tf_plan/provision
    # (proactive - checked before every single apply attempt, including a fresh "tf-plan
    # -> approve -> provision" resume cycle after PROVISION_RECONCILE_REQUIRED, which has
    # no memory of what a prior attempt already did and reads only Terraform's own
    # state). check_changes() already refuses anything but a clean "create" action, which
    # just means TERRAFORM's state has no record of the resource yet - it says nothing
    # about whether AWS already does, which is exactly what a prior ambiguous apply can
    # leave out of sync. Returns None only when every address is conclusively verified
    # absent in AWS (safe to proceed); otherwise a ready-to-raise message. The only
    # status that ever returns None is a conclusively verified "not_found" - every other
    # outcome, including "unknown_type", means never create this automatically.
    # Exception (prior_attempt=False only, i.e. this project's first-ever apply, passed by
    # prepare_tf_plan/provision): an unverifiable type is let through, because with no
    # earlier attempt Terraform's empty state cannot be out of sync with AWS. The reactive
    # caller (_classify_apply_outcome) always runs after an attempt, so it keeps the default.
    if not addresses: return None
    name = f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}"
    for addr in sorted(addresses):
        tf_type = addr.split("[")[0].split(".")[0]
        status = resource_existence_status(cfg, tf_type, name)
        if status["status"] in ("not_found", "not_applicable"):
            continue
        if status["status"] == "unknown_type" and not prior_attempt and tf_type in UNVERIFIABLE_DUPLICATE_RISK_TYPES:
            continue
        if status["status"] == "unknown_type":
            return (f"{addr} is a resource type ADIE cannot independently verify the existence of. Terraform's own "
                     "state - or a missing completion event from a prior attempt - is never treated as proof "
                     "nothing was created in AWS; check the AWS console for this resource yourself before "
                     "continuing.")
        if status["status"] == "exists":
            return (f"AWS confirms {addr} (named {name}) already exists - refusing to create it again "
                     "automatically. An administrator must reconcile Terraform state manually (e.g. a reviewed "
                     "terraform import) before continuing; ADIE does not do this automatically.")
        if status["status"] == "owned_by_other":
            return (f"A resource matching the expected name for {addr} ({name}) exists in AWS but is not tagged "
                     "as belonging to this project/environment - refusing to proceed automatically. Confirm with "
                     "an administrator what this resource actually is before continuing.")
        if status["status"] == "permission_denied":
            return (f"Could not verify whether {addr} already exists in AWS - this identity lacks permission to "
                     "check. An inconclusive result is never treated as \"safe\"; ask your administrator to grant "
                     "the missing read-only permission, then retry.")
        return (f"Could not verify whether {addr} already exists in AWS due to an unexpected error during the "
                 "check. Refusing to proceed automatically; reconcile manually before continuing.")
    return None

def _parse_apply_line(line):
    # Pure and side-effect-free on purpose: the live progress print and the final
    # classification both need the exact same parse, and this is independently
    # unit-testable without any subprocess/thread involved.
    try: msg = json.loads(line)
    except ValueError: return None
    t = msg.get("type")
    addr = ((msg.get("hook") or {}).get("resource") or {}).get("addr")
    secs = (msg.get("hook") or {}).get("elapsed_seconds")
    if t == "apply_start" and addr:
        return {"kind": "resource_start", "addr": addr, "display": f"Creating {addr}..."}
    if t == "apply_progress" and addr:
        return {"kind": "resource_progress", "addr": addr, "elapsed_seconds": secs,
                "display": f"{addr}: still creating... ({secs}s elapsed)" if secs is not None else f"{addr}: still creating..."}
    if t == "apply_complete" and addr:
        return {"kind": "resource_complete", "addr": addr, "elapsed_seconds": secs,
                "display": f"{addr}: creation complete after {secs}s" if secs is not None else f"{addr}: creation complete"}
    if t == "apply_errored" and addr:
        return {"kind": "resource_errored", "addr": addr, "display": f"{addr}: creation failed"}
    if t == "diagnostic" and (msg.get("diagnostic") or {}).get("severity") == "error":
        diag = msg["diagnostic"]
        return {"kind": "diagnostic_error", "summary": diag.get("summary", "") or "", "detail": diag.get("detail", "") or ""}
    return None

def _classify_apply_outcome(cfg, diagnostics, failed_resources, completed_resources, incomplete_resources, mutated, killed_by_timeout, timeout):
    # Never printed/returned raw: every diagnostic string is dropped (not substituted)
    # if it matches the same PROTECTED secret-pattern check used everywhere else in
    # this file, exactly like the mechanism it replaces - see git history for the prior
    # _tf_json_failure_detail(), folded in here since this is now its only caller.
    def clean(text):
        return "" if not text or PROTECTED.search(text.encode("utf-8", "ignore")) else text
    texts = [(clean(d["summary"]), clean(d["detail"])) for d in diagnostics]
    combined = " ".join(s + " " + d for s, d in texts)
    resume = (" To resume: re-run tf-plan, approve --kind infra, then provision - Terraform state already "
              "reflects what succeeded, so only the remaining resources will be planned, never re-created.")
    if killed_by_timeout:
        return {"status": "failed", "retryable": False,
                "message": (f"terraform apply exceeded the {timeout}s limit and was terminated; never auto-retried "
                             "after ADIE itself had to kill the process - only after a clean error response. This may "
                             "leave an orphaned Terraform state lock (no automatic lease/expiry on the remote state "
                             "backend); confirm no terraform process is actually still running before anyone "
                             "investigates further." + resume)}
    # Root-cause fix (kalanestham): Terraform's own apply_complete/apply_errored event
    # stream is not reliable ground truth for "did this actually touch AWS" - a resource
    # can error in Terraform's eyes (or the process can die before any terminal event
    # for it at all, hence including incomplete_resources, not just failed_resources)
    # while AWS actually created it. Ask AWS directly, for every resource this attempt
    # never confirmed, before any transient-retry decision below ever runs.
    refusal = _refuse_if_resources_not_confirmed_absent(cfg, failed_resources | incomplete_resources)
    if refusal is not None:
        return {"status": "failed", "retryable": False, "message": refusal}
    if TF_STATE_LOCK_RE.search(combined):
        detail = next((d for s, d in texts if d), "")
        return {"status": "failed", "retryable": False,
                "message": ("Terraform state is locked." + (f" {detail}" if detail else "") +
                             " Confirm with an administrator or the AWS console that no other operation is genuinely "
                             "in progress before anyone manually runs terraform force-unlock themselves - ADIE never "
                             "does this automatically.")}
    if AWS_CREDENTIAL_EXPIRY_RE.search(combined):
        return {"status": "failed", "retryable": False, "credential_expired": True,
                "message": "AWS session expired mid-apply."}
    if AWS_TRANSIENT_ERROR_RE.search(combined) and not mutated:
        return {"status": "transient_retryable", "reason": combined.strip()[:200]}
    detail = ""
    if failed_resources: detail += " Resource(s) that failed: " + ", ".join(sorted(failed_resources)) + "."
    if completed_resources: detail += " Resource(s) already created: " + ", ".join(sorted(completed_resources)) + "."
    summaries = sorted({s for s, _ in texts if s})
    if summaries: detail += " Error summary: " + " | ".join(summaries) + "."
    return {"status": "failed", "retryable": False, "message": ("terraform apply failed." + detail + resume)}

def tf_apply_monitored(p, cfg, plan_file="approved.tfplan", timeout=2400):
    tool, _ = locate_tool("terraform")
    require(tool, "Missing tool: terraform. Run doctor.")
    args = [tool, "-chdir="+str(p.tf), "apply", "-json", "-input=false", "-no-color", plan_file]
    for attempt in range(AWS_TRANSIENT_MAX_RETRIES+1):
        outcome = _tf_apply_once(p, cfg, args, timeout)
        if outcome["status"] == "completed":
            return
        if outcome["status"] == "transient_retryable" and attempt < AWS_TRANSIENT_MAX_RETRIES:
            p.log("PROVISION_RETRYING", attempt=attempt+1, reason=outcome.get("reason", ""))
            time.sleep(AWS_TRANSIENT_BACKOFF_SECONDS*(attempt+1))
            continue
        if outcome.get("credential_expired"):
            method = detect_auth_method(cfg["profile"])
            guidance = AUTH_METHOD_GUIDANCE.get(method, AUTH_METHOD_GUIDANCE["unconfigured"]).format(profile=cfg["profile"])
            note = ("No resources had finished being created yet - safe to simply retry after refreshing."
                    if not outcome.get("mutated") else
                    "Some resources were already created before this happened; Terraform state reflects that - "
                    "refresh your session, then resume with tf-plan, approve --kind infra, then provision as usual.")
            raise Refusal(f"{outcome['message']} {guidance} {note}")
        if outcome["status"] == "transient_retryable":
            raise Refusal(f"terraform apply kept failing with a recognized-transient error after "
                           f"{AWS_TRANSIENT_MAX_RETRIES+1} attempts: {outcome.get('reason','')} "
                           "No resources had finished being created yet, so nothing was mutated, but this stopped "
                           "retrying automatically rather than looping indefinitely; reconcile the underlying AWS "
                           "issue, then simply retry provision.")
        raise Refusal(outcome["message"])

def _tf_apply_once(p, cfg, args, timeout):
    checkpoint = {"status": "RUNNING", "started_at": now().isoformat(), "resources": {}}
    p.save("provision-progress.json", checkpoint)
    line_queue = queue.Queue()
    # bufsize=1 (line-buffered) is required: the default block-buffers the *reading*
    # side in this process regardless of how promptly terraform itself flushes, which
    # would silently defeat "real-time." stderr is merged in (not read separately) so a
    # pre-JSON-view fatal error (e.g. the binary failing to start) is never missed.
    proc = subprocess.Popen(args, env=clean_env(cfg), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                             text=True, bufsize=1)
    checkpoint["pid"] = proc.pid

    def reader():
        try:
            for raw_line in proc.stdout: line_queue.put(raw_line)
        finally:
            line_queue.put(None)
    threading.Thread(target=reader, daemon=True).start()

    diagnostics, failed_resources, completed_resources = [], set(), set()
    mutated, killed_by_timeout, stalled_logged = False, False, False
    start = time.monotonic()
    while True:
        elapsed = time.monotonic() - start
        # >= not >: on Windows time.monotonic() has ~16ms resolution, so a 0s limit can read
        # elapsed == 0.0 and would otherwise never be treated as expired.
        if elapsed >= timeout:
            proc.kill(); proc.wait(); killed_by_timeout = True
            break
        try:
            raw_line = line_queue.get(timeout=min(PROVISION_STALL_SECONDS, max(timeout-elapsed, 0.1)))
        except queue.Empty:
            if not stalled_logged:
                p.log("PROVISION_STALLED", elapsed_seconds=int(elapsed)); stalled_logged = True
            checkpoint.update(status="STALLED", elapsed_seconds=int(elapsed)); p.save("provision-progress.json", checkpoint)
            continue
        if raw_line is None:
            break
        stalled_logged = False
        event = _parse_apply_line(raw_line)
        if event is None: continue
        if event["kind"] == "resource_start": checkpoint["resources"][event["addr"]] = {"status": "running"}
        elif event["kind"] == "resource_progress": checkpoint["resources"].setdefault(event["addr"], {})["status"] = "running"
        elif event["kind"] == "resource_complete":
            completed_resources.add(event["addr"]); mutated = True
            checkpoint["resources"].setdefault(event["addr"], {})["status"] = "complete"
        elif event["kind"] == "resource_errored":
            failed_resources.add(event["addr"]); checkpoint["resources"].setdefault(event["addr"], {})["status"] = "errored"
        elif event["kind"] == "diagnostic_error":
            diagnostics.append(event)
        if "display" in event: print(event["display"])
        checkpoint.update(status="RUNNING", elapsed_seconds=int(time.monotonic()-start)); p.save("provision-progress.json", checkpoint)
    proc.wait()
    if not killed_by_timeout and proc.returncode == 0:
        checkpoint.update(status="COMPLETED", elapsed_seconds=int(time.monotonic()-start)); p.save("provision-progress.json", checkpoint)
        return {"status": "completed"}
    # A resource can also be left stuck at "running" with no terminal event at all (the
    # process dies mid-create, e.g. a crash) - never silently dropped from the ambiguity
    # check just because it never generated a clean apply_errored event.
    incomplete_resources = {a for a, v in checkpoint["resources"].items() if v["status"] == "running"}
    outcome = _classify_apply_outcome(cfg, diagnostics, failed_resources, completed_resources, incomplete_resources, mutated, killed_by_timeout, timeout)
    outcome["mutated"] = mutated
    checkpoint.update(status="FAILED", elapsed_seconds=int(time.monotonic()-start)); p.save("provision-progress.json", checkpoint)
    return outcome

def provision(p,cfg):
    # Defense in depth, same as prepare_tf_plan's own check: time may have passed since
    # tf-plan/approve, and a session that resolved fine then could fail now (or vice
    # versa) - checked_review's identity comparison below would already catch this as a
    # generic "Identity changed.", but this gives the specific, actionable reason first.
    if cfg.get("_company_session_error"): raise Refusal(cfg["_company_session_error"])
    r=checked_review(p,cfg,"infra"); verify_state_bucket(cfg)
    pattern=p.get("plan.json")["pattern"]; spec=pattern_spec(pattern)
    require(r["files"]==verify_infra_inputs(pattern,p,cfg) and r["plan_file_sha256"]==filehash(p.tf/"approved.tfplan"),"Terraform files or binary plan changed.")
    require(check_changes(json.loads(tf_run(p,cfg,"show","-json","approved.tfplan")),spec["types"])==r["changes"],"Plan review changed.")
    # Root-cause fix (kalanestham, manual resume path): the authoritative check, right
    # before the only call that actually mutates AWS - prepare_tf_plan already checked
    # this once, but time may have passed since tf-plan/approve, and this is the one
    # place every single apply attempt (fresh or resumed) must pass through regardless.
    refusal=_refuse_if_resources_not_confirmed_absent(cfg,set(r["changes"]),prior_attempt=apply_attempted_before(p))
    require(refusal is None,refusal or "")
    consume(p,"infra"); p.stage("PROVISIONING")
    try:
        tf_apply_monitored(p,cfg,"approved.tfplan",timeout=2400)
        o=json.loads(tf_run(p,cfg,"output","-json"))
        inv={"config":fingerprint(cfg),**{k:o[k]["value"] for k in spec["outputs"]}}
        p.save("inventory.json",inv); verify_inventory(p,cfg); p.stage("PROVISIONED")
        return inv
    except Exception as e:
        p.stage("PROVISION_RECONCILE_REQUIRED")
        # GIndustries gap #13: a partial apply needed manual diagnosis/reconciliation/
        # refreshed approval with zero guidance on what to actually do next. Terraform
        # state already reflects whatever succeeded - a fresh tf-plan only ever plans
        # the remainder, never re-creates what's already there - say so explicitly
        # instead of leaving a human to rediscover this themselves. Never auto-resumed:
        # a fresh, freshly-typed approval is still required, same standing invariant.
        if isinstance(e,Refusal):
            raise Refusal(str(e)+" To resume: re-run tf-plan, approve --kind infra, then provision - "
                          "Terraform state already reflects what succeeded, so only the remaining "
                          "resources will be planned, never re-created.") from e
        raise

def append_jsonl(path,obj):
    require(not path.is_symlink(),"Unsafe history symlink.")
    with path.open("a",encoding="utf-8") as f: f.write(json.dumps(obj,sort_keys=True)+"\n")

def read_jsonl(path):
    if not path.is_file(): return []
    require(not path.is_symlink(),"Unsafe history symlink.")
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]

def deploy_static(p,cfg):
    r=checked_review(p,cfg,"release"); inv=verify_inventory(p,cfg)
    require(r["inventory"]==fingerprint(inv),"Inventory changed.")
    path=artifact_path(p,r["artifact"]); require(manifest(path)==r["files"],"Artifact changed; prepare and approve again.")
    consume(p,"release"); p.stage("PUBLISHING")
    try:
        ordered=sorted(r["files"],key=lambda k:(k=="index.html",k))
        versions={}
        for key in ordered:
            source=path/key; require(not source.is_symlink() and filehash(source)==r["files"][key]["sha256"],"Artifact changed during publication.")
            data=source.read_bytes(); require(digest(data)==r["files"][key]["sha256"],"Artifact changed during read.")
            with tempfile.TemporaryDirectory(prefix="adie-upload-") as staging:
                snapshot=Path(staging)/"payload"; snapshot.write_bytes(data)
                put=aws(cfg,"s3api","put-object","--bucket",inv["bucket"],"--key",key,"--body",str(snapshot),"--expected-bucket-owner",cfg["account_id"],"--content-type",mimetypes.guess_type(key)[0] or "application/octet-stream","--cache-control","no-cache",timeout=120)
                vid=put.get("VersionId"); require(isinstance(vid,str) and bool(vid),"Bucket versioning required: put-object response had no VersionId.")
                versions[key]=vid
        invalidation=aws(cfg,"cloudfront","create-invalidation","--distribution-id",inv["distribution_id"],"--paths","/*")
        iid=invalidation["Invalidation"]["Id"]; aws(cfg,"cloudfront","wait","invalidation-completed","--distribution-id",inv["distribution_id"],"--id",iid,timeout=900)
        url="https://"+inv["domain"]+"/"
        with urllib.request.urlopen(url,timeout=25) as response:
            require(response.status==200 and response.geturl()==url and digest(response.read(25*1024*1024+1))==r["files"]["index.html"]["sha256"],"HTTPS content verification failed.")
        append_jsonl(p.p("releases.jsonl"),{"at":now().isoformat(),"config":fingerprint(cfg),"inventory":fingerprint(inv),"artifact":r["artifact"],
                                             "files":{k:{**v,"version_id":versions[k]} for k,v in r["files"].items()}})
        p.stage("VERIFIED_INDEX",url=url,invalidation=iid)
        return {"url":url,"verified":"HTTPS index bytes match approved build; manual browser/routes/assets tests still required.","invalidation":iid}
    except Exception:
        p.stage("RELEASE_RECONCILE_REQUIRED"); raise

def prepare_static_rollback(p,cfg):
    plan=assert_plan(p,cfg); ident=identity(cfg); inv=verify_inventory(p,cfg)
    history=[h for h in read_jsonl(p.p("releases.jsonl")) if h.get("config")==fingerprint(cfg) and h.get("inventory")==fingerprint(inv)]
    require(len(history)>=2,"No prior verified release available to roll back to.")
    current,target=history[-1],history[-2]
    require(current["files"]!=target["files"],"Target release is identical to current; nothing to roll back.")
    record={"kind":"rollback","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),"inventory":fingerprint(inv),
            "from":current["at"],"to":target["at"],"files":target["files"],"created":now().isoformat()}
    p.save("rollback-review.json",record); p.stage("ROLLBACK_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"warning":"Restores a prior published S3 object version per key and invalidates cache; review before approval."}

def rollback_static(p,cfg):
    r=checked_review(p,cfg,"rollback"); inv=verify_inventory(p,cfg)
    require(r["inventory"]==fingerprint(inv),"Inventory changed.")
    consume(p,"rollback"); p.stage("ROLLING_BACK")
    try:
        ordered=sorted(r["files"],key=lambda k:(k=="index.html",k))
        for key in ordered:
            meta=r["files"][key]
            aws(cfg,"s3api","copy-object","--bucket",inv["bucket"],"--key",key,
                "--copy-source",f"{inv['bucket']}/{key}?versionId={meta['version_id']}","--expected-bucket-owner",cfg["account_id"],timeout=120)
        invalidation=aws(cfg,"cloudfront","create-invalidation","--distribution-id",inv["distribution_id"],"--paths","/*")
        iid=invalidation["Invalidation"]["Id"]; aws(cfg,"cloudfront","wait","invalidation-completed","--distribution-id",inv["distribution_id"],"--id",iid,timeout=900)
        url="https://"+inv["domain"]+"/"
        with urllib.request.urlopen(url,timeout=25) as response:
            require(response.status==200 and response.geturl()==url and digest(response.read(25*1024*1024+1))==r["files"]["index.html"]["sha256"],"HTTPS content verification failed after rollback.")
        append_jsonl(p.p("releases.jsonl"),{"at":now().isoformat(),"config":r["config"],"inventory":r["inventory"],"artifact":"rollback-to:"+r["to"],"files":r["files"]})
        p.stage("VERIFIED_INDEX",url=url,invalidation=iid,rollback_to=r["to"])
        return {"url":url,"verified":"HTTPS index bytes match restored version; manual browser/routes/assets tests still required.","invalidation":iid,"restored_to":r["to"]}
    except Exception:
        p.stage("ROLLBACK_RECONCILE_REQUIRED"); raise

def verify_ecs_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    name=f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}"
    require(inv["cluster_name"]==name and inv["service_name"]==name and inv["ecr_repository_name"]==name and inv["task_family"]==name,"Unexpected resource identifiers.")
    cluster=(aws(cfg,"ecs","describe-clusters","--clusters",name,"--include","TAGS").get("clusters") or [{}])[0]
    require(cluster.get("clusterArn","").endswith(f":cluster/{name}") and f":{cfg['account_id']}:" in cluster.get("clusterArn",""),"Cluster account mismatch.")
    tags={t["key"]:t["value"] for t in cluster.get("tags",[])}
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"Cluster tags mismatch.")
    require(cluster.get("status")=="ACTIVE","ECS cluster not active.")
    svc=(aws(cfg,"ecs","describe-services","--cluster",name,"--services",name).get("services") or [{}])[0]
    require(svc.get("status")=="ACTIVE" and svc.get("clusterArn")==cluster.get("clusterArn"),"ECS service not active or wrong cluster.")
    lb=(aws(cfg,"elbv2","describe-load-balancers","--load-balancer-arns",inv["alb_arn"]).get("LoadBalancers") or [{}])[0]
    require(lb.get("DNSName")==inv["alb_dns_name"] and lb.get("State",{}).get("Code")=="active" and lb.get("LoadBalancerArn")==inv["alb_arn"],"ALB not ready or domain mismatch.")
    return inv

def prepare_release_ecs(p,cfg,artifact):
    plan=assert_plan(p,cfg); ident=identity(cfg); inv=verify_inventory(p,cfg)
    require(bool(re.fullmatch(r"sha256:[0-9a-f]{64}",artifact)),"Artifact must be an immutable image digest (sha256:...), not a mutable tag.")
    images=aws(cfg,"ecr","describe-images","--repository-name",inv["ecr_repository_name"],"--image-ids",f"imageDigest={artifact}").get("imageDetails",[])
    require(bool(images) and images[0].get("imageDigest")==artifact and images[0].get("repositoryName")==inv["ecr_repository_name"],
            "Image digest not found in this project's ECR repository; push and scan it first.")
    record={"kind":"release","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),"inventory":fingerprint(inv),
            "artifact":artifact,"image_uri":f"{inv['ecr_repository_url']}@{artifact}","created":now().isoformat()}
    p.save("release-review.json",record); p.stage("RELEASE_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"warning":"Review image provenance and scan findings before approval. Publishing registers a new task definition revision and updates the service."}

def deploy_ecs(p,cfg):
    r=checked_review(p,cfg,"release"); inv=verify_inventory(p,cfg)
    require(r["inventory"]==fingerprint(inv),"Inventory changed.")
    consume(p,"release"); p.stage("DEPLOYING")
    try:
        current=aws(cfg,"ecs","describe-task-definition","--task-definition",inv["task_family"])["taskDefinition"]
        containers=current["containerDefinitions"]
        require(len(containers)==1,"Unexpected task definition shape; reconcile manually before retrying.")
        containers[0]["image"]=r["image_uri"]
        register=aws(cfg,"ecs","register-task-definition","--family",current["family"],
                     "--container-definitions",json.dumps(containers),
                     "--execution-role-arn",current["executionRoleArn"],"--task-role-arn",current["taskRoleArn"],
                     "--network-mode",current["networkMode"],"--requires-compatibilities",*current["requiresCompatibilities"],
                     "--cpu",str(current["cpu"]),"--memory",str(current["memory"]))
        new_arn=register["taskDefinition"]["taskDefinitionArn"]
        aws(cfg,"ecs","update-service","--cluster",inv["cluster_name"],"--service",inv["service_name"],
            "--task-definition",new_arn,"--force-new-deployment")
        aws(cfg,"ecs","wait","services-stable","--cluster",inv["cluster_name"],"--services",inv["service_name"],timeout=900)
        url="http://"+inv["alb_dns_name"]+"/"
        with urllib.request.urlopen(url,timeout=25) as response:
            require(response.status==200,"HTTP reachability check failed after deploy.")
        append_jsonl(p.p("releases.jsonl"),{"at":now().isoformat(),"config":fingerprint(cfg),"inventory":fingerprint(inv),
                                             "artifact":r["artifact"],"task_definition_arn":new_arn})
        p.stage("VERIFIED_INDEX",url=url,task_definition=new_arn)
        return {"url":url,"verified":"ALB reachable over HTTP and service stable at the new task definition revision; manual browser/route tests still required.","task_definition":new_arn}
    except Exception:
        p.stage("RELEASE_RECONCILE_REQUIRED"); raise

def prepare_rollback_ecs(p,cfg):
    plan=assert_plan(p,cfg); ident=identity(cfg); inv=verify_inventory(p,cfg)
    history=[h for h in read_jsonl(p.p("releases.jsonl")) if h.get("config")==fingerprint(cfg) and h.get("inventory")==fingerprint(inv)]
    require(len(history)>=2,"No prior verified release available to roll back to.")
    current,target=history[-1],history[-2]
    require(current["task_definition_arn"]!=target["task_definition_arn"],"Target release is identical to current; nothing to roll back.")
    record={"kind":"rollback","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),"inventory":fingerprint(inv),
            "from":current["at"],"to":target["at"],"task_definition_arn":target["task_definition_arn"],"created":now().isoformat()}
    p.save("rollback-review.json",record); p.stage("ROLLBACK_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"warning":"Re-points the service at a previous task definition revision; review before approval."}

def rollback_ecs(p,cfg):
    r=checked_review(p,cfg,"rollback"); inv=verify_inventory(p,cfg)
    require(r["inventory"]==fingerprint(inv),"Inventory changed.")
    consume(p,"rollback"); p.stage("ROLLING_BACK")
    try:
        aws(cfg,"ecs","update-service","--cluster",inv["cluster_name"],"--service",inv["service_name"],
            "--task-definition",r["task_definition_arn"],"--force-new-deployment")
        aws(cfg,"ecs","wait","services-stable","--cluster",inv["cluster_name"],"--services",inv["service_name"],timeout=900)
        url="http://"+inv["alb_dns_name"]+"/"
        with urllib.request.urlopen(url,timeout=25) as response:
            require(response.status==200,"HTTP reachability check failed after rollback.")
        append_jsonl(p.p("releases.jsonl"),{"at":now().isoformat(),"config":r["config"],"inventory":r["inventory"],
                                             "artifact":"rollback-to:"+r["to"],"task_definition_arn":r["task_definition_arn"]})
        p.stage("VERIFIED_INDEX",url=url,rollback_to=r["to"])
        return {"url":url,"verified":"ALB reachable over HTTP and service stable at the restored task definition revision; manual browser/route tests still required.","restored_to":r["to"]}
    except Exception:
        p.stage("ROLLBACK_RECONCILE_REQUIRED"); raise

def verify_lambda_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    name=f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}"
    require(inv["function_name"]==name,"Unexpected resource identifiers.")
    fn=aws(cfg,"lambda","get-function","--function-name",name)
    conf=fn.get("Configuration",{})
    require(conf.get("FunctionArn","").startswith(f"arn:aws:lambda:{cfg['region']}:{cfg['account_id']}:function:{name}"),"Function account/region mismatch.")
    tags=fn.get("Tags",{})
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"Function tags mismatch.")
    alias=aws(cfg,"lambda","get-alias","--function-name",name,"--name",inv["alias_name"])
    require(alias.get("AliasArn")==f"arn:aws:lambda:{cfg['region']}:{cfg['account_id']}:function:{name}:{inv['alias_name']}","Alias mismatch.")
    api=aws(cfg,"apigatewayv2","get-api","--api-id",inv["api_id"])
    require(api.get("ApiEndpoint")==inv["api_endpoint"],"API Gateway endpoint mismatch.")
    return inv

def prepare_release_lambda(p,cfg,artifact):
    plan=assert_plan(p,cfg); ident=identity(cfg); inv=verify_inventory(p,cfg); path=artifact_path(p,artifact)
    files=manifest(path,required_entry=None)
    record={"kind":"release","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),"inventory":fingerprint(inv),
            "artifact":path.relative_to(p.root).as_posix(),"files":files,"cost":plan["cost"],"created":now().isoformat()}
    p.save("release-review.json",record); p.stage("RELEASE_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"warning":"Review handler code before approval. Publishing zips this directory, updates the function code and moves the live alias to the new version."}

def deploy_lambda(p,cfg):
    r=checked_review(p,cfg,"release"); inv=verify_inventory(p,cfg)
    require(r["inventory"]==fingerprint(inv),"Inventory changed.")
    path=artifact_path(p,r["artifact"]); require(manifest(path,required_entry=None)==r["files"],"Artifact changed; prepare and approve again.")
    consume(p,"release"); p.stage("PUBLISHING")
    try:
        with tempfile.TemporaryDirectory(prefix="adie-lambda-") as staging:
            zip_path=Path(staging)/"package.zip"
            with zipfile.ZipFile(zip_path,"w",zipfile.ZIP_DEFLATED) as zf:
                for key in sorted(r["files"]):
                    source=path/key; require(not source.is_symlink() and filehash(source)==r["files"][key]["sha256"],"Artifact changed during publication.")
                    data=source.read_bytes(); require(digest(data)==r["files"][key]["sha256"],"Artifact changed during read.")
                    zf.writestr(key,data)
            update=aws(cfg,"lambda","update-function-code","--function-name",inv["function_name"],"--zip-file",f"fileb://{zip_path}","--publish")
        new_version=update["Version"]
        aws(cfg,"lambda","update-alias","--function-name",inv["function_name"],"--name",inv["alias_name"],"--function-version",new_version)
        with urllib.request.urlopen(inv["api_endpoint"],timeout=25) as response:
            require(response.status==200,"HTTP reachability check failed after deploy.")
        append_jsonl(p.p("releases.jsonl"),{"at":now().isoformat(),"config":fingerprint(cfg),"inventory":fingerprint(inv),
                                             "artifact":r["artifact"],"function_version":new_version})
        p.stage("VERIFIED_INDEX",url=inv["api_endpoint"],function_version=new_version)
        return {"url":inv["api_endpoint"],"verified":"API reachable over HTTPS and alias moved to the new function version; manual route tests still required.","function_version":new_version}
    except Exception:
        p.stage("RELEASE_RECONCILE_REQUIRED"); raise

def prepare_rollback_lambda(p,cfg):
    plan=assert_plan(p,cfg); ident=identity(cfg); inv=verify_inventory(p,cfg)
    history=[h for h in read_jsonl(p.p("releases.jsonl")) if h.get("config")==fingerprint(cfg) and h.get("inventory")==fingerprint(inv)]
    require(len(history)>=2,"No prior verified release available to roll back to.")
    current,target=history[-1],history[-2]
    require(current["function_version"]!=target["function_version"],"Target release is identical to current; nothing to roll back.")
    record={"kind":"rollback","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),"inventory":fingerprint(inv),
            "from":current["at"],"to":target["at"],"function_version":target["function_version"],"created":now().isoformat()}
    p.save("rollback-review.json",record); p.stage("ROLLBACK_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"warning":"Moves the live alias back to a previous function version; review before approval."}

def rollback_lambda(p,cfg):
    r=checked_review(p,cfg,"rollback"); inv=verify_inventory(p,cfg)
    require(r["inventory"]==fingerprint(inv),"Inventory changed.")
    consume(p,"rollback"); p.stage("ROLLING_BACK")
    try:
        aws(cfg,"lambda","update-alias","--function-name",inv["function_name"],"--name",inv["alias_name"],"--function-version",r["function_version"])
        with urllib.request.urlopen(inv["api_endpoint"],timeout=25) as response:
            require(response.status==200,"HTTP reachability check failed after rollback.")
        append_jsonl(p.p("releases.jsonl"),{"at":now().isoformat(),"config":r["config"],"inventory":r["inventory"],
                                             "artifact":"rollback-to:"+r["to"],"function_version":r["function_version"]})
        p.stage("VERIFIED_INDEX",url=inv["api_endpoint"],rollback_to=r["to"])
        return {"url":inv["api_endpoint"],"verified":"API reachable over HTTPS and alias restored to the prior function version; manual route tests still required.","restored_to":r["to"]}
    except Exception:
        p.stage("ROLLBACK_RECONCILE_REQUIRED"); raise

# GIndustries gaps #16/#17: EC2 app deployment, closed via the bounded SSM document
# baked into the ec2 Terraform module (see ec2/deploy.sh.tpl) - never AWS-RunShellScript's
# free-form commands. send-command is async; poll a bounded number of times rather than
# a wall-clock deadline, so a never-terminal status fails in bounded iterations, not an
# unbounded real-time wait.
SSM_DEPLOY_MAX_POLLS=60
SSM_DEPLOY_POLL_SECONDS=5

def run_ssm_deploy(cfg,inv,artifact_key,artifact_sha256):
    out=aws(cfg,"ssm","send-command","--instance-ids",inv["instance_id"],"--document-name",inv["deploy_document_name"],
            "--parameters",json.dumps({"ArtifactKey":[artifact_key],"ArtifactSha256":[artifact_sha256]}),
            "--timeout-seconds","600")
    command_id=out["Command"]["CommandId"]
    status=None
    for _ in range(SSM_DEPLOY_MAX_POLLS):
        result=aws(cfg,"ssm","get-command-invocation","--command-id",command_id,"--instance-id",inv["instance_id"])
        status=result.get("Status")
        if status in ("Success","Failed","Cancelled","TimedOut"): break
        time.sleep(SSM_DEPLOY_POLL_SECONDS)
    require(status=="Success",f"SSM deploy command did not reach Success (status: {status!r}). Review sanitized local diagnostics; do not retry blindly.")
    return command_id

def prepare_release_ec2(p,cfg,artifact):
    plan=assert_plan(p,cfg); ident=identity(cfg); inv=verify_inventory(p,cfg); path=artifact_path(p,artifact)
    entrypoint=read_json(p.tf/"values.auto.tfvars.json")["app_entrypoint"]
    files=manifest(path,required_entry=entrypoint)
    record={"kind":"release","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),"inventory":fingerprint(inv),
            "artifact":path.relative_to(p.root).as_posix(),"files":files,"cost":plan["cost"],"created":now().isoformat()}
    p.save("release-review.json",record); p.stage("RELEASE_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"warning":"Review application files before approval. Publishing zips this directory, uploads it to the instance's own artifact bucket and runs the reviewed SSM deploy document."}

def deploy_ec2(p,cfg):
    r=checked_review(p,cfg,"release"); inv=verify_inventory(p,cfg)
    require(r["inventory"]==fingerprint(inv),"Inventory changed.")
    path=artifact_path(p,r["artifact"]); require(manifest(path,required_entry=None)==r["files"],"Artifact changed; prepare and approve again.")
    consume(p,"release"); p.stage("PUBLISHING")
    try:
        with tempfile.TemporaryDirectory(prefix="adie-ec2-") as staging:
            zip_path=Path(staging)/"artifact.zip"
            with zipfile.ZipFile(zip_path,"w",zipfile.ZIP_DEFLATED) as zf:
                for key in sorted(r["files"]):
                    source=path/key; require(not source.is_symlink() and filehash(source)==r["files"][key]["sha256"],"Artifact changed during publication.")
                    data=source.read_bytes(); require(digest(data)==r["files"][key]["sha256"],"Artifact changed during read.")
                    zf.writestr(key,data)
            artifact_sha256=filehash(zip_path)
            artifact_key=f"releases/{now().strftime('%Y%m%dt%H%M%Sz')}-{artifact_sha256[:12]}.zip"
            aws(cfg,"s3api","put-object","--bucket",inv["artifact_bucket"],"--key",artifact_key,"--body",str(zip_path),json_result=False)
        command_id=run_ssm_deploy(cfg,inv,artifact_key,artifact_sha256)
        append_jsonl(p.p("releases.jsonl"),{"at":now().isoformat(),"config":fingerprint(cfg),"inventory":fingerprint(inv),
                                             "artifact":r["artifact"],"artifact_key":artifact_key,"artifact_sha256":artifact_sha256,"command_id":command_id})
        p.stage("VERIFIED_INDEX",instance_id=inv["instance_id"],command_id=command_id)
        return {"instance_id":inv["instance_id"],"public_ip":inv.get("public_ip"),"command_id":command_id,
                "verified":"SSM deploy command completed successfully on the instance; manual browser/route tests still required."}
    except Exception:
        p.stage("RELEASE_RECONCILE_REQUIRED"); raise

def prepare_rollback_ec2(p,cfg):
    plan=assert_plan(p,cfg); ident=identity(cfg); inv=verify_inventory(p,cfg)
    history=[h for h in read_jsonl(p.p("releases.jsonl")) if h.get("config")==fingerprint(cfg) and h.get("inventory")==fingerprint(inv)]
    require(len(history)>=2,"No prior verified release available to roll back to.")
    current,target=history[-1],history[-2]
    require(current["artifact_key"]!=target["artifact_key"],"Target release is identical to current; nothing to roll back.")
    record={"kind":"rollback","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),"inventory":fingerprint(inv),
            "from":current["at"],"to":target["at"],"artifact_key":target["artifact_key"],"artifact_sha256":target["artifact_sha256"],"created":now().isoformat()}
    p.save("rollback-review.json",record); p.stage("ROLLBACK_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"warning":"Re-runs the reviewed SSM deploy document with a previous artifact; review before approval."}

def rollback_ec2(p,cfg):
    r=checked_review(p,cfg,"rollback"); inv=verify_inventory(p,cfg)
    require(r["inventory"]==fingerprint(inv),"Inventory changed.")
    consume(p,"rollback"); p.stage("ROLLING_BACK")
    try:
        command_id=run_ssm_deploy(cfg,inv,r["artifact_key"],r["artifact_sha256"])
        append_jsonl(p.p("releases.jsonl"),{"at":now().isoformat(),"config":r["config"],"inventory":r["inventory"],
                                             "artifact":"rollback-to:"+r["to"],"artifact_key":r["artifact_key"],"artifact_sha256":r["artifact_sha256"],"command_id":command_id})
        p.stage("VERIFIED_INDEX",instance_id=inv["instance_id"],rollback_to=r["to"])
        return {"instance_id":inv["instance_id"],"command_id":command_id,
                "verified":"SSM deploy command completed successfully on the instance (rollback); manual browser/route tests still required.","restored_to":r["to"]}
    except Exception:
        p.stage("ROLLBACK_RECONCILE_REQUIRED"); raise

def verify_dynamodb_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    name=f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}"
    require(inv["table_name"]==name,"Unexpected resource identifiers.")
    table=aws(cfg,"dynamodb","describe-table","--table-name",name).get("Table",{})
    arn=table.get("TableArn","")
    require(arn.endswith(f":table/{name}") and f":{cfg['account_id']}:" in arn,"Table account mismatch.")
    require(table.get("TableStatus")=="ACTIVE","DynamoDB table not active.")
    tags={t["Key"]:t["Value"] for t in aws(cfg,"dynamodb","list-tags-of-resource","--resource-arn",arn).get("Tags",[])}
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"Table tags mismatch.")
    return inv

def verify_rds_postgres_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    name=f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}"
    require(inv["db_instance_identifier"]==name,"Unexpected resource identifiers.")
    db=(aws(cfg,"rds","describe-db-instances","--db-instance-identifier",name).get("DBInstances") or [{}])[0]
    arn=db.get("DBInstanceArn","")
    require(arn.endswith(f":db:{name}") and f":{cfg['account_id']}:" in arn,"DB instance account mismatch.")
    require(db.get("DBInstanceStatus")=="available","RDS instance not available.")
    tags={t["Key"]:t["Value"] for t in aws(cfg,"rds","list-tags-for-resource","--resource-name",arn).get("TagList",[])}
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"DB instance tags mismatch.")
    return inv

def verify_ec2_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    reservations=aws(cfg,"ec2","describe-instances","--instance-ids",inv["instance_id"]).get("Reservations",[])
    instance=reservations[0]["Instances"][0] if reservations and reservations[0].get("Instances") else {}
    require(instance.get("InstanceId")==inv["instance_id"],"Unexpected resource identifiers.")
    require(instance.get("State",{}).get("Name") in ("running","pending"),"EC2 instance not running.")
    tags={t["Key"]:t["Value"] for t in instance.get("Tags",[])}
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"Instance tags mismatch.")
    return inv

def verify_lightsail_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    name=f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}"
    require(inv["instance_name"]==name,"Unexpected resource identifiers.")
    instance=aws(cfg,"lightsail","get-instance","--instance-name",name).get("instance",{})
    require(instance.get("arn","").split(":")[4:5]==[cfg["account_id"]],"Instance account mismatch.")
    require(instance.get("state",{}).get("name") in ("running","pending"),"Lightsail instance not running.")
    tags={(t.get("key") or t.get("Key")):(t.get("value") if "value" in t else t.get("Value")) for t in instance.get("tags",[])}
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"Instance tags mismatch.")
    return inv

def verify_amplify_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    app=aws(cfg,"amplify","get-app","--app-id",inv["app_id"]).get("app",{})
    require(app.get("appId")==inv["app_id"],"Unexpected resource identifiers.")
    arn=app.get("appArn") or app.get("arn") or ""
    require(f":{cfg['account_id']}:" in arn,"App account mismatch.")
    tags=app.get("tags") or {}
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"App tags mismatch.")
    return inv

def verify_terraform_state_bootstrap_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    name=f"adie-{cfg['account_id']}-tfstate-{cfg['environment']}"
    require(inv["state_bucket"]==name,"Unexpected resource identifiers.")
    args=("--bucket",name,"--expected-bucket-owner",cfg["account_id"])
    block=aws(cfg,"s3api","get-public-access-block",*args).get("PublicAccessBlockConfiguration",{})
    require(all(block.get(k) is True for k in ("BlockPublicAcls","IgnorePublicAcls","BlockPublicPolicy","RestrictPublicBuckets")),"State bucket is missing public access controls.")
    require(aws(cfg,"s3api","get-bucket-versioning",*args).get("Status")=="Enabled","State bucket versioning required.")
    tags={t["Key"]:t["Value"] for t in aws(cfg,"s3api","get-bucket-tagging",*args).get("TagSet",[])}
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"State bucket tags mismatch.")
    return inv

def verify_github_oidc_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    name=f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}"
    require(inv["role_name"]==name,"Unexpected resource identifiers.")
    role=aws(cfg,"iam","get-role","--role-name",name).get("Role",{})
    require(role.get("Arn")==inv["role_arn"] and f":{cfg['account_id']}:" in role.get("Arn",""),"Role account mismatch.")
    tags={t["Key"]:t["Value"] for t in role.get("Tags",[])}
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"Role tags mismatch.")
    return inv

def verify_mongodb_atlas_inventory(p,cfg):
    # Local record only: unlike the AWS patterns, there is no verified way here to call the
    # Atlas Admin API (HTTP Digest Auth) or an installed `atlas` CLI without guessing at syntax
    # this session could not test. A real live read-back is the top priority to add before this
    # pattern is used on a real org, same spirit as every other pattern's live verify step.
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    return inv

def verify_bedrock_access_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    policy=aws(cfg,"iam","get-policy","--policy-arn",inv["policy_arn"]).get("Policy",{})
    require(policy.get("Arn")==inv["policy_arn"] and f":{cfg['account_id']}:" in policy.get("Arn",""),"Policy account mismatch.")
    tags={t["Key"]:t["Value"] for t in policy.get("Tags",[])}
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"Policy tags mismatch.")
    return inv

def verify_cost_alerts_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    name=f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}"
    require(inv["budget_name"]==f"{name}-monthly","Unexpected resource identifiers.")
    for key in ("anomaly_monitor_arn","anomaly_subscription_arn"):
        require(f":{cfg['account_id']}:" in inv[key],"Anomaly resource account mismatch.")
    budget=aws(cfg,"budgets","describe-budget","--account-id",cfg["account_id"],"--budget-name",inv["budget_name"]).get("Budget",{})
    require(budget.get("BudgetName")==inv["budget_name"],"Budget not found.")
    require(float(budget.get("BudgetLimit",{}).get("Amount",-1))==float(cfg["monthly_limit"]),"Budget limit does not match the approved monthly limit.")
    monitors=aws(cfg,"ce","get-anomaly-monitors","--monitor-arn-list",inv["anomaly_monitor_arn"]).get("AnomalyMonitors",[])
    require(len(monitors)==1 and monitors[0].get("MonitorArn")==inv["anomaly_monitor_arn"],"Anomaly monitor not found.")
    subs=aws(cfg,"ce","get-anomaly-subscriptions","--subscription-arn-list",inv["anomaly_subscription_arn"]).get("AnomalySubscriptions",[])
    require(len(subs)==1 and inv["anomaly_monitor_arn"] in (subs[0].get("MonitorArnList") or []),"Anomaly subscription not found or not attached to the monitor.")
    return inv

def prepare_cost_alerts(p,cfg,**opts):
    # scope=tags filters on the ADIEProject cost-allocation tag, which AWS only honors once
    # it has been activated in the Billing console. If it is not active the budget would
    # report $0 forever and never alert - a silent failure, worse than no budget at all - so
    # refuse here, before anything is planned or approved, rather than warn after the fact.
    if opts.get("scope","account")=="tags":
        identity(cfg)
        active=aws(cfg,"ce","list-cost-allocation-tags","--tag-keys","ADIEProject","--status","Active").get("CostAllocationTags",[])
        require(bool(active),"scope=tags needs the ADIEProject cost-allocation tag to be ACTIVE in AWS Billing (Billing console > "
                "Cost allocation tags > activate ADIEProject; it appears there up to 24 hours after the first tagged resource exists). "
                "Until then this budget would show $0 and never alert. Use the default --scope account, or activate the tag and retry.")
    return prepare_infra("cost-alerts",p,cfg,**opts)

def verify_eks_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    name=f"adie-{cfg['account_id']}-{cfg['name']}-{cfg['environment']}"
    require(inv["cluster_name"]==name,"Unexpected resource identifiers.")
    cluster=aws(cfg,"eks","describe-cluster","--name",name).get("cluster",{})
    require(cluster.get("arn")==inv["cluster_arn"] and f":{cfg['account_id']}:" in cluster.get("arn",""),"Cluster account mismatch.")
    require(cluster.get("status")=="ACTIVE","EKS cluster not active.")
    tags=cluster.get("tags") or {}
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"Cluster tags mismatch.")
    nodegroup=aws(cfg,"eks","describe-nodegroup","--cluster-name",name,"--nodegroup-name",inv["node_group_name"]).get("nodegroup",{})
    require(nodegroup.get("status")=="ACTIVE","EKS node group not active.")
    return inv

def verify_company_bootstrap_inventory(p,cfg):
    inv=p.get("inventory.json"); require(inv["config"]==fingerprint(cfg),"Inventory config mismatch.")
    name=f"adie-{cfg['account_id']}-company-bootstrap-{cfg['environment']}"
    role=aws(cfg,"iam","get-role","--role-name",name).get("Role",{})
    require(role.get("Arn")==inv["role_arn"] and f":{cfg['account_id']}:" in role.get("Arn",""),"Role account mismatch.")
    require((role.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn")==inv["boundary_policy_arn"],"Role is missing its expected permissions boundary.")
    tags={t["Key"]:t["Value"] for t in role.get("Tags",[])}
    require(tags.get("ADIEProject")==cfg["name"] and tags.get("Environment")==cfg["environment"],"Role tags mismatch.")
    return inv

# --- Widening an already-provisioned company-bootstrap boundary -----------------
# Confirmed gap: an administrator who already ran company-bootstrap for patterns A/B
# has no automated way to extend that same role's boundary to cover pattern C later -
# prepare_infra() refuses to re-run in the same .tf directory ("already exists; do not
# overwrite"), and even in a fresh directory check_changes() hard-refuses any plan
# containing an update action (only create/no-op ever allowed), which updating the
# boundary policy's Action list structurally is. Fixed the same way this codebase
# already handles every other out-of-band mutation that doesn't fit Terraform's
# create-only plan model (stop/start/backup/scale/restore - prepare_lifecycle/
# run_lifecycle): a new reviewed "kind" using direct AWS IAM calls with its own
# mandatory human-typed approval, never touching Terraform's plan/apply/state at all.
#
# Known, accepted limitation: this bypasses Terraform, so this project's own Terraform
# STATE for aws_iam_policy.boundary/aws_iam_role_policy.deploy becomes stale relative
# to the live, now-wider policy. This is not a new exposure - a future attempt to
# re-bootstrap from scratch would plan a `create` for the already-existing role/policy,
# which _refuse_if_resources_not_confirmed_absent already catches ("already exists -
# reconcile manually, e.g. a reviewed terraform import") - existing machinery, not
# something this feature needs to separately solve.
#
# Widening only ever grows the live policy's own current action set - it never audits
# or shrinks it. If the live policy already exceeds what ADIE's own PATTERN_REQUIRED_
# ACTIONS registry would produce (a prior manual edit, drift, or bug), widening
# preserves that excess rather than detecting it; this feature does not introduce that
# access (anyone able to read/edit the live policy already has it independently), but
# it is a named limitation, not a solved one.
COMPANY_BOOTSTRAP_BOUNDARY_SID = "AllowRegisteredPatternActions"
# Verbatim copy of company-bootstrap/main.tf's own second statement (Sid
# RequireOwnProjectTagWhenTagging) - duplicated here only because Python cannot read
# Terraform's own HCL. If that module's ABAC statement is ever edited, this constant
# must be updated to match, or a widened policy would silently diverge from what a
# fresh company-bootstrap would produce. test_widen_boundary_document_matches_terraform_
# module_abac_statement locks the exact shape so a future module edit without a matching
# test update fails loudly instead of drifting silently.
COMPANY_BOOTSTRAP_TAG_STATEMENT = {
    "Sid": "RequireOwnProjectTagWhenTagging", "Effect": "Allow",
    "Action": ["ec2:CreateTags", "s3:PutBucketTagging", "dynamodb:TagResource", "ecs:TagResource",
               "ecr:TagResource", "rds:AddTagsToResource", "lambda:TagResource", "cloudfront:TagResource",
               "acm:AddTagsToCertificate", "eks:TagResource", "lightsail:TagResource", "amplify:TagResource",
               "ssm:AddTagsToResource", "elasticloadbalancing:AddTags", "iam:TagRole", "iam:TagPolicy"],
    "Resource": "*",
    "Condition": {"StringEquals": {"aws:RequestTag/ADIEProject": "${aws:PrincipalTag/Project}",
                                     "aws:RequestTag/Environment": "${aws:PrincipalTag/Environment}"}},
}

def _company_bootstrap_boundary_document(boundary_actions):
    return {"Version": "2012-10-17", "Statement": [
        {"Sid": COMPANY_BOOTSTRAP_BOUNDARY_SID, "Effect": "Allow", "Action": boundary_actions, "Resource": "*"},
        COMPANY_BOOTSTRAP_TAG_STATEMENT,
    ]}

def _live_boundary_actions(cfg, policy_arn):
    # Reads the CURRENTLY LIVE policy document directly from AWS - never trusts local
    # state as ground truth for what the boundary actually grants right now, same
    # discipline as resource_existence_status/verify_state_bucket elsewhere.
    policy = aws(cfg, "iam", "get-policy", "--policy-arn", policy_arn).get("Policy", {})
    version_id = policy.get("DefaultVersionId")
    require(bool(version_id), "Could not determine the boundary policy's current version.")
    version = aws(cfg, "iam", "get-policy-version", "--policy-arn", policy_arn, "--version-id", version_id).get("PolicyVersion", {})
    doc = version.get("Document", {})
    # Not independently verified live: whether the AWS CLI's JSON output for
    # get-policy-version returns Document already parsed, or as a URL-encoded string -
    # handled defensively either way rather than assumed.
    if isinstance(doc, str): doc = json.loads(urllib.parse.unquote(doc))
    stmt = next((s for s in doc.get("Statement", []) if s.get("Sid") == COMPANY_BOOTSTRAP_BOUNDARY_SID), None)
    require(stmt is not None, "Could not find the expected boundary statement in the live policy document; reconcile manually.")
    actions = stmt.get("Action", [])
    return actions if isinstance(actions, list) else [actions]

def _widen_boundary_plan(p, cfg, additional_patterns):
    # Shared by prepare (early) and execute (authoritative, right before mutating) -
    # both must compute the identical combined action set and re-run the identical
    # fail-closed self-check against it, not just at one of the two points.
    plan = assert_plan(p, cfg)
    require(plan["pattern"] == "company-bootstrap", "Not a company-bootstrap project; nothing to widen.")
    inv = verify_company_bootstrap_inventory(p, cfg)
    live_actions = _live_boundary_actions(cfg, inv["boundary_policy_arn"])
    new_names = company_bootstrap_pattern_list(additional_patterns)
    combined = sorted(set(live_actions) | set(derive_boundary_actions(new_names)))
    require(set(combined) != set(live_actions), "The boundary already covers every requested pattern; nothing to widen.")
    require(can_self_bootstrap(cfg, combined, operator_actions=WIDEN_BOUNDARY_OPERATOR_ACTIONS),
            "This identity does not have sufficient permissions to widen this boundary - ask an administrator "
            f"with company-bootstrap operator permissions to run: widen-company-bootstrap --additional-patterns {','.join(new_names)}")
    return plan, inv, new_names, combined

def prepare_widen_company_bootstrap(p, cfg, additional_patterns):
    plan, inv, new_names, combined = _widen_boundary_plan(p, cfg, additional_patterns)
    ident = identity(cfg)
    record = {"kind": "widen-company-bootstrap", "identity": ident, "config": fingerprint(cfg),
              "architecture": fingerprint(plan), "inventory": fingerprint(inv), "pattern": "company-bootstrap",
              "cost": {"estimate_usd": 0, "limit_usd": cfg["monthly_limit"], "priced_on": now().date().isoformat(),
                       "source": "https://calculator.aws/", "assumptions": "Widening an IAM boundary creates no billable resources.",
                       "warning": "Planning estimate, not a cap or verified bill."},
              "additional_patterns": new_names, "boundary_actions": combined,
              "role_arn": inv["role_arn"], "policy_arn": inv["boundary_policy_arn"], "created": now().isoformat()}
    p.save("widen-company-bootstrap-review.json", record); p.stage("WIDEN_COMPANY_BOOTSTRAP_REVIEW_READY")
    return {"review": record, "fingerprint": fingerprint(record)}

def widen_company_bootstrap_boundary(p, cfg):
    r = checked_review(p, cfg, "widen-company-bootstrap")
    # Authoritative, right before the actual mutation - time may have passed since
    # prepare/approve; re-derive everything fresh rather than trusting what was true
    # then, mirroring provision()'s own defense-in-depth re-check of resource existence.
    inv = verify_company_bootstrap_inventory(p, cfg)
    require(r["inventory"] == fingerprint(inv), "Inventory changed since this was reviewed; prepare again.")
    live_actions = _live_boundary_actions(cfg, inv["boundary_policy_arn"])
    combined = sorted(set(live_actions) | set(derive_boundary_actions(r["additional_patterns"])))
    require(set(combined) != set(live_actions), "Someone already widened this boundary to cover these patterns; nothing left to do.")
    require(can_self_bootstrap(cfg, combined, operator_actions=WIDEN_BOUNDARY_OPERATOR_ACTIONS),
            "This identity no longer has sufficient permissions to widen this boundary.")
    consume(p, "widen-company-bootstrap"); p.stage("WIDENING_COMPANY_BOOTSTRAP_BOUNDARY")
    doc = json.dumps(_company_bootstrap_boundary_document(combined))
    policy_arn, role_name = inv["boundary_policy_arn"], inv["role_arn"].rsplit("/", 1)[-1]
    # Prune non-default versions first - AWS hard-caps a managed policy at 5 versions
    # total; without this, repeated widen operations would eventually fail outright.
    # Old versions have no rollback purpose this codebase provides anyway.
    for v in aws(cfg, "iam", "list-policy-versions", "--policy-arn", policy_arn).get("Versions", []):
        if not v.get("IsDefaultVersion"):
            aws(cfg, "iam", "delete-policy-version", "--policy-arn", policy_arn, "--version-id", v["VersionId"])
    aws(cfg, "iam", "create-policy-version", "--policy-arn", policy_arn, "--policy-document", doc, "--set-as-default", json_result=False)
    # The role's own inline policy is kept identical to its boundary on purpose (see
    # company-bootstrap/main.tf's own comment) - effective permissions are always
    # exactly the reviewed boundary, never wider, never narrower.
    aws(cfg, "iam", "put-role-policy", "--role-name", role_name, "--policy-name", f"{role_name}-policy", "--policy-document", doc, json_result=False)
    p.stage("COMPANY_BOOTSTRAP_BOUNDARY_WIDENED")
    p.log("COMPANY_BOOTSTRAP_BOUNDARY_WIDENED", role_arn=inv["role_arn"], additional_patterns=r["additional_patterns"])
    return {"role_arn": inv["role_arn"], "policy_arn": policy_arn, "boundary_actions": combined, "additional_patterns": r["additional_patterns"]}

# Every executable pattern needs post-provision inventory verification; only some also have a
# release/deploy/rollback lifecycle (S3 object sync vs. container rollout vs. function-code
# update - different enough per pattern that forcing one generic function would hide, not
# remove, the complexity). These are deliberately two separate registries: a pattern can verify
# its inventory without having a release step (e.g. dynamodb), but never the other way around.
INVENTORY_VERIFIERS = {
    "static": verify_static_inventory, "ecs": verify_ecs_inventory, "lambda": verify_lambda_inventory,
    "dynamodb": verify_dynamodb_inventory, "rds-postgres": verify_rds_postgres_inventory,
    "ec2": verify_ec2_inventory, "lightsail": verify_lightsail_inventory, "amplify": verify_amplify_inventory,
    "github-oidc": verify_github_oidc_inventory, "mongodb-atlas": verify_mongodb_atlas_inventory,
    "bedrock-access": verify_bedrock_access_inventory, "eks": verify_eks_inventory,
    "cost-alerts": verify_cost_alerts_inventory,
    "company-bootstrap": verify_company_bootstrap_inventory,
    "terraform-state-bootstrap": verify_terraform_state_bootstrap_inventory,
}
RELEASE_ADAPTERS = {
    "static": {"prepare_release": prepare_static_release, "deploy": deploy_static,
               "prepare_rollback": prepare_static_rollback, "rollback": rollback_static},
    "ecs": {"prepare_release": prepare_release_ecs, "deploy": deploy_ecs,
            "prepare_rollback": prepare_rollback_ecs, "rollback": rollback_ecs},
    "lambda": {"prepare_release": prepare_release_lambda, "deploy": deploy_lambda,
               "prepare_rollback": prepare_rollback_lambda, "rollback": rollback_lambda},
    "ec2": {"prepare_release": prepare_release_ec2, "deploy": deploy_ec2,
            "prepare_rollback": prepare_rollback_ec2, "rollback": rollback_ec2},
}

def current_pattern(p):
    return p.get("plan.json")["pattern"]

def release_adapter(pattern):
    require(pattern in RELEASE_ADAPTERS,"This pattern has no release/deploy step; infrastructure provisioning is the complete deployment.")
    return RELEASE_ADAPTERS[pattern]

def verify_inventory(p,cfg):
    pattern=current_pattern(p)
    require(pattern in INVENTORY_VERIFIERS,f"No inventory verification implemented for pattern {pattern!r}.")
    return INVENTORY_VERIFIERS[pattern](p,cfg)

def prepare_release(p,cfg,artifact):
    return release_adapter(current_pattern(p))["prepare_release"](p,cfg,artifact)

def deploy(p,cfg):
    return release_adapter(current_pattern(p))["deploy"](p,cfg)

def prepare_rollback(p,cfg):
    return release_adapter(current_pattern(p))["prepare_rollback"](p,cfg)

def rollback(p,cfg):
    return release_adapter(current_pattern(p))["rollback"](p,cfg)

def prepare_deploy(p,cfg,artifact):
    # One review covering BOTH the initial infra stand-up and the first release, so a
    # human types exactly one approval challenge for the whole deployment instead of two.
    # The release side can only be fully validated once real AWS inventory exists (ecs's
    # artifact is an already-pushed image digest checked against the not-yet-created ECR
    # repo; static/lambda's manifest needs no live inventory at all) - deploy_all() below
    # re-validates it for real immediately after provisioning, before it's ever used.
    pattern=current_pattern(p)
    require(pattern in RELEASE_ADAPTERS,"This pattern has no release step; use tf-plan/approve --kind infra/provision directly.")
    infra_review=prepare_tf_plan(p,cfg)["review"]
    plan=assert_plan(p,cfg); ident=identity(cfg)
    if pattern=="ecs":
        require(bool(re.fullmatch(r"sha256:[0-9a-f]{64}",artifact)),"Artifact must be an immutable image digest (sha256:...), not a mutable tag.")
        artifact_display=artifact; files={}
    else:
        path=artifact_path(p,artifact)
        files=manifest(path,required_entry="index.html" if pattern=="static" else None)
        artifact_display=path.relative_to(p.root).as_posix()
    record={"kind":"deploy","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),
            "infra":fingerprint(infra_review),"changes":infra_review.get("changes"),
            "artifact":artifact_display,"files":files,"cost":plan["cost"],"created":now().isoformat()}
    p.save("deploy-review.json",record); p.stage("DEPLOY_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),
            "warning":"Single approval covers BOTH infra provisioning and the initial release - review the infra changes and the release artifact/files before approving."}

def deploy_all(p,cfg):
    r=checked_review(p,cfg,"deploy")
    consume(p,"deploy")
    infra_result=provision(p,cfg)
    prepared=prepare_release(p,cfg,r["artifact"])["review"]
    require(prepared.get("artifact")==r.get("artifact") and prepared.get("files",{})==r.get("files",{}),
            "Release artifact changed since this deploy was reviewed; reconcile with your administrator before retrying.")
    p.save("release-approval.json",{"review":fingerprint(prepared),"approved_at":now().isoformat(),"nonce":secrets.token_hex(16)})
    p.log("LOCAL_APPROVAL_RECORDED",kind="release",fingerprint=fingerprint(prepared))
    release_result=deploy(p,cfg)
    p.stage("DEPLOYED_FULL")
    return {"infra":infra_result,"release":release_result}

def run_pipeline(p,cfg,artifact=""):
    # Orchestrates the manual tf-plan/approve/provision(/prepare-release/approve/deploy)
    # sequence a human would otherwise type by hand, one command at a time, re-running
    # status themselves between each to see what's next. Every leaf call below is an
    # existing, unmodified, already-tested function - this adds routing, not mutation:
    # which of three recipes applies is decided purely from current_pattern(p) (infra-only
    # vs. release pattern) and whether inventory.json exists (first stand-up vs. redeploy
    # to already-provisioned infra - deploy_all()/prepare_deploy() assume the former and
    # would fail check_changes()'s create-only rule on the latter, so redeploys go through
    # prepare_release/deploy directly instead). The try/checked_review/except Refusal
    # pattern is the entire "safe to auto-advance" rule: a still-valid, unconsumed approval
    # skips straight to execution (clean resume after a crash between approve and
    # provision/deploy); anything else (missing/expired/mismatched) regenerates the review
    # and requires the same unmodified, human-typed approve() challenge as every other
    # command. Bounded retry/stall/timeout handling on failure is inherited for free from
    # provision()'s own call to tf_apply_monitored - a non-transient Refusal propagates
    # unchanged, same *_RECONCILE_REQUIRED guidance as today, and is never auto-retried.
    pattern=current_pattern(p)
    require(pattern in EXECUTABLE_PATTERNS,f"The {pattern!r} pattern has no automated pipeline; this is a guided/manual task.")
    if pattern not in RELEASE_ADAPTERS:
        try: checked_review(p,cfg,"infra")
        except Refusal: prepare_tf_plan(p,cfg); approve(p,cfg,"infra")
        return provision(p,cfg)
    if p.p("inventory.json").exists():
        require(bool(artifact),"This pattern has a release step; --artifact is required.")
        try: checked_review(p,cfg,"release")
        except Refusal: prepare_release(p,cfg,artifact); approve(p,cfg,"release")
        return deploy(p,cfg)
    require(bool(artifact),"This pattern has a release step; --artifact is required.")
    try: checked_review(p,cfg,"deploy")
    except Refusal: prepare_deploy(p,cfg,artifact); approve(p,cfg,"deploy")
    return deploy_all(p,cfg)

def _next_step_hint(p):
    if not p.p("plan.json").exists(): return "Run `plan` to begin."
    stage=p.get("state.json").get("stage","") if p.p("state.json").exists() else ""
    if stage.endswith("_RECONCILE_REQUIRED"):
        return "Reconcile the underlying issue, then run `run` - it will regenerate the review and ask for a fresh approval."
    pattern=p.get("plan.json")["pattern"]
    if stage=="DEPLOYED_FULL" or (stage=="PROVISIONED" and pattern not in RELEASE_ADAPTERS):
        return "Pipeline complete."
    return "Run `run` to continue."

def doctor():
    tools={}; path_warnings={}
    for x in ("aws","terraform","git","gh","docker","node","npm"):
        path,on_path=locate_tool(x)
        tools[x]=bool(path)
        if path and not on_path: path_warnings[x]=f"Found at {path} but not on this terminal's PATH - close and reopen your terminal (PATH changes do not apply to an already-open one), or add it to PATH, then retry."
    result={"version":VERSION,"python":sys.version.split()[0],"tools":tools,
            "hostname":platform.node(),"home":str(Path.home()),
            "note":"Presence only. Verify versions from trusted installers and authenticate separately. hostname/home help confirm you're in the terminal you think you're in - e.g. a browser-based remote shell will show a different hostname/home than your own machine."}
    if path_warnings: result["path_warnings"]=path_warnings
    # GIndustries gap #7: point at the no-admin self-install path instead of leaving
    # "terraform: false" as a dead end for someone without system admin rights.
    if not tools["terraform"]: result["terraform_missing_hint"]="Run `bootstrap-terraform` for a no-admin-rights, checksum-verified install - no system administrator needed."
    return result

def _configure_get(profile,key):
    try: return run(["aws","configure","get",key,"--profile",profile]).strip()
    except Refusal: return ""

def discover_account_id(profile,region):
    # Root-cause fix (centralized config/auth: "automatically discover available values
    # and ask the employee only for missing information"): account_id used to be the one
    # field init() always demanded by hand despite being trivially derivable from the
    # profile's own credentials - the exact information sts get-caller-identity already
    # returns, used elsewhere via identity() (which can't be reused here - it REQUIRES
    # cfg["account_id"] already set, since its whole job is cross-checking a configured
    # value against reality). Read-only, best-effort: returns None on any failure (not
    # yet authenticated, wrong profile name, etc.) so the caller can ask explicitly instead.
    proc=aws({"profile":profile,"region":region},"sts","get-caller-identity",check=False)
    if proc.returncode!=0 or not (proc.stdout or "").strip(): return None
    try: account=json.loads(proc.stdout).get("Account")
    except ValueError: return None
    return account if account and ACCOUNT.fullmatch(account) else None

def discover_repository(root):
    # Mirrors github_check's own GitHub-remote-URL parsing (GITHUB_REMOTE_URL_RE) so a
    # repository already configured as this project's git origin never has to be typed
    # again by hand. Read-only, best-effort: no origin, a non-GitHub remote, or any git
    # failure all just return None so the caller can ask explicitly instead.
    try: local=run(["git","config","--get","remote.origin.url"],cwd=root).strip()
    except Refusal: return None
    match=GITHUB_REMOTE_URL_RE.fullmatch(local)
    return match[1] if match else None

def detect_auth_method(profile):
    # Classifies how a profile is configured, without ever reading a secret value, so
    # check_credentials can apply the right check and the right guidance for each: a
    # missing access key is expected and fine for SSO/role/credential-process profiles,
    # not a sign of a broken setup the way it would be for static-credentials ones.
    # Order matches botocore's actual provider-chain precedence (assume-role, then
    # static keys, then credential_process, then SSO last) - not an arbitrary pick -
    # so a profile with leftover fields from an earlier setup (e.g. `aws configure sso`
    # run on top of old static keys that were never cleared) is classified by which
    # method AWS CLI will actually use, not the one most recently configured.
    if _configure_get(profile,"role_arn"): return "role-assumption"
    if _configure_get(profile,"aws_access_key_id"): return "static-credentials"
    if _configure_get(profile,"credential_process"): return "credential-process"
    if _configure_get(profile,"sso_session") or _configure_get(profile,"sso_start_url"): return "sso"
    return "unconfigured"

AUTH_METHOD_GUIDANCE = {
    "sso": "Run `aws sso login --profile {profile}` yourself in a real local terminal, complete the browser login, then re-run check-credentials.",
    "role-assumption": "Confirm the role's trust policy and the source profile/credential source are correctly set up with your administrator, then re-run check-credentials.",
    "credential-process": "Confirm the configured credential_process command runs successfully on its own and prints valid credentials, then re-run check-credentials.",
    "static-credentials": "Re-run `aws configure set ...` for the missing or incorrect field(s) yourself in your own local terminal, then re-run check-credentials.",
    "unconfigured": "Set up this profile first, in your own local terminal, never by pasting values to an agent: `aws configure sso --profile {profile}` for AWS SSO/IAM Identity Center, or `aws configure --profile {profile}` for a static access key pair.",
}

def check_credentials(profile):
    # Diagnoses a named AWS CLI profile before any project/config exists, for any of the
    # auth methods the AWS CLI itself supports (SSO, role assumption, credential_process,
    # static access keys) - auto-detected, not assumed to always be static keys. Never
    # prints a raw secret or access key, and never echoes back a "region" value that fails
    # to look like a real AWS region - exactly the failure mode that bit a real session: a
    # secret access key pasted into the region field, which then leaked into a raw
    # botocore endpoint-URL error once a live call was attempted. Catching that locally,
    # before any AWS call, is the point.
    require(bool(PROFILE.fullmatch(profile)),"Invalid profile name.")
    tool,_=locate_tool("aws")
    if not tool:
        return {"profile":profile,"status":"MISSING_TOOL","reason":"AWS CLI not found. Run doctor."}
    method=detect_auth_method(profile)
    if method=="unconfigured":
        return {"profile":profile,"status":"UNCONFIGURED","auth_method":method,
                "reason":AUTH_METHOD_GUIDANCE["unconfigured"].format(profile=profile)}
    region_value=_configure_get(profile,"region")
    region_set=bool(region_value)
    region_valid=bool(region_set and REGION.fullmatch(region_value))
    result={"profile":profile,"auth_method":method,"region_set":region_set,"region_valid_format":region_valid}
    if region_valid: result["region"]=region_value
    missing=[]
    if method=="static-credentials":
        access_key_set=bool(_configure_get(profile,"aws_access_key_id"))
        secret_key_set=bool(_configure_get(profile,"aws_secret_access_key"))
        result["access_key_set"]=access_key_set; result["secret_key_set"]=secret_key_set
        if not access_key_set: missing.append("aws_access_key_id")
        if not secret_key_set: missing.append("aws_secret_access_key")
    if not region_set: missing.append("region")
    elif not region_valid: missing.append("region (set, but does not look like a valid AWS region - check for a paste error, e.g. a credential value landing in the wrong field)")
    if missing:
        result["status"]="INCOMPLETE"; result["missing"]=missing
        result["next_step"]=AUTH_METHOD_GUIDANCE[method].format(profile=profile)
        return result
    try:
        raw=run(["aws","--profile",profile,"--region",region_value,"--no-cli-pager","--output","json","sts","get-caller-identity"],
                config={"profile":profile,"region":region_value},timeout=20)
    except Refusal:
        result["status"]="AUTH_FAILED"
        result["reason"]=(f"Credentials are present and well-formed locally ({method}), but the identity check failed. "
                           "This tool will not print the raw AWS error, since it can echo back credential material.")
        result["next_step"]=AUTH_METHOD_GUIDANCE[method].format(profile=profile)
        return result
    identity=json.loads(raw) if raw.strip() else {}
    result["status"]="OK"; result["account_id"]=identity.get("Account"); result["arn"]=identity.get("Arn")
    result["next_step"]="Credentials verified - continue with init."
    try:
        # Supplementary only: not every principal has organizations:DescribeOrganization,
        # and a standalone (non-Organizations) account has no organization at all either
        # way - both cases are a normal Refusal here, not a problem to report.
        org_raw=run(["aws","--profile",profile,"--region",region_value,"--no-cli-pager","--output","json","organizations","describe-organization"],
                    config={"profile":profile,"region":region_value},timeout=15)
        org=(json.loads(org_raw) if org_raw.strip() else {}).get("Organization",{})
        if org.get("Id"):
            result["organization_id"]=org["Id"]
            result["organization_management_account_id"]=org.get("MasterAccountId")
            result["account_type"]="organization-member"
        else:
            result["account_type"]="standalone"
    except Refusal:
        result["account_type"]="standalone-or-no-org-read-access"
    return result

def discover_profiles():
    # Lists configured profile NAMES only, via AWS CLI's own `configure list-profiles` -
    # never opens or parses ~/.aws/credentials directly, never reads a secret value. Lets
    # an employee pick from what's already configured instead of having to already know
    # AWS CLI profile-naming conventions before they can even start.
    tool,_=locate_tool("aws")
    if not tool:
        return {"status":"MISSING_TOOL","profiles":[],"reason":"AWS CLI not found. Run doctor."}
    try:
        raw=run(["aws","configure","list-profiles"])
    except Refusal:
        raw=""
    names=[n.strip() for n in raw.splitlines() if n.strip() and PROFILE.fullmatch(n.strip())]
    profiles=[{"profile":n,"auth_method":detect_auth_method(n)} for n in names]
    return {"status":"OK" if profiles else "NONE_FOUND","profiles":profiles,
            "note":"Auth method detected locally only; run check-credentials on the chosen profile to confirm it actually authenticates." if profiles else
                   "No AWS CLI profiles are configured yet. Run `aws configure sso --profile <name>` (preferred) or `aws configure --profile <name>` yourself in a local terminal."}

def init(p,a):
    # Root-cause fix (centralized config/auth: "automatically discover available values
    # and ask the employee only for missing information" - a zero-AWS-knowledge employee
    # should not have to already know their own AWS account id or type a repository slug
    # that's sitting right there in their own git remote). --account/--region/--repository
    # are now optional; --profile defaults to "default" (AWS CLI's own convention). Each
    # is auto-discovered, best-effort, only when not explicitly supplied - an explicit
    # value is never overridden or second-guessed. --name/--environment/--mode/--budget
    # have no sensible default (they're business decisions, not discoverable facts) and
    # stay required. A discovery failure refuses clearly, naming exactly which flag to
    # supply by hand - it never silently guesses a value that could send a deployment to
    # the wrong account/region.
    require(not p.p("project.json").exists(),"Already initialized; review config before any change.")
    profile=a.profile or "default"
    discovered_fields=[]
    region=a.region
    if not region:
        region=_configure_get(profile,"region")
        if region: discovered_fields.append("region")
    require(region,f"Could not auto-discover a default region for profile {profile!r}; supply --region explicitly.")
    account=a.account
    if not account:
        account=discover_account_id(profile,region)
        if account: discovered_fields.append("account")
    require(account,f"Could not auto-discover the AWS account id for profile {profile!r} (not authenticated? run check-credentials); supply --account explicitly.")
    repository=a.repository
    if not repository:
        repository=discover_repository(p.root)
        if repository: discovered_fields.append("repository")
    require(repository,"Could not auto-discover the GitHub repository (no git remote 'origin', or not a GitHub URL); supply --repository explicitly.")
    c=validate_config({"name":normalize_slug(a.name),"account_id":account,"profile":profile,"region":region,"repository":repository,"environment":a.environment,"mode":a.mode,"currency":"USD","monthly_limit":a.budget,"state_bucket":a.state_bucket,"company_role_arn":a.company_role_arn})
    ig=p.root/".gitignore"; require(not ig.is_symlink(),"Unsafe .gitignore.")
    old=ig.read_text(encoding="utf-8") if ig.exists() else ""
    if ".adie/" not in old.splitlines(): ig.write_text(old.rstrip()+"\n.adie/\n",encoding="utf-8")
    p.dir.mkdir(mode=0o700,exist_ok=True); p.save("project.json",c); p.stage("INITIALIZED")
    result=dict(c)
    # Transparency, not silent guessing: tell the employee exactly which fields were
    # auto-discovered (vs. explicitly supplied) so a wrong guess - a stale default
    # profile region, the wrong git remote on a fork - is obvious and correctable via
    # `update` or a fresh init, not a silent trap discovered later mid-deployment.
    if discovered_fields: result["auto_discovered_fields"]=discovered_fields
    # Real-world gap: company-bootstrap already existed, but an employee had to be
    # handed its role ARN out-of-band by an administrator, with no way to discover it
    # themselves - the exact gap that led to someone hand-editing an IAM policy instead.
    # Auto-adopt an already-admin-approved role the instant it's discoverable; never
    # overrides an explicitly-supplied --company-role-arn.
    if not c["company_role_arn"]:
        discovered=discover_company_role(c)
        if discovered:
            c=validate_config({**c,"company_role_arn":discovered}); p.save("project.json",c)
            result=dict(c); result["discovered_company_role"]=True
    # GIndustries gap #9: a profile's own configured default region silently differing
    # from --region caused a region conflict discovered only later. Not fatal - one
    # profile legitimately spans multiple regions/projects - but surfaced immediately
    # here instead of staying invisible until resources turn up in the "wrong" place.
    profile_region=_configure_get(c["profile"],"region")
    if profile_region and REGION.fullmatch(profile_region) and profile_region!=c["region"]:
        result["warnings"]=[f"Profile {c['profile']!r} is configured for region {profile_region!r}, "
                             f"but this project will use {c['region']!r}. If unintended, re-run init with --region {profile_region}."]
    return result

def update_config(p,a):
    # GIndustries gap #15: no update mechanism existed, so even a one-field change (raise
    # the budget, wire in a company_role_arn adopted after init, correct the repository)
    # meant hand-editing .adie/project.json directly - bypassing validate_config entirely
    # and risking a config/fingerprint drift the rest of ADIE assumes can't happen.
    # Reads the raw on-disk config via p.config(), never a session-augmented runtime
    # dict, which may carry ephemeral temporary credentials that must never be persisted.
    current=p.config()
    updates={}
    if a.monthly_limit is not None: updates["monthly_limit"]=a.monthly_limit
    if a.state_bucket is not None: updates["state_bucket"]=a.state_bucket
    if a.company_role_arn is not None: updates["company_role_arn"]=a.company_role_arn
    if a.repository is not None: updates["repository"]=a.repository
    require(updates,"update requires at least one of --monthly-limit, --state-bucket, --company-role-arn, --repository.")
    merged=validate_config({**current,**updates})
    p.save("project.json",merged); p.stage("CONFIG_UPDATED",fields=sorted(updates))
    return merged

def report(p):
    result={"version":VERSION}
    for name in ("project","state","plan","inventory","discovery"):
        if p.p(name+".json").exists(): result[name]=p.get(name+".json")
    history=p.p("releases.jsonl")
    if history.is_file(): result["release_history_count"]=sum(1 for l in history.read_text(encoding="utf-8").splitlines() if l.strip())
    result["audit_chain"]=verify_audit_chain(p)
    result["limitations"]="Local records, not live confirmation. Costs are user-supplied estimates. Review GitHub CI, external DNS, backups and browser tests separately."
    return result

def diagnose_ecs(cfg,inv):
    svc=(aws(cfg,"ecs","describe-services","--cluster",inv["cluster_name"],"--services",inv["service_name"]).get("services") or [{}])[0]
    start=now()-dt.timedelta(minutes=60)
    logs=aws(cfg,"logs","filter-log-events","--log-group-name",inv["log_group_name"],
             "--start-time",str(int(start.timestamp()*1000)),"--limit","20").get("events",[])
    return {"status":svc.get("status"),"desired_count":svc.get("desiredCount"),"running_count":svc.get("runningCount"),
            "pending_count":svc.get("pendingCount"),"recent_events":[e.get("message") for e in (svc.get("events") or [])[:5]],
            "recent_log_messages":[e.get("message") for e in logs[-20:]]}

def diagnose_lambda(cfg,inv):
    fn=aws(cfg,"lambda","get-function-configuration","--function-name",inv["function_name"])
    start=now()-dt.timedelta(minutes=60)
    logs=aws(cfg,"logs","filter-log-events","--log-group-name",inv["log_group_name"],
             "--start-time",str(int(start.timestamp()*1000)),"--limit","20").get("events",[])
    return {"state":fn.get("State"),"last_update_status":fn.get("LastUpdateStatus"),
            "recent_log_messages":[e.get("message") for e in logs[-20:]]}

def diagnose_rds_postgres(cfg,inv):
    db=(aws(cfg,"rds","describe-db-instances","--db-instance-identifier",inv["db_instance_identifier"]).get("DBInstances") or [{}])[0]
    events=aws(cfg,"rds","describe-events","--source-identifier",inv["db_instance_identifier"],
               "--source-type","db-instance","--duration","1440").get("Events",[])
    end=now(); start=end-dt.timedelta(minutes=60)
    cpu=aws(cfg,"cloudwatch","get-metric-statistics","--namespace","AWS/RDS","--metric-name","CPUUtilization",
            "--dimensions","Name=DBInstanceIdentifier,Value="+inv["db_instance_identifier"],
            "--start-time",start.isoformat(),"--end-time",end.isoformat(),"--period","300","--statistics","Average").get("Datapoints",[])
    return {"status":db.get("DBInstanceStatus"),"recent_events":[e.get("Message") for e in events[-10:]],"cpu_utilization_datapoints":cpu}

def diagnose_ec2(cfg,inv):
    status=(aws(cfg,"ec2","describe-instance-status","--instance-ids",inv["instance_id"],"--include-all-instances").get("InstanceStatuses") or [{}])[0]
    end=now(); start=end-dt.timedelta(minutes=60)
    cpu=aws(cfg,"cloudwatch","get-metric-statistics","--namespace","AWS/EC2","--metric-name","CPUUtilization",
            "--dimensions","Name=InstanceId,Value="+inv["instance_id"],
            "--start-time",start.isoformat(),"--end-time",end.isoformat(),"--period","300","--statistics","Average").get("Datapoints",[])
    return {"instance_state":status.get("InstanceState",{}).get("Name"),"system_status":status.get("SystemStatus",{}).get("Status"),
            "instance_status":status.get("InstanceStatus",{}).get("Status"),"cpu_utilization_datapoints":cpu}

def diagnose_lightsail(cfg,inv):
    instance=aws(cfg,"lightsail","get-instance","--instance-name",inv["instance_name"]).get("instance",{})
    end=now(); start=end-dt.timedelta(minutes=60)
    metric=aws(cfg,"lightsail","get-instance-metric-data","--instance-name",inv["instance_name"],"--metric-name","CPUUtilization",
               "--period","300","--start-time",str(int(start.timestamp())),"--end-time",str(int(end.timestamp())),
               "--unit","Percent","--statistics","Average").get("metricData",[])
    return {"state":instance.get("state",{}).get("name"),"cpu_utilization_datapoints":metric}

def diagnose_eks(cfg,inv):
    cluster=aws(cfg,"eks","describe-cluster","--name",inv["cluster_name"]).get("cluster",{})
    nodegroup=aws(cfg,"eks","describe-nodegroup","--cluster-name",inv["cluster_name"],"--nodegroup-name",inv["node_group_name"]).get("nodegroup",{})
    return {"cluster_status":cluster.get("status"),"cluster_health_issues":cluster.get("health",{}).get("issues",[]),
            "nodegroup_status":nodegroup.get("status"),"nodegroup_health_issues":nodegroup.get("health",{}).get("issues",[]),
            "scaling_config":nodegroup.get("scalingConfig",{})}

# Only patterns with a running compute/data resource have meaningful read-only diagnostics at
# v1 (recent logs/events plus one headline CloudWatch-family metric). Patterns with no running
# resource to inspect this way (static, dynamodb, github-oidc, mongodb-atlas, bedrock-access,
# amplify) fall back to the existing guided-only response rather than a fabricated diagnosis.
DIAGNOSTIC_ADAPTERS = {
    "ecs": diagnose_ecs, "lambda": diagnose_lambda, "rds-postgres": diagnose_rds_postgres,
    "ec2": diagnose_ec2, "lightsail": diagnose_lightsail, "eks": diagnose_eks,
}

def _propose_ecs(r):
    steps=[]
    if r.get("status")!="ACTIVE": steps.append(f"Service status is {r.get('status')!r}, not ACTIVE - review recent_events below before anything else.")
    if r.get("desired_count")!=r.get("running_count"): steps.append("Desired and running task counts differ - check recent_log_messages for a crash loop and verify the deployed image digest; if a recent release caused it, run `prepare-rollback`, `approve --kind rollback`, then `rollback` to the prior task definition.")
    return steps
def _propose_lambda(r):
    steps=[]
    if r.get("state") not in (None,"Active"): steps.append(f"Function state is {r.get('state')!r} - it may still be updating or have failed initialization; check recent_log_messages.")
    if r.get("last_update_status") not in (None,"Successful"): steps.append("Last update did not succeed - run `prepare-rollback`, `approve --kind rollback`, then `rollback` to the prior published version.")
    return steps
def _propose_rds_postgres(r):
    steps=[]
    if r.get("status")!="available": steps.append(f"DB status is {r.get('status')!r}, not available - review recent_events for the reason (backup in progress, storage full, failover) before considering stop/start.")
    datapoints=r.get("cpu_utilization_datapoints") or []
    if any((dp.get("Average") or 0)>80 for dp in datapoints): steps.append("CPU utilization has exceeded 80% recently - within the approved budget, discuss a larger instance class or query optimization with your administrator (not an automated action; changing instance class requires a reviewed Terraform change).")
    elif datapoints and all((dp.get("Average") or 0)<5 for dp in datapoints): steps.append("CPU utilization has stayed under 5% - this instance may be over-provisioned for its workload; consider a smaller instance class at the next planned maintenance window to reduce cost, with your administrator's review.")
    return steps
def _propose_ec2(r):
    steps=[]
    if r.get("instance_state")!="running": steps.append(f"Instance state is {r.get('instance_state')!r} - if unintentional, run `prepare-start`, `approve --kind start`, then `start`.")
    if r.get("system_status") not in (None,"ok") or r.get("instance_status") not in (None,"ok"): steps.append("A system or instance status check is failing - review the AWS Health Dashboard; a degraded host may need instance replacement.")
    datapoints=r.get("cpu_utilization_datapoints") or []
    if datapoints and all((dp.get("Average") or 0)<5 for dp in datapoints): steps.append("CPU utilization has stayed under 5% - this instance may be over-provisioned; consider a smaller instance type with your administrator's review.")
    return steps
def _propose_lightsail(r):
    return [f"Instance state is {r.get('state')!r} - if unintentional, run `prepare-start`, `approve --kind start`, then `start`."] if r.get("state")!="running" else []
def _propose_eks(r):
    steps=[]
    if r.get("cluster_health_issues"): steps.append(f"Cluster reports health issues: {r['cluster_health_issues']} - review each issue code before any change.")
    if r.get("nodegroup_status")!="ACTIVE": steps.append(f"Node group status is {r.get('nodegroup_status')!r}, not ACTIVE - check its update/scaling configuration.")
    if r.get("nodegroup_health_issues"): steps.append(f"Node group reports health issues: {r['nodegroup_health_issues']} - review each issue code before any change.")
    sc=r.get("scaling_config") or {}
    if not steps and isinstance(sc.get("maxSize"),int) and sc.get("desiredSize")==sc.get("maxSize"):
        steps.append(f"Node group is healthy but running at its scaling ceiling (desired {sc.get('desiredSize')} = max {sc.get('maxSize')}) - if workloads need more headroom, run `prepare-scale --desired-size <n> --min-size <n> --max-size <n>`, `approve --kind scale`, then `scale`.")
    return steps
# Analysis only - every function here reasons over data diagnose() already fetched, and
# only ever returns suggested next steps as text. None of them call aws() or mutate
# anything; "automatically troubleshoot" stops at "automatically explain", on purpose -
# every actual fix still goes through the same prepare/approve gate as everything else.
DIAGNOSTIC_PROPOSALS={"ecs":_propose_ecs,"lambda":_propose_lambda,"rds-postgres":_propose_rds_postgres,
                      "ec2":_propose_ec2,"lightsail":_propose_lightsail,"eks":_propose_eks}

def diagnose(p,cfg):
    guided={"status":"GUIDED_ONLY","task":"diagnose","reference":"references/10-operations.md",
            "action":"No resource mutation executed. Gather scoped evidence, propose reviewed remediation/admin handoff."}
    if not (p.p("plan.json").is_file() and p.p("inventory.json").is_file()): return guided
    pattern=current_pattern(p)
    if pattern not in DIAGNOSTIC_ADAPTERS: return guided
    inv=verify_inventory(p,cfg)
    result=DIAGNOSTIC_ADAPTERS[pattern](cfg,inv)
    result["pattern"]=pattern; result["warning"]="Read-only snapshot; no resource mutation executed."
    proposals=DIAGNOSTIC_PROPOSALS[pattern](result)
    if proposals: result["suggested_next_steps"]=proposals
    p.log("DIAGNOSE_READ_ONLY",pattern=pattern)
    return result

def discover(p,c):
    ident=identity(c)
    res=aws(c,"resourcegroupstaggingapi","get-resources","--tag-filters","Key=ADIEProject,Values="+c["name"],"Key=Environment,Values="+c["environment"])
    info={"identity":ident,"tagged_arns":[x["ResourceARN"] for x in res.get("ResourceTagMappingList",[])],"complete":False,"note":"Tag-based regional discovery is incomplete; untagged, global and unsupported resources need separate review."}
    p.save("discovery.json",info); p.log("READ_ONLY_DISCOVERY"); return info

def discover_network(cfg):
    # Original P0 gap, never closed until now: no VPC/subnet/security-group discovery
    # existed anywhere, so ecs/rds-postgres/ec2/eks all required already knowing these
    # AWS resource IDs before --vpc-id/--subnet-id/etc. could even be typed - the #1 gap
    # blocking the two most common real deployments (a container, a database). Read-only
    # (zero billable resources); classifies public vs. private the correct way (whether
    # the subnet's route table has a route to an Internet Gateway), never a guess.
    identity(cfg)
    vpcs=aws(cfg,"ec2","describe-vpcs").get("Vpcs",[])
    result=[]
    for vpc in vpcs:
        vpc_id=vpc["VpcId"]
        subnets=aws(cfg,"ec2","describe-subnets","--filters",f"Name=vpc-id,Values={vpc_id}").get("Subnets",[])
        route_tables=aws(cfg,"ec2","describe-route-tables","--filters",f"Name=vpc-id,Values={vpc_id}").get("RouteTables",[])
        main_table=next((rt for rt in route_tables if any(a.get("Main") for a in rt.get("Associations",[]))),None)
        def table_for(subnet_id,route_tables=route_tables,main_table=main_table):
            return next((rt for rt in route_tables if any(a.get("SubnetId")==subnet_id for a in rt.get("Associations",[]))),main_table)
        def is_public(subnet_id):
            rt=table_for(subnet_id)
            return bool(rt) and any(str(r.get("GatewayId","")).startswith("igw-") for r in rt.get("Routes",[]))
        security_groups=aws(cfg,"ec2","describe-security-groups","--filters",f"Name=vpc-id,Values={vpc_id}").get("SecurityGroups",[])
        result.append({"vpc_id":vpc_id,"is_default":bool(vpc.get("IsDefault")),"cidr_block":vpc.get("CidrBlock"),
                        "subnets":[{"subnet_id":s["SubnetId"],"availability_zone":s["AvailabilityZone"],"cidr_block":s["CidrBlock"],
                                    "public":is_public(s["SubnetId"])} for s in subnets],
                        "security_groups":[{"group_id":g["GroupId"],"group_name":g.get("GroupName"),"description":g.get("Description")} for g in security_groups]})
    return {"vpcs":result,"note":"Read-only; nothing provisioned. Public/private is derived from each subnet's route table "
            "(a route to an Internet Gateway means public) - verify before use, especially for a non-default VPC with custom routing. "
            "No suitable VPC here means asking an administrator to provision one; ADIE does not silently create network infrastructure."}

# Commercial-region "location" names the Pricing API filters require (verified AWS region
# list); a region missing here refuses rather than guessing a possibly-wrong name.
PRICING_LOCATIONS = {
    "us-east-1": "US East (N. Virginia)", "us-east-2": "US East (Ohio)",
    "us-west-1": "US West (N. California)", "us-west-2": "US West (Oregon)",
    "af-south-1": "Africa (Cape Town)", "ap-east-1": "Asia Pacific (Hong Kong)",
    "ap-south-1": "Asia Pacific (Mumbai)", "ap-south-2": "Asia Pacific (Hyderabad)",
    "ap-northeast-1": "Asia Pacific (Tokyo)", "ap-northeast-2": "Asia Pacific (Seoul)", "ap-northeast-3": "Asia Pacific (Osaka)",
    "ap-southeast-1": "Asia Pacific (Singapore)", "ap-southeast-2": "Asia Pacific (Sydney)",
    "ap-southeast-3": "Asia Pacific (Jakarta)", "ap-southeast-4": "Asia Pacific (Melbourne)",
    "ca-central-1": "Canada (Central)", "eu-central-1": "Europe (Frankfurt)", "eu-central-2": "Europe (Zurich)",
    "eu-west-1": "Europe (Ireland)", "eu-west-2": "Europe (London)", "eu-west-3": "Europe (Paris)",
    "eu-north-1": "Europe (Stockholm)", "eu-south-1": "Europe (Milan)", "eu-south-2": "Europe (Spain)",
    "me-south-1": "Middle East (Bahrain)", "me-central-1": "Middle East (UAE)", "sa-east-1": "South America (Sao Paulo)",
}

PRICE_WARNING=("Live AWS Price List API reference lookup, not a bill, cap or guarantee. Still record assumptions and "
               "source per 04-cost.md; verify via https://calculator.aws/ before finalizing a plan.")
RDS_ENGINE_NAMES={"postgres":"PostgreSQL","mysql":"MySQL","mariadb":"MariaDB"}

def _pricing_entries(raw,unit):
    found=[]
    for item in raw.get("PriceList",[]):
        doc=json.loads(item)
        for term in doc.get("terms",{}).get("OnDemand",{}).values():
            for dim in term.get("priceDimensions",{}).values():
                if dim.get("unit")==unit:
                    found.append({"price_usd":dim["pricePerUnit"]["USD"],"unit":unit,"description":dim.get("description","")})
    return found

def price_check(cfg,service,**opts):
    identity(cfg)
    # GIndustries gaps #10/#11: ec2/ebs were simply absent from this list, so
    # `price-check --service ec2` hit this same generic "not supported" refusal every
    # time - read by a frustrated user as "legitimate pricing evidence rejected," even
    # though the real gap was that EC2/EBS lookups were never implemented at all.
    require(service in ("s3","ecs-fargate","rds","lambda","dynamodb","ec2","ebs"),
            "V1 live price lookup supports --service s3, ecs-fargate, rds, lambda, dynamodb, ec2 or ebs.")
    location=PRICING_LOCATIONS.get(cfg["region"])
    require(location,"No verified Pricing API location name for this region; use https://calculator.aws/ instead.")
    if service=="s3":
        volume_type=opts.get("volume_type") or "Standard"
        filters=[{"Type":"TERM_MATCH","Field":"servicecode","Value":"AmazonS3"},
                  {"Type":"TERM_MATCH","Field":"location","Value":location},
                  {"Type":"TERM_MATCH","Field":"storageClass","Value":"General Purpose"},
                  {"Type":"TERM_MATCH","Field":"volumeType","Value":volume_type}]
        raw=aws(cfg,"pricing","get-products","--service-code","AmazonS3","--filters",json.dumps(filters),"--format-version","aws_v1","--max-results","10",region="us-east-1",timeout=60)
        found=_pricing_entries(raw,"GB-Mo")
        require(bool(found),"No matching S3 price found for this region/volume-type; use https://calculator.aws/ instead.")
        return {"service":"AmazonS3","region":cfg["region"],"location":location,"volume_type":volume_type,"prices":found,"warning":PRICE_WARNING}
    if service=="ecs-fargate":
        resource=opts.get("resource","vcpu")
        require(resource in ("vcpu","memory"),"--resource must be vcpu or memory.")
        needle,unit=("Fargate-vCPU-Hours","vCPU-Hours") if resource=="vcpu" else ("Fargate-GB-Hours","GB-Hours")
        filters=[{"Type":"TERM_MATCH","Field":"servicecode","Value":"AmazonECS"},
                  {"Type":"TERM_MATCH","Field":"location","Value":location},
                  {"Type":"CONTAINS","Field":"usagetype","Value":needle}]
        raw=aws(cfg,"pricing","get-products","--service-code","AmazonECS","--filters",json.dumps(filters),"--format-version","aws_v1","--max-results","20",region="us-east-1",timeout=60)
        found=[e for e in _pricing_entries(raw,unit) if "arm" not in e["description"].lower() and "graviton" not in e["description"].lower()]
        require(bool(found),"No matching ECS Fargate price found for this region/resource; use https://calculator.aws/ instead.")
        return {"service":"AmazonECS","resource":resource,"region":cfg["region"],"location":location,"prices":found,"warning":PRICE_WARNING}
    if service=="lambda":
        resource=opts.get("resource","duration"); architecture=opts.get("architecture","x86_64")
        require(resource in ("requests","duration"),"--resource must be requests or duration.")
        require(architecture in ("x86_64","arm64"),"--architecture must be x86_64 or arm64.")
        arm="-ARM" if architecture=="arm64" else ""
        group=("AWS-Lambda-Duration" if resource=="duration" else "AWS-Lambda-Requests")+arm
        unit="Lambda-GB-Second" if resource=="duration" else ("Requests" if architecture=="arm64" else "Request")
        filters=[{"Type":"TERM_MATCH","Field":"servicecode","Value":"AWSLambda"},
                  {"Type":"TERM_MATCH","Field":"location","Value":location},
                  {"Type":"TERM_MATCH","Field":"group","Value":group}]
        raw=aws(cfg,"pricing","get-products","--service-code","AWSLambda","--filters",json.dumps(filters),"--format-version","aws_v1","--max-results","20",region="us-east-1",timeout=60)
        found=_pricing_entries(raw,unit)
        require(bool(found),"No matching Lambda price found for this region/resource/architecture; use https://calculator.aws/ instead.")
        return {"service":"AWSLambda","resource":resource,"architecture":architecture,"region":cfg["region"],"location":location,"prices":found,"warning":PRICE_WARNING}
    if service=="dynamodb":
        resource=opts.get("resource","read"); capacity_mode=opts.get("capacity_mode","on-demand")
        require(resource in ("read","write"),"--resource must be read or write.")
        require(capacity_mode in ("on-demand","provisioned"),"--capacity-mode must be on-demand or provisioned.")
        group="DDB-ReadUnits" if resource=="read" else "DDB-WriteUnits"
        if capacity_mode=="on-demand":
            operation="PayPerRequestThroughput"; unit="ReadRequestUnits" if resource=="read" else "WriteRequestUnits"
        else:
            operation="CommittedThroughput"; unit="ReadCapacityUnit-Hrs" if resource=="read" else "WriteCapacityUnit-Hrs"
        filters=[{"Type":"TERM_MATCH","Field":"servicecode","Value":"AmazonDynamoDB"},
                  {"Type":"TERM_MATCH","Field":"location","Value":location},
                  {"Type":"TERM_MATCH","Field":"group","Value":group},
                  {"Type":"TERM_MATCH","Field":"operation","Value":operation}]
        raw=aws(cfg,"pricing","get-products","--service-code","AmazonDynamoDB","--filters",json.dumps(filters),"--format-version","aws_v1","--max-results","20",region="us-east-1",timeout=60)
        found=_pricing_entries(raw,unit)
        require(bool(found),"No matching DynamoDB price found for this region/resource/capacity-mode; use https://calculator.aws/ instead.")
        return {"service":"AmazonDynamoDB","resource":resource,"capacity_mode":capacity_mode,"region":cfg["region"],"location":location,"prices":found,"warning":PRICE_WARNING}
    if service=="ec2":
        # GIndustries gap #10: EC2 on-demand instance pricing. EBS pricing (below) is
        # also under servicecode AmazonEC2, not a separate AmazonEBS service - confirmed
        # via AWS's own Price List API examples, not assumed. Linux/shared-tenancy/no
        # pre-installed-software/on-demand-"used" capacity matches what the ec2 pattern's
        # own Terraform module actually provisions - no spot, no reserved, no BYOL.
        instance_type=opts.get("instance_type") or "t3.micro"
        filters=[{"Type":"TERM_MATCH","Field":"servicecode","Value":"AmazonEC2"},
                  {"Type":"TERM_MATCH","Field":"location","Value":location},
                  {"Type":"TERM_MATCH","Field":"instanceType","Value":instance_type},
                  {"Type":"TERM_MATCH","Field":"operatingSystem","Value":"Linux"},
                  {"Type":"TERM_MATCH","Field":"tenancy","Value":"Shared"},
                  {"Type":"TERM_MATCH","Field":"preInstalledSw","Value":"NA"},
                  {"Type":"TERM_MATCH","Field":"capacitystatus","Value":"Used"}]
        raw=aws(cfg,"pricing","get-products","--service-code","AmazonEC2","--filters",json.dumps(filters),"--format-version","aws_v1","--max-results","20",region="us-east-1",timeout=60)
        found=_pricing_entries(raw,"Hrs")
        require(bool(found),"No matching EC2 price found for this instance type/region; use https://calculator.aws/ instead.")
        return {"service":"AmazonEC2","instance_type":instance_type,"region":cfg["region"],"location":location,"prices":found,"warning":PRICE_WARNING}
    if service=="ebs":
        volume_type=opts.get("volume_type") or "General Purpose"
        filters=[{"Type":"TERM_MATCH","Field":"servicecode","Value":"AmazonEC2"},
                  {"Type":"TERM_MATCH","Field":"location","Value":location},
                  {"Type":"TERM_MATCH","Field":"volumeType","Value":volume_type}]
        raw=aws(cfg,"pricing","get-products","--service-code","AmazonEC2","--filters",json.dumps(filters),"--format-version","aws_v1","--max-results","20",region="us-east-1",timeout=60)
        found=_pricing_entries(raw,"GB-Mo")
        require(bool(found),"No matching EBS price found for this volume type/region; use https://calculator.aws/ instead.")
        return {"service":"AmazonEC2","resource":"ebs","volume_type":volume_type,"region":cfg["region"],"location":location,"prices":found,"warning":PRICE_WARNING}
    instance_class=opts.get("instance_class","db.t4g.micro"); engine=opts.get("engine","postgres")
    engine_name=RDS_ENGINE_NAMES.get(engine)
    require(engine_name,"--engine must be one of: "+", ".join(RDS_ENGINE_NAMES))
    filters=[{"Type":"TERM_MATCH","Field":"servicecode","Value":"AmazonRDS"},
              {"Type":"TERM_MATCH","Field":"location","Value":location},
              {"Type":"TERM_MATCH","Field":"instanceType","Value":instance_class},
              {"Type":"TERM_MATCH","Field":"databaseEngine","Value":engine_name},
              {"Type":"TERM_MATCH","Field":"deploymentOption","Value":"Single-AZ"}]
    raw=aws(cfg,"pricing","get-products","--service-code","AmazonRDS","--filters",json.dumps(filters),"--format-version","aws_v1","--max-results","10",region="us-east-1",timeout=60)
    found=_pricing_entries(raw,"Hrs")
    require(bool(found),"No matching RDS price found for this instance class/engine/region; use https://calculator.aws/ instead.")
    return {"service":"AmazonRDS","instance_class":instance_class,"engine":engine_name,"region":cfg["region"],"location":location,"prices":found,"warning":PRICE_WARNING}

def compare_environments(p,target_root):
    # Local record comparison only (e.g. staging vs production): no AWS calls, no
    # mutation, safe to run anytime. Helps answer "is what's approved here the same
    # as what's already live over there" for a manual promotion decision - it does not
    # perform the promotion itself.
    q=Project(target_root)
    require(p.p("project.json").exists() and q.p("project.json").exists(),"Both projects must be initialized (run init).")
    cfg_p=p.config(); cfg_q=q.config()
    result={"this":{"name":cfg_p["name"],"environment":cfg_p["environment"],"account_id":cfg_p["account_id"],"region":cfg_p["region"]},
            "target":{"name":cfg_q["name"],"environment":cfg_q["environment"],"account_id":cfg_q["account_id"],"region":cfg_q["region"]}}
    plan_p=p.get("plan.json") if p.p("plan.json").exists() else None
    plan_q=q.get("plan.json") if q.p("plan.json").exists() else None
    result["this_pattern"]=plan_p["pattern"] if plan_p else None
    result["target_pattern"]=plan_q["pattern"] if plan_q else None
    result["pattern_match"]=bool(plan_p and plan_q and plan_p["pattern"]==plan_q["pattern"])
    hist_p=read_jsonl(p.p("releases.jsonl")); hist_q=read_jsonl(q.p("releases.jsonl"))
    result["this_release_count"]=len(hist_p); result["target_release_count"]=len(hist_q)
    if hist_p and hist_q:
        last_p,last_q=hist_p[-1],hist_q[-1]
        result["this_last_release_at"]=last_p.get("at"); result["target_last_release_at"]=last_q.get("at")
        result["same_artifact_live"]=last_p.get("artifact")==last_q.get("artifact")
    result["warning"]="Local record comparison only; does not verify live resource state in either account/region. Different accounts/regions are expected for isolated environments."
    return result

def github_check(p,c):
    # Only read the known target, not arbitrary remote URLs.
    local=run(["git","config","--get","remote.origin.url"],cwd=p.root).strip()
    match=GITHUB_REMOTE_URL_RE.fullmatch(local)
    require(match and match[1].lower()==c["repository"].lower(),"Git origin is missing/mismatched or not a supported GitHub URL. Review with owner; do not change it automatically.")
    repo=json.loads(run(["gh","repo","view",c["repository"],"--json","nameWithOwner,visibility,defaultBranchRef,viewerPermission"],cwd=p.root))
    require(repo.get("nameWithOwner","").lower()==c["repository"].lower(),"GitHub repository mismatch.")
    branch=(repo.get("defaultBranchRef") or {}).get("name")
    return {"repository":repo["nameWithOwner"],"visibility":repo.get("visibility"),"default_branch":branch,"viewer_permission":repo.get("viewerPermission"),"origin_matches":True,"warning":"Read only; environment, branch protection and OIDC still require admin review."}

# Only patterns with a reviewed GitHub Actions deploy template live here. A pattern absent from
# this registry stays guided-only for CI/CD (same refusal style as every other per-pattern
# registry in this file) rather than fabricating a workflow nobody has modeled. "uses_artifact_path"
# is False only for ecs: its workflow takes an already-built image digest as a workflow_dispatch
# input (convention: tag/push keyed by commit SHA in a separate build job) instead of a local
# build-output directory, so --artifact is accepted for CLI uniformity but unused for ecs.
GITHUB_WORKFLOW_TEMPLATES = {
    "static": {"asset":"github/static-deploy.yml.txt","autodeploy_asset":"github/static-autodeploy.yml.txt","uses_artifact_path":True,
               "keys":{"@BUCKET@":"bucket","@DIST@":"distribution_id","@DOMAIN@":"domain"}},
    "ecs": {"asset":"github/ecs-deploy.yml.txt","autodeploy_asset":"github/ecs-autodeploy.yml.txt","uses_artifact_path":False,
            "keys":{"@CLUSTER@":"cluster_name","@SERVICE@":"service_name","@TASKFAMILY@":"task_family",
                    "@ECRREPO@":"ecr_repository_name","@ECRURL@":"ecr_repository_url","@ALBDNS@":"alb_dns_name"}},
    "lambda": {"asset":"github/lambda-deploy.yml.txt","autodeploy_asset":"github/lambda-autodeploy.yml.txt","uses_artifact_path":True,
               "keys":{"@FUNCTION@":"function_name","@ALIAS@":"alias_name","@APIENDPOINT@":"api_endpoint"}},
}

def verify_branch_protection(repository,branch):
    # Read-only; "enforce protected release branches" for --auto-deploy is a real
    # precondition checked here, not just a comment telling the admin to remember it.
    try:
        run(["gh","api",f"repos/{repository}/branches/{branch}/protection"])
    except Refusal:
        raise Refusal(f"Branch {branch!r} of {repository} has no branch protection configured. Configure required "
                       "reviews/status checks in the GitHub repository settings before enabling --auto-deploy.")

def github_template(p,c,a):
    pattern=current_pattern(p)
    require(pattern in GITHUB_WORKFLOW_TEMPLATES,f"No GitHub Actions workflow template for pattern {pattern!r} yet; guided-only, see 06-github.md.")
    spec=GITHUB_WORKFLOW_TEMPLATES[pattern]
    gh=github_check(p,c)
    require(gh["default_branch"]=="main","V1 workflow assumes main; reviewed adaptation needed for other release branches.")
    inv=verify_inventory(p,c); identity(c)
    require(re.fullmatch(r"arn:aws:iam::"+c["account_id"]+r":role/[A-Za-z0-9_+=,.@/-]{1,128}",a.role),"Role must belong to configured account.")
    if spec["uses_artifact_path"]:
        require(re.fullmatch(r"[A-Za-z0-9_./-]+",a.artifact) and ".." not in Path(a.artifact).parts and not a.artifact.startswith(("/", ".")),"Unsafe output directory.")
    auto_deploy=getattr(a,"auto_deploy",False)
    asset=spec["asset"]
    if auto_deploy:
        # One-time standing authorization + protected branch replace the manual approve()
        # that otherwise gates every release - infra/IAM are structurally untouched by
        # these templates (see authorize_deployment's own comment), so no other runtime
        # drift check is needed here; this is purely "is this CI run allowed to proceed."
        status=deployment_authorization_status(c)
        require(status["authorized"],f"No valid standing deployment authorization for {c['environment']!r}. "
                "Run authorize-deployment first (it has expired or was revoked if one existed before).")
        require(status.get("repository")==c["repository"] and status.get("branch")==gh["default_branch"] and status.get("pattern")==pattern,
                "Standing authorization does not match this project's repository, branch or pattern. Re-run authorize-deployment.")
        verify_branch_protection(c["repository"],gh["default_branch"])
        asset=spec["autodeploy_asset"]
    wf=(ASSETS/asset).read_text(encoding="utf-8")
    subs={"@ROLE@":a.role,"@REGION@":c["region"],"@ACCOUNT@":c["account_id"],"@ENV@":c["environment"],"@REPO@":c["repository"],
          "@NAME@":c["name"],"@BRANCH@":gh["default_branch"]}
    if spec["uses_artifact_path"]: subs["@ARTIFACT@"]=a.artifact
    for key,invkey in spec["keys"].items(): subs[key]=inv[invkey]
    for key,value in subs.items(): wf=wf.replace(key,value)
    dst=p.p(f"github-{pattern}-review.yml.txt"); dst.write_text(wf,encoding="utf-8")
    return {"review_only":str(dst),"auto_deploy":auto_deploy,
            "note":"No GitHub settings modified. Administrator must independently configure OIDC role trust and protected environment, review pinned actions, artifact provenance and browser validation. See 06-github.md."}

def prepare_github_pr(p,cfg,a):
    # Converts the previously review-only workflow template into a gated, executable step:
    # a human still approves the exact rendered content and target branch before anything
    # touches the real repo, same as every other prepare/approve/execute action. This never
    # pushes to or merges into the base branch directly - only a brand-new branch, only a
    # pull request a human still has to review and merge themselves.
    plan=assert_plan(p,cfg)
    result=github_template(p,cfg,a)
    gh=github_check(p,cfg)
    require(gh.get("viewer_permission") in ("WRITE","MAINTAIN","ADMIN"),"Insufficient GitHub permission to open a pull request on this repository.")
    content=Path(result["review_only"]).read_text(encoding="utf-8")
    require(not run(["git","status","--porcelain"],cwd=p.root,config=cfg).strip(),
            "Working tree has uncommitted changes; commit or stash them first so only the reviewed workflow file is committed.")
    base=run(["git","rev-parse","--abbrev-ref","HEAD"],cwd=p.root,config=cfg).strip()
    require(base not in ("HEAD",""),"Detached HEAD; checkout a real branch first.")
    branch=f"adie/{cfg['name']}-{cfg['environment']}-deploy-workflow"
    ident=identity(cfg)
    record={"kind":"github-pr","identity":ident,"config":fingerprint(cfg),"architecture":fingerprint(plan),
            "branch":branch,"base_branch":base,"workflow_file":result["review_only"],"workflow_content_hash":digest(content.encode()),"created":now().isoformat()}
    p.save("github-pr-review.json",record); p.stage("GITHUB_PR_REVIEW_READY")
    return {"review":record,"fingerprint":fingerprint(record),"file":result["review_only"],
            "warning":"Review the rendered workflow file before approving. This creates a new branch, commits only that one file, pushes it, and opens a pull request for human review - it never pushes to or merges into the base branch, and the local checkout returns to it afterward."}

def github_pr(p,cfg):
    r=checked_review(p,cfg,"github-pr")
    path=Path(r["workflow_file"])
    require(path.is_file(),"Reviewed workflow file is missing; prepare again.")
    content=path.read_text(encoding="utf-8")
    require(digest(content.encode())==r["workflow_content_hash"],"Reviewed workflow content changed; prepare and approve again.")
    require(not run(["git","status","--porcelain"],cwd=p.root,config=cfg).strip(),"Working tree changed since approval; reconcile before continuing.")
    consume(p,"github-pr"); p.stage("GITHUB_PR_CREATING")
    base=r["base_branch"]; branch=r["branch"]
    try:
        run(["git","checkout","-b",branch],cwd=p.root,config=cfg)
        dest=p.root/".github/workflows"/f"adie-deploy-{cfg['environment']}.yml"
        dest.parent.mkdir(parents=True,exist_ok=True)
        dest.write_text(content,encoding="utf-8")
        run(["git","add",str(dest.relative_to(p.root))],cwd=p.root,config=cfg)
        run(["git","commit","-m",f"Add ADIE-generated deploy workflow for {cfg['environment']}"],cwd=p.root,config=cfg)
        run(["git","push","-u","origin",branch],cwd=p.root,config=cfg)
        pr_out=run(["gh","pr","create","--title",f"Add ADIE deploy workflow ({cfg['environment']})",
                    "--body","Generated by ADIE for administrator review. Requires manual OIDC role/trust setup before this can run successfully - see SECURITY.md and references/06-github.md.",
                    "--base",base,"--head",branch],cwd=p.root,config=cfg)
        run(["git","checkout",base],cwd=p.root,config=cfg)
    except Exception:
        p.stage("GITHUB_PR_RECONCILE_REQUIRED"); raise
    p.stage("GITHUB_PR_CREATED",branch=branch)
    return {"branch":branch,"base":base,"pr_output":pr_out.strip(),
            "note":"Pull request opened for human review and merge; nothing was pushed to or merged into the base branch, and the local checkout is back on it."}

def iam_template(p,c):
    # Review-only rendering of the example IAM JSON for this project; creates no IAM resources.
    inv=verify_inventory(p,c); identity(c)
    owner,repo=c["repository"].split("/",1)
    trust=(ASSETS/"github/oidc-trust.example.json").read_text(encoding="utf-8")
    policy=(ASSETS/"github/release-policy.example.json").read_text(encoding="utf-8")
    subs={"<ACCOUNT_ID>":c["account_id"],"<OWNER>":owner,"<REPO>":repo,"<ENVIRONMENT>":c["environment"],
          "<BUCKET>":inv["bucket"],"<DISTRIBUTION_ID>":inv["distribution_id"]}
    for k,v in subs.items(): trust=trust.replace(k,v); policy=policy.replace(k,v)
    json.loads(trust); json.loads(policy)  # confirm substitution kept valid JSON
    trust_path=p.p("iam-oidc-trust-review.json"); trust_path.write_text(trust,encoding="utf-8")
    policy_path=p.p("iam-release-policy-review.json"); policy_path.write_text(policy,encoding="utf-8")
    return {"trust_policy":str(trust_path),"release_policy":str(policy_path),
            "note":"No IAM role, policy or trust relationship created. Administrator must independently create and scope the role, review it, and attach these policies manually. See 06-github.md and SECURITY.md."}

def parser():
    pa=argparse.ArgumentParser(description=__doc__); pa.add_argument("--project",default="."); pa.add_argument("--version",action="version",version=VERSION); sub=pa.add_subparsers(dest="cmd",required=True)
    for cmd in ("doctor","discover-profiles","bootstrap-terraform","inspect","discover","discover-network","github-check","iam-template","estimate","status","report","resume","audit","diagnose","optimize","provision","deploy","tf-plan","backup","rollback","prepare-rollback","stop","start","scale","restore","destroy","logs","preflight","deploy-all"): sub.add_parser(cmd)
    x=sub.add_parser("init")
    x.add_argument("--name",required=True)
    # account/region/repository are auto-discovered (sts get-caller-identity, the
    # profile's own configured default region, the git origin remote) when omitted;
    # profile defaults to "default" (AWS CLI's own convention) - see init()'s own comment.
    for k in ("account","profile","region","repository"): x.add_argument("--"+k,default=None)
    x.add_argument("--environment",choices=["development","staging","production"],required=True); x.add_argument("--mode",choices=["new","existing"],required=True); x.add_argument("--budget",type=float,required=True); x.add_argument("--state-bucket",default="")
    x.add_argument("--company-role-arn",default="")
    x=sub.add_parser("update")
    x.add_argument("--monthly-limit",type=float,default=None); x.add_argument("--state-bucket",default=None)
    x.add_argument("--company-role-arn",default=None); x.add_argument("--repository",default=None)
    x=sub.add_parser("plan"); x.add_argument("--pattern",choices=["static","ecs","dynamodb","rds-postgres","lambda","github-oidc","ec2","lightsail","amplify","mongodb-atlas","bedrock-access","eks","cost-alerts","company-bootstrap","terraform-state-bootstrap","guided"],required=True); x.add_argument("--estimate",type=float,required=True); x.add_argument("--priced-on",required=True); x.add_argument("--source",required=True); x.add_argument("--assumptions",required=True)
    x=sub.add_parser("prepare-static"); x.add_argument("--spa",action="store_true")
    x.add_argument("--domain-name",default=""); x.add_argument("--hosted-zone-id",default="")
    x=sub.add_parser("prepare-ecs")
    for k in ("vpc-id","public-subnet-ids","private-subnet-ids"): x.add_argument("--"+k,required=True)
    x.add_argument("--container-port",type=int,default=8080); x.add_argument("--desired-count",type=int,default=1)
    x.add_argument("--secrets-file",default="")
    x=sub.add_parser("prepare-dynamodb"); x.add_argument("--hash-key",required=True); x.add_argument("--hash-key-type",default="S")
    x.add_argument("--range-key",default=""); x.add_argument("--range-key-type",default="S")
    x=sub.add_parser("prepare-rds-postgres")
    for k in ("vpc-id","private-subnet-ids","app-security-group-id","db-name"): x.add_argument("--"+k,required=True)
    x.add_argument("--engine-version",default="16"); x.add_argument("--instance-class",default="db.t4g.micro"); x.add_argument("--allocated-storage",type=int,default=20)
    x=sub.add_parser("prepare-lambda")
    x.add_argument("--runtime",default="python3.13"); x.add_argument("--handler",default="bootstrap.handler")
    x.add_argument("--memory-size",type=int,default=256); x.add_argument("--timeout",type=int,default=10)
    x=sub.add_parser("prepare-github-oidc")
    x.add_argument("--repository",required=True); x.add_argument("--github-environment",required=True); x.add_argument("--policy-file",required=True)
    x=sub.add_parser("prepare-ec2")
    x.add_argument("--vpc-id",required=True); x.add_argument("--subnet-id",required=True)
    x.add_argument("--instance-type",default="t3.micro"); x.add_argument("--root-volume-size",type=int,default=20)
    x.add_argument("--app-port",type=int,required=True); x.add_argument("--app-runtime",choices=["node","python"],required=True)
    x.add_argument("--app-entrypoint",required=True); x.add_argument("--secrets-file",default="")
    x.add_argument("--link-database",default="")
    x.add_argument("--domain-name",default=""); x.add_argument("--hosted-zone-id",default="")
    x=sub.add_parser("prepare-lightsail")
    x.add_argument("--bundle-id",default="nano_3_0"); x.add_argument("--blueprint-id",default="amazon_linux_2")
    x=sub.add_parser("prepare-amplify"); x.add_argument("--platform",default="WEB")
    x=sub.add_parser("prepare-mongodb-atlas")
    x.add_argument("--org-id",required=True); x.add_argument("--atlas-region",required=True); x.add_argument("--allowed-cidr",required=True)
    x.add_argument("--db-username",default="adie_admin"); x.add_argument("--db-name",default="app")
    x=sub.add_parser("set-mongodb-atlas-credentials")
    # Optional: omit to be prompted interactively instead (masked, local-only input -
    # see _masked_prompt). Never pass the secret value itself as a CLI argument either way.
    x.add_argument("--credentials-file",default="")
    x=sub.add_parser("remove-mongodb-atlas-credentials")
    x=sub.add_parser("set-secret")
    x.add_argument("--name",required=True); x.add_argument("--credentials-file",default="")
    x=sub.add_parser("remove-secret"); x.add_argument("--name",required=True)
    x=sub.add_parser("prepare-bedrock-access"); x.add_argument("--model-ids",required=True)
    x=sub.add_parser("prepare-cost-alerts"); x.add_argument("--alert-emails",required=True)
    x.add_argument("--anomaly-threshold-usd",default="25"); x.add_argument("--scope",choices=["account","tags"],default="account")
    x=sub.add_parser("prepare-eks")
    x.add_argument("--subnet-ids",required=True); x.add_argument("--cluster-endpoint-public-access-cidrs",required=True)
    x.add_argument("--instance-types",default="t3.medium"); x.add_argument("--desired-size",type=int,default=2)
    x.add_argument("--min-size",type=int,default=1); x.add_argument("--max-size",type=int,default=3)
    x=sub.add_parser("prepare-company-bootstrap"); x.add_argument("--trusted-principal-arns",required=True)
    # terraform-state-bootstrap is admin-run, same as company-bootstrap itself - excluded
    # from the default employee-role boundary for the same least-privilege reason.
    x.add_argument("--patterns",default=",".join(sorted(EXECUTABLE_PATTERNS-{"company-bootstrap","terraform-state-bootstrap"})))
    sub.add_parser("prepare-terraform-state-bootstrap")
    x=sub.add_parser("auto-bootstrap-company")
    x.add_argument("--patterns",default=",".join(sorted(EXECUTABLE_PATTERNS-{"company-bootstrap","terraform-state-bootstrap"})))
    x=sub.add_parser("prepare-widen-company-bootstrap"); x.add_argument("--additional-patterns",required=True)
    sub.add_parser("widen-company-bootstrap")
    sub.add_parser("onboarding-status")
    x=sub.add_parser("authorize-deployment"); x.add_argument("--branch",required=True); x.add_argument("--max-age-days",type=int,default=90)
    sub.add_parser("revoke-deployment-authorization")
    sub.add_parser("deployment-authorization-status")
    for cmd in ("prepare-stop","prepare-start","prepare-backup"): sub.add_parser(cmd)
    x=sub.add_parser("prepare-scale"); x.add_argument("--desired-count",type=int,default=None)
    x.add_argument("--desired-size",type=int,default=None); x.add_argument("--min-size",type=int,default=None); x.add_argument("--max-size",type=int,default=None)
    x=sub.add_parser("prepare-restore"); x.add_argument("--snapshot-identifier",required=True); x.add_argument("--new-instance-identifier",required=True)
    x=sub.add_parser("prepare-release"); x.add_argument("--artifact",required=True)
    x=sub.add_parser("prepare-deploy"); x.add_argument("--artifact",required=True)
    x=sub.add_parser("run"); x.add_argument("--artifact",default="")
    x=sub.add_parser("approve"); x.add_argument("--kind",choices=["infra","release","rollback","stop","start","backup","scale","restore","github-pr","deploy","widen-company-bootstrap"],required=True)
    x=sub.add_parser("github-template"); x.add_argument("--role",required=True); x.add_argument("--artifact",required=True)
    x.add_argument("--auto-deploy",action="store_true",dest="auto_deploy")
    x=sub.add_parser("prepare-github-pr"); x.add_argument("--role",required=True); x.add_argument("--artifact",required=True)
    x.add_argument("--auto-deploy",action="store_true",dest="auto_deploy")
    sub.add_parser("github-pr")
    x=sub.add_parser("price-check"); x.add_argument("--service",default="s3"); x.add_argument("--volume-type",default=None)
    x.add_argument("--resource",default="vcpu"); x.add_argument("--instance-class",default="db.t4g.micro"); x.add_argument("--engine",default="postgres")
    x.add_argument("--architecture",default="x86_64"); x.add_argument("--capacity-mode",default="on-demand"); x.add_argument("--instance-type",default="t3.micro")
    x=sub.add_parser("compare"); x.add_argument("--target",required=True)
    x=sub.add_parser("check-credentials"); x.add_argument("--profile",required=True)
    return pa

# Commands with no explicit dispatch branch below - they fall straight through to the
# GUIDED_ONLY catch-all and must never make an AWS call (see test_guided_no_cloud_mutation).
GUIDED_ONLY_FALLTHROUGH_CMDS = {"destroy", "logs", "optimize"}

def main(argv=None):
    a=parser().parse_args(argv)
    try:
        p=Project(a.project)
        if a.cmd=="doctor": result=doctor()
        elif a.cmd=="discover-profiles": result=discover_profiles()
        elif a.cmd=="bootstrap-terraform": result=bootstrap_terraform()
        elif a.cmd=="check-credentials": result=check_credentials(a.profile)
        elif a.cmd=="inspect": result=inspect(p.root)
        elif a.cmd=="init":
            with p.lock(): result=init(p,a)
        elif a.cmd=="update":
            # Local-only, never assumes a company role just to edit project.json - see
            # update_config()'s own comment on why it reads p.config() directly.
            with p.lock(): result=update_config(p,a)
        elif a.cmd=="report": result=report(p)
        elif a.cmd=="set-mongodb-atlas-credentials":
            # Local-only, like update - no company-role/session resolution needed to
            # store a local secret.
            with p.lock(): result=set_mongodb_atlas_credentials(p,p.config(),a.credentials_file)
        elif a.cmd=="remove-mongodb-atlas-credentials":
            with p.lock(): result=remove_mongodb_atlas_credentials(p,p.config())
        elif a.cmd=="set-secret":
            with p.lock(): result=set_secret(p,p.config(),a.name,a.credentials_file)
        elif a.cmd=="remove-secret":
            with p.lock(): result=remove_secret(p,p.config(),a.name)
        else:
            # Root-cause fix: auto-adopt a newly-available company role and/or state
            # bucket BEFORE every project-scoped command, not only at init - so simply
            # re-running the exact command that failed on a permission error
            # "automatically resumes" once an administrator (or a self-sufficient
            # identity via auto-bootstrap-company) has provisioned either. Zero employee
            # action beyond retrying. Skipped for commands with no dispatch below (they
            # fall straight to GUIDED_ONLY and must stay zero-AWS-call, same as before
            # this fix - see test_guided_no_cloud_mutation).
            if a.cmd in GUIDED_ONLY_FALLTHROUGH_CMDS:
                c=p.config()
            else:
                with p.lock(): c=maybe_adopt_state_bucket(p,maybe_adopt_company_role(p,p.config()))
                c=maybe_inject_mongodb_atlas_credentials(p,resolve_company_session(p,c))
            if a.cmd=="discover":
                with p.lock(): result=discover(p,c)
            elif a.cmd=="discover-network": result=discover_network(c)
            elif a.cmd=="plan":
                with p.lock():
                    plan=plan_object(c,inspect(p.root),a); p.save("plan.json",plan); p.stage("PLANNED"); result=plan
            elif a.cmd=="estimate": result=p.get("plan.json")["cost"]
            elif a.cmd=="preflight":
                result=preflight_permissions(c,p.get("plan.json")["pattern"])
            elif a.cmd=="prepare-static":
                with p.lock(): result=prepare_static(p,c,a.spa,a.domain_name,a.hosted_zone_id)
            elif a.cmd=="prepare-ecs":
                secrets_text=""
                if a.secrets_file:
                    secrets_path=Path(a.secrets_file); require(secrets_path.is_file() and not secrets_path.is_symlink(),"--secrets-file must be an existing, non-symlink file.")
                    secrets_text=secrets_path.read_text(encoding="utf-8")
                with p.lock(): result=prepare_infra("ecs",p,c,vpc_id=a.vpc_id,public_subnet_ids=a.public_subnet_ids,
                                                     private_subnet_ids=a.private_subnet_ids,container_port=a.container_port,desired_count=a.desired_count,
                                                     secrets=secrets_text,secret_values=secrets_text)
            elif a.cmd=="prepare-dynamodb":
                with p.lock(): result=prepare_infra("dynamodb",p,c,hash_key=a.hash_key,hash_key_type=a.hash_key_type,
                                                     range_key=a.range_key,range_key_type=a.range_key_type)
            elif a.cmd=="prepare-rds-postgres":
                with p.lock(): result=prepare_infra("rds-postgres",p,c,vpc_id=a.vpc_id,private_subnet_ids=a.private_subnet_ids,
                                                     app_security_group_id=a.app_security_group_id,db_name=a.db_name,
                                                     engine_version=a.engine_version,instance_class=a.instance_class,allocated_storage=a.allocated_storage)
            elif a.cmd=="prepare-lambda":
                with p.lock(): result=prepare_infra("lambda",p,c,runtime=a.runtime,handler=a.handler,memory_size=a.memory_size,timeout=a.timeout)
            elif a.cmd=="prepare-github-oidc":
                policy_path=Path(a.policy_file); require(policy_path.is_file() and not policy_path.is_symlink(),"--policy-file must be an existing, non-symlink file.")
                with p.lock(): result=prepare_infra("github-oidc",p,c,repository=a.repository,github_environment=a.github_environment,policy_json=policy_path.read_text(encoding="utf-8"))
            elif a.cmd=="prepare-ec2":
                secrets_text=""
                if a.secrets_file:
                    secrets_path=Path(a.secrets_file); require(secrets_path.is_file() and not secrets_path.is_symlink(),"--secrets-file must be an existing, non-symlink file.")
                    secrets_text=secrets_path.read_text(encoding="utf-8")
                db_link=resolve_database_link(a.link_database) if a.link_database else {"db_endpoint":"","db_name":"","db_secret_arn":""}
                with p.lock(): result=prepare_infra("ec2",p,c,vpc_id=a.vpc_id,subnet_id=a.subnet_id,instance_type=a.instance_type,root_volume_size=a.root_volume_size,
                                                     app_port=a.app_port,app_runtime=a.app_runtime,app_entrypoint=a.app_entrypoint,
                                                     secrets=secrets_text,secret_values=secrets_text,domain_name=a.domain_name,hosted_zone_id=a.hosted_zone_id,**db_link)
            elif a.cmd=="prepare-lightsail":
                with p.lock(): result=prepare_infra("lightsail",p,c,bundle_id=a.bundle_id,blueprint_id=a.blueprint_id)
            elif a.cmd=="prepare-amplify":
                with p.lock(): result=prepare_infra("amplify",p,c,platform=a.platform)
            elif a.cmd=="prepare-mongodb-atlas":
                with p.lock(): result=prepare_infra("mongodb-atlas",p,c,org_id=a.org_id,atlas_region=a.atlas_region,allowed_cidr=a.allowed_cidr,db_username=a.db_username,db_name=a.db_name)
            elif a.cmd=="prepare-bedrock-access":
                with p.lock(): result=prepare_infra("bedrock-access",p,c,model_ids=a.model_ids)
            elif a.cmd=="prepare-cost-alerts":
                with p.lock(): result=prepare_cost_alerts(p,c,alert_emails=a.alert_emails,anomaly_threshold_usd=a.anomaly_threshold_usd,scope=a.scope)
            elif a.cmd=="prepare-eks":
                with p.lock(): result=prepare_infra("eks",p,c,subnet_ids=a.subnet_ids,
                                                     cluster_endpoint_public_access_cidrs=a.cluster_endpoint_public_access_cidrs,
                                                     instance_types=a.instance_types,desired_size=a.desired_size,min_size=a.min_size,max_size=a.max_size)
            elif a.cmd=="prepare-company-bootstrap":
                with p.lock(): result=prepare_company_bootstrap(p,c,a.trusted_principal_arns,a.patterns)
            elif a.cmd=="prepare-terraform-state-bootstrap":
                with p.lock(): result=prepare_terraform_state_bootstrap(p,c)
            elif a.cmd=="auto-bootstrap-company":
                with p.lock(): result=auto_bootstrap_company(p,c,a.patterns)
            elif a.cmd=="prepare-widen-company-bootstrap":
                with p.lock(): result=prepare_widen_company_bootstrap(p,c,a.additional_patterns)
            elif a.cmd=="widen-company-bootstrap":
                with p.lock(): result=widen_company_bootstrap_boundary(p,c)
            elif a.cmd=="onboarding-status": result=onboarding_status(c)
            elif a.cmd=="authorize-deployment":
                with p.lock(): result=authorize_deployment(p,c,a.branch,a.max_age_days)
            elif a.cmd=="revoke-deployment-authorization":
                with p.lock(): result=revoke_deployment_authorization(p,c)
            elif a.cmd=="deployment-authorization-status": result=deployment_authorization_status(c)
            elif a.cmd=="tf-plan":
                with p.lock(): result=prepare_tf_plan(p,c)
            elif a.cmd=="approve":
                with p.lock(): result=approve(p,c,a.kind)
            elif a.cmd=="provision":
                with p.lock(): result=provision(p,c)
            elif a.cmd in ("prepare-stop","prepare-start","prepare-backup"):
                with p.lock(): result=prepare_lifecycle(a.cmd.removeprefix("prepare-"),p,c)
            elif a.cmd=="prepare-scale":
                if current_pattern(p)=="eks":
                    require(a.desired_size is not None and a.min_size is not None and a.max_size is not None,"eks scale requires --desired-size, --min-size and --max-size.")
                    with p.lock(): result=prepare_lifecycle("scale",p,c,desired_size=a.desired_size,min_size=a.min_size,max_size=a.max_size)
                else:
                    require(a.desired_count is not None,"--desired-count is required for this pattern's scale action.")
                    with p.lock(): result=prepare_lifecycle("scale",p,c,desired_count=a.desired_count)
            elif a.cmd=="prepare-restore":
                with p.lock(): result=prepare_lifecycle("restore",p,c,snapshot_identifier=a.snapshot_identifier,new_instance_identifier=a.new_instance_identifier)
            elif a.cmd in ("stop","start","backup","scale","restore"):
                pattern=p.get("plan.json").get("pattern") if p.p("plan.json").is_file() else None
                if pattern in LIFECYCLE_ADAPTERS and a.cmd in LIFECYCLE_ADAPTERS[pattern]:
                    with p.lock(): result=run_lifecycle(a.cmd,p,c)
                else:
                    result={"status":"GUIDED_ONLY","task":a.cmd,"reference":"references/10-operations.md","action":"No resource mutation executed. Gather scoped evidence, propose reviewed remediation/admin handoff."}
            elif a.cmd=="prepare-release":
                with p.lock(): result=prepare_release(p,c,a.artifact)
            elif a.cmd=="prepare-deploy":
                with p.lock(): result=prepare_deploy(p,c,a.artifact)
            elif a.cmd=="deploy":
                with p.lock(): result=deploy(p,c)
            elif a.cmd=="deploy-all":
                with p.lock(): result=deploy_all(p,c)
            elif a.cmd=="run":
                with p.lock(): result=run_pipeline(p,c,a.artifact)
            elif a.cmd=="prepare-rollback":
                with p.lock(): result=prepare_rollback(p,c)
            elif a.cmd=="rollback":
                with p.lock(): result=rollback(p,c)
            elif a.cmd=="github-check": result=github_check(p,c)
            elif a.cmd=="price-check": result=price_check(c,a.service,volume_type=a.volume_type,resource=a.resource,instance_class=a.instance_class,engine=a.engine,architecture=a.architecture,capacity_mode=a.capacity_mode,instance_type=a.instance_type)
            elif a.cmd=="compare": result=compare_environments(p,a.target)
            elif a.cmd=="github-template":
                with p.lock(): result=github_template(p,c,a)
            elif a.cmd=="prepare-github-pr":
                with p.lock(): result=prepare_github_pr(p,c,a)
            elif a.cmd=="github-pr":
                with p.lock(): result=github_pr(p,c)
            elif a.cmd=="iam-template":
                with p.lock(): result=iam_template(p,c)
            elif a.cmd=="diagnose": result=diagnose(p,c)
            elif a.cmd in ("status","resume","audit"):
                result={"identity":identity(c),"record":report(p),"action":"Read-only; reconcile externally before any retry.","next_step":_next_step_hint(p)}
                if p.p("inventory.json").exists(): result["static_inventory_verified"]=verify_inventory(p,c)
                if p.p("provision-progress.json").exists(): result["provision_progress"]=p.get("provision-progress.json")
            else:
                result={"status":"GUIDED_ONLY","task":a.cmd,"reference":"references/10-operations.md","action":"No resource mutation executed. Gather scoped evidence, propose reviewed remediation/admin handoff."}
        output(result); return 0
    except (Refusal, OSError, ValueError, KeyError, TypeError, urllib.error.URLError) as e:
        print("ADIE refused or failed: "+(str(e) if isinstance(e,Refusal) else type(e).__name__)+". No automatic retry. Reconcile if an operation was in progress.",file=sys.stderr); return 2
if __name__=="__main__": raise SystemExit(main())
