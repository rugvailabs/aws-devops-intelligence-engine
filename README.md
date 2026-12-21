# ADIE — AWS DevOps Intelligence Engine
**2.0.0-rc3 | Portable Claude Code + Codex skill | Local-first**
ADIE helps beginner developers analyze applications, choose AWS architecture, plan budget and security, and follow safe deployment/maintenance workflows. Fourteen guarded patterns are implemented end to end (plan -> approve -> provision, with release -> approve -> deploy and rollback where a pattern has one, and gated stop/start/backup/scale/restore/diagnose where it applies): static S3+CloudFront (optional custom domain/ACM/Route53), ECS Fargate+ALB (optional SSM-backed app secrets), DynamoDB, single-instance RDS Postgres (gated snapshot restore to a new instance), Lambda+API Gateway, GitHub OIDC role, EC2, Lightsail, Amplify, MongoDB Atlas, a Bedrock model-access grant, EKS (cluster + managed node group, gated node-count scaling), `company-bootstrap` (an administrator-run, per-environment least-privilege deployment role + permissions boundary, so employees never create an IAM user/policy per project), and `terraform-state-bootstrap` (an administrator-run, per-environment encrypted/versioned/TLS-only remote-state S3 bucket - the self-service prerequisite that was previously missing entirely). A reviewed GitHub Actions deploy workflow can also be opened as a pull request without ever touching the base branch directly, for static, ecs or lambda. For static/ecs/lambda, the initial provision+release can be reviewed and approved as one combined `deploy` step instead of two separate approvals. Permission preflight (`iam:SimulatePrincipalPolicy`) now runs before every `terraform apply`, for any identity - not only a company-bootstrap role - catching a missing or misscoped permission before it would otherwise surface partway through apply. When a company deployment role is configured, ADIE assumes it itself via temporary `sts assume-role` credentials. `doctor`/`bootstrap-terraform` cover a missing Terraform binary with a no-admin-rights, checksum-verified install from the official HashiCorp release. App deployment onto EC2/Lightsail/EKS and Amplify's GitHub connection stay guided - running arbitrary commands on raw compute or inside an app's own migration tooling is structurally out of scope, not an effort gap. SageMaker, messaging, further IAM/permission automation beyond `github-oidc`/`company-bootstrap` (blocked at the Claude Code platform level), and any existing-infrastructure adoption are guided, not executed. Decommission/destroy is never automatic for any pattern. Live Pricing API lookups cover S3, ECS Fargate, RDS, DynamoDB, Lambda, EC2 and EBS (one specific Lambda filter combination - duration pricing - is flagged unverified pending live confirmation; see CHANGELOG). None of the fourteen patterns has been applied against a real AWS account yet (see docs/TEST-RESULTS.md) - this is not production-certified software. A full capability-by-capability breakdown (automated/guided/unsupported/live-verified, across all 15 lifecycle areas) is published at https://claude.ai/code/artifact/e8e085d9-bbe3-41f3-a256-6a42d5b9374f (private link, shared at the owner's discretion).
## Install (Windows)
From the extracted repository in PowerShell:
    python install/install.py --agent both
or
    .\install\install.ps1 -Agent both
Use the Python command if PowerShell execution policy prevents running scripts; do not bypass organization policy.
## Install (Linux/macOS)
    bash install/install.sh --agent both
User-scope installation goes to ~/.claude/skills/adie and ~/.agents/skills/adie; project-scope targets .claude/skills/adie and .agents/skills/adie. Requires Python 3.10+. Check printed paths; no AWS access needed for install.
## Ask agent
Open your actual application folder and say "Use ADIE to analyze my project and deploy to AWS with GitHub CI/CD. Ask for authorization and budget before making changes." The skill uses its bundled CLI and never assumes authority to deploy.
## Local test / CLI
    python -m unittest discover -s tests -v
    python skills/adie/scripts/adie.py --help
    python skills/adie/scripts/adie.py --project examples/static inspect
    python skills/adie/scripts/adie.py doctor
Use exact installed script path in your real app. See skills/adie/references/12-static-quickstart.md for real sandbox path. AWS CLI and Terraform must be installed/verified separately; Git/GitHub CLI/Docker depend on workflow.
## Included
- skills/adie: SKILL.md, Python CLI, 12 domain references, 13 Terraform modules (static, ecs, dynamodb, rds-postgres, lambda, github-oidc, ec2, lightsail, amplify, mongodb-atlas, bedrock-access, eks, company-bootstrap), GitHub review YAML/policies, schemas.
- install: Windows, Linux/macOS and Python installers.
- docs: architecture, employee/admin guides, live acceptance criteria.
- examples: static web, MERN and Next/FastAPI planning fixtures.
- tests and GitHub CI: local regression suite (322 tests) plus lint (ruff/mypy) and per-module `terraform fmt`/`validate`/checkov jobs.
## Read before deployment
See SECURITY.md, docs/ADMIN-GUIDE.md, docs/ACCEPTANCE.md and docs/ARCHITECTURE.md. No code can guarantee agent safety if credentials or terminal are unrestricted. All live AWS, Terraform provider, GitHub and agent compatibility acceptance tests require an authorized sandbox and human review. Never store AWS credentials in GitHub. Local plan estimates are supplied, not measured bills. Private GitHub distribution: create your private repo and push this reviewed package yourself. Do not commit .adie or secret files.
