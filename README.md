# ADIE — AWS DevOps Intelligence Engine
**2.0.0-preview | Portable Claude Code + Codex skill | Local-first**
ADIE helps beginner developers analyze applications, choose AWS architecture, plan budget and security, and follow safe deployment/maintenance workflows. Twelve guarded patterns are implemented end to end (plan -> approve -> provision, with release -> approve -> deploy and rollback where a pattern has one, and gated stop/start/backup/diagnose where it applies): static S3+CloudFront, ECS Fargate+ALB, DynamoDB, single-instance RDS Postgres, Lambda+API Gateway, GitHub OIDC role, EC2, Lightsail, Amplify, MongoDB Atlas, a Bedrock model-access grant, and EKS (cluster + managed node group). App deployment onto EC2/Lightsail/EKS and Amplify's GitHub connection stay guided even though their infrastructure is executable. SageMaker, messaging, and any existing-infrastructure adoption are guided, not executed. Decommission/destroy is never automatic for any pattern. None of the twelve patterns has been applied against a real AWS account yet (see docs/TEST-RESULTS.md) - this is not production-certified software.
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
- skills/adie: SKILL.md, Python CLI, 12 domain references, 12 Terraform modules (static, ecs, dynamodb, rds-postgres, lambda, github-oidc, ec2, lightsail, amplify, mongodb-atlas, bedrock-access, eks), GitHub review YAML/policies, schemas.
- install: Windows, Linux/macOS and Python installers.
- docs: architecture, employee/admin guides, live acceptance criteria.
- examples: static web, MERN and Next/FastAPI planning fixtures.
- tests and GitHub CI: local regression suite (180 tests) plus lint (ruff/mypy) and per-module `terraform fmt`/`validate`/checkov jobs.
## Read before deployment
See SECURITY.md, docs/ADMIN-GUIDE.md, docs/ACCEPTANCE.md and docs/ARCHITECTURE.md. No code can guarantee agent safety if credentials or terminal are unrestricted. All live AWS, Terraform provider, GitHub and agent compatibility acceptance tests require an authorized sandbox and human review. Never store AWS credentials in GitHub. Local plan estimates are supplied, not measured bills. Private GitHub distribution: create your private repo and push this reviewed package yourself. Do not commit .adie or secret files.
