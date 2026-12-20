# ADIE — AWS DevOps Intelligence Engine
**1.0.0-preview | Portable Claude Code + Codex skill | Local-first**
ADIE helps beginner developers analyze applications, choose AWS architecture, plan budget and security, and follow safe deployment/maintenance workflows. A guarded static S3 + CloudFront path is implemented. Other AWS patterns are guided, not executed. GitHub OIDC workflow is review-only until administrator configures protections and tests. This is not production-certified software.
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
- skills/adie: SKILL.md, Python CLI, 12 domain references, Terraform static template, GitHub review YAML/policies, schemas.
- install: Windows, Linux/macOS and Python installers.
- docs: architecture, employee/admin guides, live acceptance criteria.
- examples: static web, MERN and Next/FastAPI planning fixtures.
- tests and GitHub CI: local regression suite.
## Read before deployment
See SECURITY.md, docs/ADMIN-GUIDE.md, docs/ACCEPTANCE.md and docs/ARCHITECTURE.md. No code can guarantee agent safety if credentials or terminal are unrestricted. All live AWS, Terraform provider, GitHub and agent compatibility acceptance tests require an authorized sandbox and human review. Never store AWS credentials in GitHub. Local plan estimates are supplied, not measured bills. Private GitHub distribution: create your private repo and push this reviewed package yourself. Do not commit .adie or secret files.
"# aws-devops-intelligence-engine" 
"# aws-devops-intelligence-engine" 
"# aws-devops-intelligence-engine" 
"# aws-devops-intelligence-engine" 
