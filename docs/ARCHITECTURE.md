# ADIE architecture — v1.0 preview
Goal: new employee can use natural language in Claude Code or Codex to plan and eventually operate AWS deployments with safety, account isolation and GitHub.
Layers: agent adapter (same skill in each agent discovery directory), intelligence references, Python workflow orchestration, local approval gate, typed AWS CLI/Terraform execution, validation, local project records. Core is standard-library Python for portability. No MCP server, API key, dashboard, or hosted control plane required.
Modes: greenfield static (guarded execute); greenfield other patterns (guided); existing adoption and day-to-day ops (read-only + guided).
## Module map
All 16 domains have procedural coverage. Executable support is incremental, not equivalent to full automation.
| Module | Location | Status |
|---|---|---|
| Environment | doctor, 02-discovery | presence + guide |
| Project | inspect, 02-discovery | heuristic detection |
| AWS account | discover, 01-safety | STS + tagged inventory |
| Architecture | plan, 03-architecture | heuristic candidates + guide |
| Cost | estimate, 04-cost | supplied estimate, no live pricing |
| Security | 01-safety, approval gate | local checks, separate IAM required |
| Infrastructure | static Terraform, 05-infrastructure | preview, no live test |
| GitHub | github-check, 06-github, template | read-only repo check + review template |
| Database | 07-database | guided |
| Deployment | prepare-release/deploy, 08-release | static preview only |
| Domain | 08-release | guided |
| Validation | 09-validation, verify_inventory | static HTTPS index verification |
| Monitoring | 10-operations | guided |
| Troubleshooting | 10-operations | guided |
| Lifecycle | 10-operations, 11-adoption | guided/read-only |
| Documentation | report, 09-validation | local report + guide |
State: initialized -> planned -> static prepared -> infra review -> approved -> provisioning -> provisioned -> release review -> approved -> publishing -> verified index. Failures mark reconcile-required; resume verifies static inventory if available; no automatic reapply. File approvals are not signed or centralized; trusted admin/IAM policies protect real AWS. Project state under .adie ignored by Git; optional S3 backend must be separately provisioned. Keep role policies, audit and state administrator controlled.
Future: live sandbox for static IaC + CI; production-quality ECS + RDS, Amplify, Lightsail/EC2, migrations, observability and service-specific rollback/stop paths; CDK and CloudFormation adapters; independent approval provider; real agent acceptance evaluation; test all three OS. No compatibility claimed for every service.
