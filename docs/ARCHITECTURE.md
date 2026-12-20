# ADIE architecture — v2.0 preview
Goal: new employee can use natural language in Claude Code or Codex to plan and eventually operate AWS deployments with safety, account isolation and GitHub.
Layers: agent adapter (same skill in each agent discovery directory), intelligence references, Python workflow orchestration, local approval gate, typed AWS CLI/Terraform execution, validation, local project records. Core is standard-library Python for portability. No MCP server, API key, dashboard, or hosted control plane required.
Modes: greenfield executable patterns (guarded execute, below); greenfield other patterns - Amplify, EC2/Lightsail, EKS, MongoDB Atlas, SageMaker, Bedrock, messaging (guided); existing adoption and day-to-day ops (read-only + guided).
## Pattern adapters (extensibility)
`PATTERNS` (in `scripts/adie.py`) wires one architecture pattern to its Terraform template, allowed resource types, resource-naming and input variables (`required_vars` with no default, `opt_vars` with one); `prepare_infra`/`verify_infra_inputs`/`template_files`/`check_changes` are generic over any entry, and a regression test (`test_every_pattern_vars_match_its_template`/`test_every_pattern_types_match_its_template`) checks every registered pattern's variables and resource-type allowlist against what its actual `.tf` file declares, since neither `terraform validate` nor the mocked unit tests alone would catch that drift. Adding a pattern means adding a `PATTERNS[...]` entry and its own Terraform module — no changes to the generic helpers. Registering a pattern here only makes its wiring reusable; it does **not** grant it execution rights. A separate, deliberately explicit `EXECUTABLE_PATTERNS` set is the actual safety gate `assert_plan` checks, so a new adapter stays inert (plan/prepare refuse it) until a maintainer explicitly adds it there after its own review and tests — per AGENTS.md's "never turn a guided path into automatic execution without tests and a documented IAM boundary."
Release/deploy mechanics (how a running workload actually gets new code) differ fundamentally per pattern - S3 object sync vs. container rollout vs. function-code update - so they are NOT forced into one generic function; each deployable pattern registers its own small set in `RELEASE_ADAPTERS`, dispatched by `verify_inventory`/`prepare_release`/`deploy`/`prepare_rollback`/`rollback`. Infra-only patterns (`dynamodb`, `rds-postgres`) simply have no entry - provisioning is the complete deployment - and the release commands refuse clearly rather than guessing.
## Executable patterns
| Pattern | Infra | Release/rollback | Notes |
|---|---|---|---|
| `static` | S3 + CloudFront (OAC, versioned, encrypted) | Yes - per-object S3 versions | No custom domain/WAF in v1 |
| `ecs` | Fargate + ALB, ECR, CloudWatch logs | Yes - new task definition revision | Needs an existing VPC/public+private subnets; HTTP only in v1 |
| `dynamodb` | On-demand table, PITR, SSE | No - infra is the deployment | |
| `rds-postgres` | Single-instance Postgres, private subnets, AWS-managed Secrets Manager password | No - infra is the deployment | No migrations/schema automation (stays guided per 07-database.md); not Aurora, not Multi-AZ by default |
| `lambda` | Function + HTTP API Gateway (`live` alias) | Yes - new published version, alias moved | No VPC attachment by default (so it cannot reach `rds-postgres` without one) |
All five: `terraform fmt`/`validate` and checkov clean (checkov skip-lists per module are the v1 scope already documented here and in SECURITY.md/05-infrastructure.md - no WAF/custom-domain/HTTPS/KMS-CMK/access-logging/Multi-AZ by default - not oversights).
## Module map
All 16 domains have procedural coverage. Executable support is incremental, not equivalent to full automation.
| Module | Location | Status |
|---|---|---|
| Environment | doctor, 02-discovery | presence + guide |
| Project | inspect, 02-discovery | heuristic detection |
| AWS account | discover, 01-safety | STS + tagged inventory |
| Architecture | plan, 03-architecture | heuristic candidates + guide |
| Cost | estimate, price-check, 04-cost | supplied estimate + live S3 price lookup; other services not yet live-priced |
| Security | 01-safety, approval gate, iam-template | local checks + rendered IAM review templates, separate IAM required |
| Infrastructure | PATTERNS registry, 05-infrastructure | 5 patterns executable (see above), registry extensible, no live apply tested |
| GitHub | github-check, 06-github, template | read-only repo check + review template |
| Database | dynamodb/rds-postgres patterns, 07-database | provisioning executable; schema/migrations guided |
| Deployment | prepare-release/deploy, 08-release | executable for static/ecs/lambda via RELEASE_ADAPTERS |
| Domain | 08-release | guided |
| Validation | 09-validation, verify_inventory | per-pattern inventory verification (S3 hash / ECS+ALB / Lambda+API GW) |
| Monitoring | 10-operations | guided |
| Troubleshooting | 10-operations | guided |
| Lifecycle | 10-operations, 11-adoption, prepare-rollback/rollback, compare | guided/read-only; rollback executable for static/ecs/lambda; compare shows cross-environment drift from local records |
| Documentation | report, 09-validation | local report + guide; report includes audit-chain integrity and release-history count |
State: initialized -> planned -> prepared -> infra review -> approved -> provisioning -> provisioned -> (release review -> approved -> publishing -> verified -> rollback review -> approved -> rolled back -> verified, for deployable patterns). Failures mark reconcile-required; resume verifies inventory if available; no automatic reapply. File approvals are not signed or centralized; trusted admin/IAM policies protect real AWS. The local audit log (`audit.jsonl`) is hash-chained so edits/reordering are detectable (`report`'s `audit_chain`), but this is local tamper-evidence only, not a remote/immutable sink. Project state under .adie ignored by Git; optional S3 backend must be separately provisioned. Keep role policies, audit and state administrator controlled.
Future: live sandbox testing against real AWS for all 5 patterns (none has been applied against a real account yet); Amplify, Lightsail/EC2, EKS, MongoDB Atlas, SageMaker, Bedrock, messaging adapters; RDS migrations/Multi-AZ/Aurora; live pricing beyond S3; automated multi-account/OIDC-role provisioning (currently template-only by design, see SECURITY.md); CDK and CloudFormation adapters; independent approval provider; real agent acceptance evaluation; test all three OS. No compatibility claimed for every service.
