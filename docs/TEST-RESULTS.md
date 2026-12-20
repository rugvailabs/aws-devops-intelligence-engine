# V1.0 preview verification
Actual executed validation in the build environment:
- Python 3.12 unittest: 46 tests passed; includes simulated Terraform apply/static publish, negative approval and security cases, exact account binding, environment override stripping, budget input checks, artifact hash/secret checks, repo origin check, workflow generation, remote backend config and local operation lock.
- Skill frontmatter and all referenced files checked.
- GitHub YAML files parsed with PyYAML. JSON schemas checked with jsonschema Draft 2020-12 validator. No workflow runner was executed.
- Installer project-scope install for both agents via Bash/Python; used both installed CLI paths. Local inspect/init/plan/prepare-static/report and uninstall verified against temporary project without credentials. Sample estimates and account values were fictional inputs for offline testing only.
Not executed: AWS CLI and Terraform binary/provider were unavailable in the build environment. No actual provider plan/apply/validation, AWS calls, budget verification, live site, DNS, GitHub Actions, Windows PowerShell, macOS, Claude Code or Codex sessions were tested. Unit tests mock external commands. Real cloud sandbox testing and administrator role/policy review remain mandatory. No real AWS resources, GitHub repos or billing changes were made.
