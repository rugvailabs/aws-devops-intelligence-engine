# Employee guide
Install Python 3.10+ and your AI coding agent; ask admin for appropriate AWS and GitHub access. Do not buy or create resources yourself before plan review. Extract or clone the private repo, run install/install.ps1 (Windows) or bash install/install.sh (macOS/Linux). Or use python install/install.py --agent both. Project-scope installation: --scope project --project /path/to/app. It copies the whole skill; user scope covers all projects. The installer does not install external tools or require administrator rights. To update, get approved new version, run installer with --uninstall (same agent/scope), then reinstall. Never uninstall application state (.adie) as part of skill updates.
Open your actual app in Claude Code or Codex, not the skill repository. Start a new agent session if needed. Prompt:
"Use ADIE. Analyze this project and recommend the best AWS deployment architecture. Verify my account and GitHub repository, ask my budget, compare options, generate a plan, and wait for approval before creating resources."
Then:
"Use ADIE to deploy this approved static application, verify HTTPS and prepare the GitHub OIDC workflow for administrator review."
"Use ADIE to inspect the existing infrastructure and help find why production is down. Read-only first."
"Use ADIE to find recurring AWS charges and prepare a safe pause plan. Do not stop or delete anything."
If asked for a local approval, run it yourself from trusted terminal only after reading exact plan, price and target account. Ask admin if confused. Never paste credentials into chat. If failure, do not retry blindly or delete resources. Use report and contact administrator.
