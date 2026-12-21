# Employee guide

You do not need AWS experience to use ADIE, but you must follow the steps in order. Never buy, create, or delete AWS resources yourself before a reviewed plan exists. Never paste an AWS access key, secret key, or GitHub token into a chat with your agent - not even once, not even to "fix" something faster.

## 1. Before you start

Ask your administrator for: an AWS account and a named profile (not root credentials), a GitHub repository, your monthly budget limit, and which environment you're working in (development/staging/production). Install Python 3.10+ and your AI coding agent (Claude Code or Codex) first.

## 2. Install the skill

Extract or clone the private repo, then run one of:
- Windows: `install/install.ps1`
- macOS/Linux: `bash install/install.sh`
- Any OS: `python install/install.py --agent both`

User-scope install (default) covers every project on your machine; project scope (`--scope project --project /path/to/app`) copies the skill into just that one app. The installer does not install AWS CLI, Terraform, Git, or Docker, and needs no administrator rights - those tools are checked separately (see step 4). To update to an approved new version: run the installer with `--uninstall` (same agent/scope), then reinstall. Never uninstall `.adie` (your project's local state) as part of a skill update - that's your plan/approval/release history.

## 3. Set up AWS access yourself, in a real local terminal

First, ask your agent to run `discover-profiles` - if your administrator (or a past project) already set up an AWS profile on your machine, it'll show up there with its detected type (SSO, static keys, etc.), and you can skip straight to step 4. You don't need to already know AWS CLI conventions to use this - it just lists what exists.

If nothing shows up, this is the step most likely to go wrong, so do it carefully. Ask your administrator which authentication method your organization uses - usually one of these two:

**AWS SSO / IAM Identity Center (preferred - no long-lived secret ever stored on your machine):**
- Open an actual terminal application on your own computer - PowerShell, Command Prompt, Git Bash, or Terminal.app. **Not** a browser tab, not AWS CloudShell, not anything your agent opens for you. Those run somewhere else, are not visible to the tools on your machine, and commands typed there will not take effect locally.
- Run `aws configure sso --profile <name>` (ask your admin for the start URL, region, and `<name>`). It opens your browser for you to log in and pick an account/role - that part is normal and expected.
- Whenever your session expires, you'll need to run `aws sso login --profile <name>` again and complete the browser step. This is an unavoidable, human-only action - your agent cannot and will not do it for you. Once you've logged in, just tell your agent to continue; it resumes exactly where it left off.

**Static access keys (if your admin issues these instead):**
- In the same kind of real local terminal as above, run `aws configure --profile <name>`, or `aws configure set <key> <value> --profile <name>` for each of `aws_access_key_id`, `aws_secret_access_key`, `region`, and `output` (use `json`). Type or paste each value into exactly the command it belongs to - a value pasted into the wrong line (for example, the secret key landing in the region field) will not produce an obvious error until later, and when it does surface, the error message will not explain what's actually wrong.

Either way: never tell your agent the access key or secret key, in chat or otherwise. It will never ask you for them. If it ever does, stop and tell your administrator.

## 4. Validate your credentials before anything else

Before `init`, ask your agent to run `check-credentials --profile <name>` (or run it yourself: `python <path-to-adie.py> check-credentials --profile <name>`). It automatically detects whether your profile uses SSO, static access keys, or something your admin configured (role assumption, `credential_process`), and checks only what that method actually needs. It never prints your secret or access key, and it will not echo back a region value that fails to look like a real AWS region - that specific shape of mistake (a credential pasted into the wrong field) is exactly what it's designed to catch early, before it turns into a confusing error later. It reports one of:
- `MISSING_TOOL` - the AWS CLI isn't installed, or you just installed it but haven't opened a new terminal window yet (PATH changes don't apply to an already-open terminal - close it and open a new one).
- `UNCONFIGURED` - this profile doesn't exist yet. Go back to step 3.
- `INCOMPLETE` - something is set up but missing a piece (the `missing` list says which, and `next_step` says exactly what to run). Go back to step 3 for just that value.
- `AUTH_FAILED` - everything is present and well-formed locally, but AWS rejected it. For SSO, this almost always means you need to run `aws sso login --profile <name>` again (see step 3) - re-run `check-credentials` afterward to confirm, then continue. For static keys, it usually means the key/secret pair is incomplete, mismatched, or expired - re-run `aws configure` with the complete pair from your administrator rather than guessing which half is wrong.
- `OK` - you're ready for `init`. It also shows your AWS account ID and identity ARN, and whether the account is standalone or part of an AWS Organization, so you can confirm it's the right account before doing anything else.

If you're not sure whether you're in the right terminal, run `doctor` - its `hostname` and `home` fields should match your own computer. A browser-based remote shell (like AWS CloudShell) will show different values, which is the tell that commands typed there won't reach your actual machine.

## 5. Only if your deployment needs a secret beyond AWS (e.g. MongoDB Atlas)

Most patterns need nothing beyond what step 3 already set up - skip straight to step 6. A few (currently just `mongodb-atlas`) authenticate to a non-AWS provider and need one credential stored once:

- Run `set-mongodb-atlas-credentials` yourself, in the same real local terminal as step 3 (not through your agent). Leave off `--credentials-file` and it prompts you interactively, twice, once each for the public key and the private key - the terminal hides what you type (no characters echoed back), and neither value is ever sent to your agent or appears anywhere in your chat history. If you'd rather not type them live, `--credentials-file <path>` reads a JSON file you create yourself (`{"public_key": "...", "private_key": "..."}`) - same rule either way: never paste the value into chat.
- It's encrypted immediately using your own operating system's credential store (macOS Keychain, Windows, or Linux's secret-tool) and only ever decrypted locally, for ADIE's own use, right before it's needed. From then on, every command that needs it retrieves it automatically - you never type it again.
- **Never open or hand-edit the encrypted file this creates under `.adie/secrets/`** - it's opaque ciphertext, hand-editing it just breaks it (the file is also marked read-only to make an accidental edit less likely). If the credential ever needs to change (a rotated API key, a revoked-and-reissued one), just run `set-mongodb-atlas-credentials` again with the new value - it replaces the old one and the change is recorded in your project's audit log as a rotation, not a fresh setup.
- To remove it entirely (e.g. switching providers), run `remove-mongodb-atlas-credentials`.
- The same mechanism also works for any other single secret your agent tells you is needed, via the generic `set-secret --name <name>` / `remove-secret --name <name>` (same interactive-prompt-or-file rule). This is never used for your AWS credentials - those stay exactly where step 3 put them (your AWS CLI's own profile/SSO/STS setup); ADIE never duplicates them anywhere else.
- If you ever see a refusal naming a missing credential before `tf-plan` runs, that's this check catching it early, on purpose - run the `set-*-credentials` command it names, then retry the exact command that refused.

## 6. What ADIE can actually deploy

Twelve patterns are fully automatic end to end (plan, approve, provision - with release/rollback or a pause-and-resume lifecycle where it applies). Ask your agent which one fits your app, or read [references/03-architecture.md](../skills/adie/references/03-architecture.md).

| Pattern | What it is | Stop/start/backup | Rollback |
|---|---|---|---|
| `static` | S3 + CloudFront website | - | yes |
| `ecs` | Containers behind a load balancer | stop/start/scale | yes |
| `lambda` | Serverless function + API | - | yes |
| `dynamodb` | NoSQL table | - | - |
| `rds-postgres` | Managed Postgres database | stop/start/backup | - |
| `ec2` | Single virtual server | stop/start/backup | - |
| `lightsail` | Simple managed server | stop/start/backup | - |
| `amplify` | Frontend app hosting | - | - |
| `github-oidc` | Secure GitHub-to-AWS deploy role | - | - |
| `mongodb-atlas` | Managed MongoDB | - | - |
| `bedrock-access` | AI model access grant | - | - |
| `eks` | Kubernetes cluster | - | - |
| `cost-alerts` | Monthly budget + unusual-spend email alerts (notify only, cannot cap or stop spending) | - | - |

Anything not in this table - running an app inside EC2/Lightsail/EKS, connecting Amplify to GitHub, SageMaker, messaging, or anything in an existing/already-running account - stays a guided, manual conversation with your agent, not an automatic action. Your agent will tell you clearly when something is guided-only rather than silently doing something else instead.

## 7. Ask the agent to work

Open your actual application folder in Claude Code or Codex - not the ADIE skill's own folder. Example prompts:

"Use ADIE. Analyze this project and recommend the best AWS deployment architecture. Verify my account and GitHub repository, ask my budget, compare options, generate a plan, and wait for approval before creating resources."

"Use ADIE to deploy this approved static application, verify HTTPS, and prepare the GitHub OIDC workflow for administrator review."

"Use ADIE to check on my database - is it healthy, any errors in the last hour?" (read-only `diagnose`, no approval needed - if it finds something wrong, it suggests a likely cause and next step, but never fixes it without you approving that separately)

"Use ADIE to pause my EC2 instance overnight to save cost, with a backup first." (asks for a `backup` approval, then a `stop` approval)

"Use ADIE to scale my container service up to 5 for the launch, then back down to 2 tomorrow." (each number is its own reviewed `scale` approval - never a blank "scale as needed")

"Use ADIE to open a pull request with the GitHub deploy workflow for my admin to review." (`static` pattern only - opens a PR, never pushes to your main branch, you or your admin still merge it)

"Use ADIE to inspect the existing infrastructure and help find why production is down. Read-only first."

"Use ADIE to find recurring AWS charges and prepare a safe pause plan. Do not stop or delete anything."

## 8. Approving a change

Before anything is created, changed, started, stopped, or backed up, your agent will show you the plan, its cost, and a fingerprint, then ask you to run an `approve --kind <...>` command yourself, directly in your own trusted terminal - never through the agent, never through a copy-pasted automation. It will ask you to type back an exact line that looks like:

`Human only: type APPROVE INFRA 123456789012 a1b2c3d4e5f6 :`

Type exactly that challenge text back, after reading the plan, price, and target account it describes. A wrong or missing answer cancels the approval; nothing happens silently. Approvals expire after 60 minutes and can only be used once.

## 9. Error recovery and troubleshooting

| You see | What it means | What to do |
|---|---|---|
| `AWS ACCOUNT MISMATCH` | Your profile points at a different AWS account than this project is configured for | Stop. Confirm with your admin which account/profile you should be using - do not override and retry |
| `Only commercial AWS non-root identities supported` | You authenticated as the AWS root user | Never use root credentials; ask your admin for a named profile instead |
| `Another operation or stale operation lock exists` | A previous ADIE command didn't finish cleanly | Do not delete the lock file yourself; ask your administrator to reconcile it |
| `...PROVISION_RECONCILE_REQUIRED` / `...ROLLBACK_RECONCILE_REQUIRED` / `...STOP_RECONCILE_REQUIRED` (etc.) | An action failed partway through | Do not retry blindly. Run `report`/`resume` and show the output to your administrator before trying again |
| `Approval expired` | More than 60 minutes passed between approving and running the action | Re-run the `prepare-*` step and approve again |
| `Approval declined` | The typed challenge text didn't match exactly | Read the challenge text carefully and retype it exactly, including the account number |
| `check-credentials` reports `INCOMPLETE` or `AUTH_FAILED` | Your AWS profile is missing something or AWS rejected it | See step 4 - fix only the specific field it names, in your own terminal, never by pasting values to your agent |
| Anything else unexpected | - | Run `report`, save the output, and contact your administrator. Never retry a failed mutation repeatedly, and never manually delete AWS resources to "clean up" - that is explicitly not automatic in ADIE and should not be improvised |
