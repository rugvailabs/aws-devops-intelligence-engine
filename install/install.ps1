param(
  [ValidateSet("claude","codex","both")][string]$Agent = "both",
  [ValidateSet("user","project")][string]$Scope = "user",
  [string]$Project = ".",
  [switch]$Uninstall
)
$ErrorActionPreference = "Stop"
$arguments = @("$PSScriptRoot/install.py", "--agent", $Agent, "--scope", $Scope, "--project", $Project)
if ($Uninstall) { $arguments += "--uninstall" }
if (Get-Command py -ErrorAction SilentlyContinue) { & py -3 @arguments }
elseif (Get-Command python -ErrorAction SilentlyContinue) { & python @arguments }
else { throw "Install Python 3.10+ first from a trusted source." }
if ($LASTEXITCODE -ne 0) { throw "ADIE installation failed." }
