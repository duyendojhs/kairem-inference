#!/usr/bin/env pwsh
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
$Mode = if ($args.Count -gt 0) { $args[0] } else { "--all" }
if ($Mode -notin @("--self-test-only", "--governance", "--compose", "--all")) {
    [Console]::Error.WriteLine("Usage: verify.ps1 [--self-test-only|--governance|--compose|--all]"); exit 2
}
$Py = (@("python3", "python") | ForEach-Object { Get-Command $_ -ErrorAction SilentlyContinue } | Where-Object { $_.Source -notlike "*\WindowsApps\*" } | Select-Object -First 1).Source
if (-not $Py) { [Console]::Error.WriteLine("Python 3 not found in PATH."); exit 1 }
$Scripts = @("check_governance.py", "check_invariants.py", "check_action_shas.py", "check_single_owner.py", "check_no_skips.py", "verify_compose_env.py")
function Invoke-Step([string]$Name, [string[]]$Extra = @()) {
    Write-Host "==> scripts/ci/$Name $($Extra -join ' ')"
    & $Py (Join-Path $Root "scripts/ci/$Name") @Extra
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
if ($Mode -in @("--self-test-only", "--all")) { foreach ($s in $Scripts) { Invoke-Step $s @("--self-test") } }
if ($Mode -in @("--governance", "--all")) { foreach ($s in $Scripts[0..4]) { Invoke-Step $s } }
if ($Mode -in @("--compose", "--all")) { Invoke-Step "verify_compose_env.py" }
Write-Host "ALL CHECKS PASSED ($Mode)."
