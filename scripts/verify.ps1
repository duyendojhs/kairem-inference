#!/usr/bin/env pwsh
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
if ($args.Count -gt 1) {
    [Console]::Error.WriteLine("Usage: verify.ps1 [--all|--governance|--compose|--self-test|--self-test-only]")
    exit 2
}
$Arg = if ($args.Count -eq 1) { $args[0] } else { "--all" }
$Mode = switch ($Arg) {
    "--all"            { "all" }
    "--governance"     { "governance" }
    "--compose"        { "compose" }
    "--self-test"      { "self-test-only" }
    "--self-test-only" { "self-test-only" }
    default {
        [Console]::Error.WriteLine("Usage: verify.ps1 [--all|--governance|--compose|--self-test|--self-test-only]")
        exit 2
    }
}
$Py = (@("python3", "python") | ForEach-Object { Get-Command $_ -ErrorAction SilentlyContinue } | Where-Object { $_.Source -notlike "*\WindowsApps\*" } | Select-Object -First 1).Source
if (-not $Py) { [Console]::Error.WriteLine("Python 3 not found in PATH."); exit 1 }
& $Py (Join-Path $Root "scripts/ci/run_checks.py") --mode $Mode
exit $LASTEXITCODE
