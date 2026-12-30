$ErrorActionPreference = "Stop"
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "Git is required. Install Git for Windows, then rerun this script."
}

git -C $repoRoot submodule update --init --depth 1 -- rules/semgrep-community
if ($LASTEXITCODE -ne 0) {
    throw "Could not initialize the Semgrep rules submodule."
}

Write-Host "Semgrep Community rules are available under rules\semgrep-community."
Write-Host "Gitleaks rules are tracked at rules\gitleaks\gitleaks.toml."
Write-Host "Install Semgrep CLI and Gitleaks separately; VibeSecOps detects them when scanning."
