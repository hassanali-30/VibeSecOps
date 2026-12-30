$ErrorActionPreference = "Stop"
$repoRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "Git is required. Install Git for Windows, then rerun this script."
}

git -C $repoRoot submodule update --init --depth 1 -- rules/semgrep-community
if ($LASTEXITCODE -ne 0) {
    throw "Could not initialize the code rules submodule."
}

Write-Host "Open-source code rules are available under rules\semgrep-community."
Write-Host "Open-source secret rules are tracked under rules\gitleaks."
Write-Host "Install the required scanning command-line tools separately."
