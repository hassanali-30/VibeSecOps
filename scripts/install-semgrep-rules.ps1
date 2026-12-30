param(
    [string]$Destination = (Join-Path $env:USERPROFILE ".vibesecops\rules\semgrep-community")
)
$ErrorActionPreference = "Stop"

if (-not (Get-Command git -ErrorAction SilentlyContinue)) {
    throw "Git is required. Install Git for Windows, then rerun this script."
}
$target = [IO.Path]::GetFullPath($Destination)
if (Test-Path -LiteralPath $target) {
    if (-not (Test-Path -LiteralPath (Join-Path $target ".git"))) {
        throw "Destination exists and is not a Git checkout: $target"
    }
    git -C $target pull --ff-only
} else {
    $parent = Split-Path -Parent $target
    New-Item -ItemType Directory -Force -Path $parent | Out-Null
    git clone --depth 1 https://github.com/semgrep/semgrep-rules.git $target
}
Write-Host "Semgrep community rules installed at $target"
Write-Host "Set VIBESECOPS_SEMGREP_RULES if you want to use another checkout."
Write-Host "Install Semgrep CLI and Gitleaks separately; VibeSecOps detects them when scanning."
