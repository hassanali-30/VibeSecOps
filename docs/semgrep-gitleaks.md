# Semgrep and Gitleaks rule integration

VibeSecOps can run the full checked-out Semgrep Community Edition rule repository and the Gitleaks default rules during a normal source review. The rule contents are maintained upstream, so this project stores an installer instead of copying thousands of upstream files into its own source tree.

## Install

1. Install the Semgrep CLI and Gitleaks for your operating system.
2. From the VibeSecOps repository, run:

```powershell
.\scripts\install-semgrep-rules.ps1
```

The script clones or fast-forwards the official Semgrep Community Edition repository into `%USERPROFILE%\\.vibesecops\\rules\\semgrep-community` (Windows). You can point VibeSecOps at another local checkout with `VIBESECOPS_SEMGREP_RULES`.

Gitleaks uses the default rules built into the installed Gitleaks binary. No custom Gitleaks configuration is required. The scanner does not download rules during a project scan and does not print matched secret values into VibeSecOps findings.

## Scan behavior

Use VibeSecOps' existing **Run source review** action. Its built-in checks still run. When the external tools and Semgrep checkout are available, the scan also runs all rules in that local Semgrep checkout and Gitleaks' default secret rules. The report coverage includes each external engine's state: `complete`, `not-installed`, `rules-not-installed`, or `failed`.

Semgrep's public Community Edition repository and Gitleaks' default rules have separate licenses and upstream update schedules. Keep the upstream license files with your local rule checkout and review them before redistributing rule contents.
