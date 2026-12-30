# Semgrep and Gitleaks rule integration

VibeSecOps tracks its Semgrep Community Edition rules as a pinned Git submodule and includes a pinned Gitleaks configuration with 222 default rule entries. The exact upstream commits and licenses are recorded in [rules/README.md](../rules/README.md).

## Get the project and rules

Clone VibeSecOps with its Semgrep rules submodule:

```powershell
git clone --recurse-submodules https://github.com/hassanali-30/VibeSecOps.git
```

If you already cloned the project without submodules, run:

```powershell
.\scripts\install-semgrep-rules.ps1
```

Install the Semgrep CLI and Gitleaks separately for your operating system. Gitleaks uses the tracked `rules/gitleaks/gitleaks.toml` configuration during VibeSecOps scans.

## Scan behavior

Use VibeSecOps' existing source review action. Its built-in checks still run. When Semgrep CLI, the submodule, and Gitleaks are available, VibeSecOps also runs the Semgrep rules in the submodule and the 222 tracked Gitleaks rules. The GUI and JSON report show each engine's state.

The Semgrep rules submodule preserves the upstream Semgrep Rules License. The Gitleaks configuration is accompanied by the upstream MIT license in `rules/gitleaks/LICENSE`. Update the submodule pointer and Gitleaks config together when refreshing these rule sources.
