# Open-source community rules

VibeSecOps includes two pinned, open-source rule collections: a broad code analysis collection and a secret detection collection with 222 rule entries. Their source commits and license notices are recorded in [rules/README.md](../rules/README.md).

## Get the project and rules

Clone VibeSecOps with its code rules submodule:

```powershell
git clone --recurse-submodules https://github.com/hassanali-30/VibeSecOps.git
```

If you already cloned the project without submodules, run:

```powershell
.\scripts\install-community-rules.ps1
```

Install the required scanning command-line tools separately. VibeSecOps loads the checked-in secret rule configuration at `rules/gitleaks/gitleaks.toml`.

## Scan behavior

Use VibeSecOps' existing source review action. Its built-in checks still run. When the command-line tools and code rules submodule are available, VibeSecOps runs the open-source code rules and the 222 secret detection rules. The GUI and JSON report show whether each collection ran.

## Upstream attribution and licenses

The code analysis collection is the Semgrep Community Edition rules repository, pinned as a Git submodule under its Semgrep Rules License. The secret detection configuration comes from Gitleaks and is accompanied by the upstream MIT license at `rules/gitleaks/LICENSE`. VibeSecOps preserves these notices and does not claim authorship of the upstream rules.

## Coverage status

Community rules are optional: uninstalled tools or rule sets are reported in coverage. If an installed scanner fails, returns malformed evidence, or reports analysis errors, VibeSecOps records incomplete external coverage as a high-severity finding instead of treating it as a clean scan. The scanner never loads rule configuration from the untrusted source target; use the trusted installed rules or explicitly configure VIBESECOPS_SEMGREP_RULES.

The full community collection can contain rules that require an unavailable plugin. When these are the only analysis errors, coverage is reported as `missing-plugin` (not `complete`), with a high-severity incomplete-coverage finding. Other error types or malformed findings remain `incomplete` or `failed`. The CI smoke test checks a small locally supported rule independently from the full collection.
