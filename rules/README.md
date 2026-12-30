# Vendored rule sources

- `semgrep-community` is a Git submodule pinned to Semgrep rules commit `bcee624f7732fd29d7fea9a3256a4aa9d3a9bbe3` on `develop`. Its upstream checkout contained 2,179 YAML files at the time this snapshot was counted. Semgrep loads the rule-bearing top-level directories and skips repository metadata.
- `gitleaks/gitleaks.toml` is pinned from Gitleaks commit `5f6ec56cfa6f8c67648d863582c7ae2f206d5c1c` and contains 222 `[[rules]]` entries.

Keep the Semgrep submodule license and the Gitleaks MIT license with these files. Update the submodule pointer and Gitleaks config together when refreshing the upstream rule sets.
