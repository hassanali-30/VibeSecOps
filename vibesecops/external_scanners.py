"""Adapters for the complete local Semgrep community rule checkout and Gitleaks defaults."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from .report import Finding


def _semgrep_rules(root):
    configured = os.environ.get("VIBESECOPS_SEMGREP_RULES")
    candidates = [Path(configured).expanduser()] if configured else []
    candidates.extend([
        Path(__file__).resolve().parent.parent / "rules" / "semgrep-community",
        Path(root) / ".vibesecops" / "rules" / "semgrep-community",
        Path.home() / ".vibesecops" / "rules" / "semgrep-community",
    ])
    return next((p.resolve() for p in candidates if p.is_dir()), None)


def _severity(value):
    text = str(value or "").lower()
    if text in {"error", "critical", "high"}:
        return "high"
    if text in {"warning", "medium"}:
        return "medium"
    if text in {"info", "low"}:
        return "low"
    return "medium"


def _rule_configs(rules):
    # Semgrep's upstream checkout also contains workflow and statistics YAML.
    # Load rule-bearing top-level directories and skip repository metadata.
    excluded = {".github", "scripts", "stats"}
    configs = []
    for path in rules.iterdir():
        if not path.is_dir() or path.name in excluded:
            continue
        if next(path.rglob("*.yml"), None) or next(path.rglob("*.yaml"), None):
            configs.append(path)
    return sorted(configs, key=lambda path: path.name)


def _run_semgrep(root, rules):
    executable = shutil.which("semgrep")
    if not executable:
        return [], "not-installed"
    if not rules:
        return [], "rules-not-installed"
    configs = _rule_configs(rules)
    if not configs:
        return [], "rules-not-installed"
    command = [executable, "scan", "--json", "--metrics=off"]
    for config in configs:
        command.extend(["--config", str(config)])
    command.append(str(root))
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False)
        payload = json.loads(result.stdout or "{}")
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return [], "failed"
    if result.returncode not in (0, 1):
        return [], "failed"
    findings = []
    for item in payload.get("results", []):
        extra = item.get("extra") or {}
        start = item.get("start") or {}
        findings.append(Finding(
            "OPEN_SOURCE_CODE:" + str(item.get("check_id", "unknown")),
            _severity(extra.get("severity")),
            str(item.get("path", ".")),
            int(start.get("line") or 0),
            str(extra.get("message") or "An open-source code rule matched."),
            "Review the rule details, verify the data flow, and apply the suggested remediation.",
        ))
    return findings, "complete"


def _gitleaks_config():
    config = Path(__file__).resolve().parent.parent / "rules" / "gitleaks" / "gitleaks.toml"
    return config if config.is_file() else None


def _run_gitleaks(root):
    executable = shutil.which("gitleaks")
    if not executable:
        return [], "not-installed"
    config = _gitleaks_config()
    findings = []
    try:
        with tempfile.TemporaryDirectory(prefix="vibesecops-gitleaks-") as temporary:
            report = Path(temporary) / "gitleaks.json"
            command = [executable, "dir"]
            if config:
                command.extend(["--config", str(config)])
            command.extend(["--report-format", "json", "--report-path", str(report),
                            "--exit-code", "0", str(root)])
            result = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False)
            if result.returncode not in (0, 1) or not report.exists():
                return [], "failed"
            payload = json.loads(report.read_text(encoding="utf-8") or "[]")
        for item in payload if isinstance(payload, list) else []:
            findings.append(Finding(
                "OPEN_SOURCE_SECRET:" + str(item.get("RuleID") or item.get("RuleId") or "secret-detection"),
                "high",
                str(item.get("File") or "."),
                int(item.get("StartLine") or 0),
                "An open-source secret detection rule matched. The matched value is withheld.",
                "Revoke and rotate the credential if it is real, then remove it from the repository history.",
            ))
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError, UnicodeError):
        return [], "failed"
    return findings, "complete"


def scan_external(root):
    """Run local rules only; no rule downloads or source execution occur during a scan."""
    rules = _semgrep_rules(root)
    semgrep_findings, semgrep_status = _run_semgrep(Path(root), rules)
    gitleaks_findings, gitleaks_status = _run_gitleaks(Path(root))
    return semgrep_findings + gitleaks_findings, {
        "community_code_rules": semgrep_status,
        "semgrep_rules": str(rules) if rules else None,
        "community_secret_rules": gitleaks_status,
        "gitleaks_config": str(_gitleaks_config()) if _gitleaks_config() else "binary-default",
    }
