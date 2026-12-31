"""Adapters for the complete local Semgrep community rule checkout and Gitleaks defaults."""
import json
import logging
import re
from collections import Counter
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from .report import Finding


def _semgrep_rules(root):
    # Never trust rule configuration discovered inside an untrusted scan target.
    configured = os.environ.get("VIBESECOPS_SEMGREP_RULES")
    candidates = [Path(configured).expanduser()] if configured else []
    candidates.extend([
        Path(__file__).resolve().parent.parent / "rules" / "semgrep-community",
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
        payload = json.loads(result.stdout)
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
        return [], "failed"
    if result.returncode != 0:
        return [], "failed"
    if not isinstance(payload, dict) or not isinstance(payload.get("results"), list) or not isinstance(payload.get("errors"), list):
        return [], "failed"
    findings = []
    errors = payload["errors"]
    missing_plugin = bool(errors) and all(
        isinstance(error, dict) and error.get("type") == "Missing plugin" for error in errors
    )
    incomplete = bool(errors) and not missing_plugin
    if errors:
        # Report bounded diagnostic categories, never raw messages/source snippets.
        categories = Counter()
        for error in payload["errors"]:
            category = error.get("type") if isinstance(error, dict) else None
            if not isinstance(category, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9 _-]{0,63}", category):
                category = "unclassified"
            categories[category] += 1
        logging.getLogger(__name__).warning(
            "Community code analysis reported %d errors: %s",
            len(payload["errors"]), ", ".join(f"{category}={count}" for category, count in sorted(categories.items())),
        )
    for item in payload["results"]:
        if not isinstance(item, dict):
            incomplete = True
            continue
        extra = item.get("extra")
        start = item.get("start")
        if (not isinstance(extra, dict) or not isinstance(start, dict)
                or type(start.get("line")) is not int or start["line"] < 1
                or not isinstance(item.get("path"), str) or not item["path"]
                or not isinstance(item.get("check_id"), str) or not item["check_id"]):
            incomplete = True
            continue
        findings.append(Finding(
            "OPEN_SOURCE_CODE:" + str(item.get("check_id", "unknown")),
            _severity(extra.get("severity")),
            str(item.get("path", ".")),
            int(start.get("line") or 0),
            str(extra.get("message") or "An open-source code rule matched."),
            "Review the rule details, verify the data flow, and apply the suggested remediation.",
        ))
    return findings, "incomplete" if incomplete else ("missing-plugin" if missing_plugin else "complete")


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
                            "--exit-code", "0", "--redact=100", str(root)])
            result = subprocess.run(command, capture_output=True, text=True, timeout=180, check=False)
            if result.returncode != 0 or not report.is_file():
                return [], "failed"
            payload = json.loads(report.read_text(encoding="utf-8"))
        if not isinstance(payload, list):
            return [], "failed"
        incomplete = False
        for item in payload:
            if (not isinstance(item, dict) or not isinstance(item.get("File"), str)
                    or not item["File"] or type(item.get("StartLine")) is not int
                    or item["StartLine"] < 1 or not isinstance(item.get("RuleID") or item.get("RuleId"), str)):
                incomplete = True
                continue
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
    return findings, "incomplete" if incomplete else "complete"


def scan_external(root):
    """Run local rules only; no rule downloads or source execution occur during a scan."""
    rules = _semgrep_rules(root)
    semgrep_findings, semgrep_status = _run_semgrep(Path(root), rules)
    gitleaks_findings, gitleaks_status = _run_gitleaks(Path(root))
    findings = semgrep_findings + gitleaks_findings
    for label, status in (("Community code rules", semgrep_status), ("Community secret rules", gitleaks_status)):
        if status in {"failed", "incomplete", "missing-plugin"}:
            findings.append(Finding(
                "EXTERNAL_SCAN_INCOMPLETE", "high", ".", 0,
                (label + " has rules that require an unavailable scanner plugin."
                 if status == "missing-plugin" else label + " could not complete a validated scan."),
                "Review scanner installation, configuration and diagnostics; rerun the scan.",
            ))
    return findings, {
        "community_code_rules": semgrep_status,
        "semgrep_rules": str(rules) if rules else None,
        "community_secret_rules": gitleaks_status,
        "gitleaks_config": str(_gitleaks_config()) if _gitleaks_config() else "binary-default",
    }
