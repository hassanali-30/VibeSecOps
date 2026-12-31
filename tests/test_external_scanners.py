import json
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from vibesecops.external_scanners import _run_semgrep, _run_gitleaks, _semgrep_rules, scan_external


class ExternalScannerTests(unittest.TestCase):
    def semgrep(self, payload, returncode=0):
        with TemporaryDirectory() as tmp:
            rules = Path(tmp) / "trusted"
            rules.mkdir()
            with patch("vibesecops.external_scanners.shutil.which", return_value="/trusted/semgrep"), \
                    patch("vibesecops.external_scanners._rule_configs", return_value=[rules]), \
                    patch("vibesecops.external_scanners.subprocess.run", return_value=SimpleNamespace(stdout=json.dumps(payload), returncode=returncode)):
                return _run_semgrep(Path(tmp), rules)

    def gitleaks(self, payload, returncode=0):
        def run(command, **kwargs):
            report = Path(command[command.index("--report-path") + 1])
            report.write_text(json.dumps(payload), encoding="utf-8")
            self.assertIn("--redact=100", command)
            return SimpleNamespace(returncode=returncode)

        with TemporaryDirectory() as tmp, patch("vibesecops.external_scanners.shutil.which", return_value="/trusted/gitleaks"), \
                patch("vibesecops.external_scanners.subprocess.run", side_effect=run):
            return _run_gitleaks(Path(tmp))

    def test_semgrep_rejects_empty_or_wrong_schema(self):
        for payload in ({}, [], {"results": []}, {"results": "bad", "errors": []}):
            self.assertEqual(self.semgrep(payload), ([], "failed"))

    def test_semgrep_errors_preserve_valid_findings_but_are_incomplete(self):
        hit = {"check_id": "rule", "path": "app.py", "start": {"line": 1}, "extra": {"severity": "ERROR"}}
        findings, status = self.semgrep({"results": [hit, {}], "errors": [{"message": "analysis error"}]})
        self.assertEqual(status, "incomplete")
        self.assertEqual(len(findings), 1)

    def test_semgrep_diagnostics_do_not_disclose_error_message(self):
        errors = [{"type": "Rule parse error", "message": "synthetic-private-value"}]
        with self.assertLogs("vibesecops.external_scanners", level="WARNING") as logs:
            self.assertEqual(self.semgrep({"results": [], "errors": errors}), ([], "incomplete"))
        self.assertIn("Rule parse error=1", logs.output[0])
        self.assertNotIn("synthetic-private-value", logs.output[0])

    def test_only_missing_plugin_is_distinguished_from_other_errors(self):
        plugin = {"type": "Missing plugin"}
        self.assertEqual(self.semgrep({"results": [], "errors": [plugin]}), ([], "missing-plugin"))
        self.assertEqual(self.semgrep({"results": [], "errors": [plugin, {"type": "Timeout"}]}), ([], "incomplete"))
        self.assertEqual(self.semgrep({"results": [{}], "errors": [plugin]}), ([], "incomplete"))

    def test_missing_plugin_still_emits_high_coverage_finding(self):
        with TemporaryDirectory() as tmp, patch("vibesecops.external_scanners._run_semgrep", return_value=([], "missing-plugin")), patch("vibesecops.external_scanners._run_gitleaks", return_value=([], "complete")):
            findings, coverage = scan_external(tmp)
            self.assertEqual(coverage["community_code_rules"], "missing-plugin")
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].severity, "high")
            self.assertIn("unavailable scanner plugin", findings[0].message)

    def test_semgrep_valid_clean_and_nonzero(self):
        self.assertEqual(self.semgrep({"results": [], "errors": []}), ([], "complete"))
        self.assertEqual(self.semgrep({"results": [], "errors": []}, returncode=1), ([], "failed"))

    def test_gitleaks_never_trusts_wrong_schema(self):
        self.assertEqual(self.gitleaks({"findings": []}), ([], "failed"))
        self.assertEqual(self.gitleaks([{}]), ([], "incomplete"))
        self.assertEqual(self.gitleaks([], returncode=1), ([], "failed"))

    def test_gitleaks_redacts_value(self):
        findings, status = self.gitleaks([{"RuleID": "fixture", "File": "app.py", "StartLine": 2, "Secret": "fake-secret-value"}])
        self.assertEqual(status, "complete")
        self.assertEqual(len(findings), 1)
        self.assertNotIn("fake-secret-value", repr(findings))
        self.assertEqual(self.gitleaks([]), ([], "complete"))

    def test_failed_installed_scanners_emit_high_coverage_finding(self):
        with TemporaryDirectory() as tmp, patch("vibesecops.external_scanners._run_semgrep", return_value=([], "incomplete")), \
                patch("vibesecops.external_scanners._run_gitleaks", return_value=([], "failed")):
            findings, status = scan_external(tmp)
            self.assertEqual([f.rule for f in findings], ["EXTERNAL_SCAN_INCOMPLETE"] * 2)
            self.assertTrue(all(f.severity == "high" for f in findings))
            self.assertEqual(status["community_code_rules"], "incomplete")

    def test_target_supplied_rules_are_not_selected(self):
        with TemporaryDirectory() as tmp, TemporaryDirectory() as home, patch.dict("os.environ", {}, clear=True), \
                patch("vibesecops.external_scanners.Path.home", return_value=Path(home)):
            (Path(tmp) / ".vibesecops/rules/semgrep-community").mkdir(parents=True)
            selected = _semgrep_rules(tmp)
            self.assertNotEqual(selected, Path(tmp) / ".vibesecops/rules/semgrep-community")
