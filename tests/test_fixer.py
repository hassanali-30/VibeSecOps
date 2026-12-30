"""Regression tests for conservative safe fix behavior."""
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from vibesecops.fixer import apply_safe_fixes
from vibesecops.source import line_rules, python_rules


class SafeFixTests(unittest.TestCase):
    def test_python_tls_fix_is_exact_and_preserves_line_endings(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "client.py"
            original = b"import requests\r\nrequests.get(url, verify=False)\r\n"
            path.write_bytes(original)
            finding = python_rules(original.decode(), "client.py")[0]
            changes = apply_safe_fixes(root, [finding.__dict__])
            self.assertEqual(path.read_bytes(), b"import requests\r\nrequests.get(url, verify=True)\r\n")
            self.assertEqual(changes[0]["rule"], "TLS_VERIFICATION_DISABLED")

    def test_typescript_tls_option_is_detected_and_fixed(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "client.tsx"
            path.write_text("const agent = { rejectUnauthorized: false };\n", encoding="utf-8")
            findings = line_rules(path.read_text(), "client.tsx", ".tsx")
            self.assertEqual([item.rule for item in findings], ["TLS_VERIFICATION_DISABLED"])
            changes = apply_safe_fixes(root, [item.__dict__ for item in findings])
            self.assertEqual(path.read_text(), "const agent = { rejectUnauthorized: true };\n")
            self.assertEqual(len(changes), 1)

    def test_node_environment_tls_fix(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / ".env"
            path.write_text("NODE_TLS_REJECT_UNAUTHORIZED=0\n", encoding="utf-8")
            findings = line_rules(path.read_text(), ".env", "", env_file=True)
            changes = apply_safe_fixes(root, [item.__dict__ for item in findings])
            self.assertEqual(path.read_text(), "NODE_TLS_REJECT_UNAUTHORIZED=1\n")
            self.assertEqual(len(changes), 1)

    def test_debug_fix_only_changes_reported_run_statement(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "app.py"
            path.write_text("debug = True\napp.run(debug=True)\n", encoding="utf-8")
            findings = python_rules(path.read_text(), "app.py")
            changes = apply_safe_fixes(root, [item.__dict__ for item in findings])
            self.assertEqual(path.read_text(), "debug = True\napp.run(debug=False)\n")
            self.assertEqual(len(changes), 1)

    def test_external_path_is_ignored(self):
        with TemporaryDirectory() as tmp, TemporaryDirectory() as outside:
            root = Path(tmp)
            path = Path(outside) / "app.py"
            path.write_text("app.run(debug=True)\n", encoding="utf-8")
            changes = apply_safe_fixes(root, [{
                "rule": "DEBUG_SERVER_REVIEW",
                "location": str(path),
                "line": 1,
            }])
            self.assertEqual(changes, [])
            self.assertEqual(path.read_text(), "app.run(debug=True)\n")


if __name__ == "__main__":
    unittest.main()
