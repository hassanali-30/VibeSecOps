from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from vibesecops.fixer import apply_safe_fixes


class FixerBoundaryTests(unittest.TestCase):
    def test_linked_parent_inside_root_is_not_followed(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "actual").mkdir()
            source = root / "actual" / "app.py"
            source.write_text("app.run(debug=True)\n")
            try:
                (root / "alias").symlink_to(root / "actual", target_is_directory=True)
            except OSError:
                self.skipTest("symlinks unavailable")
            finding = {"rule": "DEBUG_SERVER_REVIEW", "line": 1, "location": "alias/app.py"}
            self.assertEqual(apply_safe_fixes(root, [finding]), [])
            self.assertEqual(source.read_text(), "app.run(debug=True)\n")

    def test_boolean_line_number_is_rejected(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root / "app.py"
            source.write_text("app.run(debug=True)\n")
            finding = {"rule": "DEBUG_SERVER_REVIEW", "line": True, "location": "app.py"}
            self.assertEqual(apply_safe_fixes(root, [finding]), [])
            self.assertEqual(source.read_text(), "app.run(debug=True)\n")
