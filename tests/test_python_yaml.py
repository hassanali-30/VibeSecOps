import unittest
from unittest.mock import patch
from vibesecops.source import python_rules


class PythonYamlTests(unittest.TestCase):
    def test_unsafe_yaml_loader_variants(self):
        for code in ("yaml.unsafe_load(data)", "yaml.unsafe_load_all(data)", "yaml.load(data, Loader=yaml.UnsafeLoader)", "yaml.load_all(data, yaml.CLoader)"):
            with self.subTest(code=code):
                self.assertIn("UNSAFE_DESERIALIZATION_REVIEW", {f.rule for f in python_rules(code, "sample.py")})

    def test_safe_yaml_apis_are_not_flagged(self):
        for code in ("yaml.safe_load(data)", "yaml.load(data, Loader=yaml.SafeLoader)", "yaml.load(data, yaml.CSafeLoader)"):
            self.assertNotIn("UNSAFE_DESERIALIZATION_REVIEW", {f.rule for f in python_rules(code, "sample.py")})

    def test_parser_recursion_limit_visible(self):
        with patch("vibesecops.source.ast.parse", side_effect=RecursionError):
            findings = python_rules("x = 1", "sample.py")
        self.assertEqual(findings[0].rule, "PYTHON_PARSE_INCOMPLETE")
