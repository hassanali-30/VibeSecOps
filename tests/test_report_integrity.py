import unittest
from vibesecops.report import Finding, ordered, sarif_report


class ReportIntegrityTests(unittest.TestCase):
    def test_relative_paths_with_reserved_characters(self):
        for path, uri in (("http notes#1.py", "http%20notes%231.py"), ("a:b?.py", "a%3Ab%3F.py"), ("a%20b.py", "a%2520b.py"), ("http://[invalid", "http%3A//%5Binvalid"), ("src/café.py", "src/caf%C3%A9.py"), ("http://127.0.0.1:8765/a", "http://127.0.0.1:8765/a")):
            finding = Finding("TEST", "low", path, 1, "Message", "Recommendation")
            result = sarif_report([finding])["runs"][0]["results"][0]
            self.assertEqual(result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], uri)

    def test_order_ties_have_stable_recommendation_order(self):
        first = Finding("TEST", "low", "a.py", 1, "Message", "A")
        second = Finding("TEST", "low", "a.py", 1, "Message", "B")
        self.assertEqual(ordered([second, first]), [first, second])
