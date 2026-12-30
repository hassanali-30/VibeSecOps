"""Smoke tests for the local browser GUI."""
import json
from io import BytesIO
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from zipfile import ZipFile

from vibesecops.gui import Handler


class GuiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def post(self, payload):
        req = Request(self.base + "/scan", data=json.dumps(payload).encode(),
                      headers={"Content-Type": "application/json"}, method="POST")
        return urlopen(req, timeout=10)

    def post_files(self, files, endpoint="/scan-upload"):
        boundary = "----VibeSecOpsGuiTestBoundary"
        chunks = [f"--{boundary}\r\nContent-Disposition: form-data; name=\"mode\"\r\n\r\nsource\r\n".encode()]
        for name, content in files:
            chunks.append((f"--{boundary}\r\nContent-Disposition: form-data; name=\"files\"; filename=\"{name}\"\r\n"
                           "Content-Type: application/octet-stream\r\n\r\n").encode())
            chunks.extend([content, b"\r\n"])
        chunks.append(f"--{boundary}--\r\n".encode())
        req = Request(self.base + endpoint, data=b"".join(chunks),
                      headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}, method="POST")
        return urlopen(req, timeout=10)

    def test_page_explains_reviews_and_shows_recommendations(self):
        page = urlopen(self.base + "/", timeout=5).read().decode()
        self.assertIn("What each review does", page)
        self.assertIn("Recommendations", page)
        self.assertIn("renderRecommendations", page)
        self.assertIn("sidebarRecommendationSummary", page)
        self.assertNotIn("Workspace", page)
        self.assertNotIn('<nav class="nav">', page)
        self.assertEqual(page.count('id="path"'), 1)
        self.assertNotIn('id="checkPath"', page)
        self.assertIn("VibeSecOps", page)
        self.assertNotIn("BIFROSTSEC", page)
        self.assertNotIn("QA", page)
        self.assertNotIn("Security checklist", page)

    def test_project_icon_is_served_as_svg(self):
        with urlopen(self.base + "/favicon.svg", timeout=5) as response:
            icon = response.read().decode()
            self.assertEqual(response.headers["Content-Type"], "image/svg+xml")
        self.assertIn("viewBox=\"0 0 40 40\"", icon)
        self.assertIn("#304250", icon)
        self.assertIn("M10 10 19.8 30 30 10", icon)

    def test_source_scan_returns_json(self):
        with self.post({"mode": "source", "directory": "examples/sample_app"}) as response:
            report = json.load(response)
        self.assertEqual(report["kind"], "source")
        self.assertGreater(report["coverage"]["files_scanned"], 0)

    def test_recommendation_review_returns_control_statuses(self):
        with self.post({"mode": "checklist", "directory": "examples/sample_app"}) as response:
            report = json.load(response)
        self.assertEqual(report["kind"], "27_point_security_checklist")
        self.assertEqual(len(report["controls"]), 27)
        self.assertIn("not_verified", {item["status"] for item in report["controls"]})

    def test_remote_web_url_is_rejected(self):
        with self.assertRaises(HTTPError) as caught:
            self.post({"mode": "web", "url": "http://example.com"})
        self.assertEqual(caught.exception.code, 400)

    def test_empty_project_path_is_rejected(self):
        with self.assertRaises(HTTPError) as caught:
            self.post({"mode": "source", "directory": "   "})
        self.assertEqual(caught.exception.code, 400)
    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(HTTPError) as caught:
            self.post({"mode": "unknown"})
        self.assertEqual(caught.exception.code, 400)

    def test_selected_file_upload_is_scanned_locally(self):
        with self.post_files([("sample.py", b"value = 1\n")]) as response:
            report = json.load(response)
        self.assertEqual(report["kind"], "source")
        self.assertEqual(report["coverage"]["files_scanned"], 1)

    def test_upload_rejects_parent_path(self):
        with self.assertRaises(HTTPError) as caught:
            self.post_files([("../outside.py", b"value = 1\n")])
        self.assertEqual(caught.exception.code, 400)

    def test_fix_download_changes_copy_and_rescans_it(self):
        original = b"app.run(debug=True)\nvalue = eval('1')\n"
        with self.post_files([("app.py", original)], "/fix-upload") as response:
            archive_bytes = response.read()
            self.assertEqual(response.headers["X-VibeSecOps-Fixes"], "1")
        with ZipFile(BytesIO(archive_bytes)) as archive:
            fixed = archive.read("app.py").decode()
            report = json.loads(archive.read("VIBESECOPS_REVIEW_REPORT.json"))
        self.assertIn("debug=False", fixed)
        self.assertEqual(report["before"]["summary"]["high"], 1)
        self.assertEqual(report["after"]["summary"]["high"], 1)
        self.assertEqual(report["safe_fixes_applied"][0]["rule"], "DEBUG_SERVER_REVIEW")
        self.assertEqual(report["safe_fix_summary"]["verification"], "passed")
        self.assertEqual(report["safe_fix_summary"]["verified"], 1)

    def test_fix_upload_explains_unsupported_selection(self):
        with self.assertRaises(HTTPError) as caught:
            self.post_files([("notes.md", b"just notes\n")], "/fix-upload")
        self.assertEqual(caught.exception.code, 400)
        message = json.loads(caught.exception.read())
        self.assertIn("No supported source files were found", message["error"])


if __name__ == "__main__":
    unittest.main()
