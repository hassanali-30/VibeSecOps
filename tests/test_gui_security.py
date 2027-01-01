import http.client
from http.server import ThreadingHTTPServer
from threading import Thread
import unittest
from vibesecops.gui import Handler, safe_upload_path


class LocalRequestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        cls.thread = Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join()

    def request(self, method, path, headers, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            connection.request(method, path, body=body, headers=headers)
            response = connection.getresponse()
            response.read()
            return response.status
        finally:
            connection.close()

    def test_rebinding_and_cross_origin_rejected(self):
        self.assertEqual(self.request("GET", "/", {"Host": "untrusted.example"}), 403)
        self.assertEqual(self.request("POST", "/scan", {"Origin": "https://untrusted.example"}, b"{}"), 403)
        self.assertEqual(self.request("POST", "/fix-upload", {"Sec-Fetch-Site": "cross-site"}, b"{}"), 403)
        self.assertEqual(self.request("GET", "/", {}), 200)

    def test_negative_content_length_is_rejected_before_read(self):
        self.assertEqual(self.request("POST", "/scan", {"Content-Length": "-1"}), 400)

    def test_cross_platform_upload_path_constraints(self):
        for filename in ("C:/test.py", "file.py:stream", "CON.py", "a/../b.py", "a//b.py", "/a.py", "a. /b.py", "a/./b.py"):
            with self.subTest(filename=filename), self.assertRaises(ValueError):
                safe_upload_path(filename)
        self.assertEqual(safe_upload_path("project/normal.py").as_posix(), "project/normal.py")
