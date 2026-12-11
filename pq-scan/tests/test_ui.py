"""UI input checks and the HTTP guards (Host header, token), against a real local server."""
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

from pqscan import ui


class Validation(unittest.TestCase):
    def test_targets(self):
        self.assertEqual(ui.parse_targets("a.example\n\n# note\nb.example:8443 # x\na.example"), ["a.example", "b.example:8443"])
        for bad in ("--openssl=/bin/sh", "a.example;rm -rf /", "$(id)", ""):
            with self.assertRaises(ValueError, msg=bad):
                ui.parse_targets(bad)

    def test_options(self):
        o = ui.parse_options({"profile": "cnsa2", "timeout": "999", "expiry_days": "0"})
        self.assertEqual((o["profile"], o["timeout"], o["expiry_days"]), ("cnsa2", 60, 1))
        for bad in ({"profile": "x"}, {"cafile": "/no/such/file"}, {"servername": "a b"}, {"timeout": "abc"}):
            with self.assertRaises(ValueError, msg=bad):
                ui.parse_options(bad)


class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.runs = ui.Runs(cls.tmp.name)
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), ui.make_handler(cls.runs, "tok", 0))
        cls.port = cls.httpd.server_address[1]
        cls.httpd.RequestHandlerClass = ui.make_handler(cls.runs, "tok", cls.port)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.tmp.cleanup()

    def req(self, path, method="GET", body=None, headers=None):
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method,
                                   data=json.dumps(body).encode() if body is not None else None, headers=headers or {})
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, resp.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def test_page_has_no_token(self):
        # anyone on this machine can GET /, so the page must not carry the token (it comes in the link's #fragment)
        code, body = self.req("/")
        self.assertEqual(code, 200)
        self.assertNotIn(b"tok\"", body)
        self.assertIn(b"sessionStorage", body)

    def test_api(self):
        code, body = self.req("/api/categories")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(body)["categories"][0]["id"], "tls")

    def test_bad_host_rejected(self):
        self.assertEqual(self.req("/api/runs", headers={"Host": "evil.example"})[0], 403)

    def test_write_needs_token(self):
        body = {"category": "tls", "targets": "a.example"}
        self.assertEqual(self.req("/api/scan", "POST", body)[0], 403)
        self.assertEqual(self.req("/api/scan", "POST", body, {"X-PQScan-Token": "tok", "Origin": "http://evil.example"})[0], 403)

    def test_unavailable_category(self):
        code, body = self.req("/api/scan", "POST", {"category": "nope", "targets": "a"}, {"X-PQScan-Token": "tok"})
        self.assertEqual(code, 400)

    def test_bad_run_id(self):
        self.assertEqual(self.req("/api/runs/../../etc", headers={"X-PQScan-Token": "tok"})[0], 404)

    def test_reading_runs_needs_token(self):
        self.assertEqual(self.req("/api/runs")[0], 403)
        self.assertEqual(self.req("/api/runs", headers={"X-PQScan-Token": "nope"})[0], 403)
        self.assertEqual(self.req("/api/runs", headers={"X-PQScan-Token": "tok"})[0], 200)
        self.assertEqual(self.req("/api/runs?token=tok")[0], 200)                       # download links

    @unittest.skipIf(os.name == "nt", "POSIX permissions")
    def test_reports_are_private(self):
        self.assertEqual(os.stat(self.tmp.name).st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
