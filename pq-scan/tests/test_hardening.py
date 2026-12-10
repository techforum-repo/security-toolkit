"""Fetching and file reading stay inside their limits."""
import os
import tempfile
import threading
import unittest
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from pqscan import jwks, sign


class Redirector(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", "http://192.0.2.1/jwks.json")        # plain http, not this machine
        self.end_headers()

    def log_message(self, *a):
        pass


class Redirects(unittest.TestCase):
    def test_no_redirect_off_https(self):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Redirector)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        try:
            with self.assertRaises(jwks.FetchError) as e:
                jwks.fetch_json(f"http://127.0.0.1:{httpd.server_address[1]}/.well-known/jwks.json", 5)
            self.assertIn("refused redirect", e.exception.detail)
        finally:
            httpd.shutdown()
            httpd.server_close()

    def test_allowed(self):
        self.assertTrue(jwks.allowed_url("https://idp.example/jwks"))
        self.assertTrue(jwks.allowed_url("http://localhost:8080/jwks"))
        self.assertFalse(jwks.allowed_url("http://idp.example/jwks"))
        self.assertFalse(jwks.allowed_url("file:///etc/passwd"))


class Zips(unittest.TestCase):
    def test_oversized_signature_entry_is_skipped(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "app.jar")
        with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("META-INF/CERT.RSA", b"\0" * (sign.MAX_SIG_ENTRY + 1))    # compresses to almost nothing
        res = sign.SigningScan("signing:" + d, d)
        sign.scan_zip(p, "app.jar", res)
        self.assertTrue(any("too large" in n for n in res.notes), res.notes)
