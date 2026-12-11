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

    def test_remote_cannot_redirect_to_this_machine(self):
        h = jwks._SafeRedirect()
        req = lambda url: __import__("urllib.request").request.Request(url)
        for to in ("http://localhost:8080/jwks", "https://127.0.0.1/jwks", "http://[::1]/x"):
            with self.assertRaises(jwks.urllib.error.URLError, msg=to):
                h.redirect_request(req("https://idp.example/jwks"), None, 302, "", {}, to)
        # the lab: a local http server may redirect within this machine
        self.assertIsNotNone(h.redirect_request(req("http://localhost:8080/a"), None, 302, "", {}, "http://127.0.0.1:8080/b"))
        self.assertIsNotNone(h.redirect_request(req("https://idp.example/a"), None, 302, "", {}, "https://idp2.example/b"))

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

    def test_large_central_directory_is_not_read(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "app.jar")
        with zipfile.ZipFile(p, "w") as z:
            for i in range(50):
                z.writestr(f"f{i}", b"")
        res = sign.SigningScan("signing:" + d, d)
        old, sign.MAX_CENTRAL_DIR = sign.MAX_CENTRAL_DIR, 1000
        try:
            sign.scan_zip(p, "app.jar", res)
        finally:
            sign.MAX_CENTRAL_DIR = old
        self.assertTrue(any("too large to read" in n for n in res.notes), res.notes)

    def test_signature_files_are_capped(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "app.jar")
        with zipfile.ZipFile(p, "w") as z:
            for i in range(sign.MAX_SIG_ENTRIES + 5):
                z.writestr(f"META-INF/S{i}.RSA", b"not pkcs7")
        res = sign.SigningScan("signing:" + d, d)
        sign.scan_zip(p, "app.jar", res)
        self.assertTrue(any(f"reading the first {sign.MAX_SIG_ENTRIES}" in n for n in res.notes), res.notes)

    def test_not_a_zip(self):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "app.jar")
        with open(p, "wb") as f:
            f.write(b"\0" * 1000)
        res = sign.SigningScan("signing:" + d, d)
        sign.scan_zip(p, "app.jar", res)
        self.assertIn("app.jar: could not be read as a zip", res.notes)
