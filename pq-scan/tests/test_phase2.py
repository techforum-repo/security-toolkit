"""Phase 2: target forms, QUIC/ServerHello parsing, refused-after-session, JWKS keys, DNS wire format."""
import base64
import os
import struct
import unittest

from pqscan import dnssec, jwks, targets
from pqscan.evaluate import evaluate_dns, evaluate_jwks
from pqscan.tls import parse_handshake

FX = os.path.join(os.path.dirname(__file__), "fixtures")


def fx(name):
    with open(os.path.join(FX, name), encoding="utf-8") as f:
        return f.read()


class Targets(unittest.TestCase):
    def test_forms(self):
        cases = {
            "www.example.com": ("tls", "www.example.com", 443, "www.example.com", None),
            "smtp://mail.example.com": ("tls", "mail.example.com", 25, "mail.example.com", "smtp"),
            "submission://mail.example.com": ("tls", "mail.example.com", 587, "mail.example.com", "smtp"),
            "imaps://mail.example.com": ("tls", "mail.example.com", 993, "mail.example.com", None),
            "www.example.com@203.0.113.10": ("tls", "203.0.113.10", 443, "www.example.com", None),
            "[2001:db8::1]:8443": ("tls", "2001:db8::1", 8443, None, None),
            "dns:example.com.": ("dns", "example.com", 0, None, None),
        }
        for text, want in cases.items():
            t = targets.parse(text)
            self.assertEqual((t.kind, t.host, t.port, t.servername, t.starttls), want, text)
        self.assertTrue(targets.parse("www.example.com@203.0.113.10").via_ip)
        self.assertEqual(targets.parse("oidc:accounts.example.com").url, "https://accounts.example.com")
        with self.assertRaises(ValueError):
            targets.parse("gopher://x")


class Handshakes(unittest.TestCase):
    def test_quic_group_from_server_hello(self):
        h = parse_handshake(fx("blog__quic.txt"))
        self.assertEqual((h.ok, h.protocol, h.group), (True, "QUICv1", "X25519MLKEM768"))

    def test_alert_after_session_is_failure(self):
        h = parse_handshake(fx("blog__sig_rsa.txt"))          # cipher printed, then handshake failure
        self.assertFalse(h.ok)
        self.assertEqual(h.alert, "handshake failure")

    def test_no_sni_refused(self):
        self.assertFalse(parse_handshake(fx("blog__no_sni.txt")).ok)


class Jwks(unittest.TestCase):
    def test_describe(self):
        n = base64.urlsafe_b64encode(b"\xc1" * 128).rstrip(b"=").decode()           # 1024-bit modulus
        self.assertEqual(jwks.describe({"kty": "RSA", "n": n, "e": "AQAB"}).label, "RSA 1024")
        self.assertEqual(jwks.describe({"kty": "EC", "crv": "P-256"}).label, "ECDSA P-256")
        self.assertEqual(jwks.describe({"kty": "AKP", "alg": "ML-DSA-65"}).category, "post-quantum")

    def test_evaluate(self):
        s = jwks.JwksScan("t", "u", keys=[jwks.describe({"kty": "oct"}), jwks.describe({"kty": "EC", "crv": "P-256"})],
                          token_algs=["none"])
        ids = {f.rule.id for f in evaluate_jwks(s).findings}
        self.assertEqual(ids, {"EP-005", "EP-007"})


class Dns(unittest.TestCase):
    def test_query_and_parse(self):
        q = dnssec.build_query("Example.com", dnssec.T_DNSKEY, 0x1234)
        self.assertEqual(q[:2], b"\x12\x34")
        self.assertIn(b"\x07Example\x03com\x00", q)
        rd = struct.pack(">HBB", 257, 3, 13) + b"k" * 4
        resp = (b"\x12\x34" + struct.pack(">HHHHH", 0x8180, 1, 1, 0, 0) + q[12:q.index(b"\x00\x00\x29")] +
                b"\xc0\x0c" + struct.pack(">HHIH", 48, 1, 60, len(rd)) + rd)
        rcode, tc, an, ns = dnssec.parse_response(resp)
        self.assertEqual((rcode, tc, an[0][0], an[0][1], an[0][2][3]), (0, False, "Example.com", 48, 13))

    def test_split_server(self):
        self.assertEqual(dnssec.split_server("127.0.0.1:5353"), ("127.0.0.1", 5353))
        self.assertEqual(dnssec.split_server("[::1]:5353"), ("::1", 5353))
        self.assertEqual(dnssec.split_server("2001:db8::53"), ("2001:db8::53", 53))

    def test_evaluate(self):
        s = dnssec.DnsScan("dns:x", "x", zone="x", keys=[dnssec.DnsKey(257, "KSK", 5, "RSASHA1")])
        self.assertEqual({f.rule.id for f in evaluate_dns(s).findings}, {"EP-006", "EP-008", "EP-009"})


if __name__ == "__main__":
    unittest.main()
