"""Evaluation tests on synthetic scan results (no network, no OpenSSL)."""
import unittest
from datetime import datetime, timezone

from pqscan.evaluate import evaluate
from pqscan.tls import Cert, Handshake, ScanResult

NOW = datetime(2026, 12, 9, tzinfo=timezone.utc)
EC_LEAF = Cert("CN=a.example", "CN=CA", "id-ecPublicKey", 256, "P-256", "ecdsa-with-SHA256",
               "Nov  1 00:00:00 2026 GMT", "Jan 30 00:00:00 2027 GMT", 900)
PQ_LEAF = Cert("CN=a.example", "CN=PQ CA", "ML-DSA-44", None, None, "ML-DSA-65",
               "Nov  1 00:00:00 2026 GMT", "Jan 30 00:00:00 2027 GMT", 4900)
FAIL = Handshake(ok=False, error="alert", alert="handshake failure")


def scan(default, groups=(), extra=None, anchor=None):
    probes = {"default": default, "classical_only": Handshake(ok=True, group="X25519")}
    for g in ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024", "MLKEM512"):
        probes[f"group:{g}"] = Handshake(ok=True, group=g) if g in groups else FAIL
    for n in ("tls1_3", "tls1_2", "tls1_2_krsa", "tls1_2_dhe", "tls1_2_broken", "tls1_1", "tls1_0"):
        probes[n] = Handshake(ok=True) if n == "tls1_3" else FAIL
    probes.update(extra or {})
    return ScanResult("t:443", "t", 443, "t", probes, anchor=anchor)


def ids(ev):
    return {f.rule.id for f in ev.findings}


class Kex(unittest.TestCase):
    def test_pq(self):
        d = Handshake(ok=True, protocol="TLSv1.3", group="X25519MLKEM768", cipher="TLS_AES_256_GCM_SHA384",
                      peer_sig="ecdsa_secp256r1_sha256", verify="OK", certs=[EC_LEAF])
        ev = evaluate(scan(d, ["X25519MLKEM768"]), now=NOW)
        self.assertIn("KX-007", ids(ev))
        self.assertTrue(ev.verdict.kex_safe)
        self.assertEqual(ev.verdict.worst, "low")

    def test_optional_client_cert_without_cas_is_not_mtls(self):
        d = Handshake(ok=True, protocol="TLSv1.3", group="X25519MLKEM768", verify="OK", certs=[EC_LEAF],
                      client_cert_requested=True)
        self.assertNotIn("ID-009", ids(evaluate(scan(d, ["X25519MLKEM768"]), now=NOW)))
        d.client_cert_required = True
        self.assertIn("ID-009", ids(evaluate(scan(d, ["X25519MLKEM768"]), now=NOW)))

    def test_classical(self):
        d = Handshake(ok=True, group="X25519", verify="OK", certs=[EC_LEAF])
        self.assertIn("KX-001", ids(evaluate(scan(d), now=NOW)))

    def test_not_preferred(self):
        d = Handshake(ok=True, group="X25519", verify="OK", certs=[EC_LEAF])
        self.assertIn("KX-002", ids(evaluate(scan(d, ["X25519MLKEM768"]), now=NOW)))

    def test_pq_breaks_handshake(self):
        self.assertIn("KX-004", ids(evaluate(scan(FAIL), now=NOW)))

    def test_cnsa2(self):
        d = Handshake(ok=True, group="X25519MLKEM768", cipher="TLS_AES_128_GCM_SHA256", verify="OK", certs=[PQ_LEAF])
        got = ids(evaluate(scan(d, ["X25519MLKEM768"]), profile="cnsa2", now=NOW))
        self.assertTrue({"CN-001", "CN-002", "CN-003"} <= got)
        self.assertNotIn("CN-001", ids(evaluate(scan(d), now=NOW)))     # default profile has no CN rules


class Identity(unittest.TestCase):
    def test_mixed_chain(self):
        pq_leaf_ec_ca = Cert(**{**PQ_LEAF.__dict__, "sig_alg": "ecdsa-with-SHA384"})
        d = Handshake(ok=True, group="X25519MLKEM768", peer_sig="mldsa44", verify="OK", certs=[pq_leaf_ec_ca])
        got = ids(evaluate(scan(d, ["X25519MLKEM768"]), now=NOW))
        self.assertTrue({"ID-005", "ID-003"} <= got)
        self.assertNotIn("ID-006", got)

    def test_expiry(self):
        soon = Cert(**{**EC_LEAF.__dict__, "not_after": "Dec 20 00:00:00 2026 GMT"})
        d = Handshake(ok=True, group="X25519MLKEM768", verify="OK", certs=[soon])
        self.assertIn("HY-004", ids(evaluate(scan(d), now=NOW)))


class Errors(unittest.TestCase):
    def test_unreachable(self):
        s = ScanResult("t:443", "t", 443, "t", {"default": Handshake(error="dns")}, error="dns")
        ev = evaluate(s, now=NOW)
        self.assertEqual(ids(ev), {"ER-001"})


if __name__ == "__main__":
    unittest.main()
