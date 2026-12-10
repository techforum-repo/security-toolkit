"""Phase 4: DER/X.509 parsing, keystores, PGP, Kubernetes and the inventory rules."""
import base64
import json
import os
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

from pqscan import classify as C, inventory, targets, x509
from pqscan.evaluate import evaluate_inventory

HAS_OPENSSL = bool(shutil.which("openssl"))


def der(tag, body):
    n = len(body)
    ln = bytes([n]) if n < 0x80 else bytes([0x80 | ((n.bit_length() + 7) // 8)]) + n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag]) + ln + body


def oid_der(dotted):
    a = [int(x) for x in dotted.split(".")]
    out = bytes([a[0] * 40 + a[1]])
    for v in a[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.insert(0, 0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(enc)
    return der(0x06, out)


def run(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, **kw)


class Der(unittest.TestCase):
    def test_pq_spki(self):
        for o, name in (("2.16.840.1.101.3.4.3.18", "ML-DSA-65"), ("2.16.840.1.101.3.4.4.2", "ML-KEM-768"),
                        ("2.16.840.1.101.3.4.3.26", "SLH-DSA-SHAKE-128s")):
            spki = der(0x30, der(0x30, oid_der(o)) + der(0x03, b"\x00" + b"k" * 300))
            k = x509.spki(x509.read(spki))
            self.assertEqual((k.label, k.category), (name, C.PQ))

    def test_long_oid_arc(self):
        self.assertEqual(x509.oid(x509.read(oid_der("1.3.6.1.4.1.311.21.7"))), "1.3.6.1.4.1.311.21.7")


@unittest.skipUnless(HAS_OPENSSL, "needs openssl")
class Files(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        p = lambda n: os.path.join(self.d, n)
        run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", p("ca.key"), "-out", p("ca.pem"),
            "-days", "3650", "-subj", "/CN=Test Root")
        run("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes",
            "-keyout", p("leaf.key"), "-out", p("leaf.pem"), "-days", "30", "-subj", "/CN=leaf.test",
            "-addext", "basicConstraints=critical,CA:FALSE")
        run("openssl", "pkey", "-in", p("leaf.key"), "-aes256", "-passout", "pass:x", "-out", p("enc.key"))
        os.chmod(p("ca.key"), 0o644)
        os.chmod(p("leaf.key"), 0o600)
        run("openssl", "pkcs12", "-export", "-in", p("leaf.pem"), "-inkey", p("leaf.key"), "-passout", "pass:changeit",
            "-out", p("app.p12"))
        run("openssl", "x509", "-in", p("leaf.pem"), "-outform", "der", "-out", p("leaf.der"))

    def tearDown(self):
        shutil.rmtree(self.d)

    def scan(self):
        return inventory.scan(targets.parse("files:" + self.d))

    def test_items(self):
        res = self.scan()
        by = {(os.path.basename(i.path), i.what): i for i in res.items}
        ca = by[("ca.pem", "CA certificate")]
        self.assertEqual((ca.label, ca.self_signed, ca.subject), ("RSA 2048", True, "CN=Test Root"))
        self.assertEqual(by[("leaf.pem", "certificate")].label, "ECDSA P-384")
        self.assertEqual(by[("leaf.der", "certificate")].label, "ECDSA P-384")
        self.assertEqual((by[("ca.key", "private key")].encrypted, by[("ca.key", "private key")].open_perms), (False, True))
        self.assertTrue(by[("enc.key", "private key")].encrypted)
        self.assertEqual(res.keystores[0].default_password, "changeit")

    def test_rules(self):
        ids = {f.rule.id for f in evaluate_inventory(self.scan()).findings}
        self.assertTrue({"INV-001", "INV-002", "INV-003", "INV-006", "INV-011"} <= ids, ids)
        self.assertNotIn("INV-010", ids)


@unittest.skipUnless(shutil.which("keytool") and HAS_OPENSSL, "needs keytool")
class Jks(unittest.TestCase):
    def test_jks_without_password(self):
        d = tempfile.mkdtemp()
        try:
            ks = os.path.join(d, "app.jks")
            run("keytool", "-genkeypair", "-alias", "web", "-keyalg", "RSA", "-keysize", "3072", "-dname", "CN=web.test",
                "-storetype", "JKS", "-keystore", ks, "-storepass", "changeit", "-keypass", "changeit")
            with open(ks, "rb") as f:
                store, items, stores = inventory.scan_jks(ks, f.read())
            self.assertEqual((store.format, store.private_keys, store.default_password), ("jks", 1, "changeit"))
            self.assertEqual((items[0].what, items[0].label, items[0].path), ("private key", "RSA 3072", ks + "#web"))
        finally:
            shutil.rmtree(d)

    def test_java_cacerts_is_a_trust_store(self):
        p = "/etc/ssl/certs/java/cacerts"
        if not os.path.isfile(p):
            self.skipTest("no Java cacerts")
        with open(p, "rb") as f:
            data = f.read()
        if data[:4] != b"\xfe\xed\xfe\xed":
            self.skipTest("cacerts is not JKS here")
        store, items, stores = inventory.scan_jks(p, data)
        self.assertEqual(items, [])
        self.assertGreater(stores[0].count, 50)


class Pgp(unittest.TestCase):
    def packet(self, tag, body):
        n = len(body)
        ln = bytes([n]) if n < 192 else bytes([((n - 192) >> 8) + 192, (n - 192) & 0xFF])
        return bytes([0xC0 | tag]) + ln + body

    def test_v4_rsa_and_v6_pq(self):
        rsa = self.packet(6, b"\x04" + b"\x00" * 4 + b"\x01" + struct.pack(">H", 3072) + b"n" * 384)
        uid = self.packet(13, b"Someone <s@example.test>")
        pq = self.packet(14, b"\x06" + b"\x00" * 4 + bytes([35]) + b"\x00" * 4 + b"k" * 50)
        arm = ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + base64.b64encode(rsa + uid + pq).decode()
               + "\n=abcd\n-----END PGP PUBLIC KEY BLOCK-----\n")
        items = inventory.pgp_items("k.asc", arm)
        self.assertEqual([(i.what, i.label, i.category) for i in items],
                         [("PGP key", "RSA 3072", C.CLASSICAL), ("PGP subkey", "ML-KEM-768+X25519", C.HYBRID)])
        self.assertEqual(items[0].subject, "Someone <s@example.test>")


class Kubernetes(unittest.TestCase):
    def test_fake_kubectl(self):
        if not HAS_OPENSSL:
            self.skipTest("needs openssl")
        d = tempfile.mkdtemp()
        try:
            run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", os.path.join(d, "k"),
                "-out", os.path.join(d, "c"), "-days", "30", "-subj", "/CN=web.prod")
            with open(os.path.join(d, "c"), "rb") as f:
                crt = base64.b64encode(f.read()).decode()
            replies = {
                "secrets": {"items": [{"metadata": {"namespace": "prod", "name": "web-tls"},
                                       "data": {"tls.crt": crt, "tls.key": "", "other": "eA=="}}]},
                "certificates.cert-manager.io": {"items": [{"metadata": {"namespace": "prod", "name": "api"},
                                                            "spec": {"privateKey": {"algorithm": "ECDSA", "size": 384}}}]},
            }
            for k, v in replies.items():
                with open(os.path.join(d, k + ".json"), "w") as f:
                    json.dump(v, f)
            fake = os.path.join(d, "kubectl")
            with open(fake, "w") as f:
                f.write(f'#!/bin/sh\ncase "$*" in *"get secrets"*) cat {d}/secrets.json;; '
                        f'*certificates.cert-manager.io*) cat {d}/certificates.cert-manager.io.json;; '
                        f'*) echo "NotFound" >&2; exit 1;; esac\n')
            os.chmod(fake, 0o755)
            with mock.patch.dict(os.environ, {"PATH": d + os.pathsep + os.environ["PATH"]}):
                res = inventory.scan(targets.parse("k8s:"))
            got = sorted((i.path, i.label) for i in res.items)
            self.assertEqual(got, [("k8s:prod#api", "ECDSA P-384"), ("k8s:prod/web-tls#tls.crt", "RSA 2048")])
            ids = {f.rule.id for f in evaluate_inventory(res).findings}
            self.assertIn("INV-007", ids)
            self.assertNotIn("INV-006", ids)
        finally:
            shutil.rmtree(d)


class Rules(unittest.TestCase):
    def test_public_root_copies_are_not_private_cas(self):
        res = inventory.InventoryScan("files:x", "files")
        res.items = [inventory.Item("/etc/ssl/certs/a.0", "CA certificate", "RSA 4096", C.CLASSICAL, is_ca=True,
                                    self_signed=True, public_root=True, container="pem")]
        ids = {f.rule.id for f in evaluate_inventory(res).findings}
        self.assertEqual(ids, {"INV-005"})

    def test_trust_stores_alone_are_facts(self):
        res = inventory.InventoryScan("truststores:", "truststores")
        res.stores = [inventory.Store("/etc/ssl/certs/ca-certificates.crt", "pem", 120, {"RSA 4096": 59}, 0)]
        ev = evaluate_inventory(res)
        self.assertEqual({f.rule.id for f in ev.findings}, {"INV-005"})
        self.assertEqual(ev.verdict.worst, "none")            # nothing to fix and nothing done right: "none", not "pass"

    def test_stale_trust_store(self):
        res = inventory.InventoryScan("truststores:", "truststores")
        res.stores = [inventory.Store("/usr/lib/python3/dist-packages/certifi/cacert.pem", "pem", 146, {"RSA 4096": 63}, 0,
                                      expired=3)]
        ev = evaluate_inventory(res)
        self.assertEqual({f.rule.id for f in ev.findings}, {"INV-005", "INV-013"})
        self.assertEqual(ev.verdict.worst, "low")
        self.assertIn("3 expired roots, 146 in all", [f for f in ev.findings if f.rule.id == "INV-013"][0].detail)

    def test_old_library_in_image(self):
        res = inventory.InventoryScan("image:x", "image", libraries=["OpenSSL 3.0.13 (/usr/lib/libcrypto.so.3)"])
        self.assertEqual({f.rule.id for f in evaluate_inventory(res).findings}, {"INV-008"})
        res.libraries = ["OpenSSL 3.5.1 (/usr/lib/libcrypto.so.3)"]
        ev = evaluate_inventory(res)
        self.assertEqual({f.rule.id for f in ev.findings}, {"INV-010"})
        self.assertEqual(ev.verdict.worst, "pass")            # only a good finding: "pass"


if __name__ == "__main__":
    unittest.main()
