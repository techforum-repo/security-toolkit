"""Phase 5: a fake repository with known good and bad lines in every language and config type."""
import os
import shutil
import subprocess
import tempfile
import unittest

from pqscan import code, targets
from pqscan.evaluate import evaluate_code

FILES = {
    # ---- source: (content, expected rules on purpose)
    "src/main/java/App.java": '''
KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");      // CODE-001
kpg.initialize(1024);                                             // CODE-003
Cipher c = Cipher.getInstance("AES/ECB/PKCS5Padding");            // CODE-003
Cipher ok = Cipher.getInstance("AES/GCM/NoPadding");              // fine
System.setProperty("jdk.tls.namedGroups", "secp256r1,x25519");   // CODE-002
System.setProperty("jdk.tls.namedGroups", "X25519MLKEM768,x25519"); // fine
KeyPairGenerator pq = KeyPairGenerator.getInstance("ML-DSA");     // CODE-005
MessageDigest md = MessageDigest.getInstance("SHA-1");            // CODE-006
KeyPairGenerator ignored = KeyPairGenerator.getInstance("EC");    // pq-scan: ignore
''',
    "tools/find_keys.py": '''
MARKER = "-----BEGIN RSA PRIVATE KEY-----"     # code that looks for keys: not a key, now or in history
def is_key(text):
    return MARKER in text
''',
    "app/pq.py": '''
import oqs
kem = oqs.KeyEncapsulation("ML-KEM-768")                                   # CODE-005
label = ("Root CA", "ML-DSA-65, self-signed, trusted, not sent")          # figure text: not CODE-005
# a comment about ML-DSA-44 and mlkem768                                   # not CODE-005
groups = ["X25519MLKEM768", "X25519"]                                      # CODE-005
sizes = [("ML-DSA-44", "ML-DSA-44 [2]"), ("SLH-DSA-SHA2-128s", "x")]      # chart keys: not CODE-005
legend = [("X25519 only", 1), ("X25519MLKEM768", 2)]                    # legend text: not CODE-005
ctx.set_groups("X25519MLKEM768:X25519")                                   # CODE-005
''',
    "web/pq.js": '''
import { ml_kem768 } from "@noble/post-quantum/ml-kem";                     // CODE-005
const keys = ml_kem768.keygen();                                           // CODE-005
const caption = "an ML-KEM-768 share is 1,184 bytes";                      // not CODE-005
const k = await crypto.subtle.generateKey({ name: "ML-KEM-768" }, true, ["encapsulateKey"]); // CODE-005
''',
    "app/crypto.py": '''
from cryptography.hazmat.primitives.asymmetric import rsa, ec
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)   # CODE-001
weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # CODE-001 + CODE-003
ctx.set_ecdh_curve("prime256v1")                                        # CODE-002
h = hashlib.sha256(data)                                                # fine
''',
    "server/main.go": '''
import (
    "crypto/ecdsa"
    "crypto/tls"
)
var cfg = &tls.Config{MinVersion: tls.VersionTLS10, CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256}}
var good = &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519}}
''',
    "web/keys.ts": '''
const { publicKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
https.createServer({ ecdhCurve: 'auto' });
https.createServer({ ecdhCurve: 'P-256:P-384' });
''',
    "Svc/Rsa.cs": "using var rsa = RSA.Create(2048);\nvar aes = Aes.Create(); aes.Mode = CipherMode.ECB;\n",
    "native/tls.c": 'SSL_CTX_set1_groups_list(ctx, "X25519:P-256");\nSSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:X25519");\nEVP_PKEY *k = EVP_RSA_gen(3072);\n',
    "tests/test_helpers.py": "key = ec.generate_private_key(ec.SECP256R1())\n",
    # ---- dependencies
    "Dockerfile": "FROM golang:1.22 AS build\nFROM ubuntu:22.04\nFROM alpine:3.22\n",
    "go.mod": "module example.com/x\n\ngo 1.24\n\nrequire github.com/cloudflare/circl v1.6.0\n",
    "pom.xml": "<project><properties><maven.compiler.release>17</maven.compiler.release></properties>"
               "<dependency><artifactId>bcprov-jdk18on</artifactId><version>1.78.1</version></dependency></project>",
    "package.json": '{"dependencies": {"@noble/post-quantum": "^0.4.0"}}',
    # ---- configs
    "deploy/nginx.conf": "server {\n  ssl_protocols TLSv1.2 TLSv1.3;\n  ssl_ecdh_curve X25519:prime256v1;\n"
                         "  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:!aNULL:!MD5;\n}\n",
    "deploy/legacy-nginx.conf": "ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\nssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:DES-CBC3-SHA;\n",
    "deploy/good-nginx.conf": "ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n",
    "deploy/httpd.conf": "SSLProtocol all -SSLv3\nSSLOpenSSLConfCmd Groups X25519:secp256r1\n",
    "deploy/httpd-good.conf": "SSLProtocol -all +TLSv1.2 +TLSv1.3\n",
    "deploy/haproxy.cfg": "global\n  ssl-default-bind-curves X25519:P-256\n  ssl-default-bind-options ssl-min-ver TLSv1.0\n",
    "deploy/openssl.cnf": "[system_default_sect]\nMinProtocol = TLSv1.2\nGroups = X25519:P-256\n",
    "infra/alb.tf": 'resource "aws_lb_listener" "a" {\n  ssl_policy = "ELBSecurityPolicy-2016-08"\n}\n'
                    'resource "aws_lb_listener" "b" {\n  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"\n}\n',
    "infra/storage.bicep": "properties: {\n  minimumTlsVersion: 'TLS1_0'\n}\n",
    "vpn/swanctl.conf": "connections {\n  home {\n    proposals = aes256-sha256-x25519\n  }\n  pq {\n    proposals = aes256-sha256-x25519-ke1_mlkem768\n  }\n}\n",
    "vpn/wg0.conf": "[Interface]\nPrivateKey = REDACTED\n[Peer]\nPublicKey = abc\nAllowedIPs = 10.0.0.2/32\n"
                    "[Peer]\nPublicKey = def\nPresharedKey = ghi\nAllowedIPs = 10.0.0.3/32\n",
    "vpn/client.ovpn": "client\ntls-version-min 1.0\ntls-groups X25519:secp256r1\n",
    "config/jwks.json": '{"keys": [{"kty": "EC", "crv": "P-256", "x": "abc", "d": "' + "A" * 43 + '"}]}',
    # ---- skipped
    "node_modules/lib/index.js": "crypto.generateKeyPairSync('rsa', {})",
    "generated/x.java": 'KeyPairGenerator.getInstance("DSA");',
    ".pqscanignore": "generated/*\n",
}


class Repo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()
        for rel, text in FILES.items():
            p = os.path.join(cls.d, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        cls.git = bool(shutil.which("git")) and bool(shutil.which("openssl"))
        if cls.git:
            g = lambda *a: subprocess.run(["git", "-C", cls.d, "-c", "user.name=t", "-c", "user.email=t@example.test", *a],
                                          check=True, capture_output=True)
            g("init", "-q")
            subprocess.run(["openssl", "genpkey", "-algorithm", "ed25519", "-out", os.path.join(cls.d, "deploy/old.key")],
                           check=True, capture_output=True)
            g("add", "-A")
            g("commit", "-qm", "with a key")
            os.remove(os.path.join(cls.d, "deploy/old.key"))
            g("add", "-A")
            g("commit", "-qm", "remove the key")
        cls.res = code.scan(targets.parse("code:" + cls.d))
        cls.hits = {(h.rule, h.path, h.line) for h in cls.res.hits}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d)

    def lines(self, rule, path):
        return sorted(l for r, p, l in self.hits if r == rule and p == path)

    def test_java(self):
        j = "src/main/java/App.java"
        self.assertEqual(self.lines("CODE-001", j), [2])            # line 10 is ignored
        self.assertEqual(self.lines("CODE-003", j), [3, 4])
        self.assertEqual(self.lines("CODE-002", j), [6])
        self.assertEqual(self.lines("CODE-005", j), [8])
        self.assertEqual(self.lines("CODE-006", j), [9])

    def test_key_marker_in_code_is_not_a_key(self):
        self.assertEqual([h for h in self.res.hits if h.path == "tools/find_keys.py"], [])   # neither tree nor history

    def test_pq_names_in_text_dont_count(self):
        self.assertEqual(self.lines("CODE-005", "app/pq.py"), [3, 6, 9])     # label, comment and chart keys don't count
        self.assertEqual(self.lines("CODE-005", "web/pq.js"), [2, 3, 5])  # the caption doesn't count

    def test_other_languages(self):
        self.assertEqual(self.lines("CODE-001", "app/crypto.py"), [3, 4])
        self.assertEqual(self.lines("CODE-003", "app/crypto.py"), [4])
        self.assertEqual(self.lines("CODE-002", "app/crypto.py"), [5])
        self.assertEqual(self.lines("CODE-001", "server/main.go"), [3])
        self.assertEqual(self.lines("CODE-003", "server/main.go"), [6])
        self.assertEqual(self.lines("CODE-002", "server/main.go"), [6])
        self.assertEqual(self.lines("CODE-002", "web/keys.ts"), [5])
        self.assertEqual(self.lines("CODE-003", "web/keys.ts"), [3])
        self.assertEqual(self.lines("CODE-003", "Svc/Rsa.cs"), [2])
        self.assertEqual(self.lines("CODE-002", "native/tls.c"), [1])
        self.assertTrue(any(h.test for h in self.res.hits if h.path == "tests/test_helpers.py"))

    def test_skips(self):
        paths = {p for _, p, _ in self.hits}
        self.assertFalse(any(p.startswith(("node_modules", "generated")) for p in paths))

    def test_configs(self):
        self.assertEqual(self.lines("CFG-001", "deploy/nginx.conf"), [3])
        self.assertEqual(self.lines("CFG-002", "deploy/nginx.conf"), [])
        self.assertEqual(self.lines("CFG-002", "deploy/legacy-nginx.conf"), [1, 2])
        self.assertEqual(self.lines("CFG-001", "deploy/good-nginx.conf"), [])
        self.assertEqual(self.lines("CFG-002", "deploy/httpd.conf"), [1])
        self.assertEqual(self.lines("CFG-001", "deploy/httpd.conf"), [2])
        self.assertEqual(self.lines("CFG-002", "deploy/httpd-good.conf"), [])
        self.assertEqual(self.lines("CFG-001", "deploy/haproxy.cfg"), [2])
        self.assertEqual(self.lines("CFG-002", "deploy/haproxy.cfg"), [3])
        self.assertEqual(self.lines("CFG-003", "deploy/openssl.cnf"), [3])
        self.assertEqual(self.lines("CFG-002", "deploy/openssl.cnf"), [])
        self.assertEqual(self.lines("CFG-002", "infra/alb.tf"), [2])
        self.assertEqual(self.lines("CFG-004", "infra/alb.tf"), [2, 5])
        self.assertEqual(self.lines("CFG-002", "infra/storage.bicep"), [2])
        self.assertEqual(self.lines("CFG-005", "vpn/swanctl.conf"), [3])
        self.assertEqual(self.lines("CFG-005", "vpn/wg0.conf"), [3])
        self.assertEqual(self.lines("CFG-002", "vpn/client.ovpn"), [2])
        self.assertEqual(self.lines("CFG-005", "vpn/client.ovpn"), [3])
        self.assertEqual(self.lines("CODE-004", "config/jwks.json"), [1])

    def test_dependencies(self):
        got = {(d.name, d.version, d.status) for d in self.res.deps}
        self.assertIn(("Go (golang:1.22)", "1.22", "no-pq"), got)
        self.assertIn(("OpenSSL in ubuntu:22.04", "3.0", "no-pq"), got)
        self.assertIn(("OpenSSL in alpine:3.22", "3.5", "pq-default"), got)
        self.assertIn(("Go (go directive)", "1.24", "pq-default"), got)
        self.assertIn(("JDK (build target)", "17", "no-pq"), got)
        self.assertIn(("Bouncy Castle bcprov", "1.78.1", "no-pq"), got)
        self.assertTrue({"cloudflare/circl", "@noble/post-quantum"} <= {d.name for d in self.res.deps if d.status == "pq-lib"})

    def test_git_history(self):
        if not self.git:
            self.skipTest("needs git and openssl")
        h = [x for x in self.res.hits if x.rule == "CODE-004" and x.path == "deploy/old.key"]
        self.assertEqual(len(h), 1)
        self.assertIn("the file is gone from the tree, the key is still in history", h[0].what)

    def test_rules(self):
        ids = {f.rule.id for f in evaluate_code(self.res).findings}
        self.assertTrue({"CODE-001", "CODE-002", "CODE-003", "CODE-004", "CODE-005", "CODE-006", "DEP-001",
                         "CFG-001", "CFG-002", "CFG-003", "CFG-004", "CFG-005"} <= ids, ids)


if __name__ == "__main__":
    unittest.main()


class TestOnly(unittest.TestCase):
    def test_weak_crypto_only_in_tests_is_info_but_keys_stay_high(self):
        res = code.CodeScan("code:x", "/x")
        res.hits = [code.Hit("CODE-003", "tests/test_a.py", 4, "RSA key of 1024 bits", test=True),
                    code.Hit("CODE-004", "tests/fixtures/server.key", 1, "private key (RSA 2048)", test=True)]
        ev = evaluate_code(res)
        sev = {f.rule.id: f.severity for f in ev.findings}
        self.assertEqual(sev["CODE-003"], "info")                  # test-only weak crypto: a fact
        self.assertEqual(sev["CODE-004"], "high")                  # a committed key is a key, test or not
        self.assertEqual(ev.verdict.worst, "high")
        self.assertTrue([f for f in ev.findings if f.rule.id == "CODE-003"][0].detail.startswith("only in test files"))
        res.hits.append(code.Hit("CODE-003", "src/app.py", 9, "RSA key of 1024 bits"))
        self.assertEqual({f.rule.id: f.severity for f in evaluate_code(res).findings}["CODE-003"], "high")
