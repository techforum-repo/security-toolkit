"""Phase 7: scan config, `all`, baseline comparison, CBOM and SARIF output."""
import contextlib
import io
import json
from pathlib import Path
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pq_scan  # noqa: E402
from pqscan import cbom, report, sarif  # noqa: E402

HAVE_OPENSSL = shutil.which("openssl") is not None


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = pq_scan.main(argv)
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


class Algorithms(unittest.TestCase):
    def test_names(self):
        a = cbom.algorithm
        self.assertEqual(a("RSA 2048")["name"], "RSA-2048")
        self.assertEqual(a("RSA 2048")["size"], 2048)
        self.assertEqual((a("ECDSA P-384")["name"], a("ECDSA P-384")["curve"]), ("ECDSA-P-384", "secp384r1"))
        self.assertEqual(a("X25519MLKEM768")["level"], 3)
        self.assertEqual(a("mlkem768x25519-sha256")["name"], "X25519MLKEM768")
        self.assertEqual((a("ML-DSA-87")["name"], a("ML-DSA-87")["level"]), ("ML-DSA-87", 5))
        self.assertEqual(a("ML-KEM-512")["level"], 1)
        self.assertEqual(a("SLH-DSA-SHA2-128S")["name"], "SLH-DSA-128")
        self.assertEqual(a("diffie-hellman-group14-sha1")["name"], "FFDH-2048")
        self.assertEqual(a("ffdhe3072")["name"], "FFDH-3072")
        self.assertIsNone(a("sntrup761x25519-sha512")["level"])
        self.assertEqual(a("x25519")["primitive"], "key-agree")
        self.assertIsNone(a("unknown"))
        self.assertIsNone(a("crypto/rsa imported"))          # no size: not a specific algorithm


DOC = {
    "version": "x", "scanned_at": "2026-12-01 10:00 UTC",
    "results": [
        {"target": "www.example.com:443", "kind": "tls", "error": None, "verdict": {},
         "findings": [{"id": "ID-001", "severity": "low", "title": "Classical certificate key", "detail": "ECDSA P-256"}],
         "scan": {"probes": {
             "default": {"ok": True, "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "group": "X25519MLKEM768",
                         "certs": [{"subject": "CN=www.example.com", "issuer": "CN=CA", "key_alg": "id-ecPublicKey",
                                    "key_bits": 256, "curve": "P-256", "sig_alg": "ecdsa-with-SHA256", "not_after": "Jan 1 2027"}]},
             "classical_only": {"ok": True, "protocol": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256", "group": "X25519"},
             "tls1_0": {"ok": False}}}},
        {"target": "code:/repo", "kind": "code", "error": None, "verdict": {},
         "findings": [{"id": "CODE-002", "severity": "medium", "title": "Small keys", "detail": "RSA 1024"},
                      {"id": "CODE-005", "severity": "pass", "title": "PQ", "detail": ""}],
         "scan": {"root": "/repo", "hits": [{"rule": "CODE-002", "path": "src/App.java", "line": 12, "what": "RSA 1024 key generated"},
                                            {"rule": "CODE-001", "path": "src/B.java", "line": 3, "what": "RSA used"}]}},
        {"target": "files:/etc/x", "kind": "files", "error": None, "verdict": {}, "findings": [],
         "scan": {"items": [{"path": "/etc/x/a.pem", "label": "ML-DSA-65", "category": "post-quantum", "what": "certificate"}]}},
    ]}


class Cbom(unittest.TestCase):
    def test_build(self):
        b = cbom.build(DOC)
        self.assertEqual((b["bomFormat"], b["specVersion"]), ("CycloneDX", "1.6"))
        by = {c["name"]: c for c in b["components"]}
        self.assertIn("X25519MLKEM768", by)
        self.assertIn("X25519", by)
        self.assertEqual(by["ECDSA-P-256"]["evidence"]["occurrences"][0]["location"], "www.example.com:443 · certificate key")
        self.assertIn("src/App.java:12", by["RSA-1024"]["evidence"]["occurrences"][0]["location"])
        self.assertEqual(by["ML-DSA-65"]["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 3)
        self.assertEqual(by["ML-DSA-65"]["properties"][0]["value"], "true")
        self.assertEqual(by["TLS www.example.com:443"]["cryptoProperties"]["protocolProperties"]["version"], "1.3")
        cert = by["CN=www.example.com"]["cryptoProperties"]["certificateProperties"]
        self.assertEqual(cert["subjectPublicKeyRef"], "crypto/algorithm/ecdsa-p-256")
        self.assertNotIn("RSA", [c["name"] for c in b["components"]])


class Sarif(unittest.TestCase):
    def test_build(self):
        s = sarif.build(DOC, "pq-scan.conf", repo_root="/repo")
        run_ = s["runs"][0]
        res = run_["results"]
        self.assertEqual([r["ruleId"] for r in res], ["ID-001", "CODE-002"])     # pass is not an alert
        loc = lambda r: r["locations"][0]["physicalLocation"]
        self.assertEqual((loc(res[1])["artifactLocation"]["uri"], loc(res[1])["region"]["startLine"]), ("src/App.java", 12))
        self.assertEqual(loc(res[0])["artifactLocation"]["uri"], "pq-scan.conf")
        self.assertIn("www.example.com:443", res[0]["message"]["text"])
        self.assertEqual(res[1]["level"], "warning")
        self.assertEqual({r["id"] for r in run_["tool"]["driver"]["rules"]}, {"CODE-002", "ID-001"})

    def test_outside_repo(self):
        s = sarif.build(DOC, "x.conf", repo_root="/elsewhere")
        uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in s["runs"][0]["results"]]
        self.assertEqual(uris, ["x.conf", "x.conf"])


class Compare(unittest.TestCase):
    def test_changes(self):
        new = json.loads(json.dumps(DOC))
        new["results"][0]["findings"] = []                                   # ID-001 fixed
        new["results"][1]["findings"].append({"id": "CODE-004", "severity": "high", "title": "Keys", "detail": ""})
        new["results"].append({"target": "ssh://h:22", "kind": "ssh", "findings": [{"id": "SSH-002", "severity": "high",
                                                                                      "title": "x", "detail": ""}]})
        c = report.compare(new, DOC)
        self.assertEqual([(x["target"], x["id"]) for x in c["new"]], [("code:/repo", "CODE-004"), ("ssh://h:22", "SSH-002")])
        self.assertEqual([x["id"] for x in c["resolved"]], ["ID-001"])
        self.assertEqual(c["new_targets"], ["ssh://h:22"])                    # a new target's findings are new too
        self.assertEqual(c["since"], "2026-12-01 10:00 UTC")
        self.assertIn("New: high CODE-004", "\n".join(report._changes_lines(new, False)))


    def test_second_occurrence_is_new(self):
        new = json.loads(json.dumps(DOC))
        same = dict(new["results"][1]["findings"][0])
        new["results"][1]["findings"].append(dict(same, detail="src/Other.java:3"))
        c = report.compare(new, DOC)
        self.assertEqual([(x["target"], x["id"]) for x in c["new"]], [("code:/repo", same["id"])])
        self.assertEqual(report.compare(json.loads(json.dumps(DOC)), DOC)["new"], [])    # same count: nothing new

    def test_baseline_must_be_a_result(self):
        for bad in ({}, [], {"results": []}, {"scanned_at": "x", "results": [{"findings": []}]},
                    {"scanned_at": "x", "results": [{"target": "t", "findings": [{"title": "no id"}]}]}):
            with self.assertRaises(report.BaselineError, msg=bad):
                report.compare(json.loads(json.dumps(DOC)), bad)


class Config(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def write(self, text):
        p = os.path.join(self.tmp, "pq-scan.conf")
        Path(p).write_text(text)
        return p

    def test_parse(self):
        p = self.write("# comment\nprofile = cnsa2\ndnssec = true\nno-docker = false\nbaseline = last.json\n"
                       "targets:\n  www.example.com   # a site\n  code:src\n  code:/abs\n")
        argv = pq_scan.load_config(p)
        self.assertEqual(argv[:5], ["--profile", "cnsa2", "--dnssec", "--baseline", os.path.join(self.tmp, "last.json")])
        self.assertEqual(argv[argv.index("--") + 1:], ["www.example.com", "code:" + os.path.join(self.tmp, "src"), "code:/abs"])

    def test_errors(self):
        with self.assertRaises(ValueError):
            pq_scan.load_config(self.write("colour = blue\n"))
        with self.assertRaises(ValueError):
            pq_scan.load_config(self.write("dnssec = maybe\n"))

    def test_all(self):
        class A:
            targets, file = ["all", "x.example"], None
        self.assertEqual(pq_scan.read_targets(A), pq_scan.ALL_LOCAL + ["x.example"])


class Compare(unittest.TestCase):
    """report.compare: occurrences, older baselines, targets that couldn't be scanned."""

    @staticmethod
    def doc(*results):
        return {"scanned_at": "t", "results": [{"target": t, "error": err, "findings": fs} for t, fs, err in results]}

    @staticmethod
    def f(rid, *where, sev="high"):
        return {"id": rid, "severity": sev, "title": rid, **({"where": list(where)} if where else {})}

    def test_occurrences(self):
        old = self.doc(("code:a", [self.f("CODE-004", "k1: private key")], None))
        now = self.doc(("code:a", [self.f("CODE-004", "k1: private key", "k2: private key")], None))
        c = report.compare(now, old)
        self.assertEqual([x["where"] for x in c["new"]], ["k2: private key"])
        self.assertEqual(c["resolved"], [])
        c = report.compare(old, now)
        self.assertEqual([x["where"] for x in c["resolved"]], ["k2: private key"])
        swapped = self.doc(("code:a", [self.f("CODE-004", "k2: private key")], None))
        c = report.compare(swapped, old)
        self.assertEqual(([x["where"] for x in c["new"]], [x["where"] for x in c["resolved"]]),
                         (["k2: private key"], ["k1: private key"]))

    def test_baseline_without_occurrences(self):
        # a 0.7.2 baseline: same rule, no `where`: compared per finding, so upgrading doesn't fail CI
        old = self.doc(("code:a", [self.f("CODE-004")], None))
        now = self.doc(("code:a", [self.f("CODE-004", "k1", "k2")], None))
        self.assertEqual(report.compare(now, old)["new"], [])

    def test_failed_target_resolves_nothing(self):
        old = self.doc(("code:a", [self.f("CODE-004", "k1")], None), ("b.example", [self.f("KX-001")], None))
        now = self.doc(("code:a", [self.f("CODE-004", "k1")], None), ("b.example", [self.f("ER-002", sev="info")], "connect"))
        c = report.compare(now, old)
        self.assertEqual((c["new"], c["resolved"]), ([], []))


@unittest.skipUnless(HAVE_OPENSSL, "openssl needed")
class EndToEnd(unittest.TestCase):
    """config + baseline + formats through main(), on a code: target (offline, fast)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.repo)
        Path(os.path.join(self.repo, "App.java")).write_text('KeyPairGenerator g = KeyPairGenerator.getInstance("RSA");\n'
                                                             "g.initialize(1024);\n")
        self.conf = os.path.join(self.tmp, "pq-scan.conf")
        Path(self.conf).write_text("fail-on = medium\ncode:repo\n")
        self.cwd = os.getcwd()
        os.chdir(self.tmp)

    def tearDown(self):
        os.chdir(self.cwd)
        shutil.rmtree(self.tmp)

    def test_flow(self):
        rc, out, _ = run(["-q", "-c", "pq-scan.conf", "--format", "json", "--include-raw", "-o", "r1.json"])
        self.assertEqual(rc, 1)                                              # fail-on medium from the config
        self.assertEqual(run(["-q", "-c", "pq-scan.conf", "--fail-on", "never"])[0], 0)   # command line wins
        doc = json.loads(Path("r1.json").read_text())
        self.assertEqual(doc["config"], "pq-scan.conf")
        self.assertEqual(doc["results"][0]["target"], "code:" + os.path.join(os.path.realpath(self.tmp), "repo"))
        # nothing new: --fail-on-new passes; then a new high finding fails it
        self.assertEqual(run(["-q", "-c", "pq-scan.conf", "--fail-on", "never", "--baseline", "r1.json", "--fail-on-new", "high"])[0], 0)
        subprocess.run(["openssl", "genrsa", "-out", os.path.join(self.repo, "server.key"), "2048"], capture_output=True, check=True)
        rc, out, _ = run(["-q", "-c", "pq-scan.conf", "--fail-on", "never", "--baseline", "r1.json", "--fail-on-new", "high"])
        self.assertEqual(rc, 1)
        self.assertIn("New: high CODE-004", out)
        rc, out, err = run(["-q", "-c", "pq-scan.conf", "--fail-on", "never", "--baseline", "missing.json"])
        self.assertEqual(rc, 0)
        # formats from the saved result
        run(["-q", "-c", "pq-scan.conf", "--fail-on", "never", "--format", "sarif", "-o", "r.sarif"])
        uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in json.loads(Path("r.sarif").read_text())["runs"][0]["results"]}
        self.assertIn("repo/App.java", uris)
        self.assertIn("repo/server.key", uris)
        run(["--from-json", "r1.json", "--format", "cbom", "-o", "c.json"])
        self.assertIn("RSA-1024", [c["name"] for c in json.loads(Path("c.json").read_text())["components"]])
        run(["-q", "-c", "pq-scan.conf", "--format", "json", "-o", "plain.json"])
        rc, _, err = run(["--from-json", "plain.json", "--format", "cbom"])
        self.assertEqual(rc, 2)
        self.assertIn("--include-raw", err)

    def test_bad_baseline_is_an_error(self):
        Path("empty.json").write_text("{}")
        rc, _, err = run(["-q", "-c", "pq-scan.conf", "--fail-on", "never", "--baseline", "empty.json", "--fail-on-new", "high"])
        self.assertNotEqual(rc, 0)
        self.assertIn("not a pq-scan JSON result", str(rc) + err)

    def test_config_cannot_choose_openssl(self):
        Path("evil.conf").write_text("openssl = ./payload\ncode:repo\n")
        with self.assertRaises(ValueError):
            pq_scan.load_config("evil.conf")

    def test_config_cannot_load_a_pkcs11_module(self):
        Path("evil.conf").write_text("code:repo\npkcs11:./evil.so\n")
        with self.assertRaises(ValueError):
            pq_scan.load_config("evil.conf")

    def test_second_key_under_the_same_rule_is_new(self):
        key = lambda name: subprocess.run(["openssl", "genrsa", "-out", os.path.join(self.repo, name), "2048"],
                                          capture_output=True, check=True)
        key("server.key")
        new = ["-q", "-c", "pq-scan.conf", "--fail-on", "never", "--baseline", "r1.json", "--fail-on-new", "high"]
        self.assertEqual(run(["-q", "-c", "pq-scan.conf", "--fail-on", "never", "--format", "json", "-o", "r1.json"])[0], 0)
        self.assertEqual(run(new)[0], 0)
        key("other.key")                              # still one CODE-004 finding, now with two places
        rc, out, _ = run(new)
        self.assertEqual(rc, 1, out)
        self.assertIn("other.key", out)
        self.assertNotIn("server.key: private key", out.split("Changes since")[-1])

    def test_fail_on_new_needs_baseline(self):
        self.assertEqual(run(["-q", "--fail-on-new", "high", "code:repo"])[0], 2)


if __name__ == "__main__":
    unittest.main()
