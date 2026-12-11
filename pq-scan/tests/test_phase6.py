"""Phase 6: cloud (through fake aws/az/gcloud CLIs on PATH) and signing artifacts built with openssl."""
import base64
import json
from pathlib import Path
import os
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from pqscan import classify as C, cloud, sign, targets  # noqa: E402
from pqscan.evaluate import evaluate_cloud, evaluate_signing  # noqa: E402

HAVE_OPENSSL = shutil.which("openssl") is not None


def ossl(*a, inp=None):
    return subprocess.run(["openssl", *a], check=True, capture_output=True, input=inp).stdout


def cert_pem(d, name, key="rsa:2048", eku=None, ca=None):
    k, c = os.path.join(d, name + ".key"), os.path.join(d, name + ".crt")
    args = ["req", "-x509", "-newkey", key, "-nodes", "-keyout", k, "-out", c, "-days", "30", "-subj", f"/CN={name}"]
    if key.startswith("ec"):
        args[2:5] = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:" + key.split(":")[1], "-nodes"]
    if eku:
        args += ["-addext", f"extendedKeyUsage={eku}", "-addext", "basicConstraints=critical,CA:FALSE"]
    ossl(*args)
    return k, c


FAKE_CLI = r'''#!/usr/bin/env python3
import json, sys
a = " ".join(sys.argv[1:])
R = json.load(open(__file__ + ".json"))
for pat, out in R:
    if pat in a:
        if out == "DENY":
            sys.stderr.write("AccessDenied: not authorized\n"); sys.exit(255)
        print(out if isinstance(out, str) else json.dumps(out)); sys.exit(0)
sys.stderr.write("unhandled: " + a + "\n"); sys.exit(2)
'''


def fake(bindir, name, rules):
    p = os.path.join(bindir, name)
    with open(p, "w") as f:
        f.write(FAKE_CLI)
    with open(p + ".json", "w") as f:
        json.dump(rules, f)
    os.chmod(p, os.stat(p).st_mode | stat.S_IEXEC)


class Cloud(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.bin = os.path.join(cls.tmp, "bin")
        os.mkdir(cls.bin)
        cert = ossl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-keyout", "/dev/null",
                    "-subj", "/CN=az.example", "-days", "30", "-outform", "DER") if HAVE_OPENSSL else b""
        gpem = ossl("req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", "/dev/null", "-subj", "/CN=g.example",
                    "-days", "30").decode() if HAVE_OPENSSL else ""
        n4096 = base64.urlsafe_b64encode(b"\xc1" + b"\x00" * 511).decode().rstrip("=")
        fake(cls.bin, "aws", [
            ["sts get-caller-identity", {"Account": "123456789012"}],
            ["kms list-keys", {"Keys": [{"KeyId": "k1"}, {"KeyId": "k2"}, {"KeyId": "k3"}, {"KeyId": "k4"}]}],
            ["--key-id k1", {"KeyMetadata": {"KeyId": "k1", "KeySpec": "RSA_3072", "KeyUsage": "SIGN_VERIFY", "KeyState": "Enabled",
                                            "Description": "release signing"}}],
            ["--key-id k2", {"KeyMetadata": {"KeyId": "k2", "KeySpec": "SYMMETRIC_DEFAULT"}}],
            ["--key-id k3", {"KeyMetadata": {"KeyId": "k3", "KeySpec": "ML_DSA_65", "KeyUsage": "SIGN_VERIFY", "KeyState": "Enabled"}}],
            ["--key-id k4", {"KeyMetadata": {"KeyId": "k4", "KeySpec": "ECC_NIST_P256", "KeyUsage": "SIGN_VERIFY",
                                            "KeyState": "PendingDeletion"}}],
            ["acm list-certificates", {"CertificateSummaryList": [
                {"DomainName": "www.example.com", "KeyAlgorithm": "RSA-2048", "Type": "AMAZON_ISSUED", "InUse": True,
                 "NotAfter": 1893456000}]}],
            ["elbv2 describe-load-balancers", {"LoadBalancers": [{"LoadBalancerName": "web", "LoadBalancerArn": "arn:lb/web"},
                                                                 {"LoadBalancerName": "api", "LoadBalancerArn": "arn:lb/api"}]}],
            ["arn:lb/web", {"Listeners": [{"Port": 443, "Protocol": "HTTPS", "SslPolicy": "ELBSecurityPolicy-2016-08"},
                                          {"Port": 80, "Protocol": "HTTP"}]}],
            ["arn:lb/api", {"Listeners": [{"Port": 443, "Protocol": "HTTPS",
                                           "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"}]}],
            ["secretsmanager list-secrets", {"SecretList": [{"Name": "prod/db-password"}, {"Name": "prod/jwt-signing-key"},
                                                            {"Name": "x", "Tags": [{"Key": "type", "Value": "pem"}]}]}],
            ["cloudfront list-distributions", "DENY"],
        ])
        fake(cls.bin, "az", [
            ["account show", {"name": "Prod", "id": "sub-1"}],
            ["keyvault list", [{"name": "kv1"}]],
            ["keyvault key list", [{"kid": "https://kv1/keys/sign1", "name": "sign1"},
                                   {"kid": "https://kv1/keys/certkey", "name": "certkey", "managed": True}]],
            ["keyvault key show", {"key": {"kty": "RSA-HSM", "n": n4096, "keyOps": ["sign", "verify"]},
                                   "attributes": {"expires": "2027-01-01T00:00:00+00:00"}}],
            ["keyvault certificate list", [{"name": "web-cert"}]],
            ["keyvault certificate show", {"cer": base64.b64encode(cert).decode()}],
            ["keyvault secret list", [{"name": "conn-string", "contentType": "text/plain"},
                                      {"name": "partner-cert", "contentType": "application/x-pkcs12"}]],
            ["application-gateway list", [{"name": "gw1", "location": "westeurope",
                                           "sslPolicy": {"policyName": "AppGwSslPolicy20150501"}}]],
        ])
        fake(cls.bin, "gcloud", [
            ["kms locations list", [{"locationId": "global"}, {"locationId": "europe-west1"}]],
            ["keyrings list --location global", [{"name": "projects/p/locations/global/keyRings/r1"}]],
            ["keyrings list --location europe-west1", "DENY"],
            ["kms keys list", [{"name": "projects/p/locations/global/keyRings/r1/cryptoKeys/sign",
                                "purpose": "ASYMMETRIC_SIGN", "versionTemplate": {"algorithm": "EC_SIGN_P256_SHA256",
                                                                                  "protectionLevel": "HSM"}},
                               {"name": "projects/p/locations/global/keyRings/r1/cryptoKeys/pq",
                                "purpose": "ASYMMETRIC_SIGN", "versionTemplate": {"algorithm": "PQ_SIGN_ML_DSA_65"}},
                               {"name": "projects/p/locations/global/keyRings/r1/cryptoKeys/enc",
                                "purpose": "ENCRYPT_DECRYPT", "versionTemplate": {"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"}}]],
            ["ssl-certificates list", [{"name": "lb-cert", "type": "SELF_MANAGED", "certificate": gpem}]],
            ["certificate-manager certificates list", [{"name": "projects/p/locations/global/certificates/m1", "managed": {}}]],
            ["ssl-policies list", [{"name": "old", "minTlsVersion": "TLS_1_0", "profile": "COMPATIBLE"},
                                   {"name": "modern", "minTlsVersion": "TLS_1_2", "profile": "MODERN"}]],
            ["secrets list", [{"name": "projects/p/secrets/api-token"}, {"name": "projects/p/secrets/tls-key"}]],
        ])
        cls.old_path = os.environ["PATH"]
        os.environ["PATH"] = cls.bin + os.pathsep + cls.old_path

    @classmethod
    def tearDownClass(cls):
        os.environ["PATH"] = cls.old_path
        shutil.rmtree(cls.tmp)

    def run_one(self, t):
        res = cloud.scan(targets.parse(t))
        return res, evaluate_cloud(res)

    def ids(self, ev):
        return {f.rule.id: f for f in ev.findings}

    def test_targets(self):
        self.assertEqual(targets.parse("aws:eu-west-1,us-east-1").host, "eu-west-1,us-east-1")
        self.assertEqual(targets.parse("gcp:").kind, "gcp")
        with self.assertRaises(ValueError):
            targets.parse("pkcs11:")
        with self.assertRaises(ValueError):
            targets.parse("saml:idp.example.com")

    @unittest.skipUnless(HAVE_OPENSSL, "openssl needed")
    def test_aws(self):
        res, ev = self.run_one("aws:eu-west-1")
        f = self.ids(ev)
        labels = {i.name: i for i in res.items}
        self.assertEqual(labels["release signing"].label, "RSA 3072")
        self.assertEqual(labels["k3"].category, C.PQ)
        self.assertIn("PendingDeletion", labels["k4"].note)
        self.assertNotIn("k2", labels)
        self.assertTrue(any("symmetric" in n for n in res.notes))
        self.assertIn("RSA 3072", f["CLD-001"].detail)
        self.assertIn("www.example.com", f["CLD-002"].detail)
        self.assertIn("web:443", f["CLD-003"].detail)
        self.assertIn("TLS 1.0/1.1", f["CLD-003"].detail)
        self.assertNotIn("api:443", f["CLD-003"].detail)
        self.assertIn("api:443", f["CLD-005"].detail)
        self.assertIn("jwt-signing-key", f["CLD-004"].detail)
        self.assertNotIn("db-password", f["CLD-004"].detail)
        self.assertIn("cloudfront", f["ER-005"].detail)
        self.assertEqual(ev.verdict.kex, "1 of 2 TLS policies without PQ")

    @unittest.skipUnless(HAVE_OPENSSL, "openssl needed")
    def test_azure(self):
        res, ev = self.run_one("azure:")
        f = self.ids(ev)
        self.assertIn("RSA 4096", f["CLD-001"].detail)
        self.assertIn("HSM-backed", f["CLD-001"].detail)
        self.assertNotIn("certkey", f["CLD-001"].detail)
        self.assertIn("ECDSA P-384", f["CLD-002"].detail)
        self.assertIn("partner-cert", f["CLD-004"].detail)
        self.assertNotIn("conn-string", f["CLD-004"].detail)
        self.assertIn("gw1", f["CLD-003"].detail)

    @unittest.skipUnless(HAVE_OPENSSL, "openssl needed")
    def test_gcp(self):
        res, ev = self.run_one("gcp:p")
        f = self.ids(ev)
        self.assertIn("ECDSA P-256", f["CLD-001"].detail)
        self.assertNotIn("enc", [i.name for i in res.items])
        self.assertIn("ML-DSA-65", f["CLD-005"].detail)
        self.assertIn("RSA 3072", f["CLD-002"].detail)
        self.assertIn("pending", f["CLD-002"].detail)
        self.assertIn("old", f["CLD-003"].detail)
        self.assertNotIn("modern", f["CLD-003"].detail)
        self.assertIn("tls-key", f["CLD-004"].detail)
        self.assertNotIn("api-token", f["CLD-004"].detail)
        self.assertIn("europe-west1", f["ER-005"].detail)
        self.assertTrue(ev.verdict.identity.startswith("mixed"))

    def test_missing_cli(self):
        os.environ["PATH"] = "/nonexistent"
        try:
            res, ev = self.run_one("azure:")
        finally:
            os.environ["PATH"] = self.bin + os.pathsep + self.old_path
        self.assertIn("az not found", res.error_detail)
        self.assertEqual(ev.verdict.identity, "not scanned")

    def test_error_reasons(self):
        self.assertEqual(cloud._reason("ERROR: ... type: BILLING_DISABLED"), ("off", "billing is off"))
        self.assertEqual(cloud._reason("Cloud KMS API has not been used in project 1 before or it is disabled")[0], "off")
        self.assertEqual(cloud._reason("An error occurred (OptInRequired) when calling ...")[0], "off")
        self.assertEqual(cloud._reason("An error occurred (AccessDeniedException) ...")[0], "denied")
        self.assertEqual(cloud._reason("ERROR: something odd\nmore"), ("other", "ERROR: something odd"))

    def test_gcp_labels(self):
        self.assertEqual(cloud.gcp_label("RSA_SIGN_PSS_4096_SHA512"), "RSA 4096")
        self.assertEqual(cloud.gcp_label("RSA_DECRYPT_OAEP_2048_SHA256"), "RSA 2048")
        self.assertEqual(cloud.gcp_label("EC_SIGN_SECP256K1_SHA256"), "ECDSA secp256k1")
        self.assertEqual(cloud.gcp_label("PQ_SIGN_ML_DSA_87"), "ML-DSA-87")
        self.assertEqual(cloud.gcp_label("PQ_SIGN_SLH_DSA_SHA2_128S"), "SLH-DSA-SHA2-128S")


@unittest.skipUnless(HAVE_OPENSSL, "openssl needed")
class Signing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        w = os.path.join(cls.tmp, "work")
        r = cls.root = os.path.join(cls.tmp, "repo")
        os.makedirs(w), os.makedirs(r)
        ck, cc = cert_pem(w, "codesigner", "rsa:3072", "codeSigning")
        der_sig = ossl("cms", "-sign", "-signer", cc, "-inkey", ck, "-outform", "DER", "-binary", inp=b"payload")
        # signed JAR: v1 signature block
        with zipfile.ZipFile(os.path.join(r, "app.jar"), "w") as z:
            z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
            z.writestr("META-INF/RELEASE.RSA", der_sig)
        with zipfile.ZipFile(os.path.join(r, "plain.jar"), "w") as z:
            z.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\n")
        # APK with only a v2 block
        ak, ac = cert_pem(w, "android", "ec:P-256")
        acert = ossl("x509", "-in", ac, "-outform", "DER")
        body = b"\x00" * 16 + acert + b"\x00" * 8
        blk = struct.pack("<Q", len(body) + 24) + body + struct.pack("<Q", len(body) + 24) + b"APK Sig Block 42"
        with open(os.path.join(r, "app.apk"), "wb") as f:
            zbuf = os.path.join(w, "z.zip")
            with zipfile.ZipFile(zbuf, "w") as z:
                z.writestr("AndroidManifest.xml", "x")
            data = Path(zbuf).read_bytes()
            eocd = data.rfind(b"PK\x05\x06")
            cd_off = struct.unpack("<I", data[eocd + 16:eocd + 20])[0]
            eocd_rec = data[eocd:eocd + 16] + struct.pack("<I", cd_off + len(blk)) + data[eocd + 20:]
            f.write(data[:cd_off] + blk + data[cd_off:eocd] + eocd_rec)
        # Windows PE with an Authenticode-style security directory
        pe_off, opt = 0x80, 0x80 + 24
        head = bytearray(0x400)
        head[:2] = b"MZ"
        head[0x3C:0x40] = struct.pack("<I", pe_off)
        head[pe_off:pe_off + 4] = b"PE\x00\x00"
        head[opt:opt + 2] = struct.pack("<H", 0x20B)
        wc = struct.pack("<IHH", 8 + len(der_sig), 0x200, 2) + der_sig
        head[opt + 112 + 32:opt + 112 + 40] = struct.pack("<II", len(head), len(wc))
        with open(os.path.join(r, "tool.exe"), "wb") as f:
            f.write(bytes(head) + wc)
        # PDF signature (document signing certificate)
        dk, dc = cert_pem(w, "Jane Signer", "ec:P-384", "1.3.6.1.4.1.311.10.3.12")
        pdf_sig = ossl("cms", "-sign", "-signer", dc, "-inkey", dk, "-outform", "DER", "-binary", inp=b"pdf")
        with open(os.path.join(r, "contract.pdf"), "wb") as f:
            f.write(b"%PDF-1.7\n1 0 obj << /Type /Sig /Filter /Adobe.PPKLite /ByteRange [0 100 200 300] /Contents <"
                    + pdf_sig.hex().encode() + b"0000000000> >>\nendobj\n%%EOF\n")
        # S/MIME mail
        mk, mc = cert_pem(w, "mailer", "rsa:2048", "emailProtection")
        mail = ossl("smime", "-sign", "-signer", mc, "-inkey", mk, inp=b"Content-Type: text/plain\n\nhi\n")
        Path(os.path.join(r, "message.eml")).write_bytes(mail)
        Path(os.path.join(r, "firmware.bin.p7s")).write_bytes(der_sig)
        # SAML metadata
        sk, sc = cert_pem(w, "idp", "rsa:2048")
        sb64 = base64.b64encode(ossl("x509", "-in", sc, "-outform", "DER")).decode()
        Path(os.path.join(r, "idp-metadata.xml")).write_text(f'''<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://idp.example.com">
 <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
  <md:KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
{sb64}
  </ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
 </md:IDPSSODescriptor></md:EntityDescriptor>''')
        Path(os.path.join(r, "pom.xml")).write_text("<project/>")
        # Sigstore bundle, cosign keys
        gk, gc = cert_pem(w, "fulcio-leaf", "ec:P-256", "codeSigning")
        gb = base64.b64encode(ossl("x509", "-in", gc, "-outform", "DER")).decode()
        Path(os.path.join(r, "image.sigstore.json")).write_text(json.dumps(
            {"mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
             "verificationMaterial": {"certificate": {"rawBytes": gb}}}))
        Path(os.path.join(r, "cosign.key")).write_text("-----BEGIN ENCRYPTED SIGSTORE PRIVATE KEY-----\nAAAA\n"
                                                       "-----END ENCRYPTED SIGSTORE PRIVATE KEY-----\n")
        ossl("pkey", "-in", gk, "-pubout", "-out", os.path.join(r, "cosign.pub"))
        # signing certificates by EKU; a server certificate that must be ignored
        shutil.copy(cc, os.path.join(r, "codesign.crt"))
        _, tc = cert_pem(w, "tsa", "rsa:2048", "critical,timeStamping")
        shutil.copy(tc, os.path.join(r, "tsa.crt"))
        _, wc2 = cert_pem(w, "web", "rsa:2048", "serverAuth")
        shutil.copy(wc2, os.path.join(r, "web.crt"))
        cls.res = sign.scan(targets.parse("signing:" + r))
        cls.ev = evaluate_signing(cls.res)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp)

    def by(self, name):
        return [s for s in self.res.signers if s.path.endswith(name)]

    def test_jar_apk_pe(self):
        self.assertEqual([s.label for s in self.by("app.jar")], ["RSA 3072"])
        self.assertEqual([s.label for s in self.by("app.apk")], ["ECDSA P-256"])
        self.assertEqual(self.by("app.apk")[0].note, "v2/v3 signature")
        self.assertEqual([(s.label, s.note) for s in self.by("tool.exe")], [("RSA 3072", "Authenticode")])
        self.assertEqual(self.res.unsigned, 1)

    def test_documents(self):
        pdf = self.by("contract.pdf")
        self.assertEqual((pdf[0].label, pdf[0].purpose), ("ECDSA P-384", "document"))
        mail = self.by("message.eml")
        self.assertEqual((mail[0].label, mail[0].purpose), ("RSA 2048", "email"))
        self.assertEqual(self.by("tsa.crt")[0].purpose, "timestamp")
        p7s = self.by("firmware.bin.p7s")[0]
        self.assertEqual((p7s.purpose, p7s.note), ("code", "detached CMS signature"))

    def test_saml(self):
        s = self.by("idp-metadata.xml")
        self.assertEqual(len(s), 1)
        self.assertEqual("https://idp.example.com: IDPSSO signing", s[0].note)

    def test_sigstore_cosign(self):
        self.assertEqual(self.by("image.sigstore.json")[0].label, "ECDSA P-256")
        self.assertEqual(self.by("cosign.pub")[0].label, "ECDSA P-256")
        self.assertIn("cosign private key", self.by("cosign.key")[0].note)

    def test_ignored(self):
        self.assertEqual(self.by("web.crt"), [])
        self.assertEqual(self.by("pom.xml"), [])

    def test_findings(self):
        f = {x.rule.id: x for x in self.ev.findings}
        self.assertIn("app.jar", f["SIG-001"].detail)
        self.assertIn("contract.pdf", f["SIG-002"].detail)
        self.assertIn("Jane Signer", f["SIG-002"].detail)
        self.assertIn("idp-metadata.xml", f["SIG-003"].detail)
        self.assertNotIn("SIG-004", f)

    def test_missing_path(self):
        r = sign.scan(targets.parse("signing:/nonexistent/x"))
        self.assertIn("no such file", r.error_detail)


if __name__ == "__main__":
    unittest.main()
