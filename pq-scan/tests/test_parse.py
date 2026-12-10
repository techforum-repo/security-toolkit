"""Parser tests against saved OpenSSL 3.5 s_client output (tests/fixtures/)."""
import os
import unittest

from pqscan.tls import chain_anchor_subject, parse_cert_text, parse_date, parse_handshake, split_pems

FX = os.path.join(os.path.dirname(__file__), "fixtures")


def fx(name):
    with open(os.path.join(FX, name), encoding="utf-8") as f:
        return f.read()


class Handshakes(unittest.TestCase):
    def test_pq_site(self):
        h = parse_handshake(fx("blog__default.txt"))
        self.assertTrue(h.ok)
        self.assertEqual((h.protocol, h.group, h.peer_sig, h.verify),
                         ("TLSv1.3", "X25519MLKEM768", "ecdsa_secp256r1_sha256", "OK"))
        self.assertFalse(h.hrr)

    def test_group_refused(self):
        h = parse_handshake(fx("blog__group_SecP256r1MLKEM768.txt"))
        self.assertFalse(h.ok)
        self.assertIsNone(h.group)                 # "<NULL>" is not a group
        self.assertEqual(h.error, "alert")

    def test_tls12_refused(self):
        h = parse_handshake(fx("blog__tls1_2.txt"))
        self.assertFalse(h.ok)
        self.assertIn(h.error, ("alert", "handshake"))

    def test_mldsa_peer_sig(self):
        self.assertEqual(parse_handshake(fx("lab__4401__default.txt")).peer_sig, "mldsa44")

    def test_hrr_and_ecdh_temp_key(self):
        h = parse_handshake(fx("lab__4406__default.txt"))
        self.assertTrue(h.hrr)
        self.assertEqual((h.group, h.temp_key_bits), ("secp384r1", 384))

    def test_tls10(self):
        h = parse_handshake(fx("lab__4402__tls1_0.txt"))
        self.assertEqual((h.ok, h.protocol, h.group), (True, "TLSv1", "X25519"))

    def test_krsa_has_no_temp_key(self):
        h = parse_handshake(fx("lab__4402__tls1_2_krsa.txt"))
        self.assertEqual((h.ok, h.cipher, h.group), (True, "AES256-GCM-SHA384", None))

    def test_dhe_bits(self):
        h = parse_handshake(fx("lab__4412__tls1_2_dhe.txt"))
        self.assertEqual((h.group, h.temp_key_bits), ("DH", 1024))

    def test_null_cipher(self):
        self.assertEqual(parse_handshake(fx("lab__4414__tls1_2_broken.txt")).cipher, "NULL-SHA256")

    def test_errors(self):
        self.assertEqual(parse_handshake(fx("lab__4411__default.txt")).error, "not-tls")
        self.assertEqual(parse_handshake(fx("lab__4499__default.txt")).error, "connect")
        self.assertEqual(parse_handshake(fx("lab__dns__default.txt")).error, "dns")
        self.assertEqual(parse_handshake(fx("dns-no-address.txt")).error, "dns")   # domain exists, no A/AAAA
        self.assertEqual(parse_handshake(fx("lab__4409__group_X448MLKEM1024.txt")).error, "client-unsupported")
        self.assertEqual(parse_handshake("pq-scan: timeout").error, "timeout")


class Chain(unittest.TestCase):
    def test_pems_and_anchor(self):
        out = fx("blog__default.txt")
        self.assertEqual(len(split_pems(out)), 3)
        self.assertEqual(chain_anchor_subject(out), "C=US, O=Google Trust Services LLC, CN=GTS Root R4")

    def test_cert_text_mldsa(self):
        text = """Certificate:
    Data:
        Signature Algorithm: ML-DSA-65
        Issuer: CN=Lab ML-DSA Root
        Validity
            Not Before: Dec  9 13:55:37 2026 GMT
            Not After : Mar  9 13:55:37 2027 GMT
        Subject: CN=localhost
        Subject Public Key Info:
            Public Key Algorithm: ML-DSA-44
                ML-DSA-44 Public-Key:
"""
        c = parse_cert_text(text)
        self.assertEqual((c.key_alg, c.sig_alg, c.key_bits, c.key_label), ("ML-DSA-44", "ML-DSA-65", None, "ML-DSA-44"))
        self.assertEqual(parse_date(c.not_before).day, 9)

    def test_cert_text_ec(self):
        text = """        Signature Algorithm: ecdsa-with-SHA256
        Issuer: C=US, O=Google Trust Services, CN=WE1
        Subject: CN=albinsblog.com
            Public Key Algorithm: id-ecPublicKey
                Public-Key: (256 bit)
                ASN1 OID: prime256v1
                NIST CURVE: P-256
"""
        self.assertEqual(parse_cert_text(text).key_label, "ECDSA P-256")


if __name__ == "__main__":
    unittest.main()
