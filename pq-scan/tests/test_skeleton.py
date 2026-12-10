"""Skeleton tests: tables, rule catalogue and target parsing. Run: python3 -m unittest -v"""
import unittest

from pq_scan import parse_target
from pqscan import classify as c, rules


class Classify(unittest.TestCase):
    def test_groups(self):
        self.assertEqual(c.classify_group("X25519MLKEM768"), c.HYBRID)
        self.assertEqual(c.classify_group("MLKEM1024"), c.PQ)
        self.assertEqual(c.classify_group("X25519"), c.CLASSICAL)
        self.assertEqual(c.classify_group(None), c.UNKNOWN)

    def test_sigs(self):
        self.assertEqual(c.classify_sig("ML-DSA-65"), c.PQ)
        self.assertEqual(c.classify_sig("ecdsa-with-SHA256"), c.CLASSICAL)
        self.assertEqual(c.classify_sig("id-ecPublicKey"), c.CLASSICAL)
        self.assertEqual(c.classify_sig("sha256WithRSAEncryption"), c.CLASSICAL)
        self.assertEqual(c.classify_sig("ED25519"), c.CLASSICAL)

    def test_ssh(self):
        self.assertEqual(c.classify_ssh_kex("mlkem768x25519-sha256"), c.HYBRID)
        self.assertEqual(c.classify_ssh_kex("curve25519-sha256"), c.CLASSICAL)


class Catalogue(unittest.TestCase):
    def test_unique_and_complete(self):
        self.assertEqual(len(rules.BY_ID), len(rules.RULES))
        for r in rules.RULES:
            self.assertTrue(r.detect and r.why and r.fix, r.id)

    def test_profile_filter(self):
        self.assertFalse(any(r.profile == "cnsa2" for r in rules.rules()))
        self.assertTrue(any(r.profile == "cnsa2" for r in rules.rules(profile="cnsa2")))


class Targets(unittest.TestCase):
    def test_forms(self):
        self.assertEqual(parse_target("example.com"), ("example.com", 443))
        self.assertEqual(parse_target("example.com:8443"), ("example.com", 8443))
        self.assertEqual(parse_target("https://example.com/path"), ("example.com", 443))
        self.assertEqual(parse_target("[2001:db8::1]:8443"), ("2001:db8::1", 8443))


if __name__ == "__main__":
    unittest.main()
