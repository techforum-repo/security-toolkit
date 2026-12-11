"""The rule catalogue and the code that raises rules stay in step."""
import glob
import os
import re
import unittest

from pqscan import rules

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def _read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


class Catalogue(unittest.TestCase):
    def setUp(self):
        files = [f for f in glob.glob(os.path.join(ROOT, "pqscan", "*.py")) if not f.endswith("rules.py")]
        files.append(os.path.join(ROOT, "pq_scan.py"))
        self.src = "".join(_read(f) for f in files)

    def test_every_rule_is_raised_somewhere(self):
        unused = [r.id for r in rules.RULES if f'"{r.id}"' not in self.src]
        self.assertEqual(unused, [], "rules in rules.py that no check raises: add detection or remove them")

    def test_every_raised_rule_exists(self):
        raised = set(re.findall(r'"((?:[A-Z]{2,4})-\d{3})"', self.src))
        known = {r.id for r in rules.RULES}
        self.assertEqual(sorted(raised - known), [], "rule IDs used in code but missing from rules.py")

    def test_rules_are_well_formed(self):
        ids = [r.id for r in rules.RULES]
        self.assertEqual(len(ids), len(set(ids)), "duplicate rule IDs")
        for r in rules.RULES:
            self.assertIn(r.severity, rules.SEVERITIES, r.id)
            self.assertTrue(r.title and r.detect and r.why and r.fix, f"{r.id} needs title, detect, why and fix")
