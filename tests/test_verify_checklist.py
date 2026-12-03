import unittest
from datetime import date

from docvault.checklist import run_checklist
from docvault.vault import Vault
from tests.helpers import PASS, VaultTestCase


class VerifyTests(VaultTestCase):
    def setUp(self):
        super().setUp()
        self.v = self.make_vault()
        self.fid = self.v.add(self.write("a.txt", b"abc"), category="medical")

    def codes(self):
        return [c for c, _ in Vault.open(self.vdir, PASS).verify()]

    def test_clean_vault_passes(self):
        self.assertEqual(self.codes(), [])
        code, out, _ = self.cli("verify")
        self.assertEqual(code, 0)
        self.assertIn("0 problems", out)

    def test_orphan_object_vlt020(self):
        self.v.index["entries"].clear()
        self.v.save_index()
        self.assertEqual(self.codes(), ["VLT020"])

    def test_size_mismatch_vlt023(self):
        self.v.index["entries"][0]["size"] = 999
        self.v.save_index()
        self.assertEqual(self.codes(), ["VLT023"])

    def test_hash_mismatch_vlt022(self):
        self.v.index["entries"][0]["sha256"] = "0" * 64
        self.v.save_index()
        self.assertEqual(self.codes(), ["VLT022"])
        code, out, _ = self.cli("verify")
        self.assertEqual(code, 1)
        self.assertNotIn("a.txt", out)


def entry(category, expires=None, name="x.txt"):
    return {"category": category, "expires": expires, "name": name}


FULL = [entry(c) for c in ("identity", "insurance", "property", "medical", "financial")]
TODAY = date(2026, 3, 1)


class ChecklistTests(unittest.TestCase):
    def test_missing(self):
        found = run_checklist([e for e in FULL if e["category"] != "property"], TODAY)
        self.assertEqual(found, [("CHK001", "CHK001 MISSING property")])
        self.assertEqual(run_checklist(FULL, TODAY), [])

    def test_expired(self):
        found = run_checklist(FULL + [entry("identity", "2026-02-28")], TODAY)
        self.assertEqual([c for c, _ in found], ["CHK002"])
        self.assertIn("CHK002 EXPIRED identity", found[0][1])

    def test_expiring_edges_zero_and_window(self):
        found = run_checklist(FULL + [entry("insurance", "2026-03-01"), entry("insurance", "2026-05-30")], TODAY, 90)
        self.assertEqual([c for c, _ in found], ["CHK003", "CHK003"])
        self.assertIn("in 0 days", found[0][1])
        self.assertIn("in 90 days", found[1][1])

    def test_window_plus_one_not_listed(self):
        self.assertEqual(run_checklist(FULL + [entry("insurance", "2026-05-31")], TODAY, 90), [])
