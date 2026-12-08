import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
FIXTURES_DIR = os.path.join(ROOT, "tests", "fixtures", "rules")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import scan_repo  # noqa: E402


class TestRules(unittest.TestCase):
    def test_every_rule_has_pos_and_neg_fixtures(self):
        for rid, _, _, _, _, _ in scan_repo.RULES:
            pos_dir = os.path.join(FIXTURES_DIR, rid, "pos")
            neg_dir = os.path.join(FIXTURES_DIR, rid, "neg")
            self.assertTrue(os.path.isdir(pos_dir), f"Missing pos/ fixtures for rule {rid}")
            self.assertTrue(os.path.isdir(neg_dir), f"Missing neg/ fixtures for rule {rid}")
            pos_files = [f for f in os.listdir(pos_dir) if os.path.isfile(os.path.join(pos_dir, f))]
            neg_files = [f for f in os.listdir(neg_dir) if os.path.isfile(os.path.join(neg_dir, f))]
            self.assertTrue(pos_files, f"Empty pos/ fixtures for rule {rid}")
            self.assertTrue(neg_files, f"Empty neg/ fixtures for rule {rid}")

            findings_pos, _ = scan_repo.scan(pos_dir, [])
            got_pos = {f["rule"] for f in findings_pos}
            self.assertIn(rid, got_pos, f"pos/ fixture for {rid} did not trigger {rid}; got {got_pos}")

            findings_neg, _ = scan_repo.scan(neg_dir, [])
            got_neg = {f["rule"] for f in findings_neg}
            self.assertNotIn(rid, got_neg, f"neg/ fixture for {rid} unexpectedly triggered {rid}")


if __name__ == "__main__":
    unittest.main()
