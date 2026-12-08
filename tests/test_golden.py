import difflib
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN_SCRIPT = os.path.join(ROOT, "pqc-migration", "scripts", "scan_repo.py")
SAMPLE_REPO = os.path.join(ROOT, "tests", "fixtures", "sample_repo")
GOLDEN_DIR = os.path.join(ROOT, "tests", "golden")


class TestGolden(unittest.TestCase):
    def _run_scan(self, *extra):
        proc = subprocess.run(
            [sys.executable, SCAN_SCRIPT, SAMPLE_REPO] + list(extra),
            capture_output=True, text=True, timeout=30,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return proc.stdout.replace("\r\n", "\n")

    def test_golden_outputs(self):
        cases = [
            ("default.txt", ()),
            ("full.txt", ("--full",)),
            ("report.json", ("--json",)),
        ]
        update = os.environ.get("PQC_UPDATE_GOLDEN") == "1"
        os.makedirs(GOLDEN_DIR, exist_ok=True)
        for fname, flags in cases:
            actual = self._run_scan(*flags)
            gpath = os.path.join(GOLDEN_DIR, fname)
            if update:
                old = open(gpath, encoding="utf-8").read() if os.path.isfile(gpath) else ""
                if old != actual:
                    diff = "".join(difflib.unified_diff(
                        old.splitlines(True), actual.splitlines(True),
                        fromfile=f"a/tests/golden/{fname}", tofile=f"b/tests/golden/{fname}",
                    ))
                    print(diff)
                    with open(gpath, "w", encoding="utf-8", newline="\n") as fh:
                        fh.write(actual)
            else:
                self.assertTrue(os.path.isfile(gpath), f"Missing golden file {gpath}; run with --update-golden")
                expected = open(gpath, encoding="utf-8").read().replace("\r\n", "\n")
                self.assertEqual(actual, expected, f"Golden mismatch for {fname}")


if __name__ == "__main__":
    unittest.main()
