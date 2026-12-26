import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTION_YML = os.path.join(ROOT, "action.yml")


class TestActionYmlSecurity(unittest.TestCase):
    def test_no_untrusted_expressions_in_run_block(self):
        with open(ACTION_YML, encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("run: |", text)
        run_section = text.split("run: |", 1)[1]
        # No GitHub Actions expression interpolation inside shell run scripts.
        self.assertIsNone(
            re.search(r"\$\{\{\s*(?:inputs|github)\.", run_section),
            "action.yml must pass inputs/github context via env:, not inline in run:",
        )
        for env_var in (
            "INPUT_PATH",
            "INPUT_FAIL_ON",
            "INPUT_SARIF_FILE",
            "INPUT_BASELINE",
            "INPUT_DIFF",
            "INPUT_IGNORE_FILE",
            "ACTION_PATH",
        ):
            self.assertIn(f"{env_var}:", text)
            self.assertIn(f'"${env_var}', run_section)
        self.assertIn('-- "$INPUT_PATH"', run_section)
        self.assertIn("--ignore-file", run_section)
        self.assertIn("--sarif-out", run_section)
        self.assertNotIn('> "$INPUT_SARIF_FILE"', run_section)
        self.assertIn("command -v python3", run_section)


if __name__ == "__main__":
    unittest.main()
