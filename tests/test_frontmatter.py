import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(ROOT, "tools")

if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import check  # noqa: E402


def _write_skill_md(root, frontmatter):
    skill_dir = os.path.join(root, "pqc-migration")
    os.makedirs(skill_dir, exist_ok=True)
    path = os.path.join(skill_dir, "SKILL.md")
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(f"---\n{frontmatter}\n---\nBody\n")


class TestFrontmatterMetadata(unittest.TestCase):
    def test_accepts_metadata_yaml_mapping(self):
        with tempfile.TemporaryDirectory() as td:
            _write_skill_md(
                td,
                'name: pqc-migration\n'
                'description: Valid skill description.\n'
                'metadata:\n'
                '  version: "0.1.0-beta.6-dev"',
            )
            with mock.patch.object(check, "ROOT", td):
                ok, msg, _ = check.stage_frontmatter()
                self.assertTrue(ok, msg)

    def test_rejects_scalar_string_metadata(self):
        with tempfile.TemporaryDirectory() as td:
            _write_skill_md(
                td,
                'name: pqc-migration\n'
                'description: Valid skill description.\n'
                'metadata: "version=0.1.0-beta.6-dev"',
            )
            with mock.patch.object(check, "ROOT", td):
                ok, msg, _ = check.stage_frontmatter()
                self.assertFalse(ok)
                self.assertIn("mapping", msg)

    def test_rejects_invalid_indented_metadata_line(self):
        with tempfile.TemporaryDirectory() as td:
            _write_skill_md(
                td,
                'name: pqc-migration\n'
                'description: Valid skill description.\n'
                'metadata:\n'
                '  not-a-mapping-entry',
            )
            with mock.patch.object(check, "ROOT", td):
                ok, msg, _ = check.stage_frontmatter()
                self.assertFalse(ok)
                self.assertIn("invalid metadata line", msg)


if __name__ == "__main__":
    unittest.main()
