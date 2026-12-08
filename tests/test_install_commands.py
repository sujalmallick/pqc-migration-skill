import os
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS_DIR = os.path.join(ROOT, "pqc-migration", "scripts")
INSTALL_SCRIPT = os.path.join(SCRIPTS_DIR, "install_commands.py")

if SCRIPTS_DIR not in sys.path:
    sys.path.insert(0, SCRIPTS_DIR)

import install_commands  # noqa: E402


class TestInstallCommands(unittest.TestCase):
    def test_dry_run_all_agents(self):
        with tempfile.TemporaryDirectory() as d:
            r = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "all", "--dest", d, "--dry-run"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r.returncode, 0)
            for ag in install_commands.AGENT_SPECS:
                rel = install_commands.AGENT_SPECS[ag]["project_rel"]
                self.assertIn(rel, r.stdout)
            self.assertEqual(os.listdir(d), [])

    def test_force_and_skip_and_temp_home(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as fake_home:
            r1 = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "claude", "--dest", d],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r1.returncode, 0)
            self.assertIn("COPY", r1.stdout)

            r2 = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "claude", "--dest", d],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r2.returncode, 0)
            self.assertIn("SKIP", r2.stdout)

            r3 = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "claude", "--dest", d, "--force"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r3.returncode, 0)
            self.assertIn("OVERWRITE", r3.stdout)

            env = os.environ.copy()
            env["HOME"] = fake_home
            env["USERPROFILE"] = fake_home
            for ag in sorted(install_commands.AGENT_SPECS):
                rg = subprocess.run(
                    [sys.executable, INSTALL_SCRIPT, "--agent", ag, "--global"],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(rg.returncode, 0, f"failed for {ag}: {rg.stderr}")
            self.assertTrue(os.path.isdir(os.path.join(fake_home, ".claude", "commands")))
            self.assertTrue(os.path.isdir(os.path.join(fake_home, ".codex", "skills", "pqc-migration", "references", "lang")))

    def test_symlink_outside_target_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            proj = os.path.join(d, "proj")
            cmd_dir = os.path.join(proj, ".claude", "commands")
            os.makedirs(cmd_dir)
            outside = os.path.join(d, "outside.txt")
            with open(outside, "w", encoding="utf-8") as fh:
                fh.write("KEEP_ORIGINAL\n")
            missing_outside = os.path.join(d, "missing_outside.md")
            try:
                os.symlink(missing_outside, os.path.join(cmd_dir, "pqc-scan.md"))
                os.symlink(outside, os.path.join(cmd_dir, "pqc-tls.md"))
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable in this environment")

            r_no_force = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "claude", "--dest", proj],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r_no_force.returncode, 2)
            self.assertFalse(os.path.exists(missing_outside))

            r_force = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "claude", "--dest", proj, "--force"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r_force.returncode, 2)
            with open(outside, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "KEEP_ORIGINAL\n")

    def test_symlinked_dest_parent_allowed(self):
        with tempfile.TemporaryDirectory() as d:
            real_dest = os.path.join(d, "real_dest")
            link_dest = os.path.join(d, "link_dest")
            os.makedirs(real_dest)
            try:
                os.symlink(real_dest, link_dest)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable in this environment")

            r = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "claude", "--dest", link_dest, "--dry-run"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r.returncode, 0, r.stderr)


if __name__ == "__main__":
    unittest.main()
