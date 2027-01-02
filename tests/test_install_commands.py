import contextlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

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

    def test_empty_dest_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            for bad_dest in ("", "   "):
                r = subprocess.run(
                    [sys.executable, INSTALL_SCRIPT, "--agent", "claude",
                     "--dest", bad_dest, "--dry-run"],
                    capture_output=True, text=True, timeout=30, cwd=d,
                )
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn("error:", r.stderr)
            self.assertEqual(os.listdir(d), [])

    def test_valid_dest_and_global_still_work(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as fake_home:
            r_valid = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "claude",
                 "--dest", d, "--dry-run"],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r_valid.returncode, 0, r_valid.stderr)

            env = os.environ.copy()
            env["HOME"] = fake_home
            env["USERPROFILE"] = fake_home
            r_global = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "claude",
                 "--global", "--dry-run"],
                env=env, capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r_global.returncode, 0, r_global.stderr)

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

    def test_regular_file_blocking_target_rejected(self):
        cases = [
            ("claude", os.path.join(".claude")),
            ("codex", os.path.join(".codex", "skills", "pqc-migration")),
        ]
        for agent, blocker_rel in cases:
            with self.subTest(agent=agent), tempfile.TemporaryDirectory() as d:
                blocker = os.path.join(d, blocker_rel)
                os.makedirs(os.path.dirname(blocker), exist_ok=True)
                with open(blocker, "w", encoding="utf-8") as fh:
                    fh.write("x")
                r = subprocess.run(
                    [sys.executable, INSTALL_SCRIPT, "--agent", agent, "--dest", d],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn("error:", r.stderr)
                self.assertNotIn("Traceback", r.stderr)

    def test_normal_install_unaffected_by_blocker_checks(self):
        with tempfile.TemporaryDirectory() as d:
            r_claude = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "claude", "--dest", d],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r_claude.returncode, 0, r_claude.stdout + r_claude.stderr)
            self.assertNotIn("Traceback", r_claude.stderr)
            cmd_dir = os.path.join(d, ".claude", "commands")
            self.assertTrue(os.path.isdir(cmd_dir))
            self.assertTrue(os.listdir(cmd_dir))
            self.assertIn("COPY", r_claude.stdout)

            r_codex = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "codex", "--dest", d],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(r_codex.returncode, 0, r_codex.stdout + r_codex.stderr)
            self.assertNotIn("Traceback", r_codex.stderr)
            skill_dir = os.path.join(d, ".codex", "skills", "pqc-migration")
            self.assertTrue(os.path.isfile(os.path.join(skill_dir, "SKILL.md")))
            self.assertTrue(os.path.isdir(os.path.join(skill_dir, "scripts")))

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

    def test_selftest_passes_in_installed_skill_folder(self):
        with tempfile.TemporaryDirectory() as d:
            inst = subprocess.run(
                [sys.executable, INSTALL_SCRIPT, "--agent", "antigravity", "--dest", d],
                capture_output=True, text=True, timeout=30,
            )
            self.assertEqual(inst.returncode, 0, inst.stdout + inst.stderr)
            installed_skill = os.path.join(d, ".agents", "skills", "pqc-migration")
            installed_selftest = os.path.join(installed_skill, "scripts", "selftest.py")
            self.assertTrue(os.path.isfile(installed_selftest))
            res = subprocess.run(
                [sys.executable, installed_selftest],
                cwd=installed_skill, capture_output=True, text=True, timeout=55,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            self.assertIn("SKIP ", res.stdout)

    def test_dangling_symlink_dest_and_junction_blocked(self):
        with tempfile.TemporaryDirectory() as d:
            missing_target = os.path.join(d, "missing_target")
            dangling = os.path.join(d, "dangling_dest")
            try:
                os.symlink(missing_target, dangling, target_is_directory=True)
            except (OSError, NotImplementedError):
                dangling = None
            if dangling is not None:
                r = subprocess.run(
                    [sys.executable, INSTALL_SCRIPT, "--agent", "claude", "--dest", dangling],
                    capture_output=True, text=True, timeout=30,
                )
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertFalse(os.path.exists(missing_target))

            if os.name == "nt":
                proj = os.path.join(d, "proj_junc")
                outside = os.path.join(d, "outside_junc")
                os.makedirs(os.path.join(proj, ".claude"))
                os.makedirs(outside)
                junc = os.path.join(proj, ".claude", "commands")
                mk = subprocess.run(["cmd", "/c", "mklink", "/J", junc, outside], capture_output=True, text=True)
                if mk.returncode == 0:
                    rj = subprocess.run(
                        [sys.executable, INSTALL_SCRIPT, "--agent", "claude", "--dest", proj],
                        capture_output=True, text=True, timeout=30,
                    )
                    self.assertEqual(rj.returncode, 2, rj.stdout + rj.stderr)
                    self.assertEqual(os.listdir(outside), [])

    def test_skill_top_files_reparse_point_rejected(self):
        from unittest import mock

        skill_md = os.path.join(install_commands.SKILL_ROOT, "SKILL.md")
        agents_dir = os.path.join(install_commands.SKILL_ROOT, "agents")
        with tempfile.TemporaryDirectory() as d:
            with mock.patch.object(
                install_commands, "_is_reparse_point", side_effect=lambda p: os.path.normpath(p) == os.path.normpath(skill_md)
            ):
                rc = install_commands.install_for_agent("codex", d, use_global=False, dry_run=True, force=False)
                self.assertEqual(rc, 2)

            with mock.patch.object(
                install_commands, "_is_reparse_point", side_effect=lambda p: os.path.normpath(p) == os.path.normpath(agents_dir)
            ):
                rc = install_commands.install_for_agent("codex", d, use_global=False, dry_run=True, force=False)
                self.assertEqual(rc, 2)

    def _create_test_skill_source(self, root):
        os.makedirs(os.path.join(root, "agents"))
        os.makedirs(os.path.join(root, "references", ".pytest_cache"))
        os.makedirs(os.path.join(root, "references", "__pycache__"))
        os.makedirs(os.path.join(root, "references", "nested-test-dir"))
        os.makedirs(os.path.join(root, "scripts", ".pytest_cache"))
        os.makedirs(os.path.join(root, "scripts", "__pycache__"))

        files = {
            "SKILL.md": "test skill",
            os.path.join("agents", "openai.yaml"): "test agent",
            os.path.join("references", "keep.txt"): "keep",
            os.path.join("references", ".DS_Store"): "skip",
            os.path.join("references", "Thumbs.db"): "skip",
            os.path.join("references", "ignored.pyc"): "skip",
            os.path.join("references", ".pytest_cache", "cache.txt"): "skip",
            os.path.join("references", "__pycache__", "cache.pyc"): "skip",
            os.path.join("scripts", "keep.py"): "keep",
            os.path.join("scripts", ".DS_Store"): "skip",
            os.path.join("scripts", "Thumbs.db"): "skip",
            os.path.join("scripts", "ignored.pyc"): "skip",
            os.path.join("scripts", ".pytest_cache", "cache.txt"): "skip",
            os.path.join("scripts", "__pycache__", "cache.pyc"): "skip",
        }
        for relative, content in files.items():
            file_path = os.path.join(root, relative)
            with open(file_path, "w", encoding="utf-8") as stream:
                stream.write(content)

    def test_skill_source_directories_reparse_points_rejected(self):
        from unittest import mock

        for folder in ("references", "scripts"):
            with self.subTest(folder=folder), tempfile.TemporaryDirectory() as src:
                self._create_test_skill_source(src)
                source_dir = os.path.join(src, folder)
                with tempfile.TemporaryDirectory() as dest:
                    stderr = io.StringIO()
                    with mock.patch.object(install_commands, "SKILL_ROOT", src):
                        with mock.patch.object(
                            install_commands,
                            "_is_reparse_point",
                            side_effect=lambda p, target=source_dir: (
                                os.path.normcase(os.path.normpath(p))
                                == os.path.normcase(os.path.normpath(target))
                            ),
                        ):
                            with contextlib.redirect_stderr(stderr):
                                rc = install_commands.install_for_agent(
                                    "codex", dest, use_global=False,
                                    dry_run=True, force=False
                                )
                    self.assertEqual(rc, 2)
                    self.assertIn("refusing symlink source directory", stderr.getvalue())

    def test_nested_skill_source_directory_reparse_point_rejected(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as src:
            self._create_test_skill_source(src)
            nested_dir = os.path.join(src, "references", "nested-test-dir")
            with tempfile.TemporaryDirectory() as dest:
                stderr = io.StringIO()
                with mock.patch.object(install_commands, "SKILL_ROOT", src):
                    with mock.patch.object(
                        install_commands,
                        "_is_reparse_point",
                        side_effect=lambda p: (
                            os.path.normcase(os.path.normpath(p))
                            == os.path.normcase(os.path.normpath(nested_dir))
                        ),
                    ):
                        with contextlib.redirect_stderr(stderr):
                            rc = install_commands.install_for_agent(
                                "codex", dest, use_global=False,
                                dry_run=True, force=False
                            )
                self.assertEqual(rc, 2)
                self.assertIn("refusing symlink source directory", stderr.getvalue())

    def test_real_nested_directory_symlink_rejected(self):
        with tempfile.TemporaryDirectory() as src:
            self._create_test_skill_source(src)
            target_dir = os.path.join(src, "references", "nested-test-dir")
            link_dir = os.path.join(src, "references", "linked-test-dir")

            try:
                os.symlink(target_dir, link_dir, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"directory symlink creation unavailable: {exc}")

            with tempfile.TemporaryDirectory() as dest:
                stderr = io.StringIO()
                with mock.patch.object(install_commands, "SKILL_ROOT", src):
                    with contextlib.redirect_stderr(stderr):
                        rc = install_commands.install_for_agent(
                            "codex", dest, use_global=False,
                            dry_run=True, force=False
                        )

                self.assertEqual(rc, 2)
                self.assertIn("refusing symlink source directory", stderr.getvalue())

    def test_os_and_cache_files_and_directories_skipped(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as src:
            self._create_test_skill_source(src)
            with tempfile.TemporaryDirectory() as dest:
                with mock.patch.object(install_commands, "SKILL_ROOT", src):
                    rc = install_commands.install_for_agent(
                        "codex", dest, use_global=False,
                        dry_run=False, force=False
                    )

                self.assertEqual(rc, 0)
                installed = os.path.join(
                    dest, ".codex", "skills", "pqc-migration"
                )
                self.assertTrue(os.path.isfile(
                    os.path.join(installed, "references", "keep.txt")
                ))
                self.assertTrue(os.path.isfile(
                    os.path.join(installed, "scripts", "keep.py")
                ))

                for source_folder in ("references", "scripts"):
                    for folder in (".pytest_cache", "__pycache__"):
                        self.assertFalse(os.path.exists(
                            os.path.join(installed, source_folder, folder)
                        ))

                    for filename in (".DS_Store", "Thumbs.db", "ignored.pyc"):
                        self.assertFalse(os.path.exists(
                            os.path.join(installed, source_folder, filename)
                        ))

    def _install_command_source(self, src, dest):
        stderr = io.StringIO()
        with mock.patch.dict(install_commands.AGENT_SPECS["claude"], {"src": src}):
            with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(io.StringIO()):
                rc = install_commands.install_for_agent(
                    "claude", dest, use_global=False, dry_run=False, force=False
                )
        return rc, stderr.getvalue()

    def test_command_only_skips_os_junk_and_pyc(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dest:
            for name in ("keep.md", ".DS_Store", "Thumbs.db", "ignored.pyc"):
                with open(os.path.join(src, name), "w", encoding="utf-8") as fh:
                    fh.write("x")
            rc, err = self._install_command_source(src, dest)
            self.assertEqual(rc, 0, err)
            self.assertEqual(os.listdir(os.path.join(dest, ".claude", "commands")), ["keep.md"])

    def test_command_only_symlinked_source_dir_rejected(self):
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as dest:
            real = os.path.join(root, "real")
            link = os.path.join(root, "link")
            os.makedirs(real)
            with open(os.path.join(real, "keep.md"), "w", encoding="utf-8") as fh:
                fh.write("x")
            try:
                os.symlink(real, link, target_is_directory=True)
            except (OSError, NotImplementedError) as exc:
                self.skipTest(f"directory symlink creation unavailable: {exc}")
            rc, err = self._install_command_source(link, dest)
            self.assertEqual(rc, 2)
            self.assertIn("refusing symlink source directory", err)
            self.assertEqual(os.listdir(dest), [])

    def test_command_only_bad_source_file_copies_nothing(self):
        with tempfile.TemporaryDirectory() as src, tempfile.TemporaryDirectory() as dest:
            for name in ("a.md", "b.md"):
                with open(os.path.join(src, name), "w", encoding="utf-8") as fh:
                    fh.write("x")
            bad = os.path.join(src, "b.md")
            with mock.patch.object(
                install_commands, "_is_reparse_point", side_effect=lambda p: p == bad
            ):
                rc, err = self._install_command_source(src, dest)
            self.assertEqual(rc, 2)
            self.assertIn("refusing symlink source file", err)
            self.assertEqual(os.listdir(dest), [])


if __name__ == "__main__":
    unittest.main()
