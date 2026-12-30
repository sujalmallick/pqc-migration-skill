import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS_DIR = os.path.join(ROOT, "tools")

if TOOLS_DIR not in sys.path:
    sys.path.insert(0, TOOLS_DIR)

import install_hooks  # noqa: E402


def _git(cwd, *args):
    subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )


def _init_repo_with_commit(path):
    _git(path, "init")
    _git(path, "config", "user.email", "test@example.com")
    _git(path, "config", "user.name", "Test User")
    readme = os.path.join(path, "README.md")
    with open(readme, "w", encoding="utf-8") as fh:
        fh.write("# test\n")
    _git(path, "add", "README.md")
    _git(path, "commit", "-m", "init")


class TestInstallHooks(unittest.TestCase):
    def test_installs_hook_in_worktree(self):
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "repo")
            wt = os.path.join(td, "wt")
            os.makedirs(repo)
            _init_repo_with_commit(repo)
            _git(repo, "worktree", "add", "-b", "wt-branch", wt)
            self.assertTrue(os.path.isfile(os.path.join(wt, ".git")))

            with mock.patch.object(install_hooks, "ROOT", wt):
                rc = install_hooks.main()

            self.assertEqual(rc, 0)
            hooks_dir = subprocess.run(
                ["git", "rev-parse", "--git-path", "hooks"],
                cwd=wt,
                check=True,
                capture_output=True,
                text=True,
            ).stdout.strip()
            if not os.path.isabs(hooks_dir):
                hooks_dir = os.path.join(wt, hooks_dir)
            hook_path = os.path.join(hooks_dir, "pre-push")
            self.assertTrue(os.path.isfile(hook_path))
            with open(hook_path, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), install_hooks.HOOK_BODY)

    def test_respects_core_hookspath(self):
        with tempfile.TemporaryDirectory() as td:
            repo = os.path.join(td, "repo")
            custom_hooks = os.path.join(td, "custom-hooks")
            os.makedirs(repo)
            _init_repo_with_commit(repo)
            _git(repo, "config", "core.hooksPath", custom_hooks)

            with mock.patch.object(install_hooks, "ROOT", repo):
                rc = install_hooks.main()

            self.assertEqual(rc, 0)
            hook_path = os.path.join(custom_hooks, "pre-push")
            self.assertTrue(os.path.isfile(hook_path))

    def test_fails_cleanly_outside_git_repo(self):
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.object(install_hooks, "ROOT", td):
                rc = install_hooks.main()
            self.assertEqual(rc, 2)

    def test_fails_cleanly_when_git_missing(self):
        with tempfile.TemporaryDirectory() as td:
            os.mkdir(os.path.join(td, ".git"))
            with mock.patch.object(install_hooks, "ROOT", td), mock.patch.object(
                subprocess, "run", side_effect=OSError("git not found")
            ):
                rc = install_hooks.main()
            self.assertEqual(rc, 2)


if __name__ == "__main__":
    unittest.main()
