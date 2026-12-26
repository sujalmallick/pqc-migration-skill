import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALL_HOOKS = os.path.join(ROOT, "tools", "install_hooks.py")

GIT_ENV_ARGS = ["-c", "user.name=test", "-c", "user.email=test@example.invalid",
                "-c", "commit.gpgsign=false"]


def _git(cwd, *args):
    return subprocess.run(
        ["git", *GIT_ENV_ARGS, *args], cwd=cwd,
        capture_output=True, text=True, timeout=30, check=True,
    )


class TestInstallHooksWorktree(unittest.TestCase):
    def setUp(self):
        if shutil.which("git") is None:
            self.skipTest("git not available")

    def test_installs_hook_inside_linked_worktree(self):
        with tempfile.TemporaryDirectory() as d:
            repo = os.path.join(d, "repo")
            wt = os.path.join(d, "wt")
            os.makedirs(os.path.join(repo, "tools"))
            with open(os.path.join(repo, "tools", "install_hooks.py"), "w", encoding="utf-8") as fh:
                with open(INSTALL_HOOKS, encoding="utf-8") as src:
                    fh.write(src.read())
            _git(repo, "init", "-q")
            _git(repo, "add", "tools/install_hooks.py")
            _git(repo, "commit", "-q", "-m", "init")
            _git(repo, "worktree", "add", "-q", wt)

            # In a linked worktree .git is a file, not a directory.
            self.assertTrue(os.path.isfile(os.path.join(wt, ".git")))

            r = subprocess.run(
                [sys.executable, os.path.join(wt, "tools", "install_hooks.py")],
                cwd=wt, capture_output=True, text=True, timeout=60,
            )
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertNotIn("Traceback", r.stderr)

            hooks_rel = _git(wt, "rev-parse", "--git-path", "hooks").stdout.strip()
            hooks_dir = hooks_rel if os.path.isabs(hooks_rel) else os.path.join(wt, hooks_rel)
            hook = os.path.join(hooks_dir, "pre-push")
            self.assertTrue(os.path.isfile(hook), hook)
            with open(hook, encoding="utf-8") as fh:
                self.assertIn("tools/check.py --fast", fh.read())


if __name__ == "__main__":
    unittest.main()
