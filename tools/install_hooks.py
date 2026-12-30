#!/usr/bin/env python3
"""Install a local git pre-push hook that runs `tools/check.py --fast`.

Stdlib only, Python 3.8+.
"""
import os
import stat
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

HOOK_BODY = """#!/usr/bin/env sh
set -e
if command -v python3 >/dev/null 2>&1; then
    exec python3 tools/check.py --fast
else
    exec python tools/check.py --fast
fi
"""


def _resolve_hooks_dir(root):
    if not os.path.exists(os.path.join(root, ".git")):
        print("error: .git not found", file=sys.stderr)
        return None
    try:
        res = subprocess.run(
            ["git", "rev-parse", "--git-path", "hooks"],
            cwd=root,
            capture_output=True,
            text=True,
            check=False,
        )
    except OSError as exc:
        print(f"error: failed to run git: {exc}", file=sys.stderr)
        return None
    if res.returncode != 0:
        msg = res.stderr.strip() or ".git directory not found"
        print(f"error: {msg}", file=sys.stderr)
        return None
    hooks_dir = res.stdout.strip()
    if not hooks_dir:
        print("error: git returned an empty hooks path", file=sys.stderr)
        return None
    if not os.path.isabs(hooks_dir):
        hooks_dir = os.path.join(root, hooks_dir)
    return hooks_dir


def main():
    hooks_dir = _resolve_hooks_dir(ROOT)
    if not hooks_dir:
        return 2
    hook_path = os.path.join(hooks_dir, "pre-push")
    print(f"WARNING: Installing an opt-in local git pre-push hook ({hook_path}) that runs 'tools/check.py --fast'.")
    os.makedirs(hooks_dir, exist_ok=True)
    with open(hook_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(HOOK_BODY)
    try:
        mode = os.stat(hook_path).st_mode
        os.chmod(hook_path, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass
    print(f"Installed pre-push hook at {hook_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
