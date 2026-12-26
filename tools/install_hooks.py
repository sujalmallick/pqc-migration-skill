#!/usr/bin/env python3
"""Install a local git pre-push hook that runs `tools/check.py --fast`.

Stdlib only, Python 3.8+.
"""
import os
import stat
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def resolve_hooks_dir(root):
    """Return the hooks directory git uses for the repo at root, or None.

    Asks git instead of assuming a `.git` directory, so regular clones,
    linked worktrees (where `.git` is a file) and core.hooksPath all work.
    """
    try:
        proc = subprocess.run(  # fixed argv, no shell
            ["git", "rev-parse", "--git-path", "hooks"],
            cwd=root, capture_output=True, text=True, timeout=30,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if proc.returncode != 0:
        return None
    rel = proc.stdout.strip()
    if not rel:
        return None
    return rel if os.path.isabs(rel) else os.path.normpath(os.path.join(root, rel))


HOOK_BODY = """#!/usr/bin/env sh
set -e
if command -v python3 >/dev/null 2>&1; then
    exec python3 tools/check.py --fast
else
    exec python tools/check.py --fast
fi
"""


def main():
    hooks_dir = resolve_hooks_dir(ROOT)
    if hooks_dir is None:
        print("error: not a git repository (git rev-parse --git-path hooks failed)", file=sys.stderr)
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
