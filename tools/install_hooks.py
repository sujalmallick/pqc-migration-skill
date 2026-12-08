#!/usr/bin/env python3
"""Install a local git pre-push hook that runs `tools/check.py --fast`.

Stdlib only, Python 3.8+.
"""
import os
import stat
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HOOK_PATH = os.path.join(ROOT, ".git", "hooks", "pre-push")

HOOK_BODY = """#!/usr/bin/env sh
set -e
if command -v python3 >/dev/null 2>&1; then
    exec python3 tools/check.py --fast
else
    exec python tools/check.py --fast
fi
"""


def main():
    if not os.path.isdir(os.path.join(ROOT, ".git")):
        print("error: .git directory not found", file=sys.stderr)
        return 2
    print("WARNING: Installing an opt-in local git pre-push hook (.git/hooks/pre-push) that runs 'tools/check.py --fast'.")
    os.makedirs(os.path.dirname(HOOK_PATH), exist_ok=True)
    with open(HOOK_PATH, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(HOOK_BODY)
    try:
        mode = os.stat(HOOK_PATH).st_mode
        os.chmod(HOOK_PATH, mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    except OSError:
        pass
    print(f"Installed pre-push hook at {HOOK_PATH}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
