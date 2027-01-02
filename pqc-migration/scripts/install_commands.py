#!/usr/bin/env python3
"""Install manual-only pqc-migration slash commands/skills for coding agents.

Stdlib only, Python 3.8+. Never overwrites existing files unless --force is passed.

Usage:
    python install_commands.py --agent claude --dest /path/to/project
    python install_commands.py --agent all --global --dry-run
"""
import argparse
import os
import shutil
import sys

SKILL_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMANDS_DIR = os.path.join(SKILL_ROOT, "commands")

AGENT_SPECS = {
    "claude": {
        "src": os.path.join(COMMANDS_DIR, "claude"),
        "project_rel": os.path.join(".claude", "commands"),
        "global_rel": os.path.join(".claude", "commands"),
    },
    "codex": {
        "mode": "skill",
        "project_rel": os.path.join(".codex", "skills", "pqc-migration"),
        "global_rel": os.path.join(".codex", "skills", "pqc-migration"),
    },
    "gemini": {
        "src": os.path.join(COMMANDS_DIR, "gemini", "pqc"),
        "project_rel": os.path.join(".gemini", "commands", "pqc"),
        "global_rel": os.path.join(".gemini", "commands", "pqc"),
    },
    "antigravity": {
        "mode": "skill",
        "project_rel": os.path.join(".agents", "skills", "pqc-migration"),
        "global_rel": os.path.join(".gemini", "config", "skills", "pqc-migration"),
    },
    "cursor": {
        "src": os.path.join(COMMANDS_DIR, "cursor"),
        "project_rel": os.path.join(".cursor", "commands"),
        "global_rel": os.path.join(".cursor", "commands"),
    },
    "copilot": {
        "src": os.path.join(COMMANDS_DIR, "copilot"),
        "project_rel": os.path.join(".github", "prompts"),
        "global_rel": None,
    },
    "windsurf": {
        "src": os.path.join(COMMANDS_DIR, "windsurf"),
        "project_rel": os.path.join(".windsurf", "workflows"),
        "global_rel": os.path.join(".codeium", "windsurf", "global_workflows"),
    },
    "cline": {
        "src": os.path.join(COMMANDS_DIR, "cline"),
        "project_rel": os.path.join(".clinerules", "workflows"),
        "global_rel": os.path.join("Documents", "Cline", "Workflows"),
    },
    "roo": {
        "src": os.path.join(COMMANDS_DIR, "roo"),
        "project_rel": os.path.join(".roo", "commands"),
        "global_rel": os.path.join(".roo", "commands"),
    },
    "opencode": {
        "src": os.path.join(COMMANDS_DIR, "opencode"),
        "project_rel": os.path.join(".opencode", "commands"),
        "global_rel": os.path.join(".config", "opencode", "commands"),
    },
}


def _is_reparse_point(path):
    """Return True if path is a symlink or Windows NTFS junction."""
    isjunction = getattr(os.path, "isjunction", None)
    return os.path.islink(path) or bool(isjunction and isjunction(path))


def _ensure_within(path, root_real):
    """Raise ValueError if path or any symlink/junction ancestor escapes root_real."""
    cur = os.path.abspath(path)
    while True:
        if _is_reparse_point(cur):
            resolved = os.path.realpath(cur)
            try:
                in_root = os.path.commonpath([root_real, resolved]) == root_real
            except ValueError:
                in_root = False
            if not in_root:
                raise ValueError(f"refusing symlink or junction pointing outside target directory: {cur}")
        if os.path.abspath(cur) == root_real or os.path.realpath(cur) == root_real or os.path.dirname(cur) == cur:
            break
        cur = os.path.dirname(cur)


def _ensure_no_file_blockers(path):
    """Raise ValueError if an existing ancestor of path is not a directory."""
    cur = os.path.dirname(os.path.abspath(path))
    while not os.path.isdir(cur):
        if os.path.lexists(cur):
            raise ValueError(f"{cur} exists and is not a directory")
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def copy_file(src_file, dst_file, dry_run, force, target_real=None):
    if target_real is not None:
        _ensure_within(dst_file, target_real)
    _ensure_no_file_blockers(dst_file)
    if os.path.isdir(dst_file) and not _is_reparse_point(dst_file):
        raise ValueError(f"{dst_file} is a directory")
    is_link = _is_reparse_point(dst_file)
    exists = os.path.exists(dst_file) or is_link
    if exists and not force:
        print(f"SKIP {dst_file} (exists; use --force to overwrite)")
        return
    action = "OVERWRITE" if exists else "COPY"
    if dry_run:
        print(f"[dry-run] {action} {src_file} -> {dst_file}")
    else:
        os.makedirs(os.path.dirname(dst_file), exist_ok=True)
        if is_link:
            os.unlink(dst_file)
        shutil.copy2(src_file, dst_file)
        print(f"{action} {dst_file}")


def install_for_agent(agent, dest_root, use_global, dry_run, force):
    spec = AGENT_SPECS[agent]
    rel = spec["global_rel"] if use_global else spec["project_rel"]
    if rel is None:
        print(f"SKIP {agent}: global install path is IDE-profile managed (use project --dest)")
        return 0
    base = os.path.expanduser("~") if use_global else os.path.abspath(dest_root)
    base_real = os.path.realpath(base)
    target_dir = os.path.join(base_real, rel)
    try:
        _ensure_within(target_dir, base_real)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    target_real = os.path.realpath(target_dir)

    try:
        if spec.get("mode") == "skill":
            files_to_copy = []
            top_files = ["SKILL.md"]
            if agent == "codex":
                top_files.append(os.path.join("agents", "openai.yaml"))

            for sub in top_files:
                parent_rel = os.path.dirname(sub)
                if parent_rel:
                    parent = os.path.join(SKILL_ROOT, parent_rel)
                    if _is_reparse_point(parent):
                        raise ValueError(f"refusing symlink source directory: {parent}")
                sf = os.path.join(SKILL_ROOT, sub)
                if _is_reparse_point(sf):
                    raise ValueError(f"refusing symlink source file: {sf}")
                files_to_copy.append((sf, os.path.join(target_dir, sub)))

            for folder in ("references", "scripts"):
                src_sub = os.path.join(SKILL_ROOT, folder)
                if _is_reparse_point(src_sub):
                    raise ValueError(f"refusing symlink source directory: {src_sub}")
                for dirpath, dirnames, filenames in os.walk(src_sub):
                    safe_dirnames = []
                    for dirname in sorted(dirnames):
                        if dirname in ("__pycache__", ".pytest_cache"):
                            continue
                        child_dir = os.path.join(dirpath, dirname)
                        if _is_reparse_point(child_dir):
                            raise ValueError(f"refusing symlink source directory: {child_dir}")
                        safe_dirnames.append(dirname)
                    dirnames[:] = safe_dirnames
                    rel_sub = os.path.relpath(dirpath, src_sub)
                    for fn in sorted(filenames):
                        if fn.endswith(".pyc") or fn in (".DS_Store", "Thumbs.db"):
                            continue
                        sf = os.path.join(dirpath, fn)
                        if _is_reparse_point(sf):
                            raise ValueError(f"refusing symlink source file: {sf}")
                        dst = os.path.join(target_dir, folder, fn) if rel_sub == "." else os.path.join(target_dir, folder, rel_sub, fn)
                        files_to_copy.append((sf, dst))

            for sf, dst in files_to_copy:
                copy_file(sf, dst, dry_run, force, target_real)
            return 0
        src_dir = spec["src"]
        if _is_reparse_point(src_dir):
            raise ValueError(f"refusing symlink source directory: {src_dir}")
        if not os.path.isdir(src_dir):
            print(f"error: missing source commands dir {src_dir}", file=sys.stderr)
            return 2
        files_to_copy = []
        for fn in sorted(os.listdir(src_dir)):
            if fn.endswith(".pyc") or fn in (".DS_Store", "Thumbs.db"):
                continue
            sf = os.path.join(src_dir, fn)
            if _is_reparse_point(sf):
                raise ValueError(f"refusing symlink source file: {sf}")
            if os.path.isfile(sf):
                files_to_copy.append((sf, os.path.join(target_dir, fn)))

        for sf, dst in files_to_copy:
            copy_file(sf, dst, dry_run, force, target_real)
        return 0
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    choices = sorted(AGENT_SPECS.keys()) + ["all"]
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--agent", required=True, choices=choices, help="target coding agent")
    ap.add_argument("--dest", default=".", help="project root directory (ignored with --global)")
    ap.add_argument("--global", dest="use_global", action="store_true",
                    help="install into user home directory instead of project")
    ap.add_argument("--dry-run", action="store_true", help="print actions without writing files")
    ap.add_argument("--force", action="store_true", help="overwrite existing command files")
    args = ap.parse_args()
    if not args.use_global and not args.dest.strip():
        print("error: --dest must not be empty", file=sys.stderr)
        return 2
    if not args.use_global and _is_reparse_point(args.dest) and not os.path.isdir(args.dest):
        print(f"error: {args.dest} is a dangling symlink or invalid destination", file=sys.stderr)
        return 2
    if not args.use_global and os.path.exists(args.dest) and not os.path.isdir(args.dest):
        print(f"error: {args.dest} is not a directory", file=sys.stderr)
        return 2

    agents = sorted(AGENT_SPECS.keys()) if args.agent == "all" else [args.agent]
    rc = 0
    installed_cmd_only = False
    for ag in agents:
        res = install_for_agent(ag, args.dest, args.use_global, args.dry_run, args.force)
        if res != 0:
            rc = res
        elif AGENT_SPECS[ag].get("mode") != "skill":
            rel = AGENT_SPECS[ag]["global_rel"] if args.use_global else AGENT_SPECS[ag]["project_rel"]
            if rel is not None:
                installed_cmd_only = True
    if installed_cmd_only:
        print("Note: command-only installs require the 'pqc-migration/' skill folder "
              "(SKILL.md, scripts/, references/) in your project or global skills directory "
              "(see references/agent-setup.md).")
    return rc


if __name__ == "__main__":
    sys.exit(main())
