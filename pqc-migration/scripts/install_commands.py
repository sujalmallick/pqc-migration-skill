
#!/usr/bin/env python3
"""Install, list, or uninstall manual-only pqc-migration commands/skills.

Stdlib only, Python 3.8+. Never overwrites existing files unless --force
is passed. Uninstall removes only files managed by this installer.

Usage:
    python scripts/install_commands.py --agent claude --dest /path/to/project
    python scripts/install_commands.py --agent all --global --dry-run
    python scripts/install_commands.py --agent claude --dest . --list
    python scripts/install_commands.py --agent claude --dest . --uninstall
    python scripts/install_commands.py --agent claude --dest . --uninstall --dry-run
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
        "global_rel": os.path.join(
            ".gemini", "config", "skills", "pqc-migration"
        ),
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
        "global_rel": os.path.join(
            ".codeium", "windsurf", "global_workflows"
        ),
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
    """Reject symlinks/junctions whose targets escape the trusted root."""
    cur = os.path.abspath(path)
    root_real = os.path.realpath(root_real)

    while True:
        if _is_reparse_point(cur):
            resolved = os.path.realpath(cur)
            try:
                in_root = os.path.commonpath(
                    [root_real, resolved]
                ) == root_real
            except ValueError:
                in_root = False

            if not in_root:
                raise ValueError(
                    "refusing symlink or junction pointing outside "
                    f"target directory: {cur}"
                )

        if (
            cur == root_real
            or os.path.realpath(cur) == root_real
            or os.path.dirname(cur) == cur
        ):
            break

        cur = os.path.dirname(cur)


def _ensure_no_file_blockers(path):
    """Reject an existing ancestor that is not a directory."""
    cur = os.path.dirname(os.path.abspath(path))

    while not os.path.isdir(cur):
        if os.path.lexists(cur):
            raise ValueError(f"{cur} exists and is not a directory")

        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


def copy_file(src_file, dst_file, dry_run, force, target_real=None):
    """Copy one file after validating destination safety."""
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
        return

    os.makedirs(os.path.dirname(dst_file), exist_ok=True)

    if is_link:
        os.unlink(dst_file)

    shutil.copy2(src_file, dst_file)
    print(f"{action} {dst_file}")


def _managed_files_for_agent(agent):
    """Return (source, relative destination) pairs managed by an agent."""
    spec = AGENT_SPECS[agent]

    if spec.get("mode") == "skill":
        result = [
            (
                os.path.join(SKILL_ROOT, "SKILL.md"),
                "SKILL.md",
            )
        ]

        if agent == "codex":
            result.append(
                (
                    os.path.join(SKILL_ROOT, "agents", "openai.yaml"),
                    os.path.join("agents", "openai.yaml"),
                )
            )

        for folder in ("references", "scripts"):
            src_root = os.path.join(SKILL_ROOT, folder)

            if _is_reparse_point(src_root):
                raise ValueError(
                    f"refusing symlink source directory: {src_root}"
                )

            if not os.path.isdir(src_root):
                continue

            for dirpath, dirnames, filenames in os.walk(src_root):
                dirnames[:] = sorted(
                    name
                    for name in dirnames
                    if name not in ("__pycache__", ".pytest_cache")
                )

                for dirname in dirnames:
                    child = os.path.join(dirpath, dirname)
                    if _is_reparse_point(child):
                        raise ValueError(
                            f"refusing symlink source directory: {child}"
                        )

                rel_dir = os.path.relpath(dirpath, src_root)

                for filename in sorted(filenames):
                    if filename.endswith(".pyc") or filename in (
                        ".DS_Store",
                        "Thumbs.db",
                    ):
                        continue

                    src = os.path.join(dirpath, filename)

                    if _is_reparse_point(src):
                        raise ValueError(
                            f"refusing symlink source file: {src}"
                        )

                    if not os.path.isfile(src):
                        continue

                    if rel_dir == ".":
                        relative = os.path.join(folder, filename)
                    else:
                        relative = os.path.join(
                            folder, rel_dir, filename
                        )

                    result.append((src, relative))

        return result

    src_root = spec["src"]

    if _is_reparse_point(src_root):
        raise ValueError(
            f"refusing symlink source directory: {src_root}"
        )

    if not os.path.isdir(src_root):
        raise ValueError(f"missing source commands dir {src_root}")

    result = []

    for filename in sorted(os.listdir(src_root)):
        if filename.endswith(".pyc") or filename in (
            ".DS_Store",
            "Thumbs.db",
        ):
            continue

        src = os.path.join(src_root, filename)

        if _is_reparse_point(src):
            raise ValueError(f"refusing symlink source file: {src}")

        if os.path.isfile(src):
            result.append((src, filename))

    return result


def _agent_target(agent, dest_root, use_global):
    """Return the target directory and its trusted root."""
    spec = AGENT_SPECS[agent]
    rel = spec["global_rel"] if use_global else spec["project_rel"]

    if rel is None:
        return None, None

    base = (
        os.path.expanduser("~")
        if use_global
        else os.path.abspath(dest_root)
    )
    base_real = os.path.realpath(base)
    target = os.path.join(base_real, rel)

    _ensure_within(target, base_real)
    return target, base_real

def _validate_managed_path(path, base_real, target_real):
    """Validate that a managed path resolves inside its target directory."""
    _ensure_within(path, base_real)

    resolved = os.path.realpath(path)

    try:
        safe = (
            os.path.commonpath([target_real, resolved])
            == target_real
        )
    except ValueError:
        safe = False

    if not safe:
        raise ValueError(
            f"refusing managed path escaping target: {path}"
        )

def list_for_agent(agent, dest_root, use_global):
    """List installed managed files without modifying the filesystem."""
    try:
        target, base_real = _agent_target(
            agent, dest_root, use_global
        )

        if target is None:
            print(
                f"SKIP {agent}: global install path is IDE-profile "
                "managed (use project --dest)"
            )
            return 0

        target_real = os.path.realpath(target)
        found = 0

        for _, relative in _managed_files_for_agent(agent):
            path = os.path.join(target, relative)

            if not os.path.lexists(path):
                continue

            _validate_managed_path(
                path, base_real, target_real
            )
            print(f"INSTALLED {path}")
            found += 1

        if found == 0:
            print(f"Not installed: {agent}")

        return 0

    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def uninstall_for_agent(agent, dest_root, use_global, dry_run):
    """Remove managed files only; never delete unrelated files/directories."""
    try:
        target, base_real = _agent_target(
            agent, dest_root, use_global
        )

        if target is None:
            print(
                f"SKIP {agent}: global install path is IDE-profile "
                "managed (use project --dest)"
            )
            return 0

        target_real = os.path.realpath(target)
        removed_or_found = 0

        for _, relative in _managed_files_for_agent(agent):
            path = os.path.join(target, relative)

            if not os.path.lexists(path):
                continue

            _validate_managed_path(
                path, base_real, target_real
            )

            if _is_reparse_point(path):
                if dry_run:
                    print(f"[dry-run] UNLINK {path}")
                else:
                    os.unlink(path)
                    print(f"UNLINK {path}")

                removed_or_found += 1
                continue

            if not os.path.isfile(path):
                # Never remove directories or unexpected objects.
                continue

            if dry_run:
                print(f"[dry-run] DELETE {path}")
            else:
                os.unlink(path)
                print(f"DELETE {path}")

            removed_or_found += 1

        if removed_or_found == 0:
            print(f"Not installed: {agent}")

        return 0

    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def install_for_agent(agent, dest_root, use_global, dry_run, force):
    """Install commands or skill files for one agent."""
    spec = AGENT_SPECS[agent]
    rel = spec["global_rel"] if use_global else spec["project_rel"]

    if rel is None:
        print(
            f"SKIP {agent}: global install path is IDE-profile "
            "managed (use project --dest)"
        )
        return 0

    base = (
        os.path.expanduser("~")
        if use_global
        else os.path.abspath(dest_root)
    )
    base_real = os.path.realpath(base)
    target_dir = os.path.join(base_real, rel)

    try:
        _ensure_within(target_dir, base_real)
        target_real = os.path.realpath(target_dir)

        if spec.get("mode") == "skill":
            files_to_copy = []
            top_files = ["SKILL.md"]

            if agent == "codex":
                top_files.append(
                    os.path.join("agents", "openai.yaml")
                )

            for sub in top_files:
                parent_rel = os.path.dirname(sub)

                if parent_rel:
                    parent = os.path.join(SKILL_ROOT, parent_rel)
                    if _is_reparse_point(parent):
                        raise ValueError(
                            f"refusing symlink source directory: {parent}"
                        )

                src_file = os.path.join(SKILL_ROOT, sub)

                if _is_reparse_point(src_file):
                    raise ValueError(
                        f"refusing symlink source file: {src_file}"
                    )

                if not os.path.isfile(src_file):
                    raise ValueError(
                        f"missing required source file: {src_file}"
                    )

                files_to_copy.append(
                    (src_file, os.path.join(target_dir, sub))
                )

            for folder in ("references", "scripts"):
                src_sub = os.path.join(SKILL_ROOT, folder)

                if _is_reparse_point(src_sub):
                    raise ValueError(
                        f"refusing symlink source directory: {src_sub}"
                    )

                if not os.path.isdir(src_sub):
                    continue

                for dirpath, dirnames, filenames in os.walk(src_sub):
                    safe_dirnames = []

                    for dirname in sorted(dirnames):
                        if dirname in (
                            "__pycache__",
                            ".pytest_cache",
                        ):
                            continue

                        child_dir = os.path.join(dirpath, dirname)

                        if _is_reparse_point(child_dir):
                            raise ValueError(
                                "refusing symlink source directory: "
                                f"{child_dir}"
                            )

                        safe_dirnames.append(dirname)

                    dirnames[:] = safe_dirnames
                    rel_sub = os.path.relpath(dirpath, src_sub)

                    for filename in sorted(filenames):
                        if filename.endswith(".pyc") or filename in (
                            ".DS_Store",
                            "Thumbs.db",
                        ):
                            continue

                        src_file = os.path.join(dirpath, filename)

                        if _is_reparse_point(src_file):
                            raise ValueError(
                                "refusing symlink source file: "
                                f"{src_file}"
                            )

                        if not os.path.isfile(src_file):
                            continue

                        if rel_sub == ".":
                            dst = os.path.join(
                                target_dir, folder, filename
                            )
                        else:
                            dst = os.path.join(
                                target_dir, folder, rel_sub, filename
                            )

                        files_to_copy.append((src_file, dst))

            for src_file, dst_file in files_to_copy:
                copy_file(
                    src_file,
                    dst_file,
                    dry_run,
                    force,
                    target_real,
                )

            return 0

        src_dir = spec["src"]

        if _is_reparse_point(src_dir):
            raise ValueError(
                f"refusing symlink source directory: {src_dir}"
            )

        if not os.path.isdir(src_dir):
            raise ValueError(
                f"missing source commands dir {src_dir}"
            )

        files_to_copy = []

        for filename in sorted(os.listdir(src_dir)):
            if filename.endswith(".pyc") or filename in (
                ".DS_Store",
                "Thumbs.db",
            ):
                continue

            src_file = os.path.join(src_dir, filename)

            if _is_reparse_point(src_file):
                raise ValueError(
                    f"refusing symlink source file: {src_file}"
                )

            if os.path.isfile(src_file):
                files_to_copy.append(
                    (src_file, os.path.join(target_dir, filename))
                )

        for src_file, dst_file in files_to_copy:
            copy_file(
                src_file,
                dst_file,
                dry_run,
                force,
                target_real,
            )

        return 0

    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(
                encoding="utf-8", errors="replace"
            )
        except (AttributeError, ValueError):
            pass

    choices = sorted(AGENT_SPECS.keys()) + ["all"]

    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument(
        "--agent",
        required=True,
        choices=choices,
        help="target coding agent",
    )
    ap.add_argument(
        "--dest",
        default=".",
        help="project root directory (ignored with --global)",
    )
    ap.add_argument(
        "--global",
        dest="use_global",
        action="store_true",
        help="use the user home directory instead of the project",
    )
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="print actions without writing or deleting files",
    )
    ap.add_argument(
        "--force",
        action="store_true",
        help="overwrite existing command files",
    )

    mode = ap.add_mutually_exclusive_group()
    mode.add_argument(
        "--list",
        dest="list_mode",
        action="store_true",
        help="list installed managed files",
    )
    mode.add_argument(
        "--uninstall",
        action="store_true",
        help="remove installed managed files",
    )

    args = ap.parse_args()

    if args.force and (args.list_mode or args.uninstall):
        ap.error("--force cannot be used with --list or --uninstall")

    if not args.use_global and not args.dest.strip():
        print(
            "error: --dest must not be empty",
            file=sys.stderr,
        )
        return 2

    if not args.use_global:
        if (
            _is_reparse_point(args.dest)
            and not os.path.isdir(args.dest)
        ):
            print(
                f"error: {args.dest} is a dangling symlink "
                "or invalid destination",
                file=sys.stderr,
            )
            return 2

        if (
            os.path.exists(args.dest)
            and not os.path.isdir(args.dest)
        ):
            print(
                f"error: {args.dest} is not a directory",
                file=sys.stderr,
            )
            return 2

    agents = (
        sorted(AGENT_SPECS.keys())
        if args.agent == "all"
        else [args.agent]
    )

    rc = 0
    installed_cmd_only = False

    for agent in agents:
        if args.list_mode:
            result = list_for_agent(
                agent, args.dest, args.use_global
            )
        elif args.uninstall:
            result = uninstall_for_agent(
                agent,
                args.dest,
                args.use_global,
                args.dry_run,
            )
        else:
            result = install_for_agent(
                agent,
                args.dest,
                args.use_global,
                args.dry_run,
                args.force,
            )

        if result != 0:
            rc = result
        elif (
            not args.list_mode
            and not args.uninstall
            and AGENT_SPECS[agent].get("mode") != "skill"
        ):
            rel = (
                AGENT_SPECS[agent]["global_rel"]
                if args.use_global
                else AGENT_SPECS[agent]["project_rel"]
            )
            if rel is not None:
                installed_cmd_only = True

    if installed_cmd_only:
        print(
            "Note: command-only installs require the "
            "'pqc-migration/' skill folder "
            "(SKILL.md, scripts/, references/) in your project "
            "or global skills directory "
            "(see references/agent-setup.md)."
        )

    return rc


if __name__ == "__main__":
    sys.exit(main())
