"""CLI wrapper package for the zero-dependency pqc-migration Agent Skill."""

import os
import sys

__version__ = "1.1.0"


def skill_root():
    """Return the path to the bundled pqc-migration skill directory."""
    pkg_dir = os.path.dirname(os.path.abspath(__file__))
    bundled = os.path.join(pkg_dir, "_skill")
    if os.path.isdir(os.path.join(bundled, "scripts")):
        return bundled
    repo_skill = os.path.join(os.path.dirname(pkg_dir), "pqc-migration")
    if os.path.isdir(os.path.join(repo_skill, "scripts")):
        return repo_skill
    raise FileNotFoundError("Could not locate bundled pqc-migration skill directory.")


def scripts_dir():
    """Return the path to the pqc-migration scripts directory."""
    return os.path.join(skill_root(), "scripts")


def ensure_scripts_path():
    """Add the skill scripts directory to sys.path so sibling imports work."""
    sdir = scripts_dir()
    if sdir not in sys.path:
        sys.path.insert(0, sdir)
    return sdir
