#!/usr/bin/env python3
"""Contributor verification gate for pqc-migration-skill.

Runs syntax, stdlib lint, safety patterns, docs lint, frontmatter validation,
unit tests, selftest.py, and optional advisory ruff checks.

Usage:
    python tools/check.py [--ci] [--fast] [--update-golden] [--only STAGE]
"""
import argparse
import ast
import builtins
import datetime
import os
import re
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAX_LINE_LEN = 450
STAGES = ["syntax", "lint", "safety", "docs", "frontmatter", "unittest", "selftest", "ruff"]
SKIP_WALK_DIRS = {".git", "__pycache__", ".venv", "venv", "clones", "fixtures"}

SAFETY_RX = re.compile(
    r"\b(subprocess|os\.system|os\.popen|eval|exec|socket|urllib|requests|http\.client|ftplib|smtplib|ctypes|pickle|marshal|importlib|__import__|pty|base64|environ)\b"
)
BANNED_PHRASES = ["quantum-safe", "quantum-proof", "clearly better", "unhackable"]
ZW_BIDI_RX = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
HTML_COMMENT_RX = re.compile(r"<!--.*?-->", re.S)
MD_LINK_RX = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
VERSION_HINT_RX = re.compile(
    r"\b(?:Go\s+1\.\d+|JDK\s+\d+|Java\s+\d+|OpenSSL\s+\d+\.\d+|OpenSSH\s+\d+\.\d+|\.NET\s+\d+|Node(?:\.js)?\s+\d+)\b"
)
LAST_CHECKED_RX = re.compile(
    r"last checked:\s*(unverified|\d{4}-\d{2}-\d{2})(?:\s*,\s*source:\s*(\S+))?",
    re.IGNORECASE,
)


def iter_files(ext, include_fixtures=False):
    out = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        rel_dir = os.path.relpath(dirpath, ROOT).replace("\\", "/")
        kept = []
        for d in sorted(dirnames):
            if d in {".git", "__pycache__", ".venv", "venv"}:
                continue
            full_rel = f"{rel_dir}/{d}" if rel_dir != "." else d
            if full_rel.startswith("benchmarks/clones"):
                continue
            if not include_fixtures and full_rel.startswith("tests/fixtures"):
                continue
            kept.append(d)
        dirnames[:] = kept
        for fn in sorted(filenames):
            if fn.endswith(ext):
                out.append(os.path.join(dirpath, fn))
    return out


class ScopeChecker(ast.NodeVisitor):
    """Minimal stdlib AST checker for unused imports, undefined names, bare except, mutable defaults."""

    def __init__(self):
        self.scopes = [set(dir(builtins)) | {"__name__", "__file__", "__doc__", "__package__"}]
        self.imports = []  # (lineno, alias_name, used_flag_list)
        self.issues = []

    def _define(self, name):
        self.scopes[-1].add(name)

    def _is_defined(self, name):
        return any(name in s for s in reversed(self.scopes))

    def visit_Import(self, node):
        for alias in node.names:
            bound = alias.asname or alias.name.split(".", 1)[0]
            self._define(bound)
            self.imports.append([node.lineno, bound, False])

    def visit_ImportFrom(self, node):
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname or alias.name
            self._define(bound)
            self.imports.append([node.lineno, bound, False])

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self._define(node.id)
        elif isinstance(node.ctx, ast.Load):
            for rec in self.imports:
                if rec[1] == node.id:
                    rec[2] = True
            if not self._is_defined(node.id):
                self.issues.append(f"line {node.lineno}: undefined name '{node.id}'")

    def visit_FunctionDef(self, node):
        self._define(node.name)
        for dec in node.decorator_list:
            self.visit(dec)
        for d in list(node.args.defaults) + [x for x in node.args.kw_defaults if x is not None]:
            if isinstance(d, (ast.List, ast.Dict, ast.Set)):
                self.issues.append(f"line {d.lineno}: mutable default argument")
            self.visit(d)
        if node.returns:
            self.visit(node.returns)
        arg_names = set()
        for a in list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs):
            arg_names.add(a.arg)
            if a.annotation:
                self.visit(a.annotation)
        if node.args.vararg:
            arg_names.add(node.args.vararg.arg)
        if node.args.kwarg:
            arg_names.add(node.args.kwarg.arg)
        self.scopes.append(arg_names)
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self._define(node.name)
        for b in node.bases:
            self.visit(b)
        for k in node.keywords:
            self.visit(k.value)
        for dec in node.decorator_list:
            self.visit(dec)
        self.scopes.append(set())
        for stmt in node.body:
            self.visit(stmt)
        self.scopes.pop()

    def visit_Lambda(self, node):
        arg_names = {a.arg for a in list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)}
        if node.args.vararg:
            arg_names.add(node.args.vararg.arg)
        if node.args.kwarg:
            arg_names.add(node.args.kwarg.arg)
        self.scopes.append(arg_names)
        self.visit(node.body)
        self.scopes.pop()

    def visit_ExceptHandler(self, node):
        if node.type is None:
            self.issues.append(f"line {node.lineno}: bare 'except:'")
        else:
            self.visit(node.type)
        if node.name:
            self._define(node.name)
        for stmt in node.body:
            self.visit(stmt)

    def _visit_comp(self, node):
        self.scopes.append(set())
        for gen in node.generators:
            self.visit(gen.iter)
            self._bind_target(gen.target)
            for cond in gen.ifs:
                self.visit(cond)
        if hasattr(node, "elt"):
            self.visit(node.elt)
        else:
            self.visit(node.key)
            self.visit(node.value)
        self.scopes.pop()

    visit_ListComp = _visit_comp
    visit_SetComp = _visit_comp
    visit_GeneratorExp = _visit_comp
    visit_DictComp = _visit_comp

    def _bind_target(self, target):
        if isinstance(target, ast.Name):
            self._define(target.id)
        elif isinstance(target, (ast.Tuple, ast.List)):
            for el in target.elts:
                self._bind_target(el)

    def visit_Global(self, node):
        for n in node.names:
            self._define(n)

    def visit_Nonlocal(self, node):
        for n in node.names:
            self._define(n)


def stage_syntax():
    files = iter_files(".py")
    for p in files:
        rel = os.path.relpath(p, ROOT)
        try:
            with open(p, encoding="utf-8") as fh:
                src = fh.read()
            ast.parse(src, filename=rel, feature_version=(3, 8))
        except SyntaxError as exc:
            return False, f"{rel}:{exc.lineno}: {exc.msg}", []
    return True, f"{len(files)} Python files parsed (3.8)", []


def stage_lint():
    files = iter_files(".py")
    for p in files:
        rel = os.path.relpath(p, ROOT)
        with open(p, encoding="utf-8") as fh:
            raw = fh.read()
        if raw and not raw.endswith("\n"):
            return False, f"{rel}: missing final newline", []
        lines = raw.splitlines()
        for i, ln in enumerate(lines, 1):
            if "\t" in ln:
                return False, f"{rel}:{i}: tab character found", []
            if ln.endswith((" ", "\r")):
                return False, f"{rel}:{i}: trailing whitespace", []
            if len(ln) > MAX_LINE_LEN:
                return False, f"{rel}:{i}: line length {len(ln)} > {MAX_LINE_LEN}", []
        tree = ast.parse(raw, filename=rel)
        checker = ScopeChecker()
        checker.visit(tree)
        if checker.issues:
            return False, f"{rel}: {checker.issues[0]}", []
        for lineno, name, used in checker.imports:
            if not used:
                line_txt = lines[lineno - 1] if lineno <= len(lines) else ""
                if "# noqa" not in line_txt:
                    return False, f"{rel}:{lineno}: unused import '{name}'", []
    return True, f"{len(files)} Python files clean", []


def stage_safety():
    scripts_dir = os.path.join(ROOT, "pqc-migration", "scripts")
    checked = 0
    for fn in sorted(os.listdir(scripts_dir)):
        if not fn.endswith(".py"):
            continue
        checked += 1
        p = os.path.join(scripts_dir, fn)
        rel = os.path.relpath(p, ROOT).replace("\\", "/")
        with open(p, encoding="utf-8") as fh:
            for i, ln in enumerate(fh, 1):
                stripped = ln.strip()
                if stripped.startswith("#"):
                    continue
                m = SAFETY_RX.search(ln)
                if m and not re.search(r"#\s*allowlist:\s*\S+", ln):
                    return False, f"{rel}:{i}: '{m.group(1)}' requires '# allowlist: <reason>'", []
    return True, f"{checked} script(s) verified", []


def load_phrase_allowlist():
    path = os.path.join(ROOT, "tools", "phrase_allowlist.txt")
    entries = []
    if not os.path.isfile(path):
        return entries
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or "|" not in line or "#" not in line:
                continue
            file_part, rest = line.split("|", 1)
            substr_part, reason_part = rest.split("#", 1)
            if reason_part.strip():
                entries.append((file_part.strip(), substr_part.strip()))
    return entries


def stage_docs():
    allowlist = load_phrase_allowlist()
    warnings = []
    md_files = iter_files(".md")
    today = datetime.date.today()

    for p in md_files:
        rel = os.path.relpath(p, ROOT).replace("\\", "/")
        with open(p, encoding="utf-8") as fh:
            txt = fh.read()
        if ZW_BIDI_RX.search(txt):
            return False, f"{rel}: zero-width or bidi character found", warnings
        if HTML_COMMENT_RX.search(txt):
            return False, f"{rel}: HTML comment found", warnings

        check_banned = (
            rel in ("README.md", "pqc-migration/SKILL.md")
            or rel.startswith("pqc-migration/references/")
        )
        for i, ln in enumerate(txt.splitlines(), 1):
            if check_banned:
                low = ln.lower()
                for phrase in BANNED_PHRASES:
                    if phrase in low:
                        allowed = any(
                            af == rel and asub in ln
                            for af, asub in allowlist
                        )
                        if not allowed:
                            return False, f"{rel}:{i}: banned phrase '{phrase}'", warnings
            for m in MD_LINK_RX.finditer(ln):
                tgt = m.group(1).split("#", 1)[0].strip()
                if not tgt or tgt.startswith(("http://", "https://", "mailto:")):
                    continue
                resolved = os.path.normpath(os.path.join(os.path.dirname(p), tgt))
                if not os.path.exists(resolved):
                    return False, f"{rel}:{i}: broken relative link '{tgt}'", warnings

        if rel.startswith("pqc-migration/references/") and rel != "pqc-migration/references/agent-setup.md":
            # Split into sections by markdown heading (## or ###) or top-level file
            sections = re.split(r"(?m)^(?=#{1,3}\s+)", txt)
            for sec in sections:
                if not VERSION_HINT_RX.search(sec):
                    continue
                first_line = sec.splitlines()[0].strip() if sec.splitlines() else "(top)"
                matches = list(LAST_CHECKED_RX.finditer(sec))
                if not matches:
                    warnings.append(f"{rel} ({first_line}): version fact missing 'last checked: <date|unverified>, source: ...'")
                    continue
                for mc in matches:
                    val = mc.group(1).lower()
                    if val == "unverified":
                        warnings.append(f"{rel} ({first_line}): last checked: unverified")
                    else:
                        try:
                            dt = datetime.date.fromisoformat(val)
                            if (today - dt).days > 180:
                                warnings.append(f"{rel} ({first_line}): last checked {val} is > 6 months old")
                        except ValueError:
                            return False, f"{rel} ({first_line}): invalid date '{val}'", warnings

    return True, f"{len(md_files)} markdown files checked ({len(warnings)} warning(s))", warnings


def stage_frontmatter():
    skill_md = os.path.join(ROOT, "pqc-migration", "SKILL.md")
    with open(skill_md, encoding="utf-8") as fh:
        txt = fh.read()
    parts = txt.split("---\n", 2)
    if len(parts) < 3 or parts[0].strip():
        return False, "pqc-migration/SKILL.md: missing YAML frontmatter", []
    fm = {}
    in_metadata = False
    for ln in parts[1].splitlines():
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        if in_metadata and ln[0] in (" ", "\t"):
            if ":" not in ln:
                return False, f"pqc-migration/SKILL.md: invalid metadata line '{ln}'", []
            continue
        in_metadata = False
        if ":" not in ln:
            return False, f"pqc-migration/SKILL.md: invalid frontmatter line '{ln}'", []
        k, v = ln.split(":", 1)
        key = k.strip()
        val = v.strip().strip('"').strip("'")
        if key == "metadata":
            if val:
                return False, "pqc-migration/SKILL.md: 'metadata' must be a YAML mapping, not a string", []
            in_metadata = True
        fm[key] = val

    allowed = {
        "name", "description", "argument-hint", "disable-model-invocation",
        "license", "compatibility", "metadata", "allowed-tools",
    }
    extra = set(fm.keys()) - allowed
    if extra:
        return False, f"pqc-migration/SKILL.md: disallowed frontmatter keys {sorted(extra)}", []
    name = fm.get("name", "")
    if not re.match(r"^[a-z0-9][a-z0-9-]{0,63}$", name):
        return False, f"pqc-migration/SKILL.md: invalid name '{name}'", []
    desc = fm.get("description", "")
    if not desc or len(desc) > 1024:
        return False, f"pqc-migration/SKILL.md: description length {len(desc)} not in 1..1024", []
    if re.search(r"<[a-zA-Z/][^>]*>", desc):
        return False, "pqc-migration/SKILL.md: description contains XML/HTML tags", []
    return True, f"frontmatter valid (name={name}, desc={len(desc)} chars)", []


def stage_unittest(update_golden=False):
    tests_dir = os.path.join(ROOT, "tests")
    if not os.path.isdir(tests_dir):
        return True, "tests/ not present yet (skipped)", []
    env = os.environ.copy()
    if update_golden:
        env["PQC_UPDATE_GOLDEN"] = "1"
    try:
        proc = subprocess.run(
            [sys.executable, "-m", "unittest", "discover", "-s", "tests", "-v"],
            cwd=ROOT, env=env, capture_output=True, text=True, timeout=120,
        )
    except subprocess.TimeoutExpired:
        return False, "unittest timed out after 120s", []
    combined = proc.stdout + "\n" + proc.stderr
    ran_m = re.search(r"Ran (\d+) tests? in ([\d.]+s)", combined)
    detail = ran_m.group(0) if ran_m else "unittest completed"
    if proc.returncode != 0:
        err_lines = combined.splitlines()
        first_err = next(
            (ln for ln in err_lines if re.match(r"^(?:FAIL|ERROR): \S+ \(.+\)$", ln)),
            next(
                (ln for ln in err_lines if ln.startswith(("FAIL:", "ERROR:"))),
                combined.strip().splitlines()[-1] if combined.strip() else "unittest failed",
            ),
        )
        return False, f"{detail} — {first_err}", []
    return True, detail, []


def stage_selftest():
    try:
        proc = subprocess.run(
            [sys.executable, os.path.join(ROOT, "pqc-migration", "scripts", "selftest.py")],
            cwd=ROOT, capture_output=True, text=True, timeout=120,
        )
    except subprocess.TimeoutExpired:
        return False, "selftest timed out after 120s", []
    lines = proc.stdout.splitlines()
    p_cnt = sum(1 for ln in lines if ln.startswith("PASS "))
    s_cnt = sum(1 for ln in lines if ln.startswith("SKIP "))
    if proc.returncode != 0:
        fail_ln = next((ln for ln in lines if ln.startswith("FAIL ")), "selftest failed")
        return False, fail_ln, []
    return True, f"{p_cnt} PASS, {s_cnt} SKIP", []


def stage_ruff():
    ruff = shutil.which("ruff")
    if not ruff:
        return True, "ruff not installed (advisory skipped)", []
    proc = subprocess.run([ruff, "check", "."], cwd=ROOT, capture_output=True, text=True, timeout=30)
    if proc.returncode != 0:
        first = proc.stdout.strip().splitlines()[0] if proc.stdout.strip() else "issues found"
        return True, f"advisory warnings: {first}", [f"ruff: {first}"]
    return True, "ruff clean (advisory)", []


def main():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--ci", action="store_true", help="CI mode")
    ap.add_argument("--fast", action="store_true", help="skip selftest and advisory ruff")
    ap.add_argument("--update-golden", action="store_true", help="regenerate golden snapshots")
    ap.add_argument("--only", choices=STAGES, help="run a single stage")
    args = ap.parse_args()

    t0 = time.perf_counter()
    selected = [args.only] if args.only else list(STAGES)
    if args.fast and not args.only:
        selected = [s for s in selected if s not in ("selftest", "ruff")]

    runners = {
        "syntax": stage_syntax,
        "lint": stage_lint,
        "safety": stage_safety,
        "docs": stage_docs,
        "frontmatter": stage_frontmatter,
        "unittest": lambda: stage_unittest(update_golden=args.update_golden),
        "selftest": stage_selftest,
        "ruff": stage_ruff,
    }

    failures = 0
    for st in selected:
        ok, msg, warns = runners[st]()
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {st}: {msg}")
        for w in warns[:5]:
            print(f"  WARN: {w}")
        if len(warns) > 5:
            print(f"  WARN: ... and {len(warns) - 5} more warning(s)")
        if not ok:
            failures += 1

    elapsed = time.perf_counter() - t0
    if failures:
        print(f"check.py FAILED ({failures} stage(s) failed in {elapsed:.2f}s)")
        return 1
    print(f"check.py PASSED ({len(selected)}/{len(selected)} stages in {elapsed:.2f}s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
