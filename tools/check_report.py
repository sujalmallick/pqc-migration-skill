#!/usr/bin/env python3
"""Validate produced 7-block PQC migration chat reports and full reports."""
import re
import sys

REQUIRED_BLOCKS = [
    "VERDICT",
    "DO NOW",
    "PLAN LATER",
    "KEEP FLEXIBLE",
    "SKIPPED",
    "VERIFY",
    "NOT CHECKED",
]
BANNED_PHRASES = ("quantum-safe", "quantum-proof", "clearly better", "unhackable")
MAX_REPORT_LINES = 45
MAX_DO_NOW_ITEMS = 5

_UNSAFE_KEYGEN_RX = re.compile(
    r"(?:openssl\s+(?:rand[^\n]*>\s*\S+\.key\b|genrsa\b|genpkey\b|ecparam\b|req[^\n]*-newkey\b)|ssh-keygen[^\n]*-f\s+\S+)",
    re.IGNORECASE,
)
_IDEMPOTENT_GUARD_RX = re.compile(r"\[\s*(?:!?\s*-[ef]|test\s+!?\s*-[ef])\b|test\s+!?\s*-[ef]\b")
def _strip_inline_comment(line):
    """Return the shell code before an unquoted inline comment."""
    quote = ""
    escaped = False
    for idx, char in enumerate(line):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif quote:
            if char == quote:
                quote = ""
        elif char in ("'", '"'):
            quote = char
        elif char == "#" and (idx == 0 or line[idx - 1].isspace()):
            return line[:idx]
    return line


_SECRET_LEAK_RXS = (
    ("bearer token", re.compile(r"\bBearer\s+(?!\[REDACTED\](?:[\s\"'`]|$))[A-Za-z0-9._~+/=-]{8,}")),
    ("passphrase", re.compile(r"(?i)\bpass(?:phrase|out)?\s*[:=]\s*(?!(?:[\"']?\[REDACTED\][\"']?)(?:[\s,;]|$))\S+")),
    (
        "credential assignment",
        re.compile(
            r"(?i)\b[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|DB_PASS|API_KEY|PRIVATE_KEY|AUTH_KEY)\b"
            r"\s*[:=]\s*(?!(?:[\"']?\[REDACTED\][\"']?)(?:[\s,;]|$))(?:\"[^\"]+\"|'[^']+'|\S+)"
        ),
    ),
    (
        "private key header",
        re.compile(
            r"(?:-----BEGIN (?:RSA |EC |DSA |ED25519 |ENCRYPTED |OPENSSH )?PRIVATE KEY-----"
            r"|-----BEGIN PGP PRIVATE KEY BLOCK-----)(?!\s*(?:\[content hidden\]|\[REDACTED\]))"
        ),
    ),
)


_QUANTUM_SAFE_RX = re.compile(r"\bquantum-safe\b")
_NEGATED_QS_PREFIX_RX = re.compile(
    r"(?:\bnot|\bnever|\bisn['\u2019]t|\baren['\u2019]t|\bcannot\s+be\s+(?:called|considered|claimed)|\bcan['\u2019]t\s+be\s+(?:called|considered|claimed))\s+[\"'`]*$"
)


def _find_banned_phrases(text):
    """Return list of banned-phrase error strings, allowing negated 'quantum-safe'."""
    low = text.lower()
    errors = []
    for phrase in BANNED_PHRASES:
        if phrase == "quantum-safe":
            for m in _QUANTUM_SAFE_RX.finditer(low):
                prefix = low[max(0, m.start() - 40):m.start()]
                if not _NEGATED_QS_PREFIX_RX.search(prefix):
                    errors.append(f"banned phrase found: {phrase!r}")
                    break
        elif phrase in low:
            errors.append(f"banned phrase found: {phrase!r}")
    return errors


def _has_action_plan_table(text):
    for line in text.splitlines():
        s = line.strip()
        if not (s.startswith("|") and s.endswith("|")):
            continue
        low = s.lower()
        has_owner = "owner" in low
        has_effort = "effort" in low
        has_done = "done" in low or "completion" in low
        has_reg = "regression" in low
        if has_owner and has_effort and has_done and has_reg:
            return True
    return False


def validate_full_report(text):
    """Return a list of error strings for a full pqc-report-full.md report."""
    errors = []
    errors.extend(_find_banned_phrases(text))

    for lineno, line in enumerate(text.splitlines(), 1):
        code = _strip_inline_comment(line)
        for match in _UNSAFE_KEYGEN_RX.finditer(code):
            if not _IDEMPOTENT_GUARD_RX.search(code[: match.start()]):
                errors.append(f"line {lineno}: unsafe non-idempotent key-gen command (guard with '[ -e <key> ] || ...')")
                break
        for label, rx in _SECRET_LEAK_RXS:
            if rx.search(line):
                errors.append(f"line {lineno}: possible unredacted secret ({label})")

    if not _has_action_plan_table(text):
        errors.append("missing action-plan table with Owner, Effort, Done/Completion, and Regression columns")

    return errors


def validate_report(text):
    """Return a list of error strings for a 7-block PQC migration report."""
    errors = []
    lines = text.splitlines()
    if len(lines) > MAX_REPORT_LINES:
        errors.append(f"report has {len(lines)} lines (max {MAX_REPORT_LINES})")

    errors.extend(_find_banned_phrases(text))

    for lineno, line in enumerate(lines, 1):
        code = _strip_inline_comment(line)
        for match in _UNSAFE_KEYGEN_RX.finditer(code):
            if not _IDEMPOTENT_GUARD_RX.search(code[: match.start()]):
                errors.append(f"line {lineno}: unsafe non-idempotent key-gen command (guard with '[ -e <key> ] || ...')")
                break
        for label, rx in _SECRET_LEAK_RXS:
            if rx.search(line):
                errors.append(f"line {lineno}: possible unredacted secret ({label})")

    if not re.search(r"\d+\s+findings\s+in\s+`?pqc-report-full\.md`?", text):
        errors.append("missing '<N> findings in pqc-report-full.md' reference")

    positions = {}
    for block in REQUIRED_BLOCKS:
        m = re.search(rf"(?m)^(?:#+\s*|\*\*)?{re.escape(block)}\b", text)
        if not m:
            errors.append(f"missing required block: {block}")
        else:
            positions[block] = m.start()

    present_order = [positions[b] for b in REQUIRED_BLOCKS if b in positions]
    if present_order != sorted(present_order):
        errors.append("blocks are out of required order")

    if "DO NOW" in positions:
        start_idx = text[:positions["DO NOW"]].count("\n") + 1
        end_pos = positions.get("PLAN LATER", len(text))
        end_idx = text[:end_pos].count("\n")
        do_now_items = [
            ln for ln in lines[start_idx:end_idx]
            if re.match(r"^\s*(?:[-*]|\d+[.)])\s+", ln)
        ]
        if len(do_now_items) > MAX_DO_NOW_ITEMS:
            errors.append(f"DO NOW has {len(do_now_items)} items (max {MAX_DO_NOW_ITEMS})")

    return errors


def main(argv=None):
    args = argv if argv is not None else sys.argv[1:]
    usage = "usage: python tools/check_report.py [--full] <report.md>"
    if "-h" in args or "--help" in args:
        print(usage)
        print("  -h, --help  show this help message and exit")
        return 0
    full_mode = False
    if "--full" in args:
        full_mode = True
        args = [a for a in args if a != "--full"]
    if len(args) != 1:
        print(usage, file=sys.stderr)
        return 2
    try:
        with open(args[0], "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    errs = validate_full_report(text) if full_mode else validate_report(text)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    label = "full report" if full_mode else "report"
    print(f"PASS: {label} valid ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
