#!/usr/bin/env python3
"""Validate produced 7-block PQC migration chat reports."""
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


def validate_report(text):
    """Return a list of error strings for a 7-block PQC migration report."""
    errors = []
    lines = text.splitlines()
    if len(lines) > MAX_REPORT_LINES:
        errors.append(f"report has {len(lines)} lines (max {MAX_REPORT_LINES})")

    low = text.lower()
    for phrase in BANNED_PHRASES:
        if phrase in low:
            errors.append(f"banned phrase found: {phrase!r}")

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
    if len(args) != 1:
        print("usage: python tools/check_report.py <report.md>", file=sys.stderr)
        return 2
    try:
        with open(args[0], "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    errs = validate_report(text)
    if errs:
        for e in errs:
            print(f"FAIL: {e}", file=sys.stderr)
        return 1
    print(f"PASS: report valid ({len(text.splitlines())} lines)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
