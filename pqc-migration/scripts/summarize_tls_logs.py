#!/usr/bin/env python3
"""Offline TLS negotiated-group log summarizer (stdlib only, privacy-safe).

Reads Nginx ($ssl_curve), Envoy JSON, HAProxy, or plain group-per-line logs and
prints aggregated counts/percentages of hybrid post-quantum vs classical groups.
Never echoes raw log lines, client IPs, headers, or request paths.

Examples:
  python pqc-migration/scripts/summarize_tls_logs.py access.log
  python pqc-migration/scripts/summarize_tls_logs.py envoy.jsonl --format envoy --field tls.group --json
  python pqc-migration/scripts/summarize_tls_logs.py curves.txt --format plain
"""

import argparse
import collections
import json
import os
import re
import stat
import sys

DEFAULT_MAX_BYTES = 50_000_000
MAX_LINE_LEN = 16_384

_GROUP_KV_RX = re.compile(
    r"(?i)\b(?:ssl_fc_curve|ssl_curve|tls_group|negotiated_group|curve)\s*[:=]\s*\"?([^\"\s,;]+)\"?"
)
_SAFE_GROUP_RX = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX_GROUP_MAP = {
    "0x0017": "prime256v1",
    "0x0018": "secp384r1",
    "0x0019": "secp521r1",
    "0x001d": "X25519",
    "0x001e": "X448",
    "0x0100": "ffdhe2048",
    "0x0101": "ffdhe3072",
    "0x0102": "ffdhe4096",
    "0x0103": "ffdhe6144",
    "0x0104": "ffdhe8192",
    "0x11ec": "X25519MLKEM768",
    "0x11eb": "SecP256r1MLKEM768",
    "0x11ed": "SecP384r1MLKEM1024",
    "0x6399": "X25519Kyber768Draft00",
}
_CLASSICAL_GROUPS = {
    "x25519", "x448",
    "p-256", "p-384", "p-521",
    "prime256v1", "secp256r1", "secp384r1", "secp521r1",
    "secp256k1", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192",
    "brainpoolp256r1", "brainpoolp384r1", "brainpoolp512r1",
}
_PQ_MARKERS = ("mlkem", "ml-kem", "kyber", "xwing")
_ENVOY_DEFAULT_FIELDS = (
    "tls_group",
    "negotiated_group",
    "downstream_tls_group",
    "ssl_curve",
    "curve",
    "downstream_tls_curve",
)
_REPARSE_ATTR = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
_IS_WIN = os.name == "nt"


def _is_reparse_point(path):
    if os.path.islink(path):
        return True
    if _IS_WIN and _REPARSE_ATTR:
        try:
            st = os.lstat(path)
            return bool(getattr(st, "st_file_attributes", 0) & _REPARSE_ATTR)
        except OSError:
            return False
    return False


def _normalize_group(raw):
    if not isinstance(raw, str):
        return "unknown"
    val = raw.strip().strip('"').strip("'")
    if not val or val in ("-", "none", "None", "null", "NULL", "unknown"):
        return "unknown"
    mapped = _HEX_GROUP_MAP.get(val.lower())
    if mapped:
        return mapped
    if not _SAFE_GROUP_RX.match(val):
        return "unknown"
    return val


def classify_group(group):
    """Classify a normalized TLS named group as pq_hybrid, classical, or unknown."""
    low = group.lower()
    if low == "unknown":
        return "unknown"
    if any(marker in low for marker in _PQ_MARKERS):
        return "pq_hybrid"
    if low in _CLASSICAL_GROUPS or low.startswith(("secp", "brainpool", "ffdhe")):
        return "classical"
    return "unknown"


def _lookup_dot_path(obj, dot_path):
    cur = obj
    for part in dot_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _extract_envoy_group(line, field=None):
    try:
        obj = json.loads(line)
    except ValueError:
        return "unknown"
    if not isinstance(obj, dict):
        return "unknown"
    candidates = (field,) if field else _ENVOY_DEFAULT_FIELDS
    for key in candidates:
        val = _lookup_dot_path(obj, key)
        if isinstance(val, str):
            norm = _normalize_group(val)
            if norm != "unknown":
                return norm
    return "unknown"


def extract_group(line, fmt="auto", field=None):
    """Extract a safe normalized TLS group token from one log line."""
    s = line.strip()
    if not s or s.startswith("#"):
        return None
    if fmt == "envoy":
        return _extract_envoy_group(s, field=field)
    if fmt == "plain":
        return _normalize_group(s)
    if fmt in ("nginx", "haproxy"):
        m = _GROUP_KV_RX.search(s)
        return _normalize_group(m.group(1)) if m else "unknown"
    # auto-detect
    if s.startswith("{") and s.endswith("}"):
        return _extract_envoy_group(s, field=field)
    m = _GROUP_KV_RX.search(s)
    if m:
        return _normalize_group(m.group(1))
    if _SAFE_GROUP_RX.match(s):
        return _normalize_group(s)
    return "unknown"


def summarize_lines(lines, fmt="auto", field=None):
    """Aggregate negotiated TLS group counts and percentages from an iterable of lines."""
    group_counts = collections.Counter()
    class_counts = collections.Counter()
    skipped_long = 0
    for line in lines:
        if len(line) > MAX_LINE_LEN:
            skipped_long += 1
            continue
        grp = extract_group(line, fmt=fmt, field=field)
        if grp is None:
            continue
        group_counts[grp] += 1
        class_counts[classify_group(grp)] += 1

    total = sum(group_counts.values())

    def _pct(count):
        return round((count * 100.0) / total, 1) if total else 0.0

    groups = [
        {
            "group": name,
            "classification": classify_group(name),
            "count": count,
            "pct": _pct(count),
        }
        for name, count in sorted(group_counts.items(), key=lambda kv: (-kv[1], kv[0]))
    ]
    return {
        "schema_version": 1,
        "format": fmt,
        "total_connections": total,
        "skipped_long_lines": skipped_long,
        "pq_hybrid": {"count": class_counts["pq_hybrid"], "pct": _pct(class_counts["pq_hybrid"])},
        "classical": {"count": class_counts["classical"], "pct": _pct(class_counts["classical"])},
        "unknown": {"count": class_counts["unknown"], "pct": _pct(class_counts["unknown"])},
        "groups": groups,
    }


def render_markdown(summary):
    """Render aggregated TLS group summary without any raw log details."""
    lines = [
        "# Observed TLS Negotiated Groups",
        "",
        f"Connections analyzed: {summary['total_connections']}  |  "
        f"PQ hybrid: {summary['pq_hybrid']['count']} ({summary['pq_hybrid']['pct']}%)  |  "
        f"Classical: {summary['classical']['count']} ({summary['classical']['pct']}%)  |  "
        f"Unknown: {summary['unknown']['count']} ({summary['unknown']['pct']}%)",
        "",
    ]
    if summary["groups"]:
        lines.append("| Group | Type | Count | Share |")
        lines.append("| :--- | :--- | ---: | ---: |")
        for item in summary["groups"]:
            lines.append(
                f"| `{item['group']}` | {item['classification']} | {item['count']} | {item['pct']}% |"
            )
        lines.append("")
    if summary["skipped_long_lines"]:
        lines.append(f"Skipped long lines (> {MAX_LINE_LEN} chars): {summary['skipped_long_lines']}")
        lines.append("")
    lines.append(
        "_Note: Hybrid PQ key exchange covers confidentiality only; verify certificate signatures "
        "separately. No client IPs, headers, or raw log lines are printed._"
    )
    return "\n".join(lines)


def read_log_safely(path, max_bytes=DEFAULT_MAX_BYTES):
    """Validate path and read a non-binary, bounded log file safely."""
    if _is_reparse_point(path):
        raise ValueError(f"refusing symlink or reparse point: {path}")
    if not os.path.isfile(path):
        raise ValueError(f"not a regular file: {path}")
    size = os.path.getsize(path)
    if size > max_bytes:
        raise ValueError(f"file exceeds --max-bytes ({size} > {max_bytes})")
    with open(path, "rb") as fh:
        head = fh.read(2048)
        chunks, total = [head], len(head)
        # The file may grow after getsize(); read at most one byte past the limit.
        # Read in chunks so a huge --max-bytes is not allocated up front.
        while total <= max_bytes:
            chunk = fh.read(min(65536, max_bytes - total + 1))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        raise ValueError(f"file exceeds --max-bytes (more than {max_bytes} bytes)")
    if b"\x00" in data:
        raise ValueError(f"refusing binary file: {path}")
    return data.decode("utf-8", errors="replace").splitlines()


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:  # Windows consoles default to a legacy codepage
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass

    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("log_file", help="path to server/edge TLS log file")
    ap.add_argument(
        "--format",
        choices=["auto", "nginx", "envoy", "haproxy", "plain"],
        default="auto",
        help="log format (default: auto)",
    )
    ap.add_argument(
        "--field",
        default=None,
        help="JSON key (supports dot paths, e.g. tls.group) for Envoy JSON logs",
    )
    ap.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_BYTES,
        help=f"maximum input file size in bytes (default: {DEFAULT_MAX_BYTES})",
    )
    ap.add_argument("--json", action="store_true", help="output JSON instead of markdown")
    args = ap.parse_args(argv)

    if args.max_bytes <= 0:
        ap.error("--max-bytes must be >= 1")
    if args.field is not None and not args.field.strip():
        ap.error("--field must not be empty")

    try:
        lines = read_log_safely(args.log_file, max_bytes=args.max_bytes)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    summary = summarize_lines(lines, fmt=args.format, field=args.field)
    if args.json:
        print(json.dumps(summary, indent=2))
    else:
        print(render_markdown(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
