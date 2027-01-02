#!/usr/bin/env python3
"""Reproducible interleaved A/B scanner benchmark over pinned repositories.

Stdlib only. Clones (or reuses cached clones of) pinned repositories at exact
commit SHAs, warms the OS page cache, then runs alternating A/B passes so cold-
cache bias does not distort timings. Reports median and min-max spread across
repeats plus exact finding diffs (added, removed, severity/confidence changes).

Example:
    python benchmarks/run_scanner_bench.py \
        --baseline-script /path/to/v1.0.0/pqc-migration/scripts/scan_repo.py \
        --candidate-script pqc-migration/scripts/scan_repo.py \
        --manifest benchmarks/pinned_repos.json \
        --clones-dir "$TMPDIR/pqc-bench-clones" \
        --repeats 3 \
        --out benchmarks/latest_scanner_diff.json
"""
import argparse
import json
import os
import re
import statistics
import subprocess  # allowlist: runs local git clone/fetch and scan_repo.py with shell=False
import sys
import time
from urllib.parse import urlsplit

GIT_TIMEOUT_S = 60
NAME_RX = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")
COMMIT_RX = re.compile(r"[0-9a-fA-F]{7,40}")


class ManifestError(ValueError):
    """A pinned-repo manifest entry is unsafe or malformed."""


def _is_within(root, path):
    try:
        return os.path.commonpath([root, path]) == root
    except ValueError:  # different drives on Windows
        return False


def _validate_name(name, clones_dir):
    """Reject names that are not plain slugs or that escape clones_dir."""
    if not isinstance(name, str) or not name:
        raise ManifestError("name must be a non-empty string")
    if not NAME_RX.fullmatch(name):
        raise ManifestError(
            f"name must be a slug of letters, digits, '.', '_' and '-' (got {name!r})"
        )
    root = os.path.realpath(clones_dir)
    dest = os.path.realpath(os.path.join(root, name))
    if dest == root or not _is_within(root, dest):
        raise ManifestError(f"name resolves outside --clones-dir (got {name!r})")
    return name


def _validate_url(url):
    """Allow plain https:// clone URLs only: no file://, ext::, scp-like or credentials."""
    if not isinstance(url, str) or not url:
        raise ManifestError("url must be a non-empty string")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url):
        raise ManifestError(f"url must not contain whitespace or control characters (got {url!r})")
    if "\\" in url:
        raise ManifestError(f"url must not contain backslashes (got {url!r})")
    try:
        parts = urlsplit(url)
        _ = parts.port  # raises ValueError for a non-numeric or out-of-range port
    except ValueError as exc:
        raise ManifestError(f"url is malformed (got {url!r})") from exc
    if parts.scheme != "https":
        raise ManifestError(f"url must use https:// (got {url!r})")
    if not parts.hostname:
        raise ManifestError(f"url must name a host (got {url!r})")
    if parts.username is not None or parts.password is not None:
        raise ManifestError(f"url must not embed credentials (got {url!r})")
    return url


def _validate_commit(commit):
    """Reject anything that is not a hex SHA, so option-like values cannot reach git."""
    if not isinstance(commit, str):
        raise ManifestError("commit must be a string")
    if not COMMIT_RX.fullmatch(commit):
        raise ManifestError(f"commit must be a 7-40 character hex SHA (got {commit!r})")
    return commit


def _validate_entry(name, url, commit, clones_dir):
    return (
        _validate_name(name, clones_dir),
        _validate_url(url),
        _validate_commit(commit),
    )


def _git_label(args):
    """Name a git command briefly ("git fetch"), so error text is not eaten by the path."""
    parts = ["git"]
    skip_next = False
    for arg in args[1:]:
        if skip_next:
            skip_next = False
            continue
        if arg == "-C":
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        parts.append(arg)
        break
    return " ".join(parts)


def _git(args, timeout_s=GIT_TIMEOUT_S):
    """Run one git command; return (stdout, error message or None). Never raises."""
    label = _git_label(args)
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, timeout=timeout_s, shell=False
        )
    except subprocess.TimeoutExpired:  # allowlist: report a hung git instead of aborting the suite
        return None, f"{label} timed out after {timeout_s}s"
    except OSError as exc:
        return None, f"{label} could not start: {exc}"
    if proc.returncode != 0:
        lines = (proc.stderr or proc.stdout or "").strip().splitlines()
        detail = lines[-1][:200] if lines else "no output"
        return None, f"{label} exit {proc.returncode}: {detail}"
    return proc.stdout, None


def _clone_pinned(clones_dir, name, url, commit):
    try:
        name, url, commit = _validate_entry(name, url, commit, clones_dir)
    except ManifestError as exc:
        return None, f"invalid manifest entry: {exc}"
    dest = os.path.join(clones_dir, name)
    git_dir = os.path.join(dest, ".git")
    os.makedirs(dest, exist_ok=True)
    if os.path.isdir(git_dir):
        os.makedirs(os.path.join(git_dir, "refs"), exist_ok=True)
        # A failed rev-parse is not fatal: fall through and fetch the pinned commit.
        head, _ = _git(["git", "-C", dest, "rev-parse", "HEAD"])
        if head and head.strip().lower() == commit.lower():
            return dest, None
        # A reused cache dir can point at another remote; repoint it at the pinned url.
        current, _ = _git(["git", "-C", dest, "remote", "get-url", "origin"])
        if current is None or current.strip() != url:
            _, err = _git(["git", "-C", dest, "remote", "set-url", "origin", url])
            if err:
                return None, f"remote set-url failed: {err}"
    else:
        _, err = _git(["git", "init", dest])
        if err:
            return None, f"init failed: {err}"
        _, err = _git(["git", "-C", dest, "remote", "add", "origin", url])
        if err:
            return None, f"remote add failed: {err}"
    _, fetch_err = _git(["git", "-C", dest, "fetch", "--depth", "1", "origin", commit], 180)
    if fetch_err:
        _, fetch_err = _git(["git", "-C", dest, "fetch", "--filter=blob:none", "origin"], 240)
        if fetch_err:
            return None, f"fetch failed: {fetch_err[:200]}"
    _, co_err = _git(["git", "-C", dest, "checkout", "--force", commit], 120)
    if co_err:
        return None, f"checkout failed: {co_err[:200]}"
    return dest, None


def _run_scan(script, repo_dir, timeout_s):
    t0 = time.perf_counter()
    try:
        proc = subprocess.run(
            [sys.executable, script, repo_dir, "--json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_s,
        )
    except subprocess.TimeoutExpired:  # allowlist: records per-repo timeout without aborting suite
        return None, time.perf_counter() - t0, f"TIMEOUT after {timeout_s}s"
    dt = time.perf_counter() - t0
    if proc.returncode != 0:
        return None, dt, f"exit {proc.returncode}: {proc.stderr.strip()[:200]}"
    try:
        return json.loads(proc.stdout), dt, None
    except ValueError as exc:
        return None, dt, f"invalid JSON: {exc}"


def _sev_counts(findings):
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for f in findings:
        sev = f.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1
    return counts


def _diff_findings(base_findings, cand_findings):
    bm = {(f["rule"], f["file"]): f for f in base_findings}
    cm = {(f["rule"], f["file"]): f for f in cand_findings}
    added = [
        {"rule": cm[k]["rule"], "file": cm[k]["file"], "line": cm[k]["line"],
         "severity": cm[k]["severity"], "confidence": cm[k]["confidence"], "snippet": cm[k]["snippet"][:120]}
        for k in sorted(set(cm) - set(bm))
    ]
    removed = [
        {"rule": bm[k]["rule"], "file": bm[k]["file"], "line": bm[k]["line"],
         "severity": bm[k]["severity"], "confidence": bm[k]["confidence"], "snippet": bm[k]["snippet"][:120]}
        for k in sorted(set(bm) - set(cm))
    ]
    changed = []
    for k in sorted(set(bm) & set(cm)):
        bf, cf = bm[k], cm[k]
        if bf["severity"] != cf["severity"] or bf["confidence"] != cf["confidence"]:
            changed.append({
                "rule": k[0], "file": k[1], "line": cf["line"],
                "from": f"{bf['severity']}/{bf['confidence']}",
                "to": f"{cf['severity']}/{cf['confidence']}",
                "snippet": cf["snippet"][:120],
            })
    return added, removed, changed


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--baseline-script", required=True, help="path to baseline scan_repo.py")
    ap.add_argument("--candidate-script", required=True, help="path to candidate scan_repo.py")
    ap.add_argument("--manifest", default="benchmarks/pinned_repos.json", help="JSON list of {name, url, commit}")
    ap.add_argument("--clones-dir", required=True, help="directory for cached repo clones")
    ap.add_argument("--repeats", type=int, default=3, help="interleaved timed passes per repo (default: 3)")
    ap.add_argument("--timeout", type=int, default=90, help="per-scan timeout in seconds (default: 90)")
    ap.add_argument("--only", action="append", default=[], help="limit to named repos (repeatable)")
    ap.add_argument("--no-warmup", action="store_true", help="skip cache warm-up pass")
    ap.add_argument("--out", help="optional path to write full JSON output")
    args = ap.parse_args()

    if args.repeats < 1:
        ap.error("--repeats must be >= 1")
    for p in (args.baseline_script, args.candidate_script, args.manifest):
        if not os.path.isfile(p):
            ap.error(f"file not found: {p}")

    with open(args.manifest, encoding="utf-8") as fh:
        repos = json.load(fh)
    if not isinstance(repos, list):
        ap.error("manifest must be a JSON list of {name, url, commit} objects")
    if args.only:
        want = set(args.only)
        repos = [r for r in repos if isinstance(r, dict) and r.get("name") in want]
    os.makedirs(args.clones_dir, exist_ok=True)

    summary = []
    for entry in repos:
        raw_name = entry.get("name") if isinstance(entry, dict) else None
        raw_commit = entry.get("commit") if isinstance(entry, dict) else None
        label = raw_name if isinstance(raw_name, str) and raw_name else "?"
        try:
            if not isinstance(entry, dict):
                raise ManifestError("entry must be an object with name, url and commit")
            name, url, commit = _validate_entry(
                entry.get("name"), entry.get("url"), entry.get("commit"), args.clones_dir
            )
        except ManifestError as exc:
            print(f"[{label}] SKIP: invalid manifest entry: {exc}", flush=True)
            summary.append(
                {
                    "name": label,
                    "commit": str(raw_commit)[:8] if isinstance(raw_commit, str) else "",
                    "error": f"invalid manifest entry: {exc}",
                }
            )
            continue
        print(f"[{name}] {commit[:8]}...", flush=True)
        dest, err = _clone_pinned(args.clones_dir, name, url, commit)
        if err:
            print(f"  SKIP: {err}", flush=True)
            summary.append({"name": name, "commit": commit[:8], "error": err})
            continue

        base_data = cand_data = None
        if not args.no_warmup:
            base_data, _, b_err = _run_scan(args.baseline_script, dest, args.timeout)
            cand_data, _, c_err = _run_scan(args.candidate_script, dest, args.timeout)
            if b_err or c_err:
                print(f"  ERROR (warmup): base={b_err} cand={c_err}", flush=True)
                summary.append({"name": name, "commit": commit[:8], "error": f"base={b_err} cand={c_err}"})
                continue

        base_times = []
        cand_times = []
        run_err = None
        for r in range(args.repeats):
            # Alternate order (A/B, B/A, ...) to cancel systematic ordering bias.
            order = (("base", args.baseline_script), ("cand", args.candidate_script))
            if r % 2 == 1:
                order = (order[1], order[0])
            for label, script in order:
                data, dt, err = _run_scan(script, dest, args.timeout)
                if err:
                    run_err = f"{label} run {r + 1}: {err}"
                    break
                if label == "base":
                    base_times.append(round(dt, 3))
                    base_data = data
                else:
                    cand_times.append(round(dt, 3))
                    cand_data = data
            if run_err:
                break

        if run_err:
            print(f"  ERROR: {run_err}", flush=True)
            summary.append({"name": name, "commit": commit[:8], "error": run_err})
            continue

        added, removed, changed = _diff_findings(base_data["findings"], cand_data["findings"])
        rec = {
            "name": name,
            "commit": commit[:8],
            "files_base": base_data["files_scanned"],
            "files_cand": cand_data["files_scanned"],
            "findings_base": len(base_data["findings"]),
            "findings_cand": len(cand_data["findings"]),
            "sev_base": _sev_counts(base_data["findings"]),
            "sev_cand": _sev_counts(cand_data["findings"]),
            "time_base_s": {
                "runs": base_times,
                "median": round(statistics.median(base_times), 3),
                "min": min(base_times),
                "max": max(base_times),
            },
            "time_cand_s": {
                "runs": cand_times,
                "median": round(statistics.median(cand_times), 3),
                "min": min(cand_times),
                "max": max(cand_times),
            },
            "added": added,
            "removed": removed,
            "changed": changed,
        }
        summary.append(rec)
        print(
            f"  OK: {rec['files_cand']} files | "
            f"findings {rec['findings_base']}->{rec['findings_cand']} (+{len(added)}/-{len(removed)}/~{len(changed)}) | "
            f"median {rec['time_base_s']['median']:.2f}s->{rec['time_cand_s']['median']:.2f}s",
            flush=True,
        )

    ok_recs = [r for r in summary if "error" not in r]
    tot_base = sum(r["time_base_s"]["median"] for r in ok_recs)
    tot_cand = sum(r["time_cand_s"]["median"] for r in ok_recs)
    report = {
        "schema_version": 1,
        "repeats": args.repeats,
        "warmup": not args.no_warmup,
        "repos_ok": len(ok_recs),
        "repos_total": len(summary),
        "files_total": sum(r["files_cand"] for r in ok_recs),
        "median_total_base_s": round(tot_base, 3),
        "median_total_cand_s": round(tot_cand, 3),
        "speedup_ratio": round(tot_base / tot_cand, 3) if tot_cand > 0 else None,
        "repos": summary,
    }
    print(
        f"TOTAL: {report['repos_ok']}/{report['repos_total']} repos, {report['files_total']} files | "
        f"median sum {report['median_total_base_s']:.2f}s -> {report['median_total_cand_s']:.2f}s "
        f"({report['speedup_ratio']}x)",
        flush=True,
    )
    if args.out:
        parent = os.path.dirname(os.path.abspath(args.out))
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(args.out, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(report, fh, indent=2)
            fh.write("\n")
        print(f"WROTE {args.out}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
