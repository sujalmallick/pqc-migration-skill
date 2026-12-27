# Benchmarks

This directory holds reproducible benchmarking manifests and scripts for `pqc-migration`.

## 1. Deterministic Scanner Benchmark (`run_scanner_bench.py`)

Compares two versions of `scan_repo.py` over pinned commits with:
- OS page-cache warm-up pass (disable with `--no-warmup`)
- Alternating **A/B, B/A** interleaved repeats (reports `median`, `min`, `max` — not single cold-vs-warm numbers)
- Exact finding diffs (`added`, `removed`, severity/confidence `changed`)

```bash
python benchmarks/run_scanner_bench.py \
  --baseline-script /path/to/v1.0.0/pqc-migration/scripts/scan_repo.py \
  --candidate-script pqc-migration/scripts/scan_repo.py \
  --manifest benchmarks/pinned_repos.json \
  --clones-dir /tmp/pqc-bench-clones \
  --repeats 3 \
  --out /tmp/scanner-bench.json
```

## 2. Stage 4 Unseen-Repo & Multi-Model Evaluation Protocol

Historical benchmark tables in `README.md` (`B_7c`, `C`, `V1-chat`, `V1-file`) were run on tuning repos and/or a single model (`gemini-4-hydrogen-medium`). Before removing beta caveats or citing headline savings, run a fresh evaluation meeting all of these criteria:

1. **Unseen repos (minimum 5):** Pin repos not listed in `benchmarks/pinned_repos.json` in a manifest using the same `{name, url, commit}` format as `benchmarks/pinned_repos.json`.
2. **Same-round baseline:** Run **no-skill**, **rules-only**, and **current skill** in the same round, interleaved in time, with the same model and scoring rubric.
3. **Model diversity:** Run with **both Claude and Gemini** (record exact model IDs and CLI versions).
4. **Spread, not only averages:** Use `n >= 3` runs per repo/condition; publish per-run raw scores, `median`, and `min–max` spread alongside input/output tokens and active time.
5. **Recall next to tokens:** Never publish a token-saving headline without in-scope recall, precision, false-alarm count, and overclaim count in the same sentence.

### Ground-Truth Item Schema (for publishing reproducible Stage 4 datasets)

```json
{
  "repo": "owner/name",
  "commit": "<full-sha>",
  "items": [
    {
      "id": "GT-1",
      "file": "path/to/file",
      "line": 42,
      "category": "tls-groups | kex-ecdh | tls-protocols | rsa-encrypt | pgp-encrypt | codesign | rsa-keygen | ecc-keygen | dsa-keygen | jwt-sig | rsa-sign | key-files | crypto-libs | tls-pinning | backup-upload",
      "in_scope": true,
      "expected_bucket": "DO NOW | PLAN LATER | KEEP FLEXIBLE",
      "notes": "Why this item matters (or why borderline)."
    }
  ]
}
```
