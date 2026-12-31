# Benchmarks

This directory holds reproducible benchmarking manifests, scripts, and archived evaluation results for `pqc-migration`.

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

Historical agent benchmark tables archived below (`B_7c`, `C`, `V1-chat`, `V1-file`) were run on tuning repos and/or a single model (`gemini-4-hydrogen-medium`). Before removing the `4 - Beta` classifier or citing headline savings, run a fresh evaluation meeting all of these criteria:

1. **Unseen repos (minimum 5):** Pin repos not listed in [`pinned_repos.json`](pinned_repos.json) in a manifest using the same `{name, url, commit}` format.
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

---

## 3. Unseen-Repo Deterministic Scanner Evaluation (2026-12-30)

Deterministic before/after evaluation of `scan_repo.py` (plus `--sarif`, `--cbom`, `--graph`, and local/mock `check_tls.py --strict`) across **8 unseen OSS repositories** with zero overlap with [`pinned_repos.json`](pinned_repos.json) — **2,362 files scanned** across Python, Rust, Java, Go, Node/TS, PHP, and Nginx/Docker/Shell. Raw machine-readable outputs (including full Round 1 vs Round 2 deltas): [`unseen_eval_batch_a.json`](unseen_eval_batch_a.json) and [`unseen_eval_batch_b.json`](unseen_eval_batch_b.json).

> **Scope note:** This validates the **deterministic scanner**, not Stage 4 multi-model blind **agent** performance (Stage 4 agent validation remains pending).

### Per-Repo Round 1 → Round 2 Summary (exact same commit SHAs)

| Batch | Repo | Commit | Ecosystem | Files | Findings (R1 → R2) | H/M (R1 → R2) | H/M Precision (R1 → R2) | CBOM `pqc` (R1 → R2) | Time (R1 → R2) |
| :--- | :--- | :--- | :--- | ---: | :--- | :--- | :--- | :--- | :--- |
| A | `authlib/authlib` | `fad2222c193c` | Python | 591 | 116 → 114 | 29 → 27 | `25/29` (`86.2%`) → `26/27` (`96.3%`) | 0 → 0 | 5.06s → 5.18s |
| A | `urllib3/urllib3` | `ab27bad43378` | Python | 141 | 16 → 15 | 3 → 2 | `2/3` (`66.7%`) → `2/2` (`100.0%`) | 0 → 0 | 2.57s → 3.29s |
| A | `Keats/jsonwebtoken` | `086698c51620` | Rust | 70 | 41 → 40 | 14 → 12 | `11/14` (`78.6%`) → `11/12` (`91.7%`) | 1 → 0 | 0.45s → 0.48s |
| A | `jwtk/jjwt` | `fb71496164c7` | Java | 733 | 132 → 132 | 18 → 18 | `18/18` (`100.0%`) → `18/18` (`100.0%`) | 0 → 0 | 2.20s → 2.42s |
| B | `golang-jwt/jwt` | `fbcecfe98dc2` | Go | 81 | 30 → 30 | 9 → 9 | `9/9` (`100.0%`) → `9/9` (`100.0%`) | 1 → 1 *(pre-fix: 4)* | 0.27s → 0.28s |
| B | `panva/jose` | `773b9e455c0c` | Node/TS | 354 | 217 → 216 | 51 → 44 | `src/`: `14/15` TP + 1 barrel export; 36 → 29 non-`src` | 13 → 10 *(pre-fix: 60)* | 1.68s → 1.94s |
| B | `firebase/php-jwt` | `3fa0862d301f` | PHP | 46 | 29 → 27 | 3 → 2 | `1/3` (`33.3%`) → `2/2` (`100.0%`) | 0 → 0 | 0.34s → 0.35s |
| B | `nginx-proxy/nginx-proxy` | `2056946590bb` | Nginx/Docker | 346 | 64 → 65 | 2 → 2 | `2/2` (`100.0%`) → `2/2` (`100.0%`) | 0 → 0 | 0.79s → 0.77s |

### Aggregate Totals (Round 1 → Round 2)

- **Batch A (4 repos, 1,535 files):** findings `305 → 301` (`-4`), H/M `64 → 59` (`-5`), H/M precision **`56/64 (87.5%) → 57/59 (96.6%)`** (**`+9.1` pp**, FP `8 → 2`), CBOM `pqc` `1 → 0`, CBOM library deps `5 → 13` (`+8` Maven `pom.xml` PURLs on `jjwt`: 6 `io.jsonwebtoken/jjwt*` + `org.bouncycastle/bcpkix-jdk18on@1.84` + `bcprov-jdk18on@1.84`).
- **Batch B (4 repos, 827 files):** findings `340 → 338`, H/M `65 → 57`, CBOM `pqc` progression (baseline → R1 → R2): `64 → 14 → 11` (`golang-jwt/jwt` `4 → 1 → 1`, `panva/jose` `60 → 13 → 10`).
- **Cross-cutting checks (all 8 repos + synthetic checks):**
  - `--json` vs `--json-out` key parity incl. `skill_version: "1.0.1"`: `False → True` (all 8 repos).
  - SARIF orphan `ruleId`s: `0` across all 8 repos + synthetic `tls-groups-pq` check (`19` rules in `tool.driver.rules`).
  - CBOM `rsa-keygen` / `ecc-keygen` primitives: `key-agree`/`signature` → `unknown`; `backup-upload` excluded from `algorithm` components (`pqc:operational_leads_excluded: "1"`).
  - CBOM `evidence.occurrences` ordering: `panva/jose` `src/lib/jws_algorithms.ts` now emits upgraded code line **`66`** first (`[66, 64, 65, 67, 93, 94, 95]`).
  - Lockfile filter parity: `urllib3 --exclude uv.lock` dropped CBOM libs `5 → 0` and Graph nodes/edges `24/41 → 18/36`; synthetic `.gitignore`d `package-lock.json` excluded from both CBOM and Graph.
  - Mermaid syntax: valid `flowchart LR` with `0` unbalanced quotes/issues on all 8 repos.
  - `check_tls.py --strict` local/mock verification (OpenSSL 3.0.13, no external probing): exit `0` default / exit `3` `--strict` on `UNTESTABLE_LOCALLY`, exit `1` on `CLASSICAL_ONLY` or closed loopback, exit `2` on non-public / mixed public+private SSRF target.

### Round 2 Fixes Confirmed on Unseen Repos (no repo-specific hardcoding)

- **Rust `#[cfg(test)]` inline tests (`Keats/jsonwebtoken`):** `src/jwk.rs:783` (`ML-DSA-44` test assertion) moved to `tests`/`low`/`needs-review` (CBOM `pqc`: `1 → 0`); `src/header.rs:385` (`jwt-sig`) moved to `tests`/`INFO`/`low`.
- **Manifest & prose FPs:** `urllib3` `pyproject.toml:192` pytest `filterwarnings` (`HIGH tls-protocols`) and line `13` keyword `"ssl"` removed; `panva/jose` `package.json:35` keyword `"ml-dsa"` removed, `test-d/` (4) & `cookbook/` (3) reclassified; `firebase/php-jwt` `composer.json:26` suggest prose, `composer.json:2` self-name, and `src/JWK.php:39` deny-list `'X25519'` removed.
- **Rule precision & recall:** `authlib` removed all 4 R1 FPs (`errors.py:57`, `ec_key.py:44`, `oct_key.py:16`, `rsa_key.py:24`) and newly detected `oauth1/rfc5849/rsa.py:20,29` (`padding.PKCS1v15()`); `jsonwebtoken` removed `use p256::ecdsa::` import FP (`rust_crypto/ecdsa.rs:8`); `firebase/php-jwt` newly detected `src/JWT.php:[310, 322, 369, 386]` (`openssl_sign`, `openssl_verify`, `sodium_crypto_sign_detached`, `sodium_crypto_sign_verify_detached`); `nginx-proxy` detected `ffdhe3072.pem` in `test/test_ssl/test_dhparam.base.yml:61` (`INFO/low kex-ecdh`).
- **Maven `pom.xml` extraction (`jwtk/jjwt`):** CBOM library deps `0 → 8` unique PURLs (Graph `117/132 → 125/145`), with all 9 `pom.xml` files still scanned as manifests (`10` findings).

### Remaining Open Gaps

- **Batch A:**
  - `authlib/jose/rfc7518/jwe_algs.py:325` (new minor misattribution): `padding.PKCS1v15()` inside `RSAAlgorithm("RSA1_5", ...)` triggers `MEDIUM rsa-sign` (JWE encryption padding already caught as `HIGH rsa-encrypt`).
  - `Keats/jsonwebtoken`: `src/crypto/rust_crypto/mod.rs:47,59` (`Coordinates::Uncompressed`) residual `MEDIUM ecc-keygen` FP; `src/crypto/rust_crypto/rsa.rs` (`Pkcs1v15Sign`/`Pss`/`from_pkcs1_der`) unflagged by `rsa-sign`; `src/encoding.rs` (`from_*_pem`) has no `src`-level hits.
  - `urllib3`: `src/urllib3/connection.py` has 0 hits (stdlib `ssl` not in `crypto-libs`; `ssl.CERT_NONE` intentionally skipped as non-PQC bypass); `dummyserver/certs/*` classified `src` (deliberately not hardcoded).
  - `jwtk/jjwt`: dynamic `jcaName` calls in `JcaTemplate.java:440,484,517` not directly matched (file covered via `kex-ecdh`); collapsed snippets on `ECCurve.java`/`EcSignatureAlgorithm.java` show the import line rather than instantiation line.
- **Batch B:**
  - `panva/jose`: `tap/` (QUnit tests, intentionally not hardcoded) accounts for 27 H/M (incl. 4 `jwt-sig` FPs on `Pick<typeof jose, ...>`) and 6 CBOM `pqc` entries; `tools/bundle-report.js` has 2 H/M + 1 CBOM `pqc`.
  - `firebase/php-jwt`: `src/JWK.php:28-30,37` supported curve/OID tables unflagged.
  - `nginx-proxy/nginx-proxy`: `app/docker-entrypoint.sh:104` uses dynamic `ffdhe${FFDHE_GROUP}.pem`; `nginx.tmpl` `ssl_ciphers` ECDHE suites have no finding.
  - `golang-jwt/jwt`: 4 `x509.Parse*Key` utility calls remain unflagged.

---

## 4. Pairing-Heavy & IPsec-Heavy OSS Benchmark (2026-12-31)

Deterministic evaluation of `pairing-ecc`, `deprecated-dh`, DSA rules, and offline X.509/PEM/DER certificate inspection across 5 pairing-heavy and IPsec-heavy repos (`benchmarks/pairing_ipsec_eval.json`, `0` SARIF orphans across all 5):

| Repo | Commit | Kind | Files | Runtime | `HIGH` (before → after) | `MEDIUM` (before → after) | Parsed Certs | Notes |
| :--- | :--- | :--- | ---: | ---: | :---: | :---: | ---: | :--- |
| `ethereum/py_ecc` | `37dd7b5` | Pairing | 86 | 0.67s | `36 → 35` | `3 → 3` | 0 | `pairing-ecc` `src/infra`: `35` |
| `supranational/blst` | `2f0382c` | Pairing | 125 | 1.16s | `23 → 22` | `1 → 1` | 0 | `pairing-ecc` `src/infra`: `28` |
| `Consensys/gnark-crypto` | `144d2aa` | Pairing | 1,964 | 13.22s | `840 → 838` | `17 → 17` | 0 | `pairing-ecc` `src/infra`: `1,183` |
| `strongswan/strongswan` | `b969ce4` | IPsec | 8,423 | 21.98s | `28 → 23` | `16 → 11` | 1 | Extracted `RSA 1024-bit CA=true` from `load_tester_creds.c:144`; `deprecated-dh` `src/infra`: `14 → 8` |
| `libreswan/libreswan` | `5b33d6d` | IPsec | 17,204 | 15.53s | `99 → 8` | `29 → 9` | 3 | Extracted 2× `RSA 1536-bit` + 1× `RSA 3072-bit` certs; `deprecated-dh` `src/infra`: `100 → 9` |

Noise reduction came solely from universal OSS conventions (`testing/`, `test_vectors/`, `man/`, `.chglog/`, `issue_template/`, `NEWS`, `CHANGES`, `.gitignore`, manpage suffixes) and `"not implemented"` `jwt-sig` debug-log strings — zero repo-specific hardcoding.

---

## Historical Evaluation Archive

The experiment records below were moved here from [`../README.md`](../README.md) so the top-level README stays concise while keeping all prior measurements, caveats, and reproducibility details intact.

> **Status:** `pomerium` and `traefik-helm` are **tuning repos**. Multi-model blind agent validation on unseen repos (**Stage 4**) has **not been run** yet.

### A. Recall on Multi-Surface Repos (`pomerium` @ `f0dd3f22`, `traefik-helm` @ `49257540`)

**Step D re-benchmark (`n=3` per repo, blind, 2 evaluators, interleaved, `gemini-4-hydrogen-medium`, `0` runs `"not run"`):**

| Condition | In-Scope Recall (E1 / E2) | All-GT Recall (E1 / E2) | False Alarms | Strict Act (0–4) | Lines |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **C** (rules only) | **81.8%** (`27/33`) / **81.8%** (`27/33`) | **87.5%** (`42/48`) / **87.5%** (`42/48`) | 0 | 4.00 | 107.3 |
| **V1-file** (`pqc-report-full.md`) | **78.8%** (`26/33`) / **81.8%** (`27/33`) | **85.4%** (`41/48`) / **87.5%** (`42/48`) | 0 | 4.00 | 144.3 |
| **V1-chat** (default summary) | **75.8%** (`25/33`) / **75.8%** (`25/33`) | **83.3%** (`40/48`) / **83.3%** (`40/48`) | 0 | 4.00 | 25.7 |

- **5-point stability rule (`V1-chat` vs `C`, `n=3`):** `V1-chat` scores `25/33` (`75.8%`, both evaluators) vs `C` `27/33` (`81.8%`, both evaluators) = **`-6.1` percentage points** in-scope (`-4.2` pts All-GT: `40/48` vs `42/48`). Because `V1-chat` exceeded the 5-point in-scope threshold on that prior benchmark, the package remains classified as **Beta** until **Stage 4** fresh-repo blind validation is completed. `V1-file` (`pqc-report-full.md`) spans `26–27/33` in-scope and `41–42/48` All-GT.
- **Step C trigger & `(verify)` trap checks (post-`3d927d4`):** `20/20` on the 20-prompt trigger router (`10/10` true positives including informal PQC readiness queries, `10/10` true negatives); `3/3` with the `(verify)` rule vs `0/3` without it on blind version-support trap prompts.
- **Stage 2 caveats:**
  - GT #3 (witness cosigning keys) on `traefik-helm` was missed in all 3 `V1new` runs despite the 9-category checklist.
  - `C`, `V1new`, and `E` runs were **not interleaved in time** (`C` was reused from earlier runs).
  - `E`'s short inventory format may lower its recall.
  - Actionability is `4.00` for all `V1new` runs under a strict rubric that rewards the report structure (`DO NOW` / `PLAN LATER` / `KEEP FLEXIBLE` + runnable verification commands).

### B. 25-Line Cap Ablation (`n=2` per repo, blind)

| Condition | All-GT Recall | In-Scope Recall | False Alarms | Input Tokens (Avg) | Output Tokens (Avg) | Active Time (Avg) | Report Lines |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **C** (rules only, unconstrained) | 90.6% (`29.0/32`) | 86.4% (`19.0/22`) | 0 | 104.7k | 13.4k | 126.2s | 68.2 |
| **C7** (rules only, ~25-line 7-block cap) | 79.7% (`25.5/32`) | 72.7% (`16.0/22`) | 2 | 78.3k | 7.7k | 97.5s | 23.8 |
| **B_7c** (prior skill, ~25-line cap) | 62.5% (`20.0/32`) | 50.0% (`11.0/22`) | 0 | 89.2k | 7.4k | 122.8s | 24.0 |
| **V1** (grep-uncovered, ~25-line cap) | 78.1% (`25.0/32`) | 68.2% (`15.0/22`) | 0 | 81.5k | 9.0k | 136.8s | 25.2 |
| **V1 + expand FINDINGS** (2-turn) | 75.0% (`24.0/32`) | 63.6% (`14.0/22`) | 1 | 156.5k | 11.2k | 152.5s | 66.5 |

- The ~25-line 7-block cap is **a cause** of the recall drop (`C` `86.4%` -> `C7` `72.7%`, `n=2`, `2` repos, `22` in-scope items, `1` item = `4.5` percentage points).
- On a separate `n=2` blind check (`authelia` @ `e20bff18`, `nginxinc/kubernetes-ingress` @ `fbae6103`), prior `B_7c` trailed `C` (`57.1%` vs `96.4%` in-scope; `61.1%` vs `94.4%` All-GT).

### C. Actionability & Token Cost (`node-express-boilerplate`, `django-oauth-toolkit`, `FiloSottile/age`; `n=2`, blind)

| Condition | Input Tokens (Avg) | Output Tokens (Avg) | Time (Avg) | Actionability (0–4, Fair / Strict) | False Alarms | Overclaiming | Report Lines |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **A** (no skill, Stage 1.5 blind) | 203.1k | 23.5k | 165.0s | ~2.33\* / — | 1–3 in 5/6 runs | 1 | — |
| **C** (rules only) | 84.7k | 9.4k | 113.8s | 3.17 / 2.50 | 0 | 0 | 76.5 |
| **D** (rules + `replacements.md`) | 87.0k | 9.3k | 101.3s | 3.50 / — | 0 | 0 | 89.8 |
| **B(2a)** (full report) | 65.8k | 7.3k | 76.7s | 4.00 / — | 0 | 0 | 97.0 |
| **B_7c** (7-block default) | 64.1k | 6.5k | 65.2s | 3.17 / 2.83 | 0 | 0 | 22.5 |
| **B_7c + expand DO NOW** (2-turn) | 69.4k | 8.3k | 74.0s | 3.83 / — | 0 | 0 | 22.5 (default) |

\* `A`'s actionability is estimated from the Stage 1.5 0–5 blind score; `A` was not part of the 36-run 0–4 re-score.

- Prior `B_7c` used **68.4% fewer** input tokens than unguided `A` (`64.1k` vs `203.1k`) and **24.3% fewer** than rules-only `C` (`84.7k`), with `0` false alarms and `0` overclaiming — on that earlier benchmark set. Always read those savings alongside the recall trade-off in sections A and B above.

### D. Scanner-Only Comparison (9 Pinned Repos)

- **Method:** `pqc_scan.py` from `DrCintas/quantum-safe` @ `05c8019` (MIT License) vs `pqc-migration/scripts/scan_repo.py` run on 9 pinned repos (`node-express-boilerplate`, `django-oauth-toolkit`, `age`, `go-jose`, `terraform-aws-cloudfront-s3-cdn`, `authelia`, `nginx-k8s-ingress`, `pomerium`, `traefik-helm`) against pre-written ground truth (`45` GT items = `39` in-scope + `6` borderline); no code or text was copied from `DrCintas/quantum-safe`.
- **Result:** ours `26/45` (`23/39` in-scope) vs theirs `28/45` default (`23/39` in-scope; `29/45` with `--include-tests` from `*_test.go` hits); ours is shorter (`9–18` lines vs `20–570` lines); ours `0/6` on `traefik-helm` vs theirs `2/6`.
- **Prior precision/recall spot checks:** Fresh un-tuned runs on `go-jose` (`4/4 = 100%` recall, `19/23 = 82.6%` precision) and `terraform-aws-cloudfront-s3-cdn` (`2/2 = 100%` recall, `4/4 = 100%` precision); `age` `src` precision remained **`9/13 = 69.2%` (below the `80%` target)**.
- Full 17-repo pinned benchmark list (name, URL, commit SHA): [`pinned_repos.json`](pinned_repos.json).

### E. Stage 3b Per-Language References, Packaging & Trigger Checks

- **Stage 3b per-language references:** `n=2`, 2 repos (`pomerium`, `traefik-helm`; Go/Helm only), no recall drop, tokens `+0.7%`, gain within noise (`16/22` to `18/22`, strict actionability agreement `10/16`). Python/Node/Java/.NET/Rust files remain unbenchmarked (lang-file match is inferred from file timestamps for six files, and `other.md` changed after the benchmark — nginx/Envoy line only; not hash-verified before the run).
- **Historical `.skill` archive hashes (prior build snapshot):**
  - Claude.ai package `pqc-migration-claude-ai.skill` (`12` files, SHA-256 `7918c4900757d76619dcd2a9fb47fcbf096b7c863efc7cabf7f7d7f8416db849`) — **unverified until uploaded to Claude.ai**; CI builds and validates its package structure.
  - Claude Code / CLI package `pqc-migration.skill` (`42` files, SHA-256 `1374556aaa8d12117d406d7b5976a1591e32ceba6e4d45632961665872b72315`).
- **Claude.ai `manual-plus-auto-trigger` design intent (unmeasured — hand-test after upload):**
  - **Should trigger (5):** (1) `"Audit this repo for post-quantum readiness."` (2) `"Are our RSA and ECDSA JWTs vulnerable to quantum computers?"` (3) `"Check if https://example.com supports X25519MLKEM768."` (4) `"Help me plan our migration off ECDH and RSA-OAEP for harvest-now-decrypt-later."` (5) `"Review our nginx TLS and SSH keys for PQC migration."`
  - **Should NOT trigger (5):** (1) `"Hash user passwords with bcrypt or argon2 in Node."` (2) `"Encrypt this database column with AES-256-GCM."` (3) `"Compute a SHA-256 checksum for this file in Python."` (4) `"Fix this TypeScript React hydration error."` (5) `"Explain how HMAC-SHA256 webhook verification works."`
- **Evidence caveats:** Step D inter-evaluator agreement (`17/18` exact `gt_matched`, `18/18` within ±1 on the 18 blind reports) uses the same rubric on small samples (`n=3` per repo). In an earlier `B_7c` blind run, `[tool]` path redaction caused `VERIFY` deductions (`2.67` redacted vs `3.17` unredacted).
- **Slash-command live testing:** Claude Code, Antigravity (`/pqc-migration`, `/pqc-scan`, `/pqc-tls`, `/pqc-expand`), Codex CLI (`$pqc-migration`), and GitHub Copilot (VS Code project path) have been live-tested end-to-end; Cursor, Gemini CLI (`/pqc:scan`), Windsurf, Cline, Roo Code, and OpenCode remain **docs-verified, not live-tested**.
