# Benchmarks, Pilot Design & Reproducibility

**Documentation:** [How to Use](index.md) | [Benchmarks & Pilot Design](benchmarks.md) | [Limitations, Reference & Standards](limitations.md) | [Repository README](../README.md)

> **Status:** Stage 4 unseen-repo blind validation (**pilot pending**). All tables below report **historical benchmarks on prior versions, tuning repos, and a single model (`gemini-4-hydrogen-medium`)** unless noted otherwise. Do **not** cite them as `v1.0.1` or unseen-repo performance.

---

## 1. Reproducible Deterministic Scanner Benchmark

[`benchmarks/run_scanner_bench.py`](../benchmarks/run_scanner_bench.py) compares two versions of `scan_repo.py` over pinned commits with:

- An OS page-cache warm-up pass (disable with `--no-warmup`).
- Alternating **A/B, B/A** interleaved repeats reporting `median`, `min`, and `max` (not single cold-vs-warm numbers).
- Exact finding diffs (`added`, `removed`, and severity/confidence `changed`).

```bash
python benchmarks/run_scanner_bench.py \
  --baseline-script /path/to/v1.0.0/pqc-migration/scripts/scan_repo.py \
  --candidate-script pqc-migration/scripts/scan_repo.py \
  --manifest benchmarks/pinned_repos.json \
  --clones-dir /tmp/pqc-bench-clones \
  --repeats 3 \
  --out /tmp/scanner-bench.json
```

See [`benchmarks/README.md`](../benchmarks/README.md) for the full evaluation protocol and ground-truth JSON schema, and [`benchmarks/pinned_repos.json`](../benchmarks/pinned_repos.json) for the 17 pinned historical benchmark repos.

---

## 2. Historical Metrics (Prior Versions / Tuning Repos / Single Model)

### A. Step D Multi-Surface Recall (`pomerium`, `traefik-helm`)

Prior version, **tuning repos** (`pomerium` @ `f0dd3f22`, `traefik-helm` @ `49257540`), `n=3` per repo (`6` runs/condition, `18` blind reports), 2 evaluators (E1/E2), interleaved, single model `gemini-4-hydrogen-medium`, `0` `"not run"`. Token counts were **not recorded** for Step D.

| Condition | In-Scope Recall (E1 / E2) | All-GT Recall (E1 / E2) | False Alarms | Strict Act (0–4) | Lines |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`C`** (rules only) | `81.8%` (`27/33`) / `81.8%` (`27/33`) | `87.5%` (`42/48`) / `87.5%` (`42/48`) | 0 | 4.00 | 107.3 |
| **`V1-file`** (`pqc-report-full.md`) | `78.8%` (`26/33`) / `81.8%` (`27/33`) | `85.4%` (`41/48`) / `87.5%` (`42/48`) | 0 | 4.00 | 144.3 |
| **`V1-chat`** (default summary) | `75.8%` (`25/33`) / `75.8%` (`25/33`) | `83.3%` (`40/48`) / `83.3%` (`40/48`) | 0 | 4.00 | 25.7 |

- **Gap vs `C`:** `V1-chat` trailed `C` by **`-6.1` pts** in-scope (`25/33` vs `27/33`; `-4.2` pts All-GT), exceeding the prior 5-pt rule. It missed GT #3 (`witness` cosigning keys) on `traefik-helm` in 3/3 runs; a code/prompt fix shipped in `v1.0.0`, **not yet re-benchmarked**.
- **Inter-evaluator agreement:** `17/18` exact `gt_matched`, `18/18` within ±1.
- **Stage 2 caveats:** `C`/`V1new`/`E` were not interleaved in time (`C` reused); `E` scored `24/33` (`72.7%`) in-scope, `38/48` (`79.2%`) All-GT, `2.50/4` strict actionability; the strict rubric rewards `V1`'s report structure.

### B. 25-Line Cap Ablation (`n=2`/repo, blind, single model)

2 tuning repos, `22` in-scope / `32` All-GT (`1` item = `4.5` pts):

| Condition | All-GT | In-Scope | FA | In Tok | Out Tok | Time | Lines |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`C`** (unconstrained) | `90.6%` (`29.0/32`) | `86.4%` (`19.0/22`) | 0 | `104.7k` | `13.4k` | `126.2s` | `68.2` |
| **`C7`** (~25-line cap) | `79.7%` (`25.5/32`) | `72.7%` (`16.0/22`) | 2 | `78.3k` | `7.7k` | `97.5s` | `23.8` |
| **`B_7c`** (prior skill) | `62.5%` (`20.0/32`) | `50.0%` (`11.0/22`) | 0 | `89.2k` | `7.4k` | `122.8s` | `24.0` |
| **`V1`** (~25-line cap) | `78.1%` (`25.0/32`) | `68.2%` (`15.0/22`) | 0 | `81.5k` | `9.0k` | `136.8s` | `25.2` |
| **`V1 + expand FINDINGS`** | `75.0%` (`24.0/32`) | `63.6%` (`14.0/22`) | 1 | `156.5k` | `11.2k` | `152.5s` | `66.5` |

- **Separate `n=2` blind check (`authelia` @ `e20bff18`, `nginxinc/kubernetes-ingress` @ `fbae6103`):** prior `B_7c` scored `57.1%` vs `C` `96.4%` in-scope (`61.1%` vs `94.4%` All-GT).
- **Stage 3b per-language refs (`pomerium`, `traefik-helm`, Go/Helm only, `n=2`):** input tokens `+0.7%`, in-scope `16/22` → `18/22` (within noise), strict actionability agreement `10/16`. Python, Node, Java, .NET, and Rust refs remain **unbenchmarked**; `other.md` changed post-run (nginx/Envoy line only).

### C. Actionability & Token Cost (3 repos, `n=2`, blind)

Repos: `node-express-boilerplate`, `django-oauth-toolkit`, `FiloSottile/age` (prior versions; single model per `benchmarks/README.md`: `gemini-4-hydrogen-medium`).

| Condition | In Tok | Out Tok | Time | Act (Fair / Strict) | FA | Overclaim | Lines |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **`A`** (no skill, Stage 1.5) | `203.1k` | `23.5k` | `165.0s` | `~2.33* / —` | `1–3` in `5/6` | 1 | — |
| **`C`** (rules only) | `84.7k` | `9.4k` | `113.8s` | `3.17 / 2.50` | 0 | 0 | `76.5` |
| **`D`** (rules + `replacements.md`) | `87.0k` | `9.3k` | `101.3s` | `3.50 / —` | 0 | 0 | `89.8` |
| **`B(2a)`** (full report) | `65.8k` | `7.3k` | `76.7s` | `4.00 / —` | 0 | 0 | `97.0` |
| **`B_7c`** (7-block) | `64.1k` | `6.5k` | `65.2s` | `3.17 / 2.83` | 0 | 0 | `22.5` |
| **`B_7c + expand DO NOW`** | `69.4k` | `8.3k` | `74.0s` | `3.83 / —` | 0 | 0 | `22.5` |

\* Estimated from the Stage 1.5 0–5 blind score; `A` was not in the 36-run 0–4 re-score.

- `B_7c` used `-68.4%` fewer input tokens than `A` (`64.1k` vs `203.1k`) and `-24.3%` fewer than `C` (`64.1k` vs `84.7k`). Earlier `[tool]` redaction caused `VERIFY` deductions (`2.67` vs `3.17`).

### D. Scanner-Only Precision & External Comparison

LLM tables above do **not** record precision. Only scanner-only checks do:

- `go-jose`: `4/4 = 100%` recall, `19/23 = 82.6%` precision.
- `terraform-aws-cloudfront-s3-cdn`: `2/2 = 100%` recall, `4/4 = 100%` precision.
- `FiloSottile/age` `src` precision: **`9/13 = 69.2%`** (below the `80%` target).
- **9-repo scanner-only comparison vs `DrCintas/quantum-safe` @ `05c8019` (MIT, `45` GT = `39` in-scope + `6` borderline):** ours `26/45` (`23/39` in-scope, `9–18` lines) vs theirs `28/45` default (`23/39` in-scope, `20–570` lines; `29/45` with `--include-tests`); ours scored `0/6` vs `2/6` on `traefik-helm`.

---

## 3. Planned Lean Stage 4 Pilot (**Pilot Pending**)

Before running the full multi-model Stage 4 matrix (6 unseen repos × 5 runs), a lean pilot is planned to test whether current `v1.0.1`+ fixes resolve the `V1-chat` category-drop issue and to measure LLM **precision** for the first time.

- **Artifact status:** Scaffolded in companion PR `#400` — `benchmarks/pilot_repos.json`, `benchmarks/pilot_rubric.md`, and `benchmarks/stage4_pilot_runs.csv` (header only) are **not yet merged on this branch** (**pilot pending**).
- **Size & cost (single model; 2× for Claude + Gemini):**
  - **3 unseen repos × 3 runs × 3 LLM conditions (`A`, `C`, skill) + 3 deterministic `scanner-only` runs** = **27 LLM runs** (9 sets) + 3 scanner-only runs (`0` LLM tokens).
  - Estimated single-model token budget: **`3.18M in / 0.36M out = 3.54M total`** (low proxy: `A`+`C`+`B(2a)`) to **`3.50M in / 0.41M out = 3.92M total`** (multi-surface proxy: `A`+`C`+`V1`) — **`70.0%` fewer tokens** than a 90-LLM-run full matrix (`11.81M–13.06M` single-model).
  - Estimated active runtime (single-model): `53.3–64.2 min`, plus blind evaluation overhead (`54` scorings at 2 evaluators/report).
  - All 17 repos in `benchmarks/pinned_repos.json` plus 7 tuned repos from [RELEASE_NOTES.md](../RELEASE_NOTES.md) (`cert-manager`, `oauth2-proxy`, `supertokens-node`, `full-stack-fastapi-template`, `caddy`, `rustls`, `RocketChat/Rocket.Chat.ReactNative`) are excluded from the unseen pool.
- **Pilot candidate mix (pinned in companion PR `#400`):** `healthchecks/healthchecks` (Python/Django app), `minio/kes` (Go/infra KMS app), and `oblador/react-native-keychain` (mobile / React Native).
- **Stronger pass mark (replaces legacy "within 5 pts"):** Checking `V1-file` and `V1-chat` **separately**:
  1. **Strict win over rules-only `C`:** in-scope recall `> C` or false alarms `< C`, without regressing on the other (`FA_skill <= FA_C` and `recall_skill >= recall_C`).
  2. **Safety gates:** `overclaims == 0` across all runs; `precision >= 0.80` (or `>= C`).
  3. **Paired reporting:** token/time delta vs `A` and `C` reported in the same sentence as recall, precision, false alarms, and overclaims.
- **Scope limits of the 3-repo pilot:** Valid **only** for overall aggregate directional signal (`median` + `min–max` spread, raw CSV) across those 3 unseen repos. **No per-language/per-stack claims** (`n=1` repo/stack), **no cross-model generalization** unless both Claude and Gemini run (`54` LLM runs), **no statistical significance claims**, and it does **not** clear the full [`benchmarks/README.md`](../benchmarks/README.md) Stage 4 gate (minimum **5 unseen repos** + **both Claude and Gemini**).
