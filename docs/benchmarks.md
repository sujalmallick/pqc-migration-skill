---
title: Benchmarks & Pilot Plan
description: Honest benchmark status, Stage 4 lean pilot plan, reproducible scanner benchmark command, and collapsible historical results for pqc-migration-skill.
---

# Benchmarks & Pilot Plan

> **Current status:** `v1.1.0` — **Stage 4 blind unseen-repo agent validation is still pending.** Numbers below are either deterministic scanner checks or historical single-model tuning runs.

## TL;DR (15-second summary)

- **What has been measured:** Deterministic scanner checks across pinned, unseen, and pairing/IPsec repos (including precision, runtime, SARIF/CBOM checks, and a 9-repo comparison), plus historical single-model tuning runs on `gemini-4-hydrogen-medium`.
- **What has NOT been measured yet:** Blind, multi-model agent performance on unseen repositories (Stage 4 pilot pending). We do **not** yet have unseen-repo LLM precision or cross-model scores.
- **Why old scores are not `v1.1.0` scores:** Historical `B_7c` and `V1-chat` results came from earlier skill versions on tuning repos with one model, before the `v1.0.0`–`v1.1.0` recall, AST, and rule updates.

---

## Stage 4 Lean Pilot Plan (pending)

Before running a full 120-run matrix (4 conditions × 6 unseen repos × 5 runs = 90 LLM runs + 30 scanner-only runs), a lean pilot will test current fixes on unseen repos and measure LLM **precision** for the first time.

| Item | Plan |
| :--- | :--- |
| **Size** | **3 unseen repos × 3 runs × 3 LLM conditions (`A`, `C`, `V1`) = 27 LLM runs** + **3 deterministic scanner-only runs** (`0` LLM tokens). |
| **Estimated cost** | **`3.54M–3.92M` total tokens** (`~53–64 min` active runtime, single model) — **`~70%` fewer LLM runs and tokens** than the 90-LLM-run full matrix (`11.81M–13.06M`). Double for Claude + Gemini (`54` LLM runs). |
| **Pinned repos** | `healthchecks/healthchecks` (Python/Django), `minio/kes` (Go/infra KMS), `oblador/react-native-keychain` (React Native mobile). |
| **Pass mark** | Checked separately on `V1-file` and `V1-chat`: **beat rules-only `C`** on in-scope recall **or** false alarms without regressing on the other, with **`0` overclaims** and **`>= 80%` precision** (or `>= C`). Always report token/time delta with recall, precision, false alarms, and overclaims. |
| **Valid claims** | Overall aggregate directional signal only (`median` + `min–max`). **No per-language or per-stack claims** (`n=1` repo/stack), and **no cross-model claims** unless both Claude and Gemini run. Does not replace the full Stage 4 gate (`>= 5` unseen repos + both models). |

The pilot files are merged on this repo (awaiting runs): [`pilot_repos.json`](https://github.com/sujalmallick/pqc-migration-skill/blob/main/benchmarks/pilot_repos.json), [`pilot_rubric.md`](https://github.com/sujalmallick/pqc-migration-skill/blob/main/benchmarks/pilot_rubric.md), and [`stage4_pilot_runs.csv`](https://github.com/sujalmallick/pqc-migration-skill/blob/main/benchmarks/stage4_pilot_runs.csv) (header only). Note: the `react-native-keychain` package name appears in mobile rules added during `RocketChat/Rocket.Chat.ReactNative` validation, but `oblador/react-native-keychain` itself has not been scanned or tuned on.

---

## Run the Deterministic Scanner Benchmark

Compare any two versions of `scan_repo.py` over pinned commits. [`run_scanner_bench.py`](https://github.com/sujalmallick/pqc-migration-skill/blob/main/benchmarks/run_scanner_bench.py) runs a page-cache warm-up pass (skip with `--no-warmup`), alternates baseline/candidate run order to report `median`, `min`, and `max` timings, and prints exact finding diffs (`added`, `removed`, `changed`).

```bash
python benchmarks/run_scanner_bench.py \
  --baseline-script /path/to/baseline/pqc-migration/scripts/scan_repo.py \
  --candidate-script pqc-migration/scripts/scan_repo.py \
  --manifest benchmarks/pinned_repos.json \
  --clones-dir /tmp/pqc-bench-clones \
  --repeats 3 \
  --out /tmp/scanner-bench.json
```

See [`benchmarks/README.md`](https://github.com/sujalmallick/pqc-migration-skill/blob/main/benchmarks/README.md) for the full evaluation protocol and ground-truth JSON schema, and [`pinned_repos.json`](https://github.com/sujalmallick/pqc-migration-skill/blob/main/benchmarks/pinned_repos.json) for the 17 pinned historical repos. All 17 pinned repos plus 7 tuned repos listed in [`RELEASE_NOTES.md`](https://github.com/sujalmallick/pqc-migration-skill/blob/main/RELEASE_NOTES.md) (`cert-manager`, `oauth2-proxy`, `supertokens-node`, `full-stack-fastapi-template`, `caddy`, `rustls`, `RocketChat/Rocket.Chat.ReactNative`) are excluded from the unseen pilot pool.

---

## Detailed Evaluations & Historical Results

Expand any section below for the full numbers. Quick legend: **GT** = ground truth, **FA** = false alarms, **E1 / E2** = two blind evaluators, **Act** = actionability score (`0–4`), **In/Out Tok** = input/output tokens.

<details markdown="1">
<summary><strong>2026-12-30 Unseen deterministic scanner eval (8 repos, 2,362 files, skill_version 1.0.1)</strong></summary>

Scanner-only evaluation (no LLM runs) across 8 unseen open-source repos not in `pinned_repos.json`, recorded on `2026-12-30` with `skill_version="1.0.1"`:

- **Batch A ([`unseen_eval_batch_a.json`](https://github.com/sujalmallick/pqc-migration-skill/blob/main/benchmarks/unseen_eval_batch_a.json)) — 4 repos, `1,535` files** (`authlib`, `urllib3`, `jsonwebtoken`, `jjwt`):
  - High/Medium precision improved from **`56/64` (`87.5%`) → `57/59` (`96.6%`)** (`+9.1` pp; false positives `8 → 2`).
  - Total findings: `305 → 301` (`-4`).
  - CBOM library dependencies: `5 → 13` (added Maven `pom.xml` extraction on `jjwt`).
  - CBOM `pqc` entries: `1 → 0` (inline Rust test downgrade on `jsonwebtoken`).
  - SARIF orphan `ruleId`s: `0`.
- **Batch B ([`unseen_eval_batch_b.json`](https://github.com/sujalmallick/pqc-migration-skill/blob/main/benchmarks/unseen_eval_batch_b.json)) — 4 repos, `827` files** (`golang-jwt/jwt`, `panva/jose`, `firebase/php-jwt`, `nginx-proxy/nginx-proxy`):
  - Total findings: `340 → 338` (Round 1 → Round 2); High/Medium count `65 → 57`.
  - CBOM `pqc` status progression (baseline → Round 1 → Round 2): `64 → 14 → 11` (`golang-jwt/jwt`: `4 → 1 → 1`, `panva/jose`: `60 → 13 → 10`, `firebase/php-jwt`: `0`, `nginx-proxy/nginx-proxy`: `0`).
  - SARIF orphan `ruleId`s: `0`.

</details>

<details markdown="1">
<summary><strong>2026-12-31 Pairing &amp; IPsec deterministic eval (5 repos, #404)</strong></summary>

Deterministic benchmark of `pairing-ecc`, `deprecated-dh`, DSA rules, and offline X.509/PEM/DER certificate inspection ([`pairing_ipsec_eval.json`](https://github.com/sujalmallick/pqc-migration-skill/blob/main/benchmarks/pairing_ipsec_eval.json), `2026-12-31`, `0` SARIF orphans across all 5 repos):

| Repo | Kind | Files | Runtime | HIGH (before → after) | MEDIUM (before → after) | Certs parsed |
| :--- | :--- | ---: | ---: | :--- | :--- | ---: |
| `ethereum/py_ecc` | pairing | 86 | `0.67s` | `36 → 35` | `3 → 3` | 0 |
| `supranational/blst` | pairing | 125 | `1.16s` | `23 → 22` | `1 → 1` | 0 |
| `Consensys/gnark-crypto` | pairing | 1,964 | `13.22s` | `840 → 838` | `17 → 17` | 0 |
| `strongswan/strongswan` | ipsec | 8,423 | `21.98s` | `28 → 23` | `16 → 11` | 1 |
| `libreswan/libreswan` | ipsec | 17,204 | `15.53s` | `99 → 8` | `29 → 9` | 3 |

</details>

<details markdown="1">
<summary><strong>Historical Step D: Multi-surface recall (pomerium, traefik-helm — tuning repos)</strong></summary>

Prior skill version, **tuning repos** (`pomerium` @ `f0dd3f22`, `traefik-helm` @ `49257540`), `n=3` per repo (`6` runs/condition, `18` blind reports), 2 evaluators (`E1`/`E2`), alternating run order, single model `gemini-4-hydrogen-medium`, `0` `"not run"`. Token counts were **not recorded** for Step D.

| Condition | In-Scope Recall (E1 / E2) | All-GT Recall (E1 / E2) | FA | Strict Act (0–4) | Lines |
| :--- | :--- | :--- | ---: | ---: | ---: |
| **`C`** (rules only) | `81.8%` (`27/33`) / `81.8%` (`27/33`) | `87.5%` (`42/48`) / `87.5%` (`42/48`) | 0 | `4.00` | `107.3` |
| **`V1-file`** (`pqc-report-full.md`) | `78.8%` (`26/33`) / `81.8%` (`27/33`) | `85.4%` (`41/48`) / `87.5%` (`42/48`) | 0 | `4.00` | `144.3` |
| **`V1-chat`** (default summary) | `75.8%` (`25/33`) / `75.8%` (`25/33`) | `83.3%` (`40/48`) / `83.3%` (`40/48`) | 0 | `4.00` | `25.7` |

- **Gap vs `C`:** `V1-chat` trailed `C` by **`-6.1` pts** in-scope (`25/33` vs `27/33`; `-4.2` pts All-GT), exceeding the prior 5-pt rule. It missed GT #3 (`witness` cosigning keys) on `traefik-helm` in 3/3 runs; a code/prompt fix shipped in `v1.0.0`, **not yet re-benchmarked**.
- **Inter-evaluator agreement:** `17/18` exact `gt_matched`, `18/18` within ±1.
- **Stage 2 caveats:** `C`/`V1new`/`E` were not run in the same round (`C` reused); `E` scored `24/33` (`72.7%`) in-scope, `38/48` (`79.2%`) All-GT, `2.50/4` strict actionability; the strict rubric rewards `V1`'s report structure.

</details>

<details markdown="1">
<summary><strong>Historical 25-line cap ablation &amp; authelia / kubernetes-ingress check</strong></summary>

2 tuning repos, `n=2`/repo, blind, single model, `22` in-scope / `32` All-GT (`1` item = `4.5` pts):

| Condition | All-GT | In-Scope | FA | In Tok | Out Tok | Time | Lines |
| :--- | :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| **`C`** (unconstrained) | `90.6%` (`29.0/32`) | `86.4%` (`19.0/22`) | 0 | `104.7k` | `13.4k` | `126.2s` | `68.2` |
| **`C7`** (~25-line cap) | `79.7%` (`25.5/32`) | `72.7%` (`16.0/22`) | 2 | `78.3k` | `7.7k` | `97.5s` | `23.8` |
| **`B_7c`** (prior skill) | `62.5%` (`20.0/32`) | `50.0%` (`11.0/22`) | 0 | `89.2k` | `7.4k` | `122.8s` | `24.0` |
| **`V1`** (~25-line cap) | `78.1%` (`25.0/32`) | `68.2%` (`15.0/22`) | 0 | `81.5k` | `9.0k` | `136.8s` | `25.2` |
| **`V1 + expand FINDINGS`** | `75.0%` (`24.0/32`) | `63.6%` (`14.0/22`) | 1 | `156.5k` | `11.2k` | `152.5s` | `66.5` |

- **Separate `n=2` blind check (`authelia` @ `e20bff18`, `nginxinc/kubernetes-ingress` @ `fbae6103`):** prior `B_7c` scored `57.1%` vs `C` `96.4%` in-scope (`61.1%` vs `94.4%` All-GT).
- **Stage 3b per-language refs (`pomerium`, `traefik-helm`, Go/Helm only, `n=2`):** input tokens `+0.7%`, in-scope `16/22 → 18/22` (within noise), strict actionability agreement `10/16`. Python, Node, Java, .NET, and Rust refs remain **unbenchmarked**; `other.md` changed post-run (nginx/Envoy line only).

</details>

<details markdown="1">
<summary><strong>Historical actionability &amp; token cost (B_7c, 3 repos, n=2)</strong></summary>

Repos: `node-express-boilerplate`, `django-oauth-toolkit`, `FiloSottile/age` (prior versions; single model `gemini-4-hydrogen-medium` per `benchmarks/README.md`):

| Condition | In Tok | Out Tok | Time | Act (Fair / Strict) | FA | Overclaim | Lines |
| :--- | ---: | ---: | ---: | :--- | :--- | ---: | ---: |
| **`A`** (no skill, Stage 1.5) | `203.1k` | `23.5k` | `165.0s` | `~2.33* / —` | `1–3` in `5/6` | 1 | — |
| **`C`** (rules only) | `84.7k` | `9.4k` | `113.8s` | `3.17 / 2.50` | `0` | 0 | `76.5` |
| **`D`** (rules + `replacements.md`) | `87.0k` | `9.3k` | `101.3s` | `3.50 / —` | `0` | 0 | `89.8` |
| **`B(2a)`** (full report) | `65.8k` | `7.3k` | `76.7s` | `4.00 / —` | `0` | 0 | `97.0` |
| **`B_7c`** (7-block) | `64.1k` | `6.5k` | `65.2s` | `3.17 / 2.83` | `0` | 0 | `22.5` |
| **`B_7c + expand DO NOW`** | `69.4k` | `8.3k` | `74.0s` | `3.83 / —` | `0` | 0 | `22.5` |

\* Estimated from the Stage 1.5 0–5 blind score; `A` was not in the 36-run 0–4 re-score.

- `B_7c` used `-68.4%` fewer input tokens than `A` (`64.1k` vs `203.1k`) and `-24.3%` fewer than `C` (`64.1k` vs `84.7k`). Earlier `[tool]` redaction caused `VERIFY` deductions (`2.67` vs `3.17`).

</details>

<details markdown="1">
<summary><strong>Historical scanner-only precision &amp; DrCintas/quantum-safe comparison</strong></summary>

The historical LLM tables above do **not** record precision. Only scanner-only checks do:

- `go-jose`: `4/4 = 100%` recall, `19/23 = 82.6%` precision.
- `terraform-aws-cloudfront-s3-cdn`: `2/2 = 100%` recall, `4/4 = 100%` precision.
- `FiloSottile/age` `src` precision: **`9/13 = 69.2%`** (below the `80%` target).
- **9-repo scanner-only comparison vs `DrCintas/quantum-safe` @ `05c8019` (MIT, `45` GT = `39` in-scope + `6` borderline):** ours `26/45` (`23/39` in-scope, `9–18` lines) vs theirs `28/45` default (`23/39` in-scope, `20–570` lines; `29/45` with `--include-tests`); ours scored `0/6` vs `2/6` on `traefik-helm`.

</details>
