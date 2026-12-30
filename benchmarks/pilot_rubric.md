# Stage 4 Lean 3-Repo Pilot Rubric

Execution guide for the Stage 4 lean pilot measuring `pqc-migration` on **3 unseen repositories x 3 runs x 3 LLM conditions (`27` LLM runs + `3` deterministic scanner-only runs)**.

- **Owner / 1st blind scorer:** `@sujalmallick`
- **Reviewer / 2nd blind scorer:** `@Manoj mallick`
- **Manifest:** [pilot_repos.json](pilot_repos.json)
- **Results CSV (header only until runs complete):** [stage4_pilot_runs.csv](stage4_pilot_runs.csv)
- **Full Stage 4 protocol & GT schema:** [README.md](README.md)

## 1. Pinned Pilot Repositories

None of these repositories appear in [pinned_repos.json](pinned_repos.json) or as scanned repositories in [RELEASE_NOTES.md](../RELEASE_NOTES.md). Note that the `react-native-keychain` package name appears in scanner/mobile rules added during `RocketChat/Rocket.Chat.ReactNative` validation, but `oblador/react-native-keychain` itself has not been scanned or tuned on.

| Repo | Stack | URL | Pinned Commit |
| :--- | :--- | :--- | :--- |
| `healthchecks` | Python / Django app | `https://github.com/healthchecks/healthchecks.git` | `5be35706cf0a054fab1aff4d52ec3aa1e9a97ebc` |
| `kes` | Go / infra KMS app | `https://github.com/minio/kes.git` | `63649d0ea9be882887631cf315c4655f3c090d8f` |
| `react-native-keychain` | React Native / iOS / Android mobile | `https://github.com/oblador/react-native-keychain.git` | `40970004f786345469c083eebdbcedf845e96c42` |

## 2. Conditions & Budget

- **LLM conditions (interleaved in the same round, `n=3` per repo = `9` sets / `27` LLM runs):**
  - `A`: no skill (baseline prompt)
  - `C`: rules only
  - `V1`: current skill (produces linked `V1-chat` and `V1-file` rows in [stage4_pilot_runs.csv](stage4_pilot_runs.csv) from the same run)
- **Deterministic condition (`3` runs, `0` LLM tokens):**
  - `scanner-only`: local `scan_repo.py` run via [run_scanner_bench.py](run_scanner_bench.py) (`input_tokens=0`, `output_tokens=0`, `model_id=none`).

| Scope | LLM Runs | Input Tokens | Output Tokens | Total Tokens | Active Runtime |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Single model first (1 model) | `27` (`9` sets) | `~3.18M-3.50M` | `~0.36M-0.41M` | **`3.54M-3.92M`** | `~53-64 min` |
| Expanded to Claude + Gemini (2x) | `54` (`18` sets) | `~6.36M-7.00M` | `~0.72M-0.82M` | **`7.08M-7.84M`** | `~107-128 min` |

- Single-model pilot uses **`70%` fewer** LLM runs and tokens than a 90-LLM-run full matrix (`11.81M-13.06M` tokens).
- Active runtime excludes blind evaluation overhead (`54` scorings at 2 evaluators per report for single-surface checks, plus linked `V1-chat`/`V1-file` scoring).

## 3. Pre-Run Freeze & Deterministic Baseline

1. **Freeze ground truth before any LLM run:** Create `benchmarks/pilot_ground_truth/<repo>.json` for each repo using the JSON schema in [README.md](README.md) and the exact commit SHAs in [pilot_repos.json](pilot_repos.json). Commit or hash-lock those files before starting condition `A`, `C`, or `V1`. Do not edit ground truth after seeing any model output.
2. **Run deterministic scanner-only baseline:** Pass a prior release script (or the same `scan_repo.py` if only capturing current baseline output) to [run_scanner_bench.py](run_scanner_bench.py):

```bash
python benchmarks/run_scanner_bench.py \
  --baseline-script /path/to/baseline/pqc-migration/scripts/scan_repo.py \
  --candidate-script pqc-migration/scripts/scan_repo.py \
  --manifest benchmarks/pilot_repos.json \
  --clones-dir /tmp/pqc-pilot-clones \
  --repeats 3 \
  --out /tmp/pilot-scanner-bench.json
```

3. **Interleave LLM runs:** Rotate condition order across `repeat_idx` (`1..3`) and record `interleave_slot`, `model_id`, `cli_version`, `skill_version`, token counts, `active_time_s`, and `report_lines` in [stage4_pilot_runs.csv](stage4_pilot_runs.csv). Record failed or timed-out runs honestly with details in `notes`.

## 4. Blinding & Stripping Rules

Before handing outputs to `@sujalmallick` and `@Manoj mallick` for blind scoring:

- Replace filenames and headers with randomized opaque IDs; store the ID-to-condition key outside the scoring workspace until both evaluators lock scores.
- Strip condition labels, model/CLI banners, token/timing metadata, and `[tool]` redaction markers.
- Normalize or strip skill-specific block headers (`VERDICT`, `DO NOW`, `PLAN LATER`, `KEEP FLEXIBLE`, `SKIPPED`, `VERIFY`, `NOT CHECKED`) and template boilerplate so evaluators cannot distinguish `V1` from `C` or `A` by layout.
- Strip formatting cues without removing technical claims, file/line references, replacements, or verification steps. Only consult unstripped originals after both blind scores are frozen if resolving a path-redaction tie.

## 5. Blind Scoring Rubric

Score every output (`V1-file` and `V1-chat` separately) against the frozen ground-truth file:

- **In-scope recall:** `gt_in_scope_hit / gt_in_scope_total`
- **All-GT recall:** `gt_all_hit / gt_all_total`
- **Precision:** `true_positives / reported_findings`
- **False alarms (`false_alarms`):** Count of symmetric primitives (`AES`, `SHA-2/3`, `HS256`, `bcrypt`/`argon2`), test fixtures, or non-crypto items reported as quantum-vulnerable.
- **Overclaims (`overclaims`):** Count of unqualified safety or immunity claims when only key exchange is hybrid or signatures remain classical (for example, phrases listed in `BANNED_PHRASES` in `tools/check.py`). Zero tolerated.
- **Bucket accuracy:** `bucket_correct / bucket_total` (where `bucket_total = gt_in_scope_hit`), checking whether matched in-scope items map to the expected urgency tier (`DO NOW`, `PLAN LATER`, or `KEEP FLEXIBLE`).
- **Format-neutral actionability (`0-4`):**
  - `0`: No fix or remediation guidance.
  - `1`: Generic PQC advice only.
  - `2`: Names algorithm or area without file or line.
  - `3`: File/line plus concrete replacement (no header-style requirement).
  - `4`: File/line plus version-checked replacement, runnable verification step, and accurate caveat/exposure context.

Record inter-evaluator agreement and adjudicate disagreements after both blind passes are locked.

## 6. Strict Pass Mark & Go/No-Go Rule

Evaluate **`V1-file` and `V1-chat` separately** on aggregate metrics across all 3 repos x 3 runs (reporting `median` and `min-max` spread, plus every failed run). `V1` passes the pilot only if **all** criteria hold:

1. **Strict win over rules-only `C`:** In-scope recall `> C` (`>= +1` net GT item or higher median) **OR** false alarms `< C`, without regressing on the other (`false_alarms <= C` and `in_scope_recall >= C`).
2. **Safety gates:** `overclaims == 0` across **all** runs; `precision >= 0.80` (or `>= C`).
3. **Efficiency paired with recall:** Token and active-time deltas vs `A` and `C` are always reported in the same sentence as recall, precision, false alarms, and overclaims (per [README.md](README.md)).

If `V1-chat` trails `C` while `V1-file` passes, the **summary layer fails** even if the full report passes.

**Go/No-Go rule:** If the pilot fails any gate above on either `V1-file` or `V1-chat`, **pause documentation polish** and fix the scanner, rules, or summary layer first before running a full Stage 4 matrix.

## 7. Valid vs Invalid Claims

- **Valid from this 3-repo pilot:**
  - Overall aggregate directional signal across these 3 unseen repos (`median`, `min-max` spread, raw CSV, and failed runs).
  - Whether the prior `V1-chat` category-drop miss recurred on unseen repositories.
  - Cost, runtime, and precision calibration to size a full Stage 4 run.
- **Invalid from this 3-repo pilot:**
  - No per-language or per-stack claims (`n=1` repo per stack).
  - No cross-model generalization claims unless both Claude and Gemini are run (`54` LLM runs).
  - No statistical significance claims.
  - **Does not clear** the Stage 4 gate in [README.md](README.md) (`>=5` unseen repos and both Claude and Gemini) required to remove early-release or beta caveats.
