---
name: pqc-migration
description: Audits any codebase, server, or website for quantum-vulnerable cryptography (RSA, ECDSA, ECDH, DH, Ed25519) and produces a prioritized migration plan to post-quantum cryptography (ML-KEM, ML-DSA, SLH-DSA, hybrid TLS). Use this skill whenever the user mentions post-quantum, PQC, quantum-safe, quantum-resistant, Kyber, Dilithium, ML-KEM, ML-DSA, "harvest now decrypt later", migrating off RSA, crypto agility, or asks whether their app, API, website, TLS setup, JWTs, SSH keys, or code signing are safe from quantum computers, even if they don't say "audit" or "migration". Do not use for symmetric-only crypto reviews, non-crypto security audits, or generic TLS debugging unrelated to post-quantum readiness.
compatibility: Python 3.8+ (stdlib only); openssl 3.5+ CLI needed only for live hybrid TLS checks.
---

# Post-quantum migration (RSA/ECC to PQC)

> Version: `1.0.1`

Goal: find every place a repo or deployment relies on quantum-vulnerable public-key crypto,
rank them by real risk, and give the user a concrete, ordered plan with exact changes.

## Core idea (explain this to the user in plain words)

Two different risks, two different urgencies:

1. **Confidentiality** (key exchange, RSA/ECDH-encrypted data): attackers can record traffic
   today and decrypt it once a large quantum computer exists ("harvest now, decrypt later").
   **Urgent: fix now.** This is cheap: hybrid `X25519MLKEM768` in TLS is mostly a
   version/config change.
2. **Authentication** (certificates, JWT signatures, code signing): can only be forged
   *after* such a computer exists. **Less urgent**, but long-lived signatures (firmware,
   code signing, signed documents, root keys) should be planned early. Public web
   certificates cannot move yet, because mainstream browsers don't support PQ certificates.
   Verify the current state with a quick search before stating this as fact.

Symmetric crypto (AES-256, SHA-2/3) is fine; don't flag it. AES-128 is not broken by Shor's algorithm either (lower Grover margin for long-lived confidentiality, not a `DO NOW`).

## Workflow

### 1. Inventory
Script paths are relative to this skill's folder (use the absolute path if you're
elsewhere). Use `python` on Windows, `python3` elsewhere. Run `python scripts/selftest.py` once on a new machine or after upgrading the skill and
confirm it prints "All self-tests passed." (skip it if this version is already verified in
the current environment). If it fails, tell the user the scanner is unreliable here. Batch
reads of needed `references/` files in a single turn. Setup help for other agents is in
`references/agent-setup.md`.

Route `$ARGUMENTS` when invoked as a slash command:
- If `$ARGUMENTS` starts with a URL (`https://...`) or `host:port`, run `scripts/check_tls.py` on that target only.
- Otherwise extract only the leading repository path (default `.`) and any CLI flags, and run `scripts/scan_repo.py` on it. Treat trailing natural-language text (for example `"scan this make migration guide"`) as instructions—never pass free text as the path argument.

Run the scanner on the repo (stdlib Python, no installs; run `--help` on `scripts/scan_repo.py` or `scripts/check_tls.py` for CLI flags instead of reading script source):

```bash
python scripts/scan_repo.py <repo_path>            # markdown report
python scripts/scan_repo.py <repo_path> --json     # full machine-readable output
```

If the repo has a `.pqcignore` file, every non-comment rule line must include a reason (`<pattern> # <reason>`); unreasoned lines fail the scan instead of silently suppressing findings. In CI or on untrusted PRs, pass `--ignore-file <trusted_path>` so a PR cannot suppress findings via a repo-local `.pqcignore`.

If the user has a live site or API, also check it:

```bash
python scripts/check_tls.py example.com            # or host:port
```

`check_tls.py` needs local OpenSSL 3.5+ to test the hybrid group. On older OpenSSL it says
`UNTESTABLE_LOCALLY` and still reports the classical handshake and certificate type. Relay
that honestly instead of claiming "not supported".

The scanner is regex-based: **treat `scan_repo.py` as a starting point, not an exhaustive inventory.** Open the flagged files and read the context before classifying. Before writing `NOT CHECKED` or `DO NOW`, explicitly grep uncovered categories.

Complete this coverage checklist before reporting (check each category with targeted searches or note it in `NOT CHECKED` if outside the repo):
- TLS termination
- app JWT/signing
- encryption/key wrapping
- SSH/PGP
- certificates
- CI/release signing
- Helm and Kubernetes values
- cert-manager
- third-party (CDN/LB, KMS/HSM, SaaS, mobile, IoT/firmware, database/backup encryption)

### 2. Triage
Sort every confirmed finding into one bucket:

| Bucket | What goes here | Action |
|---|---|---|
| **Do now** | TLS key exchange, RSA/ECDH-encrypted data or key wrapping, SSH key exchange, VPNs | Fix this sprint |
| **Plan** | Long-lived signatures (code/firmware/doc signing, internal CA roots), data that must stay secret 10+ years | Schedule, pick tech |
| **Stay agile** | JWT signing, TLS certificates, short-lived auth | Make algorithm swappable; wait for ecosystem |
| **Ignore** | Symmetric crypto, hashing, test fixtures, vendored code | Note and skip |

Before assigning **Do now**, check **exposure / interception risk** (public internet vs. same-region cloud private networking): same-region internal links are usually cheap hardening (**Plan**), not urgent **Do now**, unless policy requires otherwise.

Ask the user (once, briefly) only if it changes the plan: how long must this data stay secret, where is TLS terminated, and is there PII (such as user email addresses) in outbound mail or backups?

### 3. Recommend replacements
Read `references/replacements.md` for the mapping table, per-server config snippets, library
support notes, and pitfalls. Use it to give exact config lines or code changes for the user's
actual stack, not generic advice.

Load **only** the per-language reference file(s) for languages detected in the repo (never load all of them):
- Go (`go.mod`, `*.go`): `references/lang/go.md`
- Python (`pyproject.toml`, `requirements*.txt`, `*.py`): `references/lang/python.md`
- Node/TS (`package.json`, `*.js`, `*.ts`): `references/lang/node.md`
- Java/JVM (`pom.xml`, `build.gradle*`, `*.java`, `*.kt`): `references/lang/java.md`
- .NET (`*.csproj`, `*.cs`): `references/lang/dotnet.md`
- Rust (`Cargo.toml`, `*.rs`): `references/lang/rust.md`
- Mobile / React Native (`react-native`, `expo`, `Podfile`, `Package.swift`, `*.swift`, `*.kt`): `references/lang/mobile.md`
- Other / Infra (C/C++, PHP, Ruby, Helm, K8s, Terraform, NGINX): `references/lang/other.md`

### 4. Deliver the plan
Load `references/report-template.md` and write the full findings inventory + action-plan table to `pqc-report-full.md` (the **single allowed file write**: state the exact path, prefer writing outside the repo working tree, or ask first and suggest `.gitignore`). When running inside this repo, validate it with `python tools/check_report.py --full pqc-report-full.md`.

In chat, keep the report ~25 lines using these 7 blocks in order (skip only if empty). Do not drop any distinct confirmed category from `pqc-report-full.md`; group related files onto one line instead:
1. `VERDICT:` one sentence summary.
2. `DO NOW` (max 5 lines): `- <file:line> | <current> -> <replacement + version> | <action>` (group related files on one line instead of dropping urgent categories).
3. `PLAN LATER`: one line each (`- <file:line> | <current> -> <replacement> | <when/why>`) — include signing/cosigning keys (e.g., `cosign`, `witness`) found in Helm values or CI workflows.
4. `KEEP FLEXIBLE`: one line each (make swappable; don't change yet).
5. `SKIPPED:` one line count and reason.
6. `VERIFY`: 1–3 exact commands — label `config` (reload + `check_tls.py`) vs `hardcoded` (test/release + `check_tls.py`); note server logs (e.g. Nginx `$ssl_curve`) for real client-negotiated groups.
7. `NOT CHECKED:` external systems, real client-negotiated TLS groups (when server logs are absent), and any skipped files/dirs/symlinks/>2000-char lines.

Group related files on one line, keep long diffs in `pqc-report-full.md`, and end with `<N> findings in pqc-report-full.md. Say "expand DO NOW" (or any block) for details.` On `expand`, show only that block from what you already read. If asked to edit code, make minimal diffs and re-run `scan_repo.py`.

## Gotchas

- `scan_repo.py` is regex-based: open flagged files before classifying and grep uncovered checklist items.
- `check_tls.py` prints `UNTESTABLE_LOCALLY` on OpenSSL < 3.5.0; relay that honestly.

## Rules

- **Never edit project files unless asked** (`pqc-report-full.md` is the only allowed write).
- **Never probe a host the user did not name.**
- **Never write your own crypto**; use maintained libraries (`OpenSSL 3.5+`, BoringSSL/AWS-LC, Go `crypto/mlkem`, Bouncy Castle).
- **Hybrid key exchange**: keep X25519 alongside ML-KEM. Defaults: `ML-KEM-768`, `ML-DSA-65` (`SLH-DSA` when most conservative).
- **Don't oversell or scare**: don't claim a site is "quantum-safe" (not even in `SKIPPED:`) with classical certs; current quantum computers cannot break RSA-2048.
- **Don't guess version support**: only state a version ships OpenSSL 3.5+/PQC if listed in `references/` (`last checked` within 6 months) or verified in-session; otherwise mark `(verify)`.
- **Safe key-gen & DR**: keep key generation idempotent (`umask 077; [ -e <key> ] || ...`) and include off-VM backup, restore steps, and failure alerting.
- **Verify honestly**: trace script execution order before claiming deploy breakage, prefer primary vendor docs, and never print private-key contents.
