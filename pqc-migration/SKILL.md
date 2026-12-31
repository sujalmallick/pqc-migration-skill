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
   **Urgent: fix now.** Hybrid `X25519MLKEM768` in TLS is mostly a version/config change.
2. **Authentication** (certificates, JWT signatures, code signing): can only be forged
   *after* such a computer exists. **Less urgent**, but long-lived signatures (firmware,
   code signing, signed documents, internal CA roots) should be planned early. Public web
   certificates cannot move yet, because mainstream browsers don't support PQ certificates.
   Verify the current state with a quick search before stating this as fact.

Symmetric crypto (AES-256, SHA-2/3) is fine; don't flag it. AES-128 is not broken by Shor's algorithm either (lower Grover margin for long-lived confidentiality, not a `DO NOW`).

## Workflow

### 1. Inventory
Script paths are relative to this skill's folder (use the absolute path if elsewhere). Use `python` on Windows, `python3` elsewhere.
- **Skip `scripts/selftest.py`** if this skill version is already installed/verified here; run it only once on a new machine, after upgrading, or if scan output looks broken (if it fails, tell the user the scanner is unreliable).
- **Save turns & tokens:** do **not** read `scripts/*.py` source, `references/agent-setup.md`, or irrelevant per-language reference files listed below. Run `--help` if you need flags; spend turns reading actual flagged repo files and grepping uncovered checklist items.

Route `$ARGUMENTS` when invoked as a slash command:
- If `$ARGUMENTS` starts with a URL (`https://...`) or `host:port`, run `scripts/check_tls.py` on that target only.
- Otherwise extract only the leading repository path (default `.`) and any CLI flags, and run `scripts/scan_repo.py` on it. Treat trailing natural-language text (e.g., `"scan this make migration guide"`) as instructions — never pass free text as the path argument.

```bash
python scripts/scan_repo.py <repo_path>            # compact markdown report
python scripts/scan_repo.py <repo_path> --json     # full machine-readable output
```

If the repo has `.pqcignore`, every non-comment rule line must include a reason (`<pattern> # <reason>`); unreasoned lines fail the scan. In CI or on untrusted PRs, pass `--ignore-file <trusted_path>` so a PR cannot suppress findings via a repo-local `.pqcignore`.

If the user has a live site or API, also check it:

```bash
python scripts/check_tls.py example.com            # or host:port
python scripts/check_tls.py example.com --strict   # CI: exit 3 on UNTESTABLE_LOCALLY
```

`check_tls.py` needs local OpenSSL 3.5+ to test hybrid groups. On older OpenSSL it reports `UNTESTABLE_LOCALLY` while still reporting the classical handshake and certificate type (exit `0` by default; pass `--strict` in CI to exit `3`, distinct from `1` for `CLASSICAL_ONLY`/`NO_TLS13`/`ERROR` and `2` for usage/validation errors) — relay that honestly instead of claiming "not supported".

`scan_repo.py` is regex-based: **treat it as a starting point, not an exhaustive inventory.** Open flagged files and read context before classifying. Before writing `NOT CHECKED` or `DO NOW`, explicitly grep uncovered categories.

Complete this coverage checklist before reporting (grep each category or list it in `NOT CHECKED` if outside the repo):
- TLS termination & config overrides (curves, `maxVersion`, `OP_NO_TLSv1_3`, `GODEBUG`, CloudFront origin TLS)
- app JWT/signing, SAML, WebAuthn (note `ES256`/`EdDSA` use `<384`-bit curves)
- encryption/key wrapping (RSA-OAEP, ECDH, HPKE, `age`, `sealed-secrets`, `sops`, KMS wrapping, backups)
- SSH/PGP, **DSA** (`dsa-keygen`, `dsa-sign`, `ssh-dss`), **IPsec/VPN IKE DH groups** (`22`/`23`/`24`, RFC 5114, `modp1024`/`1536`), and **pairing-based ECC** (`BLS12-381`, `BN254`, `blst`, `py_ecc`, `gnark-crypto`)
- certificates & internal CA roots (`genCA`, `BasicConstraints(ca=True)`, `caBundle`)
- CI/release signing & attestation (`cosign`, `witness`, `gpg`, Sigstore, provenance)
- Helm and Kubernetes values (embedded keys, webhook mTLS, `enabled` flags)
- cert-manager (`Issuer`/`ClusterIssuer` algorithm, feature gates)
- third-party (CDN/LB, KMS/HSM, SaaS, mobile pinning, IoT/firmware, database/backup encryption)

### 2. Triage
Sort every confirmed finding into one bucket (aligned with the Dec. 30, 2026 USG Joint Statement & NIST accelerated timelines; see `references/replacements.md`):

| Bucket | What goes here | Action |
|---|---|---|
| **Do now** | TLS/SSH key exchange, RSA/ECDH-encrypted data or key wrapping, **DSA**, **deprecated DH / IKE groups 22/23/24**, **pairing-based ECC (BLS12-381, BN254)**, VPNs | Mitigate immediately (hybrid `X25519MLKEM768`, or `SecP384r1MLKEM1024` for CNSA 2.0 / NSS; or isolating controls) |
| **Plan** | **ECC `<384` bits** (`P-256`, `P-224`, `Ed25519`, `secp256k1` — deprecated NOW, disallowed after Dec 31, 2027), long-lived signatures (code/firmware/doc signing, internal CA roots), RSA / `P-384`+ (deprecated after Dec 31, 2028) | Move `<384`-bit ECC first (to PQC or interim `P-384`/`P-521` / CNSA 2.0) |
| **Stay agile** | Short-lived JWT signing (`RS256`), public TLS certificates (browsers lack PQ certs yet) | Make algorithm swappable; prioritize `ES256`/`EdDSA` (`<384`-bit) before `RS256` |
| **Ignore** | Symmetric crypto, hashing, test fixtures, vendored code | Note and skip |

Before assigning **Do now**, check **exposure / interception risk** (public internet vs. same-region cloud private networking) and **high-value asset status**: same-region internal links using classical TLS/ECDH may be lower urgency than internet-facing paths, while **DSA**, **deprecated IKE DH groups (22/23/24)**, and **pairing-based ECC** still require immediate mitigation or compensating controls.

Ask the user (once, briefly) only if it changes the plan: how long must this data stay secret, where is TLS terminated, are NSS/CNSA 2.0 requirements in scope, and is there PII (such as user email addresses) in outbound mail or backups?

### 3. Recommend replacements
Batch reads in one turn: load `references/replacements.md` and **only** the per-language reference file(s) below for languages detected in the repo (never load all of them):
- Go (`go.mod`, `*.go`): `references/lang/go.md`
- Python (`pyproject.toml`, `requirements*.txt`, `*.py`): `references/lang/python.md`
- Node/TS (`package.json`, `*.js`, `*.ts`): `references/lang/node.md`
- Java/JVM (`pom.xml`, `build.gradle*`, `*.java`, `*.kt`): `references/lang/java.md`
- .NET (`*.csproj`, `*.cs`): `references/lang/dotnet.md`
- Rust (`Cargo.toml`, `*.rs`): `references/lang/rust.md`
- Mobile / React Native (`react-native`, `expo`, `Podfile`, `Package.swift`, `*.swift`, `*.kt`): `references/lang/mobile.md`
- Other / Infra (C/C++, PHP, Ruby, Helm, K8s, Terraform, NGINX, CI): `references/lang/other.md`

Use them to give exact config lines or code changes for the user's actual stack, not generic advice.

### 4. Deliver the plan
Load `references/report-template.md` only now, and write the full findings inventory + action-plan table to `pqc-report-full.md` (the **single allowed file write**: state the exact path, prefer writing outside the repo working tree, or ask first and suggest `.gitignore`). When running inside this repo, validate it with `python tools/check_report.py --full pqc-report-full.md`.

In chat, target ~25 lines using these 7 blocks in order (skip only if empty). **Never silently drop a distinct confirmed category** from `pqc-report-full.md` (e.g., `witness`/`cosign`, Helm/CI signing keys, internal CA roots, encryption/key wrapping, cert-manager, SSH/PGP) just to hit 25 lines — group related paths onto one line instead, and allow the summary to run slightly past 25 lines if needed (stay within `tools/check_report.py`'s 45-line ceiling when validating in-repo):
1. `VERDICT:` one sentence summary.
2. `DO NOW` (max 5 lines): `- <file:line> | <current> -> <replacement + version> | <action>` (group related files on one line instead of dropping urgent categories).
3. `PLAN LATER`: one line per distinct category/fix (`- <file:line> | <current> -> <replacement> | <when/why>`) — always include signing/attestation keys (e.g., `cosign`, `witness`, `gpg`) and internal CA roots found in Helm values, code, or CI workflows.
4. `KEEP FLEXIBLE`: one line per category (make swappable; don't change yet).
5. `SKIPPED:` one line count and reason.
6. `VERIFY`: 1–3 exact commands — label `config` (reload + `check_tls.py`) vs `hardcoded` (test/release + `check_tls.py`); note server logs (e.g. Nginx `$ssl_curve`) for real client-negotiated groups.
7. `NOT CHECKED:` external systems, real client-negotiated TLS groups (when server logs are absent), and any skipped files/dirs/symlinks/>2000-char lines.

Keep long diffs in `pqc-report-full.md`, and end with `<N> findings in pqc-report-full.md. Say "expand DO NOW" (or any block) for details.` On `expand`, show only that block from what you already read. If asked to edit code, make minimal diffs and re-run `scan_repo.py`.

## Gotchas

- `scan_repo.py` is regex-based: open flagged files before classifying and grep uncovered checklist items.
- `check_tls.py` prints `UNTESTABLE_LOCALLY` on OpenSSL < 3.5.0 (exit `0` default; `--strict` exits `3`); relay that honestly.

## Rules

- **Never edit project files unless asked** (`pqc-report-full.md` is the only allowed write).
- **Never probe a host the user did not name.**
- **Never write your own crypto**; use maintained libraries (`OpenSSL 3.5+`, BoringSSL/AWS-LC, Go `crypto/mlkem`, Bouncy Castle).
- **Hybrid key exchange**: keep X25519 alongside ML-KEM. Defaults: `ML-KEM-768`, `ML-DSA-65` (`SLH-DSA` when most conservative).
- **Don't oversell or scare**: don't claim a site is "quantum-safe" (not even in `SKIPPED:`) with classical certs; current quantum computers cannot break RSA-2048.
- **Don't guess version support**: only state a version ships OpenSSL 3.5+/PQC if listed in `references/` (`last checked` within 6 months) or verified in-session; otherwise mark `(verify)`.
- **Safe key-gen & DR**: keep key generation idempotent (`umask 077; [ -e <key> ] || ...`) and include off-VM backup, restore steps, and failure alerting.
- **Verify honestly**: trace script execution order before claiming deploy breakage, prefer primary vendor docs, and never print private-key contents.
