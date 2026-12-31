---
title: Learn PQC
description: Beginner-friendly guide to post-quantum cryptography (PQC) with real examples, triage buckets, TLS 1.3 hybrid configs, and self-check exercises.
---

# Learn Post-Quantum Cryptography

A practical, zero-jargon learning module built around the real code patterns and rules inside `pqc-migration-skill`. Every example below uses verified APIs, flags, and standards — no "quantum-safe" overclaims.

## 1. Why PQC Matters (HNDL in 60 Seconds)

Today's public-key cryptography (RSA, ECDSA, ECDH, DH, Ed25519) relies on math problems that a future large-scale quantum computer running **Shor's algorithm** can break.

You do **not** need a quantum computer to exist today to have a real risk. Attackers can record encrypted traffic now and decrypt it later once quantum hardware arrives — called **Harvest Now, Decrypt Later (HNDL)**.

| Crypto Type | Example Algorithms | Quantum Risk | What to Do |
| :--- | :--- | :--- | :--- |
| **Key exchange & encryption** (confidentiality) | TLS ECDH (`X25519`, `P-256`), RSA-OAEP, DH, PGP encrypt | **High today (HNDL)** — captured ciphertext stays secret-sensitive for years | Migrate **now** to hybrid `X25519MLKEM768` / ML-KEM-768 |
| **Long-lived signatures** | Code/firmware signing, internal CA roots, `DSA`, pairing ECC | **Plan / Immediate** — forged signatures hurt once quantum breaks exist; `DSA` and pairing ECC are urgent per USG Dec 30, 2026 | Move off `DSA`/pairing ECC immediately; plan `ML-DSA-65` / `SLH-DSA` |
| **Short-lived auth** | `RS256` / `ES256` JWTs, public TLS certs | **Lower immediate risk** — expires quickly, still needs agility | Keep `alg` configurable (`KEEP FLEXIBLE`) |
| **Symmetric & password hashing** | `AES-256`, `SHA-256/384`, `HMAC`, `HS256`, `bcrypt`, `argon2` | **Not broken by Shor's** (Grover's only halves effective search cost, so 256-bit stays strong) | **Skip** — do not rewrite these |

**Key deadlines (already verified in [Limitations & Reference](limitations.md)):**
- **NIST FIPS 203 / 204 / 205** (Aug 13, 2024): standardized `ML-KEM`, `ML-DSA`, and `SLH-DSA`.
- **NIST Transitions** ([timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines), `last checked: 2026-12-31`): `<384`-bit ECC (`P-256`, `Ed25519`, `secp256k1`) deprecated **now**, disallowed after **Dec 31, 2027**; RSA/`P-384`+ deprecated after **Dec 31, 2028**, generally disallowed after **Dec 31, 2032**.
- **EU Coordinated Roadmap** (Jun 23, 2025): inventories/CBOMs by end of **2026**, high-risk migrated by **2030**, medium-risk by **2035**.
- **P-256 CA distrust** (`last checked: 2026-12-24`, [Cloudflare](https://blog.cloudflare.com/pq-your-domain/)): Windows (Feb 23, 2027) and Chrome/Edge (Mar 15, 2027) plan to reject P-256 CA chains — check intermediate/root pinning early.

---

## 2. Vulnerable vs Safe Cheat Sheet

A common mistake when auditing a repo is treating **all** crypto as broken. Here is how to tell what matters:

```python
# SKIP (symmetric / hashing — not vulnerable to Shor's)
from hashlib import sha256
digest = sha256(b"hello").hexdigest()

# SKIP (symmetric authenticated encryption)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = AESGCM.generate_key(bit_length=256)

# FLAG — DO NOW (asymmetric encryption, vulnerable to HNDL)
from cryptography.hazmat.primitives.asymmetric import padding
ciphertext = public_key.encrypt(secret, padding.PKCS1v15())

# FLAG — PLAN LATER (RSA key generation, long-lived if persisted)
from cryptography.hazmat.primitives.asymmetric import rsa
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
```

| Pattern in Code | Scanner Rule | Should You Panic? |
| :--- | :--- | :--- |
| `sha256`, `AES-256-GCM`, `HS256`, `bcrypt`, `argon2` | *(none — skipped)* | No. Keep using them. |
| `ssl_ecdh_curve X25519;` or `ssl_protocols TLSv1.2;` | `kex-ecdh`, `tls-groups`, `tls-protocols` | Yes — HNDL risk (`DO NOW`). |
| `rsa.GenerateKey(rand.Reader, 2048)` | `rsa-keygen` | Check lifetime: short ephemeral = low; stored root/key = `PLAN LATER`. |
| `jwt.sign(p, k, { algorithm: 'RS256' })` | `jwt-sig` | No — make `alg` configurable (`KEEP FLEXIBLE`). |
| `DSA` (`dsa-keygen`, `dsa-sign`, `ssh-dss`), pairing ECC (`BLS12-381`, `BN254`) | `dsa-*`, `pairing-ecc` | Yes — flagged for immediate mitigation. |
| `X25519MLKEM768` configured properly | `tls-groups-pq` (`INFO`) | Good for key exchange — remember certs/signatures are still classical! |

---

## 3. How the 3+1 Triage Buckets Work

`pqc-migration` uses `graph.score_finding()` to group every finding into four plain-English buckets so teams fix confidentiality risks before wasting time on low-risk items.

| Bucket | Meaning | Real Examples |
| :--- | :--- | :--- |
| **`DO NOW`** | Confidentiality (`HNDL`) or USG immediate-mitigation rules (`HIGH` / `MEDIUM`) | `tls-protocols` (TLS 1.2-only), `kex-ecdh`, `tls-groups`, `rsa-encrypt`, `pgp-encrypt`, `pairing-ecc`, `deprecated-dh`, `dsa-keygen`, `dsa-sign` |
| **`PLAN LATER`** | Long-lived signatures, key generation, or inventory leads to put on your roadmap | `rsa-keygen`, `ecc-keygen`, `rsa-sign`, `tls-pinning` (check 2027 P-256 CA distrust) |
| **`KEEP FLEXIBLE`** | Short-lived auth tokens — avoid hardcoding algorithms | `jwt-sig` (`RS256`, `ES256`, `EdDSA`) |
| **`SKIPPED`** | Low-confidence, `INFO`, tests/docs/vendored code, already-PQ cues, or operational leads | `pqc-present`, `tls-groups-pq`, `backup-upload`, findings under `tests/` or `docs/` |

Notice the rule about **overclaiming**: even if a server negotiates `X25519MLKEM768`, **both** key exchange *and* signatures must be post-quantum before you can claim end-to-end post-quantum protection.

---

## 4. Hybrid TLS 1.3 (`X25519MLKEM768`)

Hybrid key exchange combines a classical algorithm (`X25519`) with a NIST-standardized PQ KEM (`ML-KEM-768`). If either algorithm stays unbroken, the key exchange remains protected.

### Before vs After — `nginx` (OpenSSL 3.5+)

```nginx
# Before (TLS 1.2 only, classical curve only — flagged DO NOW)
ssl_protocols TLSv1.2;
ssl_ecdh_curve X25519;

# After (TLS 1.3 enabled, hybrid PQ group first, classical fallback)
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

### Before vs After — `Apache` (OpenSSL 3.5+)

```apache
# After (last checked: 2026-12-08, source: https://github.com/openssl/openssl/releases/tag/openssl-3.5.0)
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1
```

### Verify Live Capability vs Real Client Traffic

```bash
# 1. Live probe (requires OpenSSL 3.5.0+; older OpenSSL prints UNTESTABLE_LOCALLY)
uvx pqc-migration-skill tls https://example.com:443

# In CI, fail with exit code 3 if local OpenSSL cannot test hybrid PQ
uvx pqc-migration-skill tls https://example.com:443 --strict

# 2. Offline check of real negotiated groups from server logs (prints counts only, no raw IPs)
uvx pqc-migration-skill tls-logs access.log
```

**Important caveat:** A passing `check_tls.py` result proves **server capability with the probing client only**. To see what percentage of real users actually negotiate `X25519MLKEM768`, check server logs with `tls-logs` / `pqc-tls-logs`.

### Go Servers & SSH

- **Go:** Go 1.24+ enables hybrid `X25519MLKEM768` by default (`last checked: 2026-12-08`, [Go 1.24 release notes](https://go.dev/doc/go1.24)) — rebuild with Go 1.24+ and avoid overriding `CurvePreferences` to classical-only.
- **OpenSSH:** OpenSSH 9.9+ supports `mlkem768x25519-sha256` (default in 10.0+, `last checked: 2026-12-08`, [OpenSSH 9.9](https://www.openssh.com/txt/release-9.9), [10.0](https://www.openssh.com/txt/release-10.0)).

---

## 5. App-Layer Crypto, Certificates & Pinning

Beyond TLS, check application code and mobile apps:

- **App-layer encryption (HNDL):** Replace standalone RSA-OAEP / ECIES with hybrid KEM (`ML-KEM-768` + `X25519`) + HKDF + `AES-256-GCM` (HPKE).
- **Go stdlib `crypto/mlkem`:** Go 1.24+ ships `crypto/mlkem` directly (`last checked: 2026-12-08`, [Go 1.24](https://go.dev/doc/go1.24)).
- **Java:** JDK 24+ ships ML-KEM and ML-DSA APIs ([JEP 496](https://openjdk.org/jeps/496), [JEP 497](https://openjdk.org/jeps/497), `last checked: 2026-12-08`).
- **Certificate pinning (`tls-pinning`):** Hardcoded P-256 intermediate/root pins can break un-updated mobile apps when Windows (Feb 23, 2027) and Chrome/Edge (Mar 15, 2027) distrust P-256 CA chains (`last checked: 2026-12-24`, [Cloudflare](https://blog.cloudflare.com/pq-your-domain/)).
- **Offline X.509 check:** `scan_repo.py` inspects `.der`, `.cer`, `.crt`, and PEM `CERTIFICATE` blocks automatically without OpenSSL and never parses private keys.

**Go deeper by language** (maintained in the repo so guides never duplicate):
- [Python](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/python.md) ·
  [Node.js](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/node.md) ·
  [Go](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/go.md) ·
  [Rust](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/rust.md) ·
  [Java](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/java.md) ·
  [.NET](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/dotnet.md) ·
  [Mobile](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/mobile.md) ·
  [Other languages](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/other.md)

See also [replacements.md](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/replacements.md) for deployment recipes and pitfalls (key sizes ~1 KB for ML-KEM vs 32 B X25519; ML-DSA signatures ~40x ECDSA).

---

## 6. Inventory, Reports & CI Gates

You can generate machine-readable artifacts, an offline HTML report, and incremental CI gates in **one scan pass**:

```bash
# Produce JSON, CycloneDX 1.6 CBOM, dependency graph, SARIF 2.1.0, and offline HTML together
pqc-scan . \
  --json-out out/pqc.json \
  --cbom-out out/cbom.json \
  --graph-out out/graph.mmd --graph-format mermaid \
  --sarif-out out/pqc.sarif \
  --html-out out/report.html

# Save a baseline on main, then fail CI only on newly introduced HIGH findings
pqc-scan . --write-baseline .pqc-baseline.json
pqc-scan . --baseline .pqc-baseline.json --fail-on HIGH

# Scan only files changed in your branch/PR
pqc-scan . --diff origin/main --fail-on HIGH
```

### Suppressing Known False Alarms with `.pqcignore`

Every rule line in `.pqcignore` (or `--ignore-file PATH`) **must** end with `# <reason>` or `scan_repo.py` exits with code `2`:

```text
# Format: <glob-pattern> # <reason>
jwt.js # short-lived internal test fixture
legacy/isolated.conf # lab-only host scheduled for decommission
```

For untrusted pull requests, pass `--ignore-file <trusted_path>` outside the PR checkout so a PR cannot silently suppress its own findings.

*(Note: when a config line already includes a hybrid PQ group like `X25519MLKEM768`, `scan_repo.py` automatically suppresses classical `kex-ecdh` and `tls-groups` warnings on that same line.)*

---

## 7. Walkthrough: `tests/fixtures/sample_repo`

The repo ships a 4-file sample project ([`tests/fixtures/sample_repo/`](https://github.com/sujalmallick/pqc-migration-skill/tree/main/tests/fixtures/sample_repo)):

- `nginx.conf`:
  ```nginx
  ssl_protocols TLSv1.2;
  ssl_ecdh_curve X25519;
  ```
- `app.go`:
  ```go
  package main
  func main() {
  	rsa.GenerateKey(nil, 2048)
  }
  ```
- `jwt.js`:
  ```js
  jwt.sign(p, k, { algorithm: 'RS256' });
  ```
- `safe.py`:
  ```python
  from hashlib import sha256
  ```

Running `uvx pqc-migration-skill scan tests/fixtures/sample_repo` produces:

```text
# PQC readiness scan

Files scanned: 4  |  Unique findings: 5  |  HIGH: 3  MEDIUM: 2  LOW: 0  INFO: 0

- **[HIGH] kex-ecdh** (infra:1): `nginx.conf:2`
- **[HIGH] tls-groups** (infra:1): `nginx.conf:2`
- **[HIGH] tls-protocols** (infra:1): `nginx.conf:1`
- **[MEDIUM] jwt-sig** (src:1): `jwt.js:1`
- **[MEDIUM] rsa-keygen** (src:1): `app.go:3`

_Heuristic scan: review each hit in context before acting._
```

**Why each line landed where it did:**
- `nginx.conf:1–2` → **`DO NOW`**: TLS 1.2-only and classical `X25519` expose traffic to HNDL.
- `app.go:3` → **`PLAN LATER`**: `rsa.GenerateKey` is flagged; verify whether the key is persisted long-term.
- `jwt.js:1` → **`KEEP FLEXIBLE`**: `RS256` JWTs expire quickly; keep algorithm configurable.
- `safe.py` → **No finding**: `sha256` is symmetric hashing and is intentionally ignored.

---

## Check Yourself (Quick Quiz)

Expand each card to check your answer:

<details markdown="1">
<summary>1. Your repo uses <code>bcrypt</code> for passwords and <code>AES-256-GCM</code> for database fields. Which bucket?</summary>

**None (`SKIPPED` / ignored).** Shor's algorithm does not break symmetric encryption (`AES-256`) or password hashes (`bcrypt`, `argon2`, `scrypt`). Focus on public-key crypto instead.

</details>

<details markdown="1">
<summary>2. Your nginx config has <code>ssl_protocols TLSv1.2 TLSv1.3;</code> and <code>ssl_ecdh_curve X25519MLKEM768:X25519;</code>. Are you "quantum-safe"?</summary>

**No.** That protects **key exchange** (assuming OpenSSL 3.5+ negotiates `X25519MLKEM768` with clients), not **certificates/signatures** — those remain RSA/ECDSA until `ML-DSA` CA/browser support lands. Always verify real traffic with `tls-logs` too.

</details>

<details markdown="1">
<summary>3. Your mobile app pins a P-256 intermediate CA certificate. Why is <code>tls-pinning</code> flagged?</summary>

Windows (Feb 23, 2027) and Chrome/Edge (Mar 15, 2027) plan to reject P-256 CA chains (`last checked: 2026-12-24`, [Cloudflare](https://blog.cloudflare.com/pq-your-domain/)). Hardcoded intermediate pins can cause outages if apps cannot rotate pins quickly.

</details>

<details markdown="1">
<summary>4. You run <code>pqc-check-tls</code> on an older machine with OpenSSL 3.0 and get exit code <code>0</code> with <code>UNTESTABLE_LOCALLY</code>. Did the server pass?</summary>

**No.** OpenSSL 3.0 cannot probe hybrid `X25519MLKEM768`. It returned `UNTESTABLE_LOCALLY` to avoid a false failure. Pass `--strict` in CI so it exits with code `3` instead of `0`, or test from an OpenSSL 3.5+ runner.

</details>

<details markdown="1">
<summary>5. Someone adds <code>legacy.conf</code> to <code>.pqcignore</code> with no <code># reason</code>. What happens?</summary>

`scan_repo.py` fails immediately with **exit code `2`** — every rule line in `.pqcignore` must document `# <reason>` so suppressions stay auditable.

</details>

---

Ready to run it on your own repo? Head back to [Get Started](index.md), check real evaluation numbers in [Benchmarks](benchmarks.md), or read the full rule list in [Limitations & Reference](limitations.md).
