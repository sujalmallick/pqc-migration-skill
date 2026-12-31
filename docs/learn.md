---
title: Learn PQC
description: Step-by-step beginner modules to learn post-quantum cryptography with simple examples, real configs, and quick checks.
---

# Learn PQC (Module by Module)

> **Status: In progress.** Modules 1–6 cover the basics; more beginner examples and deep-dive modules are still being added.

New to post-quantum cryptography? Start at **Module 1** and go top to bottom. Each module takes about 2 minutes and uses real examples from `pqc-migration-skill`.

| Module | Topic | Time |
| :--- | :--- | :--- |
| **[Module 1](#module-1-what-is-post-quantum-crypto)** | What is PQC & why care today? (HNDL) | 2 min |
| **[Module 2](#module-2-what-breaks-vs-what-stays-safe)** | What breaks vs what stays safe | 2 min |
| **[Module 3](#module-3-how-to-sort-findings-the-4-buckets)** | How to sort findings (the 4 buckets) | 2 min |
| **[Module 4](#module-4-fixing-tls-13-with-hybrid-pqc)** | Fixing TLS 1.3 with hybrid `X25519MLKEM768` | 2 min |
| **[Module 5](#module-5-scanning-your-first-repo)** | Scanning your first repo (walkthrough) | 2 min |
| **[Module 6](#module-6-ci-gates-reports-and-pqcignore)** | CI gates, reports & `.pqcignore` | 2 min |

---

## Module 1: What Is Post-Quantum Crypto?

**In plain English:**
Most lock-and-key math on the internet today (RSA, ECDSA, ECDH, DH, Ed25519) is hard for normal computers to crack — but a future large-scale quantum computer running **Shor's algorithm** could break it.

**Why care before quantum computers exist?**
Think of a locked box you send across the internet today:
1. An attacker records that encrypted box right now (**Harvest Now**).
2. Years later, a quantum computer unlocks it (**Decrypt Later**).

That threat is called **HNDL (Harvest Now, Decrypt Later)**. Anything that needs to stay secret for years (medical data, private keys, internal traffic, backups) matters **now**.

**Simple takeaway:**
Fix **encryption and key exchange** first, because stolen ciphertext stays readable forever. Signatures (like verifying who signed a request) mainly hurt once quantum computers actually exist — though `DSA` and pairing ECC are already flagged for immediate removal by the Dec 30, 2026 USG statement.

**Key dates (see [Limitations & Reference](limitations.md) for sources):**
- **Aug 2024:** NIST finalized `ML-KEM` (FIPS 203), `ML-DSA` (FIPS 204), and `SLH-DSA` (FIPS 205).
- **2027:** `<384`-bit ECC (`P-256`, `Ed25519`, `secp256k1`) deprecated now, disallowed after **Dec 31, 2027** ([NIST Transitions](https://csrc.nist.gov/projects/crypto-transitions/timelines), `last checked: 2026-12-31`).
- **2027 CA pinning watch:** Windows (Feb 23, 2027) and Chrome/Edge (Mar 15, 2027) plan to distrust P-256 CA chains (`last checked: 2026-12-24`, [Cloudflare](https://blog.cloudflare.com/pq-your-domain/)).

<details markdown="1">
<summary>Quick check: Does an attacker need a quantum computer today for HNDL?</summary>

**No.** They only need to **record** encrypted traffic today and wait until they can decrypt it later.

</details>

---

## Module 2: What Breaks vs What Stays Safe

**In plain English:**
A super common beginner mistake is panicking about **every** crypto function. Quantum computers do **not** break all cryptography equally.

- **Breaks (public-key crypto):** RSA, ECDSA, ECDH, DH, Ed25519, DSA, pairing ECC (`BLS12-381`, `BN254`).
- **Stays strong (symmetric & hashes):** `AES-256`, `SHA-256` / `SHA-384`, `HMAC`, `HS256`, `bcrypt`, `argon2`, `scrypt`.

**Simple example (Python):**

```python
# SAFE — Leave this alone (password / data hashing)
from hashlib import sha256
digest = sha256(b"hello").hexdigest()

# SAFE — Leave this alone (256-bit symmetric encryption)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
key = AESGCM.generate_key(bit_length=256)

# FLAGGED — Asymmetric encryption (HNDL risk)
from cryptography.hazmat.primitives.asymmetric import padding
ciphertext = public_key.encrypt(secret, padding.PKCS1v15())

# FLAGGED — RSA key generation (check how long the key lives)
from cryptography.hazmat.primitives.asymmetric import rsa
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
```

**Simple takeaway:**
If it's a **password hash** (`bcrypt`/`argon2`) or **symmetric encryption** (`AES-256-GCM`, `HS256`), skip it. Spend your time on **RSA, ECC, DH, and TLS**.

<details markdown="1">
<summary>Quick check: Your app uses <code>bcrypt</code> for passwords and <code>AES-256-GCM</code> for files. Should you rewrite them?</summary>

**No.** Neither is broken by Shor's algorithm. Leave them alone and focus on public-key crypto instead.

</details>

---

## Module 3: How to Sort Findings (The 4 Buckets)

**In plain English:**
Once you scan a repo, you don't want a scary list of 100 warnings with no order. `pqc-migration` sorts every finding into **4 simple buckets** (via `graph.score_finding()`):

| Bucket | Simple Question | Examples |
| :--- | :--- | :--- |
| **`DO NOW`** | Can attackers steal encrypted data today, or is it deprecated immediately? | `tls-protocols` (TLS 1.2-only), `kex-ecdh`, `tls-groups`, `rsa-encrypt`, `pgp-encrypt`, `pairing-ecc`, `deprecated-dh`, `dsa-keygen`, `dsa-sign` |
| **`PLAN LATER`** | Is it a long-lived key, signature, or cert pin for your roadmap? | `rsa-keygen`, `ecc-keygen`, `rsa-sign`, `tls-pinning` |
| **`KEEP FLEXIBLE`** | Does it expire quickly (like a login token)? | `jwt-sig` (`RS256`, `ES256`, `EdDSA`) |
| **`SKIPPED`** | Is it test/doc code, `INFO`, already PQ, or an operational lead? | `pqc-present`, `tls-groups-pq`, `backup-upload`, hits in `tests/` or `docs/` |

**Simple takeaway:**
Start with **`DO NOW`**, keep **`KEEP FLEXIBLE`** easy to swap later, and ignore **`SKIPPED`**.

<details markdown="1">
<summary>Quick check: Where does a <code>RS256</code> JWT go?</summary>

**`KEEP FLEXIBLE`.** JWTs are usually short-lived, so make the signing algorithm configurable instead of treating it like an urgent HNDL emergency.

</details>

---

## Module 4: Fixing TLS 1.3 with Hybrid PQC

**In plain English:**
**Hybrid** means combining the **old proven lock** (`X25519`) + the **new post-quantum lock** (`ML-KEM-768`) into **`X25519MLKEM768`**. Both must be broken to break the connection.

**Simple example (`nginx` with OpenSSL 3.5+):**

```nginx
# Before — flagged DO NOW (TLS 1.2 only, classical curve only)
ssl_protocols TLSv1.2;
ssl_ecdh_curve X25519;

# After — TLS 1.3 enabled, hybrid PQ first, classical fallback
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

**Simple example (`Apache` with OpenSSL 3.5+):**

```apache
# last checked: 2026-12-08, source: https://github.com/openssl/openssl/releases/tag/openssl-3.5.0
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1
```

**Other stacks:**
- **Go 1.24+:** hybrid `X25519MLKEM768` is on by default — rebuild with Go 1.24+ (`last checked: 2026-12-08`, [Go 1.24](https://go.dev/doc/go1.24)).
- **OpenSSH 9.9+:** `mlkem768x25519-sha256` (default in 10.0+, `last checked: 2026-12-08`, [OpenSSH 9.9](https://www.openssh.com/txt/release-9.9), [10.0](https://www.openssh.com/txt/release-10.0)).

**How to verify it (2 steps):**

```bash
# Step 1: Test live server (needs OpenSSL 3.5.0+; use --strict in CI to fail with exit 3 if older)
uvx pqc-migration-skill tls https://example.com:443

# Step 2: Check what real users actually negotiated from logs (counts only, no raw IPs)
uvx pqc-migration-skill tls-logs access.log
```

**Simple takeaway:**
A green `check_tls.py` probe proves **your server supports hybrid with that client** — not that certificates are post-quantum, and not what every user negotiated. Use `tls-logs` / `pqc-tls-logs` to measure real traffic.

<details markdown="1">
<summary>Quick check: You enabled <code>X25519MLKEM768</code> on nginx. Are you "quantum-safe"?</summary>

**No.** Only **key exchange** is hybrid. Your TLS certificates and signatures are still RSA/ECDSA until `ML-DSA` browser/CA support rolls out.

</details>

---

## Module 5: Scanning Your First Repo

Let's walk through the tiny 4-file sample repo built into this project ([`tests/fixtures/sample_repo/`](https://github.com/sujalmallick/pqc-migration-skill/tree/main/tests/fixtures/sample_repo)):

- `nginx.conf` — `ssl_protocols TLSv1.2;` and `ssl_ecdh_curve X25519;`
- `app.go` — `rsa.GenerateKey(nil, 2048)`
- `jwt.js` — `jwt.sign(p, k, { algorithm: 'RS256' });`
- `safe.py` — `from hashlib import sha256`

**Run the scan:**

```bash
uvx pqc-migration-skill scan tests/fixtures/sample_repo
```

**Read the output:**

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

**What to do for each file:**
1. **`nginx.conf`** → `DO NOW` (enable TLS 1.3 + `X25519MLKEM768`, see Module 4).
2. **`app.go`** → `PLAN LATER` (check if that 2048-bit RSA key is saved long-term).
3. **`jwt.js`** → `KEEP FLEXIBLE` (make the JWT algorithm configurable).
4. **`safe.py`** → Nothing to do (`sha256` wasn't flagged at all).

**Want language-specific guides?** Open yours on GitHub:
[Python](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/python.md) ·
[Node.js](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/node.md) ·
[Go](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/go.md) ·
[Rust](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/rust.md) ·
[Java](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/java.md) ·
[.NET](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/dotnet.md) ·
[Mobile](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/mobile.md) ·
[Other](https://github.com/sujalmallick/pqc-migration-skill/blob/main/pqc-migration/references/lang/other.md)

<details markdown="1">
<summary>Quick check: Why didn't <code>safe.py</code> show up in the scan output?</summary>

It only imports `sha256`, which is symmetric hashing and intentionally skipped so you don't get false alarms.

</details>

---

## Module 6: CI Gates, Reports & `.pqcignore`

**In plain English:**
Once you understand your scan, keep new problems from sneaking back into `main`.

**Export reports (one scan pass):**

```bash
# JSON, CycloneDX 1.6 CBOM, graph, SARIF, and offline HTML report all at once
pqc-scan . \
  --json-out out/pqc.json \
  --cbom-out out/cbom.json \
  --graph-out out/graph.mmd --graph-format mermaid \
  --sarif-out out/pqc.sarif \
  --html-out out/report.html
```

**Only fail CI on new issues:**

```bash
# Save what exists today
pqc-scan . --write-baseline .pqc-baseline.json

# Later, fail only if new HIGH findings are added
pqc-scan . --baseline .pqc-baseline.json --fail-on HIGH

# Or scan only files touched in a PR
pqc-scan . --diff origin/main --fail-on HIGH
```

**Ignore known false alarms (`.pqcignore`):**

Every line **must** end with `# <reason>` or `scan_repo.py` exits with code `2`:

```text
# Format: <glob-pattern> # <reason>
jwt.js # short-lived test fixture
legacy/isolated.conf # lab-only host scheduled for decommission
```

**Bonus tip:** `scan_repo.py` also inspects `.der`/`.cer`/`.crt` and PEM `CERTIFICATE` blocks offline without OpenSSL (and never parses private keys). For untrusted PRs, pass `--ignore-file <trusted_path>` outside the PR checkout.

<details markdown="1">
<summary>Quick check: What happens if you put <code>legacy.conf</code> in <code>.pqcignore</code> without <code># reason</code>?</summary>

The scan stops with **exit code `2`** — every ignore rule needs a reason so reviews stay transparent.

</details>

---

## Next Steps

- Run `uvx pqc-migration-skill scan .` on your own repo — see [Get Started](index.md).
- Check honest evaluation numbers in [Benchmarks](benchmarks.md).
- Look up every rule, flag, and exit code in [Limitations & Reference](limitations.md).
