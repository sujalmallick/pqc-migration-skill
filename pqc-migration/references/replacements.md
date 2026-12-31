# RSA/ECC to post-quantum: replacement guide

Verify current browser/CA/library support with a quick web search before stating it as fact.

## 1. What replaces what

| Today | Replace with | Standard | Priority |
|---|---|---|---|
| TLS RSA/ECDH KEX | Hybrid `X25519MLKEM768` (or `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`) | FIPS 203 | **Now** |
| RSA-OAEP / wrapping / ECIES | Hybrid KEM (ML-KEM-768 + X25519) + HKDF + AES-256-GCM (HPKE) | FIPS 203, SP 800-227 | **Now** |
| Backup KEM watch | HQC (NIST IR 8545; last checked: 2026-12-24, source: https://csrc.nist.gov/news/2025/hqc-announced-as-a-4th-round-selection) | NIST IR 8545 | Watch |
| Deadlines | NIST IR 8547 (Final): 2035 target; federal 2030/2031 (last checked: 2026-12-24, source: https://csrc.nist.gov/pubs/ir/8547/final) | NIST IR 8547 | Plan |
| SSH KEX | OpenSSH `mlkem768x25519-sha256` (9.9+, default 10.0+; last checked: 2026-12-08, source: https://www.openssh.com/txt/release-9.9, https://www.openssh.com/txt/release-10.0) | - | **Now** |
| TLS cert (RSA/ECDSA) | Keep; move to ML-DSA-65 when browsers/CAs support it | FIPS 204 | Stay agile |
| JWT `RS256` / `ES256` | Keep; make `alg` configurable for ML-DSA in JOSE/COSE | FIPS 204 | Plan |
| Code/firmware/doc signing | ML-DSA-65 or SLH-DSA (LMS/XMSS for firmware) | FIPS 204/205, SP 800-208 | **Plan soon** |
| AES-128 / SHA-256 | AES-256 (cheap) / SHA-384+ (optional) | - | Low |

Always pair classical + PQ for key exchange. Defaults: `ML-KEM-768`, `ML-DSA-65`.

## 2. Deployment recipes (TLS 1.3 required)

- **CDN/Cloudflare:** usually on at edge; check origin separately.
- **nginx** (OpenSSL 3.5+): `ssl_protocols TLSv1.2 TLSv1.3;` + `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`
- **Apache** (OpenSSL 3.5+): `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1`
- **Caddy / Go:** Go 1.24+ enables hybrid by default (last checked: 2026-12-08, source: https://go.dev/doc/go1.24); rebuild.
- **AWS ALB/NLB/CloudFront:** check AWS docs for current PQ TLS policy names.
- **Node.js:** check `node -p process.versions.openssl` (needs 3.5+) or terminate at nginx/CDN.
- **Java:** JDK 24+ ships ML-KEM/ML-DSA APIs (last checked: 2026-12-08, source: https://openjdk.org/jeps/496, https://openjdk.org/jeps/497); check release notes for hybrid TLS (verify).

## 3. Libraries (verify versions)

- **OpenSSL 3.5+:** ML-KEM, ML-DSA, SLH-DSA, hybrid TLS (last checked: 2026-12-08, source: https://github.com/openssl/openssl/releases/tag/openssl-3.5.0).
- **BoringSSL / AWS-LC:** Chrome/AWS; Rust `aws-lc-rs` + rustls (verify crate version).
- **Go:** stdlib `crypto/mlkem` (1.24+; last checked: 2026-12-08, source: https://go.dev/doc/go1.24).
- **Bouncy Castle** (Java/C#): ML-KEM, ML-DSA. **liboqs:** prototyping/check maturity before prod. Never write custom crypto.

## 4. Pitfalls

- **P-256 CA distrust (2027):** Windows (Feb 23, 2027) and Chrome/Edge (Mar 15, 2027) plan to reject P-256 CA chains (last checked: 2026-12-24, source: https://blog.cloudflare.com/pq-your-domain/). Check with `check_tls.py`.
- **MTCs:** Cloudflare ACME-first CA targeting early 2027 (last checked: 2026-12-24, source: https://blog.cloudflare.com/pq-ca-with-mtcs/).
- **Size & latency:** ML-KEM keys ~1 KB (vs 32 B X25519) can trip old middleboxes and add mobile p95 latency; ML-DSA sigs/keys are ~40x ECDSA. Test across networks and QUIC/HTTP/3 paths.
- **Hybrid & agility:** never drop the classical half or downgrade TLS; put algorithm names in config.
- **Backups & keys:** generate idempotently (`sudo sh -c 'umask 077; [ -e /path/to/backup.key ] || openssl rand -base64 32 > /path/to/backup.key'`), document off-VM backup + rebuild restore, alert on job failure, and weigh path exposure (same-region internal vs public).

## 5. Verification

- Live TLS: `python scripts/check_tls.py yourdomain.com` (OpenSSL 3.5+; last checked: 2026-12-11, source: https://github.com/openssl/openssl/releases/tag/openssl-3.5.0). Pass `--strict` in CI to fail with exit `3` on `UNTESTABLE_LOCALLY` (default exits `0`; `1` = `CLASSICAL_ONLY`/`NO_TLS13`/`ERROR`, takes precedence over `3`; `2` = usage/validation error).
- Manual: `openssl s_client -connect host:443 -tls1_3 -groups X25519MLKEM768 </dev/null` (expect `Negotiated TLS1.3 group: X25519MLKEM768`).
- Browser: Cloudflare Radar PQ check. Cert: `openssl x509 -in cert.pem -noout -text | grep -E "Public Key Algorithm|Signature Algorithm"`.
- Re-run `scripts/scan_repo.py`; justify or fix any remaining `HIGH`.
