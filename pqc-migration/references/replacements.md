# RSA/ECC to post-quantum: replacement guide

Contents: mapping table, deployment recipes, library notes, pitfalls, verification.

Support changes quickly. Before giving advice on browser, CA, or library support, do a
quick web search for the current state and tell the user what you verified.

## 1. What replaces what

| Today | Replace with | Standard | Priority |
|---|---|---|---|
| RSA/ECDH key exchange in TLS | Hybrid `X25519MLKEM768` (also `SecP256r1MLKEM768` / `SecP384r1MLKEM1024`) | FIPS 203 + IETF TLS hybrid | **Now** |
| RSA-OAEP / RSA key wrapping / ECIES | Hybrid KEM (ML-KEM-768 + X25519), derive key with HKDF, encrypt with AES-256-GCM (HPKE-style) | FIPS 203, SP 800-227 | **Now** |
| Backup KEM (standards watch) | HQC (4th-round backup KEM selection, NIST IR 8545; last checked: 2026-12-24, source: https://csrc.nist.gov/news/2025/hqc-announced-as-a-4th-round-selection) | NIST IR 8545 | Watch |
| Transition deadlines | NIST IR 8547 (Final): 2035 deprecation target; federal high-impact timelines 2030/2031 (last checked: 2026-12-24, source: https://csrc.nist.gov/pubs/ir/8547/final) | NIST IR 8547 | Plan |
| SSH key exchange | OpenSSH hybrid `mlkem768x25519-sha256` (supported in 9.9+, default in 10.0+; last checked: 2026-12-08, source: https://www.openssh.com/txt/release-9.9, https://www.openssh.com/txt/release-10.0) | - | **Now** (upgrade) |
| RSA/ECDSA TLS certificate | Keep for now. ML-DSA-65 later, once CAs and browsers support it | FIPS 204 | Wait, stay agile |
| JWT `RS256` / `ES256` | Keep, but make `alg` configurable. Move to ML-DSA in JOSE/COSE once finalized | FIPS 204 | Plan |
| Code signing, firmware, signed documents | ML-DSA-65, or SLH-DSA (hash-based, most conservative). LMS/XMSS for firmware | FIPS 204 / 205, SP 800-208 | **Plan soon** (long-lived) |
| AES-128 | AES-256 | - | Cheap upgrade |
| SHA-256 | Fine. Use SHA-384+ where long-term margin matters | - | Optional |

Rule of thumb: anything **confidential** that must stay secret for years is urgent
(attackers can record it now). Anything that is only **authentication** can wait until the
ecosystem supports it, but must be made *swappable* now.

Always use hybrids for key exchange (classical + PQ together) so you stay safe if either
algorithm is later broken. Default parameter sets: ML-KEM-768, ML-DSA-65.

## 2. Deployment recipes (TLS key exchange)

All need TLS 1.3 enabled.

- **Cloudflare / managed CDN**: usually already on at the edge. The origin connection may
  not be: check it separately.
- **nginx** (built against OpenSSL 3.5+): `ssl_protocols TLSv1.2 TLSv1.3;` and
  `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;`
- **Apache** (OpenSSL 3.5+): `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1`
- **Caddy / any Go server**: Go 1.24+ enables the hybrid by default (last checked: 2026-12-08, source: https://go.dev/doc/go1.24): just rebuild with a
  recent Go.
- **AWS ALB/NLB/CloudFront**: post-quantum TLS security policies exist. Look up the current
  policy names in the AWS docs, as they change.
- **Node.js**: check `node -p process.versions.openssl`. You need 3.5+ for hybrid groups.
  Often easiest to terminate TLS at nginx/CDN.
- **Java**: JDK 24+ ships ML-KEM/ML-DSA APIs (last checked: 2026-12-08, source: https://openjdk.org/jeps/496, https://openjdk.org/jeps/497). Check release notes for hybrid TLS support
  in your JDK (verify).

## 3. Library notes (verify versions)

- **OpenSSL 3.5+**: ML-KEM, ML-DSA, SLH-DSA, hybrid TLS groups (last checked: 2026-12-08, source: https://github.com/openssl/openssl/releases/tag/openssl-3.5.0). First choice for C/C++ stacks.
- **BoringSSL / AWS-LC**: used by Chrome / AWS. Rust via `aws-lc-rs` with rustls (verify crate version).
- **Go**: `crypto/mlkem` in the standard library (1.24+; last checked: 2026-12-08, source: https://go.dev/doc/go1.24).
- **Bouncy Castle**: Java/C# ML-KEM and ML-DSA.
- **liboqs** (Open Quantum Safe) and its language bindings: good for experiments and
  prototyping. Check maturity before production use.
- **Never implement the algorithms yourself.** Use a maintained, preferably FIPS-validated
  library.

## 4. Pitfalls

- **P-256 CA distrust (2027)**: Windows Trusted Root Program (Feb 23, 2027) and Chrome/Edge (Mar 15, 2027) plan to reject certificate chains containing P-256 CA keys (last checked: 2026-12-24, source: https://blog.cloudflare.com/pq-your-domain/). Check intermediate/root CAs with `check_tls.py`.
- **Web PKI / Merkle Tree Certificates (MTCs)**: Cloudflare is rolling out an ACME-first CA for MTCs targeting early 2027 (last checked: 2026-12-24, source: https://blog.cloudflare.com/pq-ca-with-mtcs/).
- **Bigger handshakes**: ML-KEM keys are ~1 KB vs 32 bytes for X25519. Some old
  middleboxes and firewalls break on large ClientHello messages. Test from several networks
  and watch for connection failures after rollout.
- **Mobile latency**: extra bytes cost more on slow links. Measure p95 handshake time.
- **Certificates are much bigger**: ML-DSA signatures and keys are ~40x ECDSA size, which is
  why certificate migration is the slow part. Don't promise a date.
- **HTTP/3 (QUIC)**: same hybrid groups apply: check UDP path and library support.
- **Don't drop the classical half** of a hybrid. Don't downgrade TLS versions to "fix" a
  test.
- **Crypto agility**: put algorithm names in config, not scattered through code, so the
  next swap is a config change.
- **Backups & key handling**:
  - Create symmetric backup keys idempotently so re-running never overwrites a key needed to decrypt old backups:
    `sudo sh -c 'umask 077; [ -e /path/to/backup.key ] || openssl rand -base64 32 > /path/to/backup.key'`
  - Document off-VM key backup and the VM-rebuild restore step (a rebuilt VM cannot decrypt existing backups without the key).
  - Add failure alerting to scheduled backup jobs so a missing key fails loudly instead of silently.
  - Check outbound path exposure before escalating priority: same-region cloud internal transfers are lower interception risk than public-internet traffic.

## 5. Verification

- Live server: `python scripts/check_tls.py yourdomain.com` (needs local OpenSSL 3.5+ to
  test the hybrid group; last checked: 2026-12-11, source: https://github.com/openssl/openssl/releases/tag/openssl-3.5.0).
- Handshake by hand (OpenSSL 3.5+):
  `openssl s_client -connect host:443 -tls1_3 -groups X25519MLKEM768 </dev/null`
  and look for `Negotiated TLS1.3 group: X25519MLKEM768`.
- Browser: Cloudflare Radar's post-quantum page shows whether your browser negotiates a
  PQ group.
- Certificate type: `openssl x509 -in cert.pem -noout -text | grep -E "Public Key Algorithm|Signature Algorithm"`
- Re-run `scripts/scan_repo.py` after changes. HIGH findings should go to zero or be
  explicitly justified.
