# Rust PQC Reference

- **APIs to grep:** `rustls` (`ServerConfig`, `ClientConfig`, `crypto_provider`), `openssl` crate, `ring` (`agreement`, `signature`), `rsa`, `p256`/`p384`/`k256`, `x25519-dalek`, `ed25519-dalek`, `jsonwebtoken`.
- **Quantum-vulnerable vs safe:**
  - *Vulnerable (Do now):* `rustls` with classical-only `kx_groups` (`X25519`, `SECP256R1`), `x25519_dalek` / `ring::agreement` key exchange, `rsa::Oaep` encryption.
  - *Vulnerable (Plan/Flexible):* `ed25519_dalek`, `p256::ecdsa`, `ring::signature`, asymmetric `jsonwebtoken` (`RS*`/`ES*`/`EdDSA`), `rcgen` X.509 certs.
  - *Safe (Ignore):* `aes-gcm` (256-bit), `chacha20poly1305`, `sha2`, `hmac`, `argon2`.
- **Replacements:**
  - TLS KEX: `rustls` with `aws-lc-rs` (default provider) or `rustls-post-quantum` supports `X25519MLKEM768` (verify exact `rustls` / `aws-lc-rs` crate versions in `Cargo.toml`). When auditing a TLS library itself, separate wire-protocol enum/test fixtures from application configs.
  - App KEM / Signatures (`ML-KEM`, `ML-DSA`, `SLH-DSA`): `ml-kem`, `ml-dsa`, `slh-dsa` (RustCrypto), or `aws-lc-rs` / `oqs` (verify crate audit & version).
