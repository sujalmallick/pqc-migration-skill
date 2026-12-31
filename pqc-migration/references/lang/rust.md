# Rust PQC Reference

- **APIs to grep:** `rustls` (`ServerConfig`, `ClientConfig`, `CryptoProvider`, `kx_groups`), `native-tls`, `openssl` crate, `ring` (`agreement`, `signature`), `rsa`, `p256`/`p384`/`k256`, `x25519-dalek`, `ed25519-dalek`, `age`, `crypto_box`, `jsonwebtoken`, `josekit`, `rcgen`, `russh`.
- **High-signal false-negative traps:**
  - *Config overrides & TLS 1.3 disable:* `rustls` with `with_protocol_versions(&[&TLS12])`, `default-features = false` in `Cargo.toml` dropping `aws-lc-rs`/`prefer-post-quantum` in favor of `ring`, custom `CryptoProvider` pinning classical-only `kx_groups` (`X25519`, `SECP256R1`), `native-tls` linking system OpenSSL < 3.5, `openssl` crate `set_groups_list("X25519:P-256")` or `SslOptions::NO_TLSV1_3`.
  - *Key wrapping / encryption:* `rsa::Oaep`/`Pkcs1v15Encrypt`, `x25519_dalek`/`ring::agreement`/`p256::ecdh`, `crypto_box` (NaCl), `age` crate (`x25519::Recipient`), classical `hpke`, `josekit` JWE.
  - *Signing / attestation / internal CA:* `jsonwebtoken`/`josekit` (`RS*`/`ES*`/`PS*`/`EdDSA`), `ed25519_dalek`/`p256::ecdsa`/`k256`/`ring::signature`, `rcgen` (internal CA roots when `is_ca` set), `russh` KEX & host keys, `sigstore`/`tuf` (`tough`) attestation signing.
- **Quantum-vulnerable vs safe:**
  - *Do now:* `rustls` with `ring`-only provider or classical `kx_groups` / `TLS12`-only, `native-tls` on old OpenSSL, `x25519_dalek`/`ring::agreement`, `rsa::Oaep`/`age`/`crypto_box` encryption.
  - *Plan / Flexible:* `ed25519_dalek`, `p256::ecdsa`, `ring::signature`, asymmetric `jsonwebtoken` (`RS*`/`ES*`/`EdDSA`), `rcgen` internal CA/X.509 certs, `sigstore`/supply-chain signing.
  - *Safe (Skip):* `aes-gcm` (256-bit), `chacha20poly1305`, `sha2`, `hmac`, `hkdf`, `argon2`, `HS256`/`HS384`/`HS512` JWTs, and wire-protocol enum/test fixtures inside TLS libraries.
- **Replacements:**
  - TLS KEX: `rustls` with `aws-lc-rs` (default provider) or `rustls-post-quantum` supports `X25519MLKEM768` (verify exact `rustls`/`aws-lc-rs` crate versions and `Cargo.toml` features).
  - App KEM / Signatures (`ML-KEM`, `ML-DSA`, `SLH-DSA`): `ml-kem`, `ml-dsa`, `slh-dsa` (RustCrypto), or `aws-lc-rs`/`oqs` (verify crate audit & version).
