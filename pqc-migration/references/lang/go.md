# Go PQC Reference

- **APIs to grep:** `crypto/tls` (`Config`, `MinVersion`, `CurvePreferences`), `crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/ed25519`, `crypto/x509`, `golang.org/x/crypto/nacl/box`, `golang.org/x/crypto/ssh`, `circl/hpke`, `go-jose`.
- **Quantum-vulnerable vs safe:**
  - *Vulnerable (Do now):* TLS 1.2 or pinned classical `CurvePreferences` (`X25519`, `CurveP256`), `rsa.EncryptOAEP`/`PKCS1v15`, `ecdh`, `nacl/box`, classical SSH KEX, classical HPKE (`DHKEM(X25519)`).
  - *Vulnerable (Plan/Flexible):* `rsa.Sign*`, `ecdsa.Sign*`, `ed25519.Sign`, X.509 cert generation, `go-jose` `RS*/ES*/PS*/EdDSA`.
  - *Safe (Ignore):* `crypto/aes` (AES-256-GCM), `chacha20poly1305`, `crypto/sha256`/`512`, `crypto/hmac`, `hkdf`, `argon2`/`bcrypt`/`scrypt`.
- **Replacements:**
  - TLS KEX: Go 1.24+ (verified) enables hybrid `X25519MLKEM768` by default in TLS 1.3; remove classical `CurvePreferences` overrides or list `tls.X25519MLKEM768` first and set `MinVersion: tls.VersionTLS13` where compatible.
  - App KEM / HPKE: Go 1.24+ `crypto/mlkem` (verified); Go 1.26+ `crypto/hpke` / `circl` (verify exact hybrid KEM API in `go.mod` version).
  - Signatures: Go 1.27+ `crypto/mldsa` (verify); `SLH-DSA` via third-party/verify; keep `go-jose` agile (`kid`/`alg`) until RFC 9964 `ML-DSA` lands.
