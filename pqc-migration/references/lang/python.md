# Python PQC Reference

- **APIs to grep:** `ssl.SSLContext`, `cryptography.hazmat.primitives.asymmetric` (`rsa`, `ec`, `dh`, `x25519`, `ed25519`), `Crypto.PublicKey` (`PyCryptodome`), `jwcrypto`, `pyjwt` (`jwt.encode`/`decode` with `RS*`/`ES*`/`PS*`/`EdDSA`), `paramiko`, `certifi`/`urllib3`.
- **Quantum-vulnerable vs safe:**
  - *Vulnerable (Do now):* `ssl.SSLContext` pinned to TLS 1.2 or classical ECDH groups, `rsa.encrypt`/`OAEP`, `ec.ECDH`, `x25519` key exchange.
  - *Vulnerable (Plan/Flexible):* RSA/ECDSA/Ed25519 signing, `jwcrypto`/`PyJWT` asymmetric JWTs, self-signed X.509 generation.
  - *Safe (Ignore):* `AESGCM`/`Fernet` (with 256-bit key), `HS256`, `hashlib.sha256`/`512`, `hmac`, `argon2`/`bcrypt`/`scrypt`.
- **Replacements:**
  - TLS KEX: TLS 1.3 `X25519MLKEM768` negotiation depends on the OpenSSL build Python links against — check with `python -c "import ssl; print(ssl.OPENSSL_VERSION)"` (needs OpenSSL 3.5+ and no `set_ecdh_curve`/`set_ciphers`/`OP_NO_TLSv1_3` downgrade).
  - App KEM / Signatures (`ML-KEM`, `ML-DSA`, `SLH-DSA`): `liboqs-python` or `cryptography` (51.0.0 adds ML-KEM/ML-DSA with OpenSSL 3.5+/AWS-LC/BoringSSL, X.509 ML-DSA per RFC 9881, and OpenSSL 4.1.1 wheels; last checked: 2026-12-24, source: https://cryptography.io/en/latest/changelog/).
