# Python PQC Reference

- **APIs to grep:** `ssl.SSLContext`, `cryptography.hazmat.primitives.asymmetric` (`rsa`, `ec`, `dh`, `x25519`, `ed25519`), `Crypto.PublicKey` (`PyCryptodome`), `jwcrypto`, `authlib`, `pyjwt`, `python-jose`, `paramiko`, `asyncssh`, `urllib3`/`httpx`, `boto3` KMS.
- **High-signal false-negative traps:**
  - *Config overrides & TLS 1.3 disable:* `ssl.OP_NO_TLSv1_3`, `maximum_version = ssl.TLSVersion.TLSv1_2`, `ssl_version=ssl.PROTOCOL_TLSv1_2`, `set_ecdh_curve("prime256v1")`, `set_ciphers(...)` with `SECLEVEL=1`, `OPENSSL_CONF` group overrides, and custom `urllib3`/`requests`/`httpx` `SSLContext` adapters.
  - *Key wrapping / encryption:* `rsa.RSAPublicKey.encrypt` (`OAEP`/`PKCS1v15`), `ec.ECDH`, `x25519.X25519PrivateKey.exchange`, `PyCryptodome` `PKCS1_OAEP`/`PKCS1_v1_5`, `authlib`/`jwcrypto` JWE (`RSA-OAEP*`, `ECDH-ES*`), `python-gnupg`/`pgpy` backups, cloud KMS RSA wrapping (`RSAES_OAEP_*`).
  - *Signing / attestation / internal CA:* `pyjwt`/`authlib`/`python-jose` (`RS*`/`ES*`/`PS*`/`EdDSA`), `paramiko`/`asyncssh` host/user keys and KEX lists, `sigstore-python`/`tuf`/`in-toto` metadata signing, `x509.CertificateBuilder` with `BasicConstraints(ca=True)` (internal CA roots).
- **Quantum-vulnerable vs safe:**
  - *Do now:* TLS 1.2-only or classical `set_ecdh_curve` overrides, RSA/ECDH encryption or key wrapping, SSH KEX pinning classical curves, asymmetric backup encryption.
  - *Plan / Flexible:* RSA/ECDSA/Ed25519 signing, `jwcrypto`/`PyJWT`/`authlib` asymmetric JWTs, internal CA roots, release/attestation signing.
  - *Safe (Skip):* `AESGCM` (256-bit), `Fernet` (AES-128-CBC + HMAC-SHA256, symmetric — not a `DO NOW`), `HS256`/`HS384`/`HS512`, `itsdangerous` HMAC serializers, `hashlib`, `hmac`, `argon2`/`bcrypt`/`scrypt`, `certifi` public CA bundle (ecosystem-tracked).
- **Replacements:**
  - TLS KEX: TLS 1.3 `X25519MLKEM768` depends on the OpenSSL build Python links against — check `python -c "import ssl; print(ssl.OPENSSL_VERSION)"` (needs OpenSSL 3.5+ and no `set_ecdh_curve`/`OP_NO_TLSv1_3` downgrade).
  - App KEM / Signatures (`ML-KEM`, `ML-DSA`, `SLH-DSA`): `liboqs-python` or `cryptography` (51.0.0 adds ML-KEM/ML-DSA with OpenSSL 3.5+/AWS-LC/BoringSSL, X.509 ML-DSA per RFC 9881, and OpenSSL 4.1.1 wheels; last checked: 2026-12-24, source: https://cryptography.io/en/latest/changelog/).
