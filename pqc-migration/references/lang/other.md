# Other Languages & Infra PQC Reference (C/C++, PHP, Ruby, Helm/K8s/Terraform/NGINX)

- **APIs / directives to grep:**
  - *C/C++ / PHP / Ruby:* `EVP_PKEY_*`, `SSL_CTX_set1_groups_list`, `openssl_public_encrypt`, `OpenSSL::PKey::RSA`/`EC`, `rbnacl`.
  - *Infra / Helm / K8s / Terraform / CI:* `ssl_protocols`, `ssl_ecdh_curve`, `ssl_dhparam`, `curvePreferences`, `minVersion`, `ssl_policy`, `minimum_protocol_version`, `origin_ssl_protocols`, `genSelfSignedCert`, `cert-manager`, `cosign`, `gpg`, `ssh-keygen`, `authorized_keys`.
- **Quantum-vulnerable vs safe:**
  - *Vulnerable (Do now):* TLS 1.2-only policies (`ELBSecurityPolicy-TLS13-1-2-*` without PQ, `TLSv1.2_2021`), classical `curvePreferences` / `ssl_ecdh_curve` overrides, classical SSH KEX.
  - *Vulnerable (Plan/Flexible):* Helm/CI `gpg` or `cosign` release signing, `genSelfSignedCert` / `cert-manager` X.509 issuers, ACME/Gateway TLS certs, `auth_jwt`.
  - *Safe (Ignore):* `sha256sum`, `sha1sum` rollout-hash labels (non-security), symmetric `AES-256` DB keys.
- **Replacements:**
  - TLS KEX: OpenSSL 3.5+ (`Groups = X25519MLKEM768:X25519`, last checked: 2026-12-08, source: https://github.com/openssl/openssl/releases/tag/openssl-3.5.0), nginx with OpenSSL 3.5+ (verify nginx/OpenSSL build), Envoy/BoringSSL `X25519MLKEM768` (verify Envoy/BoringSSL version), AWS PQ TLS policies (verify current policy name).
  - Signatures (`ML-DSA`, `SLH-DSA`): OpenSSL 3.5+ supports `ML-DSA` and `SLH-DSA` (last checked: 2026-12-08, source: https://github.com/openssl/openssl/releases/tag/openssl-3.5.0); for Helm/K8s/WebPKI/CI, keep issuers/keys swappable until ecosystem support matures (for `cert-manager`, check `MLDSAPrivateKeys` feature gate and webhook TLS flags).
