# Java / JVM PQC Reference

- **APIs to grep:** `javax.net.ssl` (`SSLContext`, `SSLParameters`, `setEnabledProtocols`), `java.security` (`KeyPairGenerator`, `KeyAgreement`, `Signature`), `javax.crypto.Cipher` (`RSA/ECB/*`), `BouncyCastle` (`BCPQC`), `nimbus-jose-jwt`, `jjwt`.
- **Quantum-vulnerable vs safe:**
  - *Vulnerable (Do now):* `SSLContext.getInstance("TLSv1.2")` or `setNamedGroups` without ML-KEM, `KeyAgreement` (`ECDH`, `X25519`, `DH`), `Cipher.getInstance("RSA/...")` key wrapping.
  - *Vulnerable (Plan/Flexible):* `Signature.getInstance("SHA256withRSA" | "SHA256withECDSA" | "Ed25519")`, `KeyStore`/X.509 cert issuance, asymmetric JWTs.
  - *Safe (Ignore):* `AES/GCM/NoPadding` (256-bit), `HmacSHA256`, `SHA-256`/`512`, `BCrypt`/`Argon2`.
- **Replacements:**
  - TLS KEX: Java 24+ JCA includes ML-KEM/ML-DSA APIs (verify JDK version and JSSE hybrid `X25519MLKEM768` enablement); otherwise verify BouncyCastle JSSE/OpenSSL provider.
  - App KEM / Signatures (`ML-KEM`, `ML-DSA`, `SLH-DSA`): JDK 24+ `KEM` / `KeyPairGenerator.getInstance("ML-KEM" | "ML-DSA")` (verify) or BouncyCastle (`bcprov`, verify version).
