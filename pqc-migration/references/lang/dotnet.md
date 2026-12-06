# .NET / C# PQC Reference

- **APIs to grep:** `System.Net.Security.SslStream`, `SslProtocols`, `System.Security.Cryptography` (`RSA`, `ECDsa`, `ECDiffieHellman`, `X509Certificate2`), `Microsoft.IdentityModel.Tokens` (`SecurityAlgorithms.Rsa*`, `Ecdsa*`).
- **Quantum-vulnerable vs safe:**
  - *Vulnerable (Do now):* `SslProtocols.Tls12` pinned without `Tls13`, `ECDiffieHellman` key agreement, `RSA.Encrypt` (`RSAEncryptionPadding.Oaep*`).
  - *Vulnerable (Plan/Flexible):* `RSA.SignData`, `ECDsa.SignData`, X.509 cert creation, asymmetric JWT signing (`RS256`, `ES256`).
  - *Safe (Ignore):* `AesGcm` (256-bit), `HMACSHA256`, `SHA256`, `Rfc2898DeriveBytes` (PBKDF2) / Argon2.
- **Replacements:**
  - TLS KEX: .NET relies on OS TLS (Windows Schannel / Linux OpenSSL 3.5+, verify OS support for `X25519MLKEM768`); avoid pinning `SslProtocols.Tls12` only.
  - App KEM / Signatures (`ML-KEM`, `ML-DSA`, `SLH-DSA`): .NET 10+ `MLKem`, `MLDsa`, `SlhDsa` in `System.Security.Cryptography` (verify exact SDK/OS support).
