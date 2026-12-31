// Unrelated .sign() / .verify() methods must not trigger rsa-sign.
const token = jwtClient.sign(payload);
const ok = authService.verify(token);
