from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

# Signing/verification with PKCS1v15 must not trigger rsa-encrypt.
sig = private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())
public_key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
