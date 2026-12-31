from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

sig = private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())
public_key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
