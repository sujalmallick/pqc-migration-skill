from cryptography.hazmat.primitives.asymmetric import padding

ct = public_key.encrypt(data, padding.PKCS1v15())
pt = private_key.decrypt(ct, padding.PKCS1v15())
