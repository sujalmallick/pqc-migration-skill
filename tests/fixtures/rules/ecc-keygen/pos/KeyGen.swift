import CryptoKit
import Security

let signingKey = P256.Signing.PrivateKey()
let key = SecKeyCreateRandomKey([:] as CFDictionary, nil)
