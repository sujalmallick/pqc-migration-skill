package main

import "crypto/rsa"

func verify(pub *rsa.PublicKey, h, sig []byte) error {
    return rsa.VerifyPSS(pub, 0, h, sig, nil)
}
