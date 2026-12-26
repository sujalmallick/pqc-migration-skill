package main

import (
	"crypto/rand"
	"crypto/rsa"
)

func decryptLegacy(priv *rsa.PrivateKey, ct []byte) ([]byte, error) {
	return rsa.DecryptPKCS1v15(rand.Reader, priv, ct)
}
