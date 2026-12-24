package auth

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
)

func signAll(ecPriv *ecdsa.PrivateKey, edPriv ed25519.PrivateKey, digest, msg []byte) {
	_, _, _ = ecdsa.Sign(rand.Reader, ecPriv, digest)
	_, _ = ecdsa.SignASN1(rand.Reader, ecPriv, digest)
	_ = ed25519.Sign(edPriv, msg)
}
