package example

import (
	"crypto/ecdsa"
)

func marshalECDSAPublicKey(key *ecdsa.PublicKey) ([]byte, error) {
	e, err := key.ECDH()
	if err != nil {
		return nil, err
	}
	return e.Bytes(), nil
}
