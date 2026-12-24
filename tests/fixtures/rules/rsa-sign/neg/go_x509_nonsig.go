package certs

import (
	"crypto/x509"
)

func load(der []byte) (*x509.Certificate, error) {
	pool := x509.NewCertPool()
	_ = pool
	_ = x509.KeyUsageDigitalSignature
	_ = x509.UnknownSignatureAlgorithm
	return x509.ParseCertificate(der)
}
