package certs

import (
	"crypto/x509"
)

func template() *x509.Certificate {
	tmpl := &x509.Certificate{}
	tmpl.SignatureAlgorithm = x509.SHA256WithRSA
	_ = x509.ECDSAWithSHA384
	_ = x509.SHA256WithRSAPSS
	return tmpl
}
