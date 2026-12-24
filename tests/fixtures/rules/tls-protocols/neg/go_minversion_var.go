package options

type Legacy struct {
	TLSMinVersion uint16
}

func makeTLS(l Legacy) TLS {
	return TLS{
		MinVersion: l.TLSMinVersion,
	}
}
