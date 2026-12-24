package app

func setup(minVersion string) (uint16, error) {
	return ciphers.TLSVersion(minVersion)
}
