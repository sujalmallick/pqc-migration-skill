package transport

import "crypto/tls"

func buildTLSConfig(curves []tls.CurveID) *tls.Config {
	cfg := &tls.Config{}
	for _, curveID := range curves {
		cfg.CurvePreferences = append(cfg.CurvePreferences, curveID)
	}
	if len(cfg.CurvePreferences) == 0 {
		return cfg
	}
	return cfg
}
