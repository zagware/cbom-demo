// Package edge configures the edge proxy's TLS.
package edge

import (
	"crypto/mlkem"
	"crypto/tls"
)

// TLSConfig prefers the hybrid ML-KEM key exchange.
func TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
	}
}

// NewKEM creates an ML-KEM-768 decapsulation key for the session broker.
func NewKEM() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}
