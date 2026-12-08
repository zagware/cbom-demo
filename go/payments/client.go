// Package payments talks to the legacy acquirer gateway.
package payments

import (
	"crypto/des"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
)

// TLSConfig matches the acquirer's oldest supported endpoint.
func TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS10}
}

// PINBlockCipher encrypts PIN blocks with the acquirer's 3DES zone key.
func PINBlockCipher(key []byte) error {
	_, err := des.NewTripleDESCipher(key)
	return err
}

// SigningKey is the request-signing key the acquirer accepts.
func SigningKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 1024)
}
