// Command backup encrypts the nightly database dump to the offline recovery
// key with age (X25519 + ChaCha20-Poly1305) and authorises uploads to the
// backup bucket with a short-lived JWT from the ops API.
package main

import (
	"io"
	"os"

	"filippo.io/age"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/argon2"
)

func encryptDump(dst io.Writer, src io.Reader, recipient string) error {
	r, err := age.ParseX25519Recipient(recipient)
	if err != nil {
		return err
	}
	w, err := age.Encrypt(dst, r)
	if err != nil {
		return err
	}
	if _, err := io.Copy(w, src); err != nil {
		return err
	}
	return w.Close()
}

// uploadClaims reads the ops API token; the bucket proxy verifies it.
func uploadClaims(token string, key []byte) (jwt.MapClaims, error) {
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(token, claims, func(*jwt.Token) (any, error) { return key, nil },
		jwt.WithValidMethods([]string{"HS512"}))
	return claims, err
}

// operatorKey stretches the break-glass passphrase for the local key file.
func operatorKey(passphrase, salt []byte) []byte {
	return argon2.IDKey(passphrase, salt, 3, 64*1024, 4, 32)
}

func main() {
	if err := encryptDump(os.Stdout, os.Stdin, os.Getenv("BACKUP_RECIPIENT")); err != nil {
		os.Exit(1)
	}
}
