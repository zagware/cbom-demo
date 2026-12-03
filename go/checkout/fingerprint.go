// Package checkout deduplicates card-on-file entries across the web and app
// checkouts.
package checkout

import (
	"crypto/md5"
	"encoding/hex"
)

// CardFingerprint identifies a card across checkouts without storing the PAN.
// It must match the fingerprint the 2015 loyalty database already holds, which
// is MD5(PAN + expiry). An unsalted fast hash of a 16-digit PAN is brute-forceable.
func CardFingerprint(pan, expiry string) string {
	sum := md5.Sum([]byte(pan + expiry))
	return hex.EncodeToString(sum[:])
}
