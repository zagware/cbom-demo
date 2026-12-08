// Package wallet derives Ethereum deposit addresses for the treasury service.
package wallet

import (
	"encoding/hex"
	"errors"

	"golang.org/x/crypto/sha3"
)

// AddressFromPublicKey returns the 0x-prefixed Ethereum address of an
// uncompressed secp256k1 public key (65 bytes, leading 0x04).
//
// Ethereum uses the original Keccak-256 submission, not FIPS 202 SHA3-256: the
// padding differs, so sha3.New256 would give wrong addresses. NewLegacyKeccak256
// exists in x/crypto for exactly this.
func AddressFromPublicKey(pub []byte) (string, error) {
	if len(pub) != 65 || pub[0] != 0x04 {
		return "", errors.New("wallet: want an uncompressed secp256k1 public key")
	}
	h := sha3.NewLegacyKeccak256()
	h.Write(pub[1:])
	sum := h.Sum(nil)
	return "0x" + hex.EncodeToString(sum[12:]), nil
}
