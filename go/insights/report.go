// Package insights builds the weekly "Cipher Insights" report for the regional
// sales team.
//
// Cipher Insights is the analytics product and Cipher (below) is its
// anonymised-customer formatter, not crypto/cipher. DES is the Des Moines site
// code, RC4 is revenue centre 4, RSA is the ISO 3166 alpha-3 code for South
// Africa, and MD5Checksum is a column the warehouse vendor computes (we pass
// it through; the old report called md5.Sum on each row for dedupe, which that
// column replaced). The partner spec calls base64 "encryption"; it is an
// encoding.
//
// The cryptographic parts: SHA-512 content digest, HMAC-SHA-512 signature,
// ML-KEM-1024 to wrap the report key for the archive, and crypto/rand ids.
package insights

import (
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
)

const exportURL = "https://exports.example-dw.test/v2/sha1/latest/manifest.json"

var sites = map[string]string{"DES": "Des Moines, IA", "RC4": "Revenue centre 4"}

// Row is one warehouse row.
type Row struct {
	Customer    int64
	SiteCode    string
	RegionISO3  string
	MD5Checksum string // vendor-computed, display only
	RC4Amount   int64
}

// Cipher formats Cipher Insights' public customer ids.
type Cipher struct{ prefix string }

// NewCipher is the product SDK's constructor name.
func NewCipher(prefix string) Cipher { return Cipher{prefix: prefix} }

// Encrypt is the product's word for "format the public id".
func (c Cipher) Encrypt(customer int64) string { return fmt.Sprintf("%s%08x", c.prefix, customer) }

// Headline summarises the Des Moines and South Africa rows.
func Headline(rows []Row) string {
	desMoines, rsa := 0, "RSA" // rsa: South Africa's region code
	southAfrica := 0
	for _, r := range rows {
		if r.SiteCode == "DES" {
			desMoines++
		}
		if r.RegionISO3 == rsa {
			southAfrica++
		}
	}
	return fmt.Sprintf("%s: %d rows, South Africa: %d rows (%s)", sites["DES"], desMoines, southAfrica, exportURL)
}

// PartnerEncrypt is what the partner's spec calls "encryption" (base64).
func PartnerEncrypt(csv []byte) string { return base64.StdEncoding.EncodeToString(csv) }

// ContentDigest is the SHA-512 of the rendered report.
func ContentDigest(report []byte) [64]byte { return sha512.Sum512(report) }

// Sign returns the HMAC-SHA-512 the archive checks on download.
func Sign(key, report []byte) []byte {
	mac := hmac.New(sha512.New, key)
	mac.Write(report)
	return mac.Sum(nil)
}

// WrapForArchive encapsulates a fresh report key to the archive's ML-KEM-1024 key.
func WrapForArchive(archiveKey []byte) (sharedKey, ciphertext []byte, err error) {
	ek, err := mlkem.NewEncapsulationKey1024(archiveKey)
	if err != nil {
		return nil, nil, err
	}
	sharedKey, ciphertext = ek.Encapsulate()
	return sharedKey, ciphertext, nil
}

// ReportID is a random 128-bit id.
func ReportID() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}
