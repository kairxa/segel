package crypto

import (
	"regexp"
	"strings"

	"filippo.io/age"
)

const (
	canonicalPQSecretKeyLen     = 77 // len("AGE-SECRET-KEY-PQ-1" + bech32 payload)
	canonicalX25519SecretKeyLen = 74 // len("AGE-SECRET-KEY-1" + bech32 payload)
)

var (
	rePrivateKeyPEM = regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY( BLOCK)?-----`)
	reAgeSecretCand = regexp.MustCompile(`(?i)AGE-SECRET-KEY-(?:PQ-)?1[0-9a-zA-Z]{50,120}`)
)

// ContainsPrivateKeyPEM returns true if s contains a PEM private key header
// (covering PKCS#8, RSA, EC, OPENSSH, DSA, and PGP PRIVATE KEY BLOCK).
func ContainsPrivateKeyPEM(s string) bool {
	return rePrivateKeyPEM.MatchString(s)
}

// ContainsValidAgeSecretKey scans s case-insensitively for valid age private
// keys (hybrid PQ or classical X25519), validating candidates with filippo.io/age's
// Bech32 checksum parsers so documentation examples never false-positive.
// Also retries exact canonical lengths (77/74) if a greedy match over-captures
// trailing alphanumeric characters.
func ContainsValidAgeSecretKey(s string) bool {
	matches := reAgeSecretCand.FindAllString(s, -1)
	for _, m := range matches {
		upper := strings.ToUpper(m)
		if isValidAgeSecretKey(upper) {
			return true
		}
		if strings.HasPrefix(upper, "AGE-SECRET-KEY-PQ-1") && len(upper) > canonicalPQSecretKeyLen {
			if isValidAgeSecretKey(upper[:canonicalPQSecretKeyLen]) {
				return true
			}
		} else if strings.HasPrefix(upper, "AGE-SECRET-KEY-1") && len(upper) > canonicalX25519SecretKeyLen {
			if isValidAgeSecretKey(upper[:canonicalX25519SecretKeyLen]) {
				return true
			}
		}
	}
	return false
}

func isValidAgeSecretKey(upper string) bool {
	if strings.HasPrefix(upper, "AGE-SECRET-KEY-PQ-1") {
		_, err := age.ParseHybridIdentity(upper)
		return err == nil
	}
	_, err := age.ParseX25519Identity(upper)
	return err == nil
}
