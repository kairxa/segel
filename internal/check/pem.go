package check

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"strings"

	"github.com/kairxa/segel/internal/crypto"
)

// IsPublicOnlyPEM returns true iff:
//   - data contains at least one valid PEM block;
//   - EVERY PEM block starts immediately at the detected `-----BEGIN <TYPE>-----`
//     line (no preamble skipped by encoding/pem.Decode!), has zero RFC 1421
//     headers (`len(block.Headers) == 0`), and cryptographically parses via
//     crypto/x509 as a public certificate or public key;
//   - all bytes outside PEM blocks are strictly whitespace or '#' comment lines
//     (and contain no private-key markers or valid age secret keys).
func IsPublicOnlyPEM(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	if crypto.ContainsPrivateKeyPEM(string(data)) || crypto.ContainsValidAgeSecretKey(string(data)) {
		return false
	}

	rest := data
	blockCount := 0
	for {
		beginIdx := bytes.Index(rest, []byte("-----BEGIN "))
		if beginIdx < 0 {
			if !isOnlyWhitespaceOrComments(rest) {
				return false
			}
			break
		}
		// Require `-----BEGIN ` to start at the beginning of a line.
		if beginIdx > 0 && rest[beginIdx-1] != '\n' {
			return false
		}
		if !isOnlyWhitespaceOrComments(rest[:beginIdx]) {
			return false
		}

		fromBegin := rest[beginIdx:]
		block, next := pem.Decode(fromBegin)
		if block == nil {
			return false
		}
		// Verify pem.Decode did NOT skip over any smuggled preamble between
		// beginIdx and the decoded block's actual header!
		expectedHeader := []byte("-----BEGIN " + block.Type + "-----")
		if !bytes.HasPrefix(fromBegin, expectedHeader) {
			return false
		}
		consumedLen := len(fromBegin) - len(next)
		if consumedLen <= len(expectedHeader) {
			return false
		}
		consumed := fromBegin[:consumedLen]
		if bytes.Index(consumed[len(expectedHeader):], []byte("-----BEGIN ")) >= 0 {
			return false
		}
		// Reject RFC 1421 PEM headers (could smuggle arbitrary secrets).
		if len(block.Headers) != 0 {
			return false
		}
		// Cryptographically validate the DER payload as a real public cert or public key.
		if !isValidPublicDER(block.Type, block.Bytes) {
			return false
		}

		blockCount++
		rest = next
	}
	return blockCount >= 1
}

func isValidPublicDER(blockType string, der []byte) bool {
	switch blockType {
	case "CERTIFICATE":
		_, err := x509.ParseCertificate(der)
		return err == nil
	case "PUBLIC KEY":
		_, err := x509.ParsePKIXPublicKey(der)
		return err == nil
	case "RSA PUBLIC KEY":
		_, err := x509.ParsePKCS1PublicKey(der)
		return err == nil
	case "EC PUBLIC KEY":
		_, err := x509.ParsePKIXPublicKey(der)
		return err == nil
	default:
		return false
	}
}

func isOnlyWhitespaceOrComments(b []byte) bool {
	for _, line := range strings.Split(string(b), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		return false
	}
	return true
}
