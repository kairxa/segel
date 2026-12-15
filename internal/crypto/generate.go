package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"strconv"
	"strings"
)

// GenerateSpec describes a secret format. Count measures random bytes except
// for alnum, where it measures output characters.
type GenerateSpec struct {
	Kind      string
	Count     int
	Canonical string
}

var errGenerateSpec = errors.New("invalid --generate spec (expected default, uuid, hex:16..1024, base64url:16..1024, base64:16..1024 or alnum:22..1024)")

func (s GenerateSpec) valid() bool {
	switch s.Kind {
	case "uuid":
		return s.Count == 16
	case "hex", "base64url", "base64":
		return s.Count >= 16 && s.Count <= 1024
	case "alnum":
		return s.Count >= 22 && s.Count <= 1024
	}
	return false
}

// ParseGenerateSpec never includes user input in an error.
func ParseGenerateSpec(raw string) (GenerateSpec, error) {
	switch raw {
	case "default":
		raw = "base64url:32"
	case "uuid":
		return GenerateSpec{Kind: "uuid", Count: 16, Canonical: "uuid"}, nil
	}
	kind, digits, ok := strings.Cut(raw, ":")
	if !ok || kind == "uuid" {
		return GenerateSpec{}, errGenerateSpec
	}
	// Explicit base 10 accepts only unsigned ASCII digits, including leading zeros.
	n, err := strconv.ParseUint(digits, 10, 16)
	spec := GenerateSpec{Kind: kind, Count: int(n)}
	if err != nil || !spec.valid() {
		return GenerateSpec{}, errGenerateSpec
	}
	spec.Canonical = kind + ":" + strconv.Itoa(spec.Count)
	return spec, nil
}

// GenerateSecret returns a fresh value. The caller should clear it after use.
func GenerateSecret(spec GenerateSpec) ([]byte, error) {
	if !spec.valid() {
		return nil, errGenerateSpec
	}
	if spec.Kind == "alnum" {
		return generateAlnum(rand.Reader, spec.Count)
	}

	rawBuf := make([]byte, spec.Count)
	defer clear(rawBuf)
	if _, err := io.ReadFull(rand.Reader, rawBuf); err != nil {
		return nil, err
	}
	switch spec.Kind {
	case "uuid":
		// RFC 9562 UUIDv4 is an identifier with 122 random bits. The
		// version and variant occupy the other six bits.
		rawBuf[6] = rawBuf[6]&0x0f | 0x40
		rawBuf[8] = rawBuf[8]&0x3f | 0x80
		out := []byte("00000000-0000-0000-0000-000000000000")
		hex.Encode(out[:8], rawBuf[:4])
		hex.Encode(out[9:13], rawBuf[4:6])
		hex.Encode(out[14:18], rawBuf[6:8])
		hex.Encode(out[19:23], rawBuf[8:10])
		hex.Encode(out[24:], rawBuf[10:])
		return out, nil
	case "hex":
		out := make([]byte, hex.EncodedLen(spec.Count))
		hex.Encode(out, rawBuf)
		return out, nil
	default:
		encoding := base64.RawURLEncoding
		if spec.Kind == "base64" {
			encoding = base64.StdEncoding
		}
		out := make([]byte, encoding.EncodedLen(spec.Count))
		encoding.Encode(out, rawBuf)
		return out, nil
	}
}

func generateAlnum(r io.Reader, count int) ([]byte, error) {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	const limit = 4 * len(alphabet) // 248, so every character has four preimages.
	rawBuf := make([]byte, count)
	defer clear(rawBuf)
	out := make([]byte, 0, count)
	for len(out) < count {
		batch := rawBuf[:count-len(out)]
		if _, err := io.ReadFull(r, batch); err != nil {
			clear(out)
			return nil, err
		}
		for _, b := range batch {
			if int(b) < limit {
				out = append(out, alphabet[int(b)%len(alphabet)])
			}
		}
	}
	return out, nil
}
