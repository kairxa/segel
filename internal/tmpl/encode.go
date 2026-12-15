package tmpl

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/dotenv"
)

// dotenvLength mirrors the quote choice and escapes in FormatValueDotenv.
func dotenvLength(val string) int64 {
	n := int64(len(val)) + 2
	if strings.ContainsAny(val, "'\r") {
		for i := 0; i < len(val); i++ {
			switch val[i] {
			case '\\', '"', '\n', '\r', '\t':
				n++
			}
		}
	}
	return n
}

const upperHex = "0123456789ABCDEF"

func control(r rune) bool {
	return r < 0x20 || r >= 0x7f && r <= 0x9f || r == 0x2028 || r == 0x2029
}

// quotedEscape returns an empty string for a rune that can be copied verbatim.
func quotedEscape(encoder string, r rune) string {
	switch r {
	case '"':
		return `\"`
	case '\\':
		return `\\`
	}
	if encoder != "yaml" {
		switch r {
		case '\b':
			return `\b`
		case '\t':
			return `\t`
		case '\n':
			return `\n`
		case '\f':
			return `\f`
		case '\r':
			return `\r`
		}
	}
	hex := upperHex
	switch encoder {
	case "json":
		if r >= 0x20 && r != 0x2028 && r != 0x2029 {
			return ""
		}
		hex = "0123456789abcdef"
	case "yaml":
		if !control(r) && r != 0xfeff && r != 0xfffe && r != 0xffff {
			return ""
		}
	case "toml":
		if r >= 0x20 && r != 0x7f {
			return ""
		}
	}
	return string([]byte{'\\', 'u', hex[r>>12], hex[r>>8&15], hex[r>>4&15], hex[r&15]})
}

// EncodeBounded checks expansion against the remaining output budget before
// each append. No diagnostic includes the value being encoded.
func EncodeBounded(key, encoder, val string, line, col int, remaining int64) ([]byte, bool, error) {
	if int64(len(val)) > remaining {
		return nil, false, crypto.ErrPayloadTooLarge
	}
	if encoder != "raw" && encoder != "base64" && strings.IndexByte(val, 0) >= 0 {
		return nil, false, fmt.Errorf("%d:%d: NUL in key %q", line, col, key)
	}
	switch encoder {
	case "json", "yaml", "toml", "dotenv":
		if !utf8.ValidString(val) {
			return nil, false, fmt.Errorf("%d:%d: invalid UTF-8 in key %q", line, col, key)
		}
	}
	switch encoder {
	case "":
		for _, r := range val {
			if control(r) {
				return nil, false, fmt.Errorf("%d:%d: control character in bare key %q", line, col, key)
			}
		}
		return []byte(val), false, nil
	case "raw":
		return []byte(val), false, nil
	case "dotenv":
		if dotenvLength(val) > remaining {
			return nil, false, crypto.ErrPayloadTooLarge
		}
		s, warn := dotenv.FormatValueDotenv(val)
		return []byte(s), warn, nil
	case "base64":
		n := base64.StdEncoding.EncodedLen(len(val))
		if n < 0 || int64(n) > remaining {
			return nil, false, crypto.ErrPayloadTooLarge
		}
		buf := make([]byte, n)
		base64.StdEncoding.Encode(buf, []byte(val))
		return buf, false, nil
	}

	buf := make([]byte, 0, min(int64(len(val))+2, remaining))
	put := func(s string) bool {
		if int64(len(s)) > remaining-int64(len(buf)) {
			clear(buf)
			return false
		}
		buf = append(buf, s...)
		return true
	}
	switch encoder {
	case "url":
		for i := 0; i < len(val); i++ {
			c := val[i]
			s := val[i : i+1]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~", c) >= 0) {
				s = string([]byte{'%', upperHex[c>>4], upperHex[c&15]})
			}
			if !put(s) {
				return nil, false, crypto.ErrPayloadTooLarge
			}
		}
	case "shell":
		if !put("'") {
			return nil, false, crypto.ErrPayloadTooLarge
		}
		for i := 0; i < len(val); i++ {
			s := val[i : i+1]
			if s == "'" {
				s = `'\''`
			}
			if !put(s) {
				return nil, false, crypto.ErrPayloadTooLarge
			}
		}
		if !put("'") {
			return nil, false, crypto.ErrPayloadTooLarge
		}
	case "json", "yaml", "toml":
		if !put(`"`) {
			return nil, false, crypto.ErrPayloadTooLarge
		}
		for i, r := range val {
			s := quotedEscape(encoder, r)
			if s == "" {
				s = val[i : i+utf8.RuneLen(r)]
			}
			if !put(s) {
				return nil, false, crypto.ErrPayloadTooLarge
			}
		}
		if !put(`"`) {
			return nil, false, crypto.ErrPayloadTooLarge
		}
	default:
		return nil, false, fmt.Errorf("%d:%d: unknown encoder for key %q", line, col, key)
	}
	return buf, false, nil
}
