package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func TestGenerateSecret(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want GenerateSpec
		size int
	}{
		{"default", GenerateSpec{"base64url", 32, "base64url:32"}, 43},
		{"uuid", GenerateSpec{"uuid", 16, "uuid"}, 36},
		{"hex:16", GenerateSpec{"hex", 16, "hex:16"}, 32},
		{"hex:0016", GenerateSpec{"hex", 16, "hex:16"}, 32},
		{"base64url:32", GenerateSpec{"base64url", 32, "base64url:32"}, 43},
		{"base64:16", GenerateSpec{"base64", 16, "base64:16"}, 24},
		{"alnum:22", GenerateSpec{"alnum", 22, "alnum:22"}, 22},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			spec, err := ParseGenerateSpec(tc.raw)
			if err != nil || spec != tc.want {
				t.Fatalf("parsed %+v, %v, want %+v", spec, err, tc.want)
			}
			got, err := GenerateSecret(spec)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(got)
			got2, err := GenerateSecret(spec)
			if err != nil {
				t.Fatal(err)
			}
			defer clear(got2)
			if bytes.Equal(got, got2) {
				t.Fatal("two consecutive generated secrets were identical")
			}
			if len(got) != tc.size {
				t.Fatalf("output length %d, want %d", len(got), tc.size)
			}
			switch spec.Kind {
			case "hex":
				if !bytes.Equal(got, bytes.ToLower(got)) {
					t.Fatal("expected lowercase hex")
				}
				raw, err := hex.DecodeString(string(got))
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Equal(raw, make([]byte, len(raw))) {
					t.Fatal("decoded hex bytes were all zero")
				}
			case "base64", "base64url":
				enc := base64.StdEncoding
				if spec.Kind == "base64url" {
					enc = base64.RawURLEncoding
				}
				buf := make([]byte, enc.DecodedLen(len(got)))
				defer clear(buf)
				n, err := enc.Strict().Decode(buf, got)
				if err != nil || n != spec.Count {
					t.Fatalf("decoded %d bytes, want %d: %v", n, spec.Count, err)
				}
				if bytes.Equal(buf[:n], make([]byte, n)) {
					t.Fatal("decoded base64 bytes were all zero")
				}
			case "uuid":
				if !regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$").Match(got) {
					t.Fatal("invalid UUIDv4 format, version or variant")
				}
			case "alnum":
				if !regexp.MustCompile("^[a-zA-Z0-9]+$").Match(got) {
					t.Fatal("invalid alphanumeric character")
				}
			}
		})
	}
}

func TestGenerateSpecBounds(t *testing.T) {
	for _, kind := range []string{"hex", "base64url", "base64", "alnum"} {
		minimum := 16
		if kind == "alnum" {
			minimum = 22
		}
		for _, n := range []int{minimum - 1, minimum, 1024, 1025} {
			raw := fmt.Sprintf("%s:%d", kind, n)
			spec, err := ParseGenerateSpec(raw)
			if n < minimum || n > 1024 {
				if err == nil {
					t.Errorf("accepted %s", raw)
				}
				continue
			}
			if err != nil || spec.Count != n || spec.Kind != kind || spec.Canonical != raw {
				t.Fatalf("%s: got %+v, %v", raw, spec, err)
			}
			out, err := GenerateSecret(spec)
			if err != nil {
				t.Errorf("%s: %v", raw, err)
			}
			clear(out)
		}
	}
}

func TestGenerateSpecInvalidRedacted(t *testing.T) {
	const canary = "SECRET_CANARY_72d0"
	for _, raw := range []string{
		"", " ", "DEFAULT", "default:32", "uuid:16", "uuid:", " uuid", "uuid\n",
		"hex", "hex:", ":16", "HEX:16", "hex:0", "hex:+16", "hex:-16", "hex: 16",
		"hex:16 ", "hex:16\n", "hex:16:32", "hex:1_6", "hex:0x10", "hex:１６",
		"hex:65552", "base64:18446744073709551632", "base64url:16.0", "alnum:22\x00",
		canary, canary + ":16", "hex:" + canary, "base64:16:" + canary,
	} {
		spec, err := ParseGenerateSpec(raw)
		if err != errGenerateSpec || strings.Contains(err.Error(), canary) || spec != (GenerateSpec{}) {
			t.Errorf("expected zero spec and static redacted error for %q", raw)
		}
	}
	for _, spec := range []GenerateSpec{{}, {Kind: "hex", Count: -1}, {Kind: "uuid", Count: 15}, {Kind: "alnum", Count: 1025}} {
		if out, err := GenerateSecret(spec); err == nil || out != nil {
			t.Error("invalid GenerateSpec produced output")
		}
	}
}

func TestGenerateAlnumRejectionSampling(t *testing.T) {
	// Force all eight rejected bytes into the first batch, then supply each
	// accepted byte exactly once. Each character must occur exactly four times.
	input := make([]byte, 256)
	for i := range input {
		input[i] = byte(i + 248)
	}
	r := bytes.NewReader(input)
	out, err := generateAlnum(r, 248)
	if err != nil {
		t.Fatal(err)
	}
	if r.Len() != 0 || len(out) != 248 {
		t.Fatalf("got %d characters and %d unread bytes", len(out), r.Len())
	}
	for _, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789") {
		if bytes.Count(out, []byte{c}) != 4 {
			t.Errorf("expected four occurrences of %c", c)
		}
	}
	if partial, err := generateAlnum(bytes.NewReader(input[:248]), 248); err == nil || partial != nil {
		t.Fatal("returned partial secret after entropy source ran out")
	}
}
