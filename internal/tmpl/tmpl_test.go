package tmpl

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/dotenv"
)

func TestLinearForeignRuns(t *testing.T) {
	for _, src := range []string{
		strings.Repeat("{", 100_000), "{{" + strings.Repeat("-{", 100_000),
		strings.Repeat("{{ .Values.x }}{{! comment }}\n", 100_000),
		strings.Repeat("plain text", 200_000),
	} {
		tokens, n, err := Parse([]byte(src))
		if err != nil || n != 0 || len(tokens) != 1 || tokens[0].Kind != TokLiteral || string(tokens[0].Literal) != src {
			t.Fatalf("foreign input of length %d: %d tokens, %d directives, %v", len(src), len(tokens), n, err)
		}
	}
	if _, _, err := Parse([]byte(strings.Repeat("{-", 100_000) + "{{" + strings.Repeat("-{", 100_000) + " segel.K }}")); err == nil {
		t.Fatal("accepted malformed long opener")
	}
}

func TestParseAndRender(t *testing.T) {
	const prefix = `"prefix": "{{" {{! comment }} {{ .Values.x }} {{segel:foreign}}`
	src := prefix + "\n🙂{{! segel.K }}{{!segel_bad}}{{\tsegel.K\t| raw }}{{segel.EMPTY}}"
	tokens, n, err := Parse([]byte(src))
	if err != nil || n != 2 || len(tokens) != 3 {
		t.Fatalf("%+v, %d, %v", tokens, n, err)
	}
	if got := tokens[1].Directive; got != (Directive{Key: "K", Encoder: "raw", Line: 2, Col: 30}) {
		t.Fatalf("directive %+v", got)
	}
	values := map[string]string{"K": "{{ segel.NEXT }}", "NEXT": "recursive", "EMPTY": ""}
	want := prefix + "\n🙂{{ segel.K }}{{segel_bad}}{{ segel.NEXT }}"
	out, warnings, err := Render(tokens, values, int64(len(want)))
	if err != nil || string(out) != want || len(warnings) != 0 {
		t.Fatalf("%q %v %v", out, warnings, err)
	}
	if out, _, err := Render(tokens, values, int64(len(want)-1)); out != nil || !errors.Is(err, crypto.ErrPayloadTooLarge) {
		t.Fatalf("render overflow: %q, %v", out, err)
	}
}

func TestJSONClosingBrace(t *testing.T) {
	tokens, n, err := Parse([]byte(`{"k": {{ segel.K | json }}}`))
	if err != nil || n != 1 {
		t.Fatalf("JSON parse: %d directives, %v", n, err)
	}
	out, _, err := Render(tokens, map[string]string{"K": "value"}, 64)
	if err != nil || string(out) != `{"k": "value"}` {
		t.Fatalf("JSON render: %q, %v", out, err)
	}
}

func TestParseFailures(t *testing.T) {
	for _, bad := range []string{
		"{{- segel.K -}}", "{{{ segel.K }}}", "{{{- segel.K }}}", "{{{! segel.K }}}", "{{ segel_K }}",
		"{{ segel .K }}", "{{ segel.K", "{{! segel.K", "{{ segel.K\n}}", "{{! segel.K\r}}", "{{ segel.K {{ segel.X }} }}",
		"{{segel", "{{segel}}", "{{segel-}}", "{{segel9}}", "{{segelX}}", "{{segel.1}}", "{{segel. K}}",
		"{{segel.K|}}", "{{segel.K|raw|json}}", "{{segel.K|PRIVATE}}", "{{segel.K=PRIVATE}}",
	} {
		_, _, err := Parse([]byte("a\n界🌱" + bad))
		if err == nil || !strings.HasPrefix(err.Error(), "2:3:") || strings.Contains(err.Error(), "PRIVATE") || strings.Contains(err.Error(), "segel.") {
			t.Errorf("%q: %v", bad, err)
		}
	}
	for _, bad := range []string{"a\x00", "\xff"} {
		if _, _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestEncodeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		encoder, val, want string
		warn               bool
	}{
		{"", "aé🙂", "aé🙂", false},
		{"raw", "a\n\x00\xff", "a\n\x00\xff", false},
		{"json", "<>&🙂\"\\\b\f\n\r\t\x1f\u2028\u2029", `"<>&🙂\"\\\b\f\n\r\t\u001f\u2028\u2029"`, false},
		{"yaml", "é\"\\\t\r\n\x1f\x7f\u0080\u0085\u009f\u2028\u2029\ufeff\ufffe\uffff", `"é\"\\\u0009\u000D\u000A\u001F\u007F\u0080\u0085\u009F\u2028\u2029\uFEFF\uFFFE\uFFFF"`, false},
		{"toml", "é\"\\\b\t\n\f\r\x1e\x7f", `"é\"\\\b\t\n\f\r\u001E\u007F"`, false},
		{"url", "aZ09-._~ /?%+&=é", "aZ09-._~%20%2F%3F%25%2B%26%3D%C3%A9", false},
		{"shell", "ab'c\n", "'ab'\\''c\n'", false},
		{"dotenv", "a'$\n", `"a'$\n"`, true},
		{"dotenv", "$a", "'$a'", false},
		{"dotenv", "a\r$b", `"a\r$b"`, true},
		{"yaml", "🙂", `"🙂"`, false},
		{"toml", "🙂", `"🙂"`, false},
		{"base64", "\x00\xff", "AP8=", false},
	} {
		t.Run(tc.encoder, func(t *testing.T) {
			n := int64(len(tc.want))
			got, warn, err := EncodeBounded("K", tc.encoder, tc.val, 1, 2, n)
			if err != nil || string(got) != tc.want || warn != tc.warn {
				t.Fatalf("%q, %v, %v (want %q, %v)", got, warn, err, tc.want, tc.warn)
			}
			for _, limit := range []int64{0, n - 1} {
				if got, _, err := EncodeBounded("K", tc.encoder, tc.val, 1, 2, limit); got != nil || !errors.Is(err, crypto.ErrPayloadTooLarge) {
					t.Fatalf("overflow %d: %q %v", limit, got, err)
				}
			}
			body := "segel.K"
			if tc.encoder != "" {
				body += "|" + tc.encoder
			}
			tokens, _, err := Parse([]byte("a{{" + body + "}}b"))
			if err != nil {
				t.Fatal(err)
			}
			for _, limit := range []int64{n + 2, n + 1} {
				out, warnings, err := Render(tokens, map[string]string{"K": tc.val}, limit)
				if limit == n+2 {
					if err != nil || string(out) != "a"+tc.want+"b" || (len(warnings) > 0) != tc.warn {
						t.Fatalf("render %q %v %v", out, warnings, err)
					}
				} else if out != nil || !errors.Is(err, crypto.ErrPayloadTooLarge) {
					t.Fatalf("literal overflow: %q %v", out, err)
				}
			}
		})
	}
}

func TestInvalidValues(t *testing.T) {
	reject := func(encoder, val string) {
		t.Helper()
		got, _, err := EncodeBounded("K", encoder, "PRIVATE"+val, 3, 7, 1024)
		if got != nil || err == nil || strings.Contains(err.Error(), "PRIVATE") || !strings.Contains(err.Error(), "3:7") || !strings.Contains(err.Error(), "K") {
			t.Errorf("%s: %q %v", encoder, got, err)
		}
	}
	for r := rune(0); r <= 0x9f; r++ {
		if r < 32 || r >= 127 {
			reject("", string(r))
		}
	}
	reject("", "\u2028")
	reject("", "\u2029")
	for _, enc := range []string{"json", "yaml", "toml", "dotenv"} {
		reject(enc, "\xff")
	}
	for _, enc := range []string{"json", "yaml", "toml", "url", "shell", "dotenv"} {
		reject(enc, "\x00")
	}
}

func TestDotenvLength(t *testing.T) {
	rng := rand.New(rand.NewPCG(42, 17))
	alphabet := []rune("abc🦊é$'\"\\\t\n\r ")
	for range 5000 {
		var s strings.Builder
		for range rng.IntN(120) {
			s.WriteRune(alphabet[rng.IntN(len(alphabet))])
		}
		val := s.String()
		formatted, _ := dotenv.FormatValueDotenv(val)
		if got := dotenvLength(val); got != int64(len(formatted)) {
			t.Fatalf("%q: %d != %d", val, got, len(formatted))
		}
	}
}

func TestRenderFailureIsAtomic(t *testing.T) {
	tokens, _, err := Parse([]byte("{{segel.K}}\n {{segel.MISSING}}"))
	if err != nil {
		t.Fatal(err)
	}
	out, _, err := Render(tokens, map[string]string{"K": "PRIVATE"}, 1024)
	if err == nil || out != nil || !strings.Contains(err.Error(), "2:2") || !strings.Contains(err.Error(), "MISSING") || strings.Contains(err.Error(), "PRIVATE") {
		t.Fatalf("missing key: %q %v", out, err)
	}
	tokens, _, err = Parse(bytes.Repeat([]byte("{{segel.K|url}}"), 10000))
	if err != nil {
		t.Fatal(err)
	}
	out, _, err = Render(tokens, map[string]string{"K": strings.Repeat(" ", 1<<20)}, 1<<20)
	if out != nil || !errors.Is(err, crypto.ErrPayloadTooLarge) {
		t.Fatalf("expansion: %d %v", len(out), err)
	}
}
