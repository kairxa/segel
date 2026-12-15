package tmpl

import (
	"fmt"

	"github.com/kairxa/segel/internal/crypto"
)

// Render never reparses substituted values or returns partial output.
func Render(tokens []Token, lookup map[string]string, maxBytes int64) ([]byte, []string, error) {
	var out []byte
	var warnings []string
	for _, token := range tokens {
		remaining := maxBytes - int64(len(out))
		if token.Kind == TokLiteral {
			if int64(len(token.Literal)) > remaining {
				clear(out)
				return nil, nil, crypto.ErrPayloadTooLarge
			}
			out = append(out, token.Literal...)
			continue
		}
		d := token.Directive
		value, ok := lookup[d.Key]
		if !ok {
			clear(out)
			return nil, nil, fmt.Errorf("%d:%d: missing key %q", d.Line, d.Col, d.Key)
		}
		encoded, warn, err := EncodeBounded(d.Key, d.Encoder, value, d.Line, d.Col, remaining)
		if err != nil {
			clear(out)
			return nil, nil, err
		}
		if warn {
			warnings = append(warnings, fmt.Sprintf("%d:%d: Docker Compose may interpolate '$' in double-quoted key %q", d.Line, d.Col, d.Key))
		}
		out = append(out, encoded...)
		clear(encoded)
	}
	return out, warnings, nil
}
