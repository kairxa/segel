// Package tmpl parses and renders Segel's single-pass template language.
package tmpl

import (
	"bytes"
	"fmt"
	"unicode"
	"unicode/utf8"

	"github.com/kairxa/segel/internal/dotenv"
)

type TokenKind int

const (
	TokLiteral TokenKind = iota
	TokDirective
)

type Directive struct {
	Key, Encoder string
	Line, Col    int // 1-based rune positions
}

type Token struct {
	Kind      TokenKind
	Literal   []byte
	Directive Directive
}

func reserved(src []byte) bool {
	if !bytes.HasPrefix(src, []byte("segel")) {
		return false
	}
	if len(src) == len("segel") {
		return true
	}
	r, _ := utf8.DecodeRune(src[len("segel"):])
	return r == '.' || r == '_' || r == '}' || r == '-' ||
		unicode.IsSpace(r) || unicode.IsLetter(r) || unicode.IsNumber(r)
}

func parseDirective(body []byte, line, col int) (Directive, error) {
	d := Directive{Line: line, Col: col}
	rest, ok := bytes.CutPrefix(body, []byte("segel."))
	key, enc, hasEncoder := bytes.Cut(rest, []byte("|"))
	d.Key = string(bytes.TrimRight(key, " \t"))
	if !ok || !dotenv.ValidKey(d.Key) {
		return Directive{}, fmt.Errorf("%d:%d: malformed Segel directive", line, col)
	}
	if hasEncoder {
		d.Encoder = string(bytes.Trim(enc, " \t"))
		switch d.Encoder {
		case "raw", "json", "yaml", "toml", "url", "shell", "dotenv", "base64":
		default:
			return Directive{}, fmt.Errorf("%d:%d: invalid Segel encoder", line, col)
		}
	}
	return d, nil
}

// Parse returns coalesced tokens and the number of substitutions. Foreign
// delimiters never initiate a search for a closer or consume a later directive.
func Parse(src []byte) ([]Token, int, error) {
	if !utf8.Valid(src) || bytes.IndexByte(src, 0) >= 0 {
		return nil, 0, fmt.Errorf("template must be valid UTF-8 without NUL bytes")
	}
	var tokens []Token
	var literal []byte
	count, start := 0, 0
	flush := func(end int) {
		literal = append(literal, src[start:end]...)
		if len(literal) > 0 {
			tokens = append(tokens, Token{Kind: TokLiteral, Literal: literal})
			literal = nil
		}
	}
	line, col := 1, 1
	for i := 0; i < len(src); {
		if src[i] != '{' || i+1 == len(src) || src[i+1] != '{' {
			if src[i] == '\n' {
				line, col = line+1, 1
			} else if utf8.RuneStart(src[i]) {
				col++
			}
			i++
			continue
		}
		run := i + 2
		for run < len(src) && (src[run] == '{' || src[run] == '-') {
			run++
		}
		escape := run < len(src) && src[run] == '!'
		j := run
		if escape {
			j++
		}
		for j < len(src) && (src[j] == ' ' || src[j] == '\t') {
			j++
		}
		if !reserved(src[j:]) {
			col += j - i
			i = j
			continue
		}
		if run != i+2 {
			return nil, 0, fmt.Errorf("%d:%d: malformed Segel opening delimiter", line, col)
		}
		end := j
		for end+1 < len(src) && src[end] != '\n' && src[end] != '\r' && (src[end] != '}' || src[end+1] != '}') {
			end++
		}
		if end+1 >= len(src) || src[end] != '}' {
			return nil, 0, fmt.Errorf("%d:%d: unclosed Segel directive", line, col)
		}
		if escape {
			literal = append(literal, src[start:i+2]...)
			start = i + 3 // omit only the escape marker
		} else {
			d, err := parseDirective(src[j:end], line, col)
			if err != nil {
				return nil, 0, err
			}
			flush(i)
			tokens = append(tokens, Token{Kind: TokDirective, Directive: d})
			count++
			start = end + 2
		}
		col += utf8.RuneCount(src[i : end+2])
		i = end + 2
	}
	flush(len(src))
	return tokens, count, nil
}
