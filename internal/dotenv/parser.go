package dotenv

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

var reKey = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// ValidKey reports whether key matches Segel's strict .env variable name grammar.
func ValidKey(key string) bool {
	return reKey.MatchString(key)
}

// Entry represents a single parsed KEY=VALUE entry and its 1-based line span.
type Entry struct {
	Key       string
	Value     string
	Line      int // 1-based starting line number
	EndLine   int // 1-based ending line number (inclusive)
}

// Parse parses a strict, zero-interpolation .env payload.
//   - Rejects NUL bytes and invalid UTF-8.
//   - Strips optional UTF-8 BOM and normalizes CRLF line endings.
//   - Supports blank lines, '#' full-line comments, optional 'export ' prefix
//     (space or tab only), strict POSIX keys, literal multiline single quotes,
//     multiline double quotes (allowing only \n, \r, \t, \", \\ escapes), and
//     trimmed unquoted values (with '#' starting an inline comment only after
//     whitespace).
//   - Never interpolates $VAR, ${VAR}, or $(...) and never prints secret values
//     in error messages.
//   - Rejects duplicate keys within the file.
func Parse(data []byte) ([]Entry, error) {
	if bytes.IndexByte(data, 0) >= 0 {
		return nil, errors.New(".env contains forbidden NUL byte")
	}
	if !utf8.Valid(data) {
		return nil, errors.New(".env is not valid UTF-8")
	}
	// Strip optional UTF-8 BOM.
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})

	// Normalize CRLF -> LF (preserving any lone CR inside quoted values if present).
	src := strings.ReplaceAll(string(data), "\r\n", "\n")

	var entries []Entry
	seen := make(map[string]int) // key -> first line number

	pos := 0
	line := 1
	n := len(src)

	for pos < n {
		// Skip horizontal whitespace at line start.
		for pos < n && (src[pos] == ' ' || src[pos] == '\t') {
			pos++
		}
		if pos >= n {
			break
		}
		// Blank line.
		if src[pos] == '\n' {
			pos++
			line++
			continue
		}
		// Full-line comment.
		if src[pos] == '#' {
			for pos < n && src[pos] != '\n' {
				pos++
			}
			if pos < n && src[pos] == '\n' {
				pos++
				line++
			}
			continue
		}

		startLine := line

		// Optional "export" prefix ONLY when followed by space or tab.
		if strings.HasPrefix(src[pos:], "export") && pos+6 < n && (src[pos+6] == ' ' || src[pos+6] == '\t') {
			pos += 6
			for pos < n && (src[pos] == ' ' || src[pos] == '\t') {
				pos++
			}
		}

		// Read key up to '=' or '\n'.
		keyStart := pos
		for pos < n && src[pos] != '=' && src[pos] != '\n' {
			pos++
		}
		if pos >= n || src[pos] != '=' {
			return nil, fmt.Errorf(".env line %d: expected KEY=VALUE assignment", startLine)
		}
		key := src[keyStart:pos]
		if !reKey.MatchString(key) {
			// Never echo raw invalid key text (may contain a wrapped secret fragment with '=').
			return nil, fmt.Errorf(".env line %d: invalid key name (must match ^[A-Za-z_][A-Za-z0-9_]*$)", startLine)
		}
		if prevLine, dup := seen[key]; dup {
			return nil, fmt.Errorf(".env line %d: duplicate key %q (first defined on line %d)", startLine, key, prevLine)
		}
		pos++ // consume '='

		// Skip leading spaces/tabs before checking for opening quote, while tracking
		// them in case the value is unquoted (trimmed anyway).
		for pos < n && (src[pos] == ' ' || src[pos] == '\t') {
			pos++
		}

		var val string
		switch {
		case pos >= n || src[pos] == '\n':
			val = ""
			if pos < n && src[pos] == '\n' {
				pos++
				line++
			}
		case src[pos] == '\'':
			// Single-quoted literal string (multiline, zero escapes).
			pos++ // consume opening '\''
			valStart := pos
			closed := false
			for pos < n {
				if src[pos] == '\'' {
					val = src[valStart:pos]
					pos++ // consume closing '\''
					closed = true
					break
				}
				if src[pos] == '\n' {
					line++
				}
				pos++
			}
			if !closed {
				return nil, fmt.Errorf(".env line %d: unclosed single-quoted value for key %q", startLine, key)
			}
			endLine := line
			if err := consumeTrailingComment(src, &pos, &line, key, endLine); err != nil {
				return nil, err
			}
			seen[key] = startLine
			entries = append(entries, Entry{Key: key, Value: val, Line: startLine, EndLine: endLine})
			continue

		case src[pos] == '"':
			// Double-quoted multiline string supporting ONLY \n, \r, \t, \", \\ escapes.
			pos++ // consume opening '"'
			var sb strings.Builder
			closed := false
			for pos < n {
				c := src[pos]
				if c == '"' {
					pos++
					closed = true
					break
				}
				if c == '\\' {
					if pos+1 >= n {
						return nil, fmt.Errorf(".env line %d: unterminated escape sequence in key %q", line, key)
					}
					next := src[pos+1]
					switch next {
					case 'n':
						sb.WriteByte('\n')
					case 'r':
						sb.WriteByte('\r')
					case 't':
						sb.WriteByte('\t')
					case '"':
						sb.WriteByte('"')
					case '\\':
						sb.WriteByte('\\')
					case '$':
						return nil, fmt.Errorf(".env line %d: unsupported escape \\$ in key %q (use single quotes or unescaped $ — Segel does not interpolate variables)", line, key)
					default:
						// Never echo the raw character from the secret value.
						return nil, fmt.Errorf(".env line %d: unsupported escape sequence in double-quoted value for key %q (only \\n, \\r, \\t, \\\", \\\\ are permitted)", line, key)
					}
					pos += 2
					continue
				}
				if c == '\n' {
					line++
				}
				sb.WriteByte(c)
				pos++
			}
			if !closed {
				return nil, fmt.Errorf(".env line %d: unclosed double-quoted value for key %q", startLine, key)
			}
			val = sb.String()
			endLine := line
			if err := consumeTrailingComment(src, &pos, &line, key, endLine); err != nil {
				return nil, err
			}
			seen[key] = startLine
			entries = append(entries, Entry{Key: key, Value: val, Line: startLine, EndLine: endLine})
			continue

		default:
			// Unquoted value: '#' starts an inline comment ONLY when preceded by space/tab.
			// Note: if '=' was followed by space/tab and then '#', pos already points at '#'!
			if src[pos] == '#' {
				// Check whether the character right before '#' was space/tab (inline comment)
				// vs '=' directly (KEY=#val -> value is "#val").
				if pos > 0 && (src[pos-1] == ' ' || src[pos-1] == '\t') {
					val = ""
					for pos < n && src[pos] != '\n' {
						pos++
					}
					if pos < n && src[pos] == '\n' {
						pos++
						line++
					}
					seen[key] = startLine
					entries = append(entries, Entry{Key: key, Value: val, Line: startLine, EndLine: startLine})
					continue
				}
			}

			valStart := pos
			valEnd := pos
			for pos < n && src[pos] != '\n' {
				if src[pos] == '#' && pos > valStart && (src[pos-1] == ' ' || src[pos-1] == '\t') {
					// Inline comment begins here; consume rest of line.
					for pos < n && src[pos] != '\n' {
						pos++
					}
					break
				}
				pos++
				valEnd = pos
			}
			val = strings.TrimRight(src[valStart:valEnd], " \t")
			if pos < n && src[pos] == '\n' {
				pos++
				line++
			}
		}

		seen[key] = startLine
		entries = append(entries, Entry{Key: key, Value: val, Line: startLine, EndLine: startLine})
	}

	return entries, nil
}

// consumeTrailingComment validates that only horizontal whitespace and an
// optional '# ...' comment appear after a closing quote before '\n' or EOF.
func consumeTrailingComment(src string, pos *int, line *int, key string, errLine int) error {
	n := len(src)
	hadSpace := false
	for *pos < n && (src[*pos] == ' ' || src[*pos] == '\t') {
		hadSpace = true
		*pos++
	}
	if *pos >= n {
		return nil
	}
	if src[*pos] == '\n' {
		*pos++
		*line++
		return nil
	}
	if src[*pos] == '#' && hadSpace {
		for *pos < n && src[*pos] != '\n' {
			*pos++
		}
		if *pos < n && src[*pos] == '\n' {
			*pos++
			*line++
		}
		return nil
	}
	return fmt.Errorf(".env line %d: unexpected trailing text after closing quote for key %q", errLine, key)
}

// ParseMultiple parses multiple named .env payloads in declaration order and
// rejects duplicate keys across files within the same environment.
func ParseMultiple(files []struct {
	Name string
	Data []byte
}) ([]Entry, error) {
	var all []Entry
	seen := make(map[string]string) // key -> file name
	for _, f := range files {
		entries, err := Parse(f.Data)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.Name, err)
		}
		for _, e := range entries {
			if prevFile, dup := seen[e.Key]; dup {
				return nil, fmt.Errorf("duplicate key %q in %s (already defined in %s)", e.Key, f.Name, prevFile)
			}
			seen[e.Key] = f.Name
			all = append(all, e)
		}
	}
	return all, nil
}
