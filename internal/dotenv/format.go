package dotenv

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// FormatValueDotenv formats a single value for .env export so that
// Parse(FormatDotenv(entries)) == entries always holds:
//   - Single-quotes values when no '\'' or '\r' is present (prevents Docker
//     Compose $ interpolation and handles multiline '\n' literally).
//   - Falls back to double-quoting with \\, \", \n, \r, \t escapes when '\''
//     or '\r' is present, returning warnDollar=true if '$' is also present.
func FormatValueDotenv(val string) (formatted string, warnDollar bool) {
	if !strings.ContainsAny(val, "'\r") {
		return "'" + val + "'", false
	}
	var sb strings.Builder
	sb.Grow(len(val) + 4)
	sb.WriteByte('"')
	for i := 0; i < len(val); i++ {
		switch val[i] {
		case '\\':
			sb.WriteString(`\\`)
		case '"':
			sb.WriteString(`\"`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case '\t':
			sb.WriteString(`\t`)
		default:
			sb.WriteByte(val[i])
		}
	}
	sb.WriteByte('"')
	return sb.String(), strings.ContainsRune(val, '$')
}

// FormatDotenv formats entries as a round-trip-safe .env file, returning any
// Docker Compose '$' interpolation warnings for double-quoted fallback values.
func FormatDotenv(entries []Entry) (string, []string) {
	var sb strings.Builder
	var warnings []string
	for _, e := range entries {
		fv, warn := FormatValueDotenv(e.Value)
		if warn {
			warnings = append(warnings, fmt.Sprintf("key %q was double-quoted (contains single quote or CR) and contains '$' — Docker Compose may interpolate '$'", e.Key))
		}
		sb.WriteString(e.Key)
		sb.WriteByte('=')
		sb.WriteString(fv)
		sb.WriteByte('\n')
	}
	return sb.String(), warnings
}

// FormatShell formats entries as POSIX shell export statements using strict
// single-quote escaping (' -> '\''), validating every key defensively so direct
// callers can never emit shell-injectable variable names.
func FormatShell(entries []Entry) (string, error) {
	var sb strings.Builder
	for _, e := range entries {
		if !reKey.MatchString(e.Key) {
			return "", fmt.Errorf("refusing to format invalid shell variable name %q", e.Key)
		}
		if strings.ContainsRune(e.Value, 0) {
			return "", fmt.Errorf("refusing to format shell variable %q containing NUL byte", e.Key)
		}
		sb.WriteString("export ")
		sb.WriteString(e.Key)
		sb.WriteString("='")
		sb.WriteString(strings.ReplaceAll(e.Value, "'", `'\''`))
		sb.WriteString("'\n")
	}
	return sb.String(), nil
}

// FormatJSON formats entries as a deterministic, sorted JSON object.
func FormatJSON(entries []Entry) ([]byte, error) {
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b Entry) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})
	m := make(map[string]string, len(sorted))
	for _, e := range sorted {
		m[e.Key] = e.Value
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(m); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
