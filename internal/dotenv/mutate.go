package dotenv

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// SetKey performs a layout-preserving upsert of key=value in a raw .env file:
//   - Validates key against ValidKey and rejects NUL bytes / invalid UTF-8 in value
//     (never echoing value in error messages).
//   - Preserves existing comments, blank lines, ordering, unrelated entries, and
//     any `export ` / `export\t` prefix on a replaced key's start line (inline
//     comments on the replaced line itself are dropped).
//   - Returns changed=false with the original bytes untouched if key already has
//     the exact same value.
//   - Enforces the semantic post-check invariant that Parse(updated) differs from
//     Parse(raw) ONLY on key (fail closed on any layout bug!).
func SetKey(raw []byte, key, value string) (updated []byte, warnDollar bool, changed bool, err error) {
	if !ValidKey(key) {
		return nil, false, false, fmt.Errorf("invalid environment variable name %q (must match ^[A-Za-z_][A-Za-z0-9_]*$)", key)
	}
	if strings.ContainsRune(value, 0) {
		return nil, false, false, fmt.Errorf("value for %q contains NUL byte (forbidden)", key)
	}
	if !utf8.ValidString(value) {
		return nil, false, false, fmt.Errorf("value for %q is not valid UTF-8", key)
	}

	oldEntries, err := Parse(raw)
	if err != nil {
		return nil, false, false, fmt.Errorf("parse existing .env: %w", err)
	}

	var target *Entry
	for i := range oldEntries {
		if oldEntries[i].Key == key {
			target = &oldEntries[i]
			break
		}
	}
	if target != nil && target.Value == value {
		return raw, false, false, nil
	}

	// Normalize BOM + CRLF identically to Parse / Merge3Way so Entry.Line/EndLine align 1:1.
	hasBOM := strings.HasPrefix(string(raw), "\xEF\xBB\xBF")
	norm := strings.ReplaceAll(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"), "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	formattedVal, warnDollar := FormatValueDotenv(value)

	var outLines []string
	if target != nil {
		// Preserve leading `export ` / `export\t` (and leading whitespace) if present on the original start line.
		prefix := extractExportPrefix(lines[target.Line-1])
		newLine := prefix + key + "=" + formattedVal

		outLines = make([]string, 0, len(lines)-(target.EndLine-target.Line))
		outLines = append(outLines, lines[:target.Line-1]...)
		outLines = append(outLines, newLine)
		outLines = append(outLines, lines[target.EndLine:]...)
	} else {
		outLines = make([]string, 0, len(lines)+1)
		outLines = append(outLines, lines...)
		outLines = append(outLines, key+"="+formattedVal)
	}

	var sb strings.Builder
	if hasBOM {
		sb.WriteString("\xEF\xBB\xBF")
	}
	sb.WriteString(strings.Join(outLines, "\n"))
	sb.WriteByte('\n')
	out := []byte(sb.String())

	// Mandatory semantic invariant: Parse(out) MUST differ from oldEntries ONLY on `key`!
	newEntries, err := Parse(out)
	if err != nil {
		clear(out)
		return nil, false, false, fmt.Errorf("internal invariant violation: rewritten .env failed Parse: %w", err)
	}
	diffs := Diff(oldEntries, newEntries)
	expectedOp := DiffAdded
	if target != nil {
		expectedOp = DiffModified
	}
	if len(diffs) != 1 || diffs[0].Op != expectedOp || diffs[0].Key != key || diffs[0].NewValue != value {
		clear(out)
		return nil, false, false, errors.New("internal invariant violation: SetKey modified unexpected keys")
	}
	return out, warnDollar, true, nil
}

// UnsetKey removes key (spanning Line..EndLine inclusive, handling multiline
// values cleanly) while preserving all comments, blank lines, and other entries.
// Enforces the semantic post-check invariant that Parse(updated) differs from
// Parse(raw) ONLY by removing key.
func UnsetKey(raw []byte, key string) (updated []byte, found bool, err error) {
	if !ValidKey(key) {
		return nil, false, fmt.Errorf("invalid environment variable name %q", key)
	}
	oldEntries, err := Parse(raw)
	if err != nil {
		return nil, false, fmt.Errorf("parse existing .env: %w", err)
	}
	var target *Entry
	for i := range oldEntries {
		if oldEntries[i].Key == key {
			target = &oldEntries[i]
			break
		}
	}
	if target == nil {
		return raw, false, nil
	}

	hasBOM := strings.HasPrefix(string(raw), "\xEF\xBB\xBF")
	norm := strings.ReplaceAll(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"), "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	outLines := make([]string, 0, len(lines))
	outLines = append(outLines, lines[:target.Line-1]...)
	outLines = append(outLines, lines[target.EndLine:]...)

	var sb strings.Builder
	if hasBOM && len(outLines) > 0 {
		sb.WriteString("\xEF\xBB\xBF")
	}
	if len(outLines) > 0 {
		sb.WriteString(strings.Join(outLines, "\n"))
		sb.WriteByte('\n')
	}
	out := []byte(sb.String())

	newEntries, err := Parse(out)
	if err != nil {
		clear(out)
		return nil, false, fmt.Errorf("internal invariant violation: rewritten .env failed Parse: %w", err)
	}
	diffs := Diff(oldEntries, newEntries)
	if len(diffs) != 1 || diffs[0].Key != key || diffs[0].Op != DiffRemoved {
		clear(out)
		return nil, false, errors.New("internal invariant violation: UnsetKey modified unexpected keys")
	}
	return out, true, nil
}

// SyncExample updates an existing plaintext `.env.example` (or generates a new
// one when existingExample is empty) to match sourceKeys:
//   - NEVER accepts or copies comments or values from encrypted secret files!
//   - Preserves existing comments, blank lines, and safe placeholder values in
//     existingExample for every key still present in sourceKeys.
//   - Removes deleted keys across their full Line..EndLine span.
//   - Appends newly added keys as `KEY=` in deterministic sourceKeys order.
func SyncExample(existingExample []byte, sourceKeys []string) (updated []byte, added []string, removed []string, err error) {
	sourceSet := make(map[string]struct{}, len(sourceKeys))
	dedupSource := make([]string, 0, len(sourceKeys))
	for _, k := range sourceKeys {
		if !ValidKey(k) {
			return nil, nil, nil, fmt.Errorf("invalid source key %q", k)
		}
		if _, dup := sourceSet[k]; !dup {
			sourceSet[k] = struct{}{}
			dedupSource = append(dedupSource, k)
		}
	}

	if len(existingExample) == 0 {
		var sb strings.Builder
		sb.WriteString("# Generated by `segel env sync-example` — do not commit real secret values here.\n")
		for _, k := range dedupSource {
			sb.WriteString(k)
			sb.WriteString("=\n")
			added = append(added, k)
		}
		return []byte(sb.String()), added, nil, nil
	}

	oldEntries, err := Parse(existingExample)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("parse existing example file: %w", err)
	}

	hasBOM := strings.HasPrefix(string(existingExample), "\xEF\xBB\xBF")
	norm := strings.ReplaceAll(strings.TrimPrefix(string(existingExample), "\xEF\xBB\xBF"), "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}

	byStart := make(map[int]Entry, len(oldEntries))
	keptSet := make(map[string]struct{}, len(oldEntries))
	for _, e := range oldEntries {
		byStart[e.Line] = e
	}

	var outLines []string
	for idx := 0; idx < len(lines); {
		lineNum := idx + 1
		e, isEntry := byStart[lineNum]
		if !isEntry {
			outLines = append(outLines, lines[idx])
			idx++
			continue
		}
		idx = e.EndLine
		if _, stillPresent := sourceSet[e.Key]; stillPresent {
			outLines = append(outLines, lines[e.Line-1:e.EndLine]...)
			keptSet[e.Key] = struct{}{}
		} else {
			removed = append(removed, e.Key)
		}
	}

	for _, k := range dedupSource {
		if _, exists := keptSet[k]; !exists {
			outLines = append(outLines, k+"=")
			added = append(added, k)
		}
	}

	var sb strings.Builder
	if hasBOM && len(outLines) > 0 {
		sb.WriteString("\xEF\xBB\xBF")
	}
	if len(outLines) > 0 {
		sb.WriteString(strings.Join(outLines, "\n"))
		sb.WriteByte('\n')
	}
	out := []byte(sb.String())

	if _, err := Parse(out); err != nil {
		return nil, nil, nil, fmt.Errorf("internal invariant violation: synced example failed Parse: %w", err)
	}
	return out, added, removed, nil
}

// extractExportPrefix extracts any leading whitespace plus `export ` / `export\t`
// prefix from an original .env assignment start line.
func extractExportPrefix(line string) string {
	trimmed := strings.TrimLeft(line, " \t")
	leadWS := line[:len(line)-len(trimmed)]
	if strings.HasPrefix(trimmed, "export") && len(trimmed) > len("export") {
		c := trimmed[len("export")]
		if c == ' ' || c == '\t' {
			after := strings.TrimLeft(trimmed[len("export"):], " \t")
			return leadWS + trimmed[:len(trimmed)-len(after)]
		}
	}
	return leadWS
}
