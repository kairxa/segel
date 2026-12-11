package dotenv

import (
	"fmt"
	"slices"
	"strings"
)

// KeyConflict describes a same-key 3-way merge collision.
type KeyConflict struct {
	Key    string
	Reason string // "both-modified", "add-add", "modify-delete", "delete-modify"
}

// Merge3Way performs a layout-preserving 3-way key-value merge of baseRaw,
// oursRaw, and theirsRaw.
//   - Comments, blank lines, ordering, and quoting style from oursRaw are preserved.
//   - Disjoint edits/additions/deletions from theirsRaw are patched cleanly.
//   - Same-key collisions emit standard conflict markers (<<<<<<< / ======= / >>>>>>>)
//     labeled with oursLabel and theirsLabel and are reported in conflicts.
//   - Never includes secret values in error messages.
func Merge3Way(baseRaw, oursRaw, theirsRaw []byte, oursLabel, theirsLabel string) (string, []KeyConflict, error) {
	if oursLabel == "" {
		oursLabel = "ours"
	}
	if theirsLabel == "" {
		theirsLabel = "theirs"
	}

	var baseEntries []Entry
	if len(baseRaw) > 0 {
		var err error
		baseEntries, err = Parse(baseRaw)
		if err != nil {
			return "", nil, fmt.Errorf("parse base .env: %w", err)
		}
	}
	oursEntries, err := Parse(oursRaw)
	if err != nil {
		return "", nil, fmt.Errorf("parse ours .env: %w", err)
	}
	theirsEntries, err := Parse(theirsRaw)
	if err != nil {
		return "", nil, fmt.Errorf("parse theirs .env: %w", err)
	}

	baseMap := toMap(baseEntries)
	theirsMap := toMap(theirsEntries)

	// Normalize ours raw text into 1-based lines so we can preserve comments & formatting.
	oursNorm := strings.ReplaceAll(strings.TrimPrefix(string(oursRaw), "\xEF\xBB\xBF"), "\r\n", "\n")
	oursLines := strings.Split(oursNorm, "\n")
	// Remove synthetic empty trailing element caused by final '\n'.
	if len(oursLines) > 0 && oursLines[len(oursLines)-1] == "" {
		oursLines = oursLines[:len(oursLines)-1]
	}

	// Map each ours entry's start line (1-based) to its Entry for fast patching.
	oursByStart := make(map[int]Entry, len(oursEntries))
	for _, e := range oursEntries {
		oursByStart[e.Line] = e
	}

	var outLines []string
	var conflicts []KeyConflict
	handled := make(map[string]struct{}, len(oursEntries)+len(theirsEntries))

	// Walk ours line by line, preserving comments/blanks/formatting and patching changed keys in place.
	for idx := 0; idx < len(oursLines); {
		lineNum := idx + 1
		e, isEntry := oursByStart[lineNum]
		if !isEntry {
			outLines = append(outLines, oursLines[idx])
			idx++
			continue
		}

		handled[e.Key] = struct{}{}
		origSpan := oursLines[e.Line-1 : e.EndLine]
		idx = e.EndLine

		bVal, inBase := baseMap[e.Key]
		tVal, inTheirs := theirsMap[e.Key]
		oVal := e.Value

		switch {
		case !inBase && inTheirs:
			// Both added this key.
			if oVal == tVal {
				outLines = append(outLines, origSpan...)
			} else {
				conflicts = append(conflicts, KeyConflict{Key: e.Key, Reason: "add-add"})
				outLines = append(outLines, formatConflictBlock(e.Key, origSpan, formatEntryLine(e.Key, tVal), oursLabel, theirsLabel)...)
			}

		case !inBase && !inTheirs:
			// Added only in ours.
			outLines = append(outLines, origSpan...)

		case inBase && inTheirs:
			oChanged := oVal != bVal
			tChanged := tVal != bVal
			switch {
			case !tChanged:
				// Unchanged in theirs: keep ours verbatim.
				outLines = append(outLines, origSpan...)
			case !oChanged:
				// Changed only in theirs: patch cleanly.
				outLines = append(outLines, formatEntryLine(e.Key, tVal))
			case oVal == tVal:
				// Both made the identical edit.
				outLines = append(outLines, origSpan...)
			default:
				// Both modified differently: conflict!
				conflicts = append(conflicts, KeyConflict{Key: e.Key, Reason: "both-modified"})
				outLines = append(outLines, formatConflictBlock(e.Key, origSpan, formatEntryLine(e.Key, tVal), oursLabel, theirsLabel)...)
			}

		case inBase && !inTheirs:
			// Deleted in theirs.
			if oVal == bVal {
				// Ours did not touch it -> accept deletion.
			} else {
				// Ours modified it, theirs deleted it -> modify-delete conflict!
				conflicts = append(conflicts, KeyConflict{Key: e.Key, Reason: "modify-delete"})
				outLines = append(outLines, formatConflictBlock(e.Key, origSpan, "", oursLabel, theirsLabel)...)
			}
		}
	}

	// Handle keys present in theirs (or deleted in ours while modified in theirs) in deterministic order.
	theirsOrder := make([]Entry, 0, len(theirsEntries))
	for _, te := range theirsEntries {
		if _, ok := handled[te.Key]; !ok {
			theirsOrder = append(theirsOrder, te)
		}
	}
	for _, te := range theirsOrder {
		handled[te.Key] = struct{}{}
		bVal, inBase := baseMap[te.Key]
		switch {
		case !inBase:
			// Newly added only in theirs: append cleanly!
			outLines = append(outLines, formatEntryLine(te.Key, te.Value))
		case te.Value == bVal:
			// Deleted in ours, untouched in theirs -> accept deletion.
		default:
			// Deleted in ours, modified in theirs -> delete-modify conflict!
			conflicts = append(conflicts, KeyConflict{Key: te.Key, Reason: "delete-modify"})
			outLines = append(outLines, formatConflictBlock(te.Key, nil, formatEntryLine(te.Key, te.Value), oursLabel, theirsLabel)...)
		}
	}

	slices.SortFunc(conflicts, func(a, b KeyConflict) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})

	if len(outLines) == 0 {
		return "", conflicts, nil
	}
	return strings.Join(outLines, "\n") + "\n", conflicts, nil
}

func toMap(entries []Entry) map[string]string {
	m := make(map[string]string, len(entries))
	for _, e := range entries {
		m[e.Key] = e.Value
	}
	return m
}

func formatEntryLine(key, val string) string {
	fv, _ := FormatValueDotenv(val)
	return key + "=" + fv
}

func formatConflictBlock(key string, oursSpan []string, theirsLine, oursLabel, theirsLabel string) []string {
	var block []string
	block = append(block, fmt.Sprintf("<<<<<<< %s (%s)", oursLabel, key))
	block = append(block, oursSpan...)
	block = append(block, "=======")
	if theirsLine != "" {
		block = append(block, theirsLine)
	}
	block = append(block, fmt.Sprintf(">>>>>>> %s (%s)", theirsLabel, key))
	return block
}
