package dotenv

import (
	"fmt"
	"slices"
	"strings"
)

// DiffOp classifies a key-level change between two .env revisions.
type DiffOp string

const (
	DiffAdded    DiffOp = "added"
	DiffRemoved  DiffOp = "removed"
	DiffModified DiffOp = "modified"
)

// KeyDiff represents one added, removed, or modified variable.
type KeyDiff struct {
	Key      string
	Op       DiffOp
	OldValue string
	NewValue string
}

// Diff computes sorted key-level differences between oldEntries and newEntries.
func Diff(oldEntries, newEntries []Entry) []KeyDiff {
	oldMap := make(map[string]string, len(oldEntries))
	for _, e := range oldEntries {
		oldMap[e.Key] = e.Value
	}
	newMap := make(map[string]string, len(newEntries))
	for _, e := range newEntries {
		newMap[e.Key] = e.Value
	}

	keys := make(map[string]struct{}, len(oldMap)+len(newMap))
	for k := range oldMap {
		keys[k] = struct{}{}
	}
	for k := range newMap {
		keys[k] = struct{}{}
	}
	sortedKeys := make([]string, 0, len(keys))
	for k := range keys {
		sortedKeys = append(sortedKeys, k)
	}
	slices.Sort(sortedKeys)

	var diffs []KeyDiff
	for _, k := range sortedKeys {
		ov, inOld := oldMap[k]
		nv, inNew := newMap[k]
		switch {
		case !inOld && inNew:
			diffs = append(diffs, KeyDiff{Key: k, Op: DiffAdded, NewValue: nv})
		case inOld && !inNew:
			diffs = append(diffs, KeyDiff{Key: k, Op: DiffRemoved, OldValue: ov})
		case ov != nv:
			diffs = append(diffs, KeyDiff{Key: k, Op: DiffModified, OldValue: ov, NewValue: nv})
		}
	}
	return diffs
}

// FormatDiff renders diffs. When showValues is false (the safe default), only
// variable names are printed — never secret values.
func FormatDiff(diffs []KeyDiff, showValues bool) string {
	if len(diffs) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, d := range diffs {
		switch d.Op {
		case DiffAdded:
			if showValues {
				fv, _ := FormatValueDotenv(d.NewValue)
				fmt.Fprintf(&sb, "+ %s=%s\n", d.Key, fv)
			} else {
				fmt.Fprintf(&sb, "+ %s\n", d.Key)
			}
		case DiffRemoved:
			if showValues {
				fv, _ := FormatValueDotenv(d.OldValue)
				fmt.Fprintf(&sb, "- %s=%s\n", d.Key, fv)
			} else {
				fmt.Fprintf(&sb, "- %s\n", d.Key)
			}
		case DiffModified:
			if showValues {
				fo, _ := FormatValueDotenv(d.OldValue)
				fn, _ := FormatValueDotenv(d.NewValue)
				fmt.Fprintf(&sb, "- %s=%s\n+ %s=%s\n", d.Key, fo, d.Key, fn)
			} else {
				fmt.Fprintf(&sb, "~ %s\n", d.Key)
			}
		}
	}
	return sb.String()
}
