package dotenv

import (
	"bytes"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestSetKeyLayoutAndEdgeCases(t *testing.T) {
	t.Run("update preserves comments blank lines export prefix and neighbor multiline", func(t *testing.T) {
		raw := []byte(
			"# Top comment\n" +
				"\n" +
				"CERT='-----BEGIN CERT-----\n" +
				"line2\n" +
				"-----END CERT-----'\n" +
				"\n" +
				"  export\tAPI_KEY=old_val # old inline comment\n" +
				"DB_URL=\"postgres://u:p@h/db\"\n" +
				"HASH_LIT=abc#notcomment\n",
		)
		updated, warnDollar, changed, err := SetKey(raw, "API_KEY", "new_secret_123")
		if err != nil {
			t.Fatalf("SetKey: %v", err)
		}
		if !changed {
			t.Fatal("expected changed=true")
		}
		if warnDollar {
			t.Fatal("unexpected warnDollar")
		}
		s := string(updated)
		if !strings.Contains(s, "# Top comment\n\nCERT='-----BEGIN CERT-----\nline2\n-----END CERT-----'\n\n") {
			t.Fatalf("comments/blank lines/multiline neighbor were altered:\n%s", s)
		}
		if !strings.Contains(s, "  export\tAPI_KEY='new_secret_123'\n") {
			t.Fatalf("export prefix was not preserved:\n%s", s)
		}
		if strings.Contains(s, "old inline comment") {
			t.Fatalf("old inline comment on replaced line should be dropped:\n%s", s)
		}
		if !strings.Contains(s, "DB_URL=\"postgres://u:p@h/db\"\nHASH_LIT=abc#notcomment\n") {
			t.Fatalf("unrelated keys altered:\n%s", s)
		}
	})

	t.Run("replace multiline target value with single line", func(t *testing.T) {
		raw := []byte("# before\nMULTI=\"line1\nline2\nline3\"\nAFTER=keep\n")
		updated, _, changed, err := SetKey(raw, "MULTI", "flat")
		if err != nil {
			t.Fatalf("SetKey: %v", err)
		}
		if !changed {
			t.Fatal("expected changed=true")
		}
		want := "# before\nMULTI='flat'\nAFTER=keep\n"
		if string(updated) != want {
			t.Fatalf("got:\n%q\nwant:\n%q", string(updated), want)
		}
	})

	t.Run("append new key to file without trailing newline", func(t *testing.T) {
		raw := []byte("# hdr\nA=1")
		updated, _, changed, err := SetKey(raw, "B", "hello world")
		if err != nil {
			t.Fatalf("SetKey: %v", err)
		}
		if !changed {
			t.Fatal("expected changed=true")
		}
		want := "# hdr\nA=1\nB='hello world'\n"
		if string(updated) != want {
			t.Fatalf("got:\n%q\nwant:\n%q", string(updated), want)
		}
	})

	t.Run("append to empty file", func(t *testing.T) {
		updated, _, changed, err := SetKey(nil, "FIRST", "val")
		if err != nil {
			t.Fatalf("SetKey: %v", err)
		}
		if !changed {
			t.Fatal("expected changed=true")
		}
		if string(updated) != "FIRST='val'\n" {
			t.Fatalf("got %q", string(updated))
		}
	})

	t.Run("BOM and CRLF preserved cleanly", func(t *testing.T) {
		raw := []byte("\xEF\xBB\xBF# bom comment\r\nFOO=bar\r\nBAZ=qux\r\n")
		updated, _, changed, err := SetKey(raw, "FOO", "new")
		if err != nil {
			t.Fatalf("SetKey: %v", err)
		}
		if !changed {
			t.Fatal("expected changed=true")
		}
		if !bytes.HasPrefix(updated, []byte{0xEF, 0xBB, 0xBF}) {
			t.Fatal("BOM should be preserved")
		}
		entries, err := Parse(updated)
		if err != nil {
			t.Fatalf("Parse updated: %v", err)
		}
		if len(entries) != 2 || entries[0].Value != "new" || entries[1].Value != "qux" {
			t.Fatalf("unexpected entries: %+v", entries)
		}
	})

	t.Run("unchanged value is no-op", func(t *testing.T) {
		raw := []byte("FOO='same value'\r\n")
		updated, warnDollar, changed, err := SetKey(raw, "FOO", "same value")
		if err != nil {
			t.Fatalf("SetKey: %v", err)
		}
		if changed || warnDollar {
			t.Fatalf("expected no-op, got changed=%v warnDollar=%v", changed, warnDollar)
		}
		if !bytes.Equal(updated, raw) {
			t.Fatalf("expected original bytes untouched")
		}
	})

	t.Run("single quote plus dollar uses double quotes and sets warnDollar", func(t *testing.T) {
		raw := []byte("A=1\n")
		val := "it's $100\nline2"
		updated, warnDollar, changed, err := SetKey(raw, "PRICE", val)
		if err != nil {
			t.Fatalf("SetKey: %v", err)
		}
		if !changed || !warnDollar {
			t.Fatalf("expected changed=true warnDollar=true, got %v %v", changed, warnDollar)
		}
		entries, err := Parse(updated)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if entries[1].Value != val {
			t.Fatalf("round-trip mismatch: got %q want %q", entries[1].Value, val)
		}
	})

	t.Run("dollar without single quote uses single quotes and does not warn", func(t *testing.T) {
		raw := []byte("A=1\n")
		val := "$HOME/${PASS}!"
		updated, warnDollar, _, err := SetKey(raw, "TOK", val)
		if err != nil {
			t.Fatalf("SetKey: %v", err)
		}
		if warnDollar {
			t.Fatal("did not expect warnDollar for single-quoted $ value")
		}
		entries, err := Parse(updated)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if entries[1].Value != val {
			t.Fatalf("got %q want %q", entries[1].Value, val)
		}
	})

	t.Run("hash literal value round-trips cleanly", func(t *testing.T) {
		raw := []byte("A=1\n")
		val := "#literal_hash"
		updated, _, _, err := SetKey(raw, "H", val)
		if err != nil {
			t.Fatalf("SetKey: %v", err)
		}
		entries, err := Parse(updated)
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		if entries[1].Value != val {
			t.Fatalf("got %q want %q", entries[1].Value, val)
		}
	})

	t.Run("rejects NUL and invalid UTF-8 without echoing value", func(t *testing.T) {
		secretNul := "SECRET_CANARY_NUL\x00TAIL"
		_, _, _, err := SetKey([]byte("A=1\n"), "K", secretNul)
		if err == nil {
			t.Fatal("expected NUL error")
		}
		if strings.Contains(err.Error(), "SECRET_CANARY_NUL") {
			t.Fatalf("error echoed secret value: %v", err)
		}

		secretBadUTF := "SECRET_CANARY_UTF8_\xff\xfe"
		_, _, _, err = SetKey([]byte("A=1\n"), "K", secretBadUTF)
		if err == nil {
			t.Fatal("expected invalid UTF-8 error")
		}
		if strings.Contains(err.Error(), "SECRET_CANARY_UTF8") {
			t.Fatalf("error echoed secret value: %v", err)
		}
	})

	t.Run("rejects invalid key names", func(t *testing.T) {
		for _, bad := range []string{"", "1FOO", "FOO-BAR", "FOO=BAR", "FOO BAR", "FOO\nBAR"} {
			if _, _, _, err := SetKey([]byte("A=1\n"), bad, "x"); err == nil {
				t.Fatalf("expected invalid key error for %q", bad)
			}
		}
	})
}

func TestUnsetKey(t *testing.T) {
	t.Run("removes multiline key and preserves comments and neighbors", func(t *testing.T) {
		raw := []byte("# header\nA=1\nexport MULTI='line1\nline2\nline3'\n# footer\nB=2\n")
		updated, found, err := UnsetKey(raw, "MULTI")
		if err != nil {
			t.Fatalf("UnsetKey: %v", err)
		}
		if !found {
			t.Fatal("expected found=true")
		}
		want := "# header\nA=1\n# footer\nB=2\n"
		if string(updated) != want {
			t.Fatalf("got:\n%q\nwant:\n%q", string(updated), want)
		}
	})

	t.Run("missing key returns found=false and untouched bytes", func(t *testing.T) {
		raw := []byte("A=1\r\n")
		updated, found, err := UnsetKey(raw, "MISSING")
		if err != nil {
			t.Fatalf("UnsetKey: %v", err)
		}
		if found {
			t.Fatal("expected found=false")
		}
		if !bytes.Equal(updated, raw) {
			t.Fatal("expected original bytes untouched")
		}
	})

	t.Run("removing sole key yields empty file", func(t *testing.T) {
		updated, found, err := UnsetKey([]byte("ONLY=1\n"), "ONLY")
		if err != nil {
			t.Fatalf("UnsetKey: %v", err)
		}
		if !found || len(updated) != 0 {
			t.Fatalf("expected found=true empty output, got found=%v out=%q", found, string(updated))
		}
	})
}

func TestSyncExample(t *testing.T) {
	t.Run("creates from scratch when existing is empty", func(t *testing.T) {
		out, added, removed, err := SyncExample(nil, []string{"DB_URL", "API_KEY"})
		if err != nil {
			t.Fatalf("SyncExample: %v", err)
		}
		if len(added) != 2 || len(removed) != 0 {
			t.Fatalf("unexpected added=%v removed=%v", added, removed)
		}
		want := "# Generated by `segel env sync-example` — do not commit real secret values here.\nDB_URL=\nAPI_KEY=\n"
		if string(out) != want {
			t.Fatalf("got:\n%q\nwant:\n%q", string(out), want)
		}
	})

	t.Run("preserves existing comments placeholders removes deleted multiline appends new deterministically", func(t *testing.T) {
		existing := []byte(
			"# Public documentation comment\n" +
				"DB_URL=postgres://localhost:5432/dev\n" +
				"\n" +
				"OLD_MULTI='line1\n" +
				"line2'\n" +
				"# Keep this comment\n" +
				"PORT=8080\n",
		)
		out, added, removed, err := SyncExample(existing, []string{"PORT", "DB_URL", "NEW_A", "NEW_B"})
		if err != nil {
			t.Fatalf("SyncExample: %v", err)
		}
		if strings.Join(added, ",") != "NEW_A,NEW_B" {
			t.Fatalf("unexpected added: %v", added)
		}
		if strings.Join(removed, ",") != "OLD_MULTI" {
			t.Fatalf("unexpected removed: %v", removed)
		}
		want := "# Public documentation comment\n" +
			"DB_URL=postgres://localhost:5432/dev\n" +
			"\n" +
			"# Keep this comment\n" +
			"PORT=8080\n" +
			"NEW_A=\n" +
			"NEW_B=\n"
		if string(out) != want {
			t.Fatalf("got:\n%q\nwant:\n%q", string(out), want)
		}

		// Idempotency check: second sync produces identical bytes and 0 added/removed!
		out2, added2, removed2, err := SyncExample(out, []string{"PORT", "DB_URL", "NEW_A", "NEW_B"})
		if err != nil {
			t.Fatalf("second SyncExample: %v", err)
		}
		if len(added2) != 0 || len(removed2) != 0 || !bytes.Equal(out, out2) {
			t.Fatalf("SyncExample is not idempotent: added=%v removed=%v", added2, removed2)
		}
	})
}

func FuzzSetKey(f *testing.F) {
	f.Add([]byte("A=1\nB='two'\n"), "B", "hello\nworld")
	f.Add([]byte("# c\nexport K=v\n"), "K", "it's $100\r\n")
	f.Add([]byte(""), "NEW_KEY", "")
	f.Add([]byte("MULTI=\"a\nb\"\nC=3"), "MULTI", "#hash 'quote' $var \\esc")
	f.Fuzz(func(t *testing.T, raw []byte, key, val string) {
		oldEntries, parseErr := Parse(raw)
		updated, _, changed, err := SetKey(raw, key, val)
		if !ValidKey(key) || strings.ContainsRune(val, 0) || !utf8.ValidString(val) || parseErr != nil {
			if err == nil {
				t.Fatalf("expected error for invalid input (key=%q parseErr=%v)", key, parseErr)
			}
			return
		}
		if err != nil {
			t.Fatalf("SetKey failed on valid input: %v", err)
		}
		newEntries, err := Parse(updated)
		if err != nil {
			t.Fatalf("Parse(updated) failed: %v", err)
		}
		diffs := Diff(oldEntries, newEntries)
		if !changed {
			if len(diffs) != 0 {
				t.Fatalf("changed=false yet diffs=%+v", diffs)
			}
			return
		}
		if len(diffs) != 1 || diffs[0].Key != key || diffs[0].NewValue != val {
			t.Fatalf("unexpected diffs=%+v for key=%q", diffs, key)
		}
	})
}

func FuzzUnsetKey(f *testing.F) {
	f.Add([]byte("A=1\nB='two\nlines'\nC=3\n"), "B")
	f.Add([]byte("# only comment\n"), "A")
	f.Add([]byte("export X=\"hello\\\"world\""), "X")
	f.Fuzz(func(t *testing.T, raw []byte, key string) {
		oldEntries, parseErr := Parse(raw)
		updated, found, err := UnsetKey(raw, key)
		if !ValidKey(key) || parseErr != nil {
			if err == nil {
				t.Fatalf("expected error for invalid input")
			}
			return
		}
		if err != nil {
			t.Fatalf("UnsetKey failed: %v", err)
		}
		newEntries, err := Parse(updated)
		if err != nil {
			t.Fatalf("Parse(updated) failed: %v", err)
		}
		diffs := Diff(oldEntries, newEntries)
		if !found {
			if len(diffs) != 0 {
				t.Fatalf("found=false yet diffs=%+v", diffs)
			}
			return
		}
		if len(diffs) != 1 || diffs[0].Key != key || diffs[0].Op != DiffRemoved {
			t.Fatalf("unexpected diffs=%+v for key=%q", diffs, key)
		}
	})
}
