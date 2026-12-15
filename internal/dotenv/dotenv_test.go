package dotenv

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestDotenvConformanceVectors(t *testing.T) {
	validCases := []struct {
		name string
		in   string
		want map[string]string
	}{
		{"empty", "", map[string]string{}},
		{"comments and blanks", "\n  # comment\n\t# tab comment\n\n", map[string]string{}},
		{"utf8 bom and crlf", "\xEF\xBB\xBFA=1\r\nB=2\r\n", map[string]string{"A": "1", "B": "2"}},
		{"simple unquoted", "FOO=bar\nBAZ=qux  \n", map[string]string{"FOO": "bar", "BAZ": "qux"}},
		{"empty value", "EMPTY=\nEMPTY2=   \n", map[string]string{"EMPTY": "", "EMPTY2": ""}},
		{"hash without space is value", "COLOR=#ff00aa\nURL=https://a#b\n", map[string]string{"COLOR": "#ff00aa", "URL": "https://a#b"}},
		{"hash after space is inline comment", "A=val # comment\nB= # empty with comment\nC=val\t# tab comment\n", map[string]string{"A": "val", "B": "", "C": "val"}},
		{"export prefix space and tab", "export A=1\nexport\tB=2\nexport   C='three'\n", map[string]string{"A": "1", "B": "2", "C": "three"}},
		{"export as key prefix not stripped", "export_dir=/tmp\n", map[string]string{"export_dir": "/tmp"}},
		{"single quoted literal no escapes", `S='hello \n $FOO ${BAR} $(rm -rf /) #notcomment' # ok`, map[string]string{"S": `hello \n $FOO ${BAR} $(rm -rf /) #notcomment`}},
		{"single quoted multiline", "PEM='line1\nline2\nline3'\nNEXT=ok\n", map[string]string{"PEM": "line1\nline2\nline3", "NEXT": "ok"}},
		{"double quoted escapes", `D="a\nb\rc\td\"e\\f" # trailing`, map[string]string{"D": "a\nb\rc\td\"e\\f"}},
		{"double quoted multiline literal dollars", "BCRYPT=\"$2a$10$abc\n${NO_INTERP}$(id)\"\n", map[string]string{"BCRYPT": "$2a$10$abc\n${NO_INTERP}$(id)"}},
		{"unquoted literal dollar and subshell", "PW=$2b$12$xyz${FOO}$(whoami)\n", map[string]string{"PW": "$2b$12$xyz${FOO}$(whoami)"}},
		{"equals inside value", "DSN=postgres://u:p=1@h/db?sslmode=require\n", map[string]string{"DSN": "postgres://u:p=1@h/db?sslmode=require"}},
		{"leading underscore key", "_PRIVATE_1=ok\n", map[string]string{"_PRIVATE_1": "ok"}},
		{"unicode value", "GREET='héllo 世界'\n", map[string]string{"GREET": "héllo 世界"}},
	}

	for _, tc := range validCases {
		t.Run("valid/"+tc.name, func(t *testing.T) {
			entries, err := Parse([]byte(tc.in))
			if err != nil {
				t.Fatalf("Parse failed: %v", err)
			}
			if len(entries) != len(tc.want) {
				t.Fatalf("len=%d, want %d: %+v", len(entries), len(tc.want), entries)
			}
			for _, e := range entries {
				if tc.want[e.Key] != e.Value {
					t.Fatalf("key %q = %q, want %q", e.Key, e.Value, tc.want[e.Key])
				}
			}
		})
	}

	invalidCases := []struct {
		name   string
		in     string
		secret string // must NEVER appear in error message!
	}{
		{"nul byte", "A=abc\x00SUPERSECRET\n", "SUPERSECRET"},
		{"invalid utf8", "A=\xff\xfeSUPERSECRET\n", "SUPERSECRET"},
		{"missing equals", "JUST_A_LINE_SUPERSECRET\n", ""},
		{"invalid key starts with digit", "1BAD=SUPERSECRET\n", "SUPERSECRET"},
		{"invalid key with dash", "MY-KEY=SUPERSECRET\n", "SUPERSECRET"},
		{"space before equals", "MY_KEY =SUPERSECRET\n", "SUPERSECRET"},
		{"duplicate key", "A=SECRET1\nB=ok\nA=SECRET2\n", "SECRET2"},
		{"unclosed single quote", "A='UNCLOSED_SECRET\n", "UNCLOSED_SECRET"},
		{"unclosed double quote", "A=\"UNCLOSED_SECRET\n", "UNCLOSED_SECRET"},
		{"trailing junk after single quote", "A='SECRET_VAL' junk\n", "SECRET_VAL"},
		{"trailing junk after double quote", "A=\"SECRET_VAL\" junk\n", "SECRET_VAL"},
		{"unsupported escape \\$", `A="SECRET\$VAL"`, "SECRET"},
		{"unsupported escape \\x", `A="SECRET\x41VAL"`, "SECRET"},
		{"unsupported escape char redacted", `A="SECRET\ZVAL"`, `\Z`},
		{"unterminated escape", "A=\"SECRET\\", "SECRET"},
		{"trailing hash without whitespace after quote", `A="SECRET_VAL"#bar`, "SECRET_VAL"},
		{"base64 secret pasted as key redacted", "API_KEY=\nSUPERSECRET+B64==\n", "SUPERSECRET+B64"},
		{"conflict markers rejected", "<<<<<<< HEAD\nA=1\n=======\nA=2\n>>>>>>> branch\n", ""},
	}

	for _, tc := range invalidCases {
		t.Run("invalid/"+tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.in))
			if err == nil {
				t.Fatalf("expected Parse error for %s", tc.name)
			}
			if tc.secret != "" && strings.Contains(err.Error(), tc.secret) {
				t.Fatalf("error leaked secret value %q: %v", tc.secret, err)
			}
		})
	}
}

func TestParseMultipleRejectsCrossFileDuplicates(t *testing.T) {
	_, err := ParseMultiple([]struct {
		Name string
		Data []byte
	}{
		{Name: "a.env", Data: []byte("FOO=1\nBAR=2\n")},
		{Name: "b.env", Data: []byte("BAZ=3\nBAR=4\n")},
	})
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("expected duplicate key error across files, got %v", err)
	}
}

func TestDangerousEnvDenylist(t *testing.T) {
	blocked := []string{
		"BASH_ENV", "ENV", "FPATH", "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
		"DYLD_INSERT_LIBRARIES", "DYLD_FRAMEWORK_PATH",
		"NODE_OPTIONS", "PYTHONSTARTUP", "PYTHONPATH", "PYTHONHOME",
		"PERL5OPT", "RUBYOPT", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS",
		"GIT_SSH_COMMAND", "GIT_SSH", "GIT_EXEC_PATH", "GIT_EXTERNAL_DIFF", "GIT_PROXY_COMMAND",
		"GIT_ASKPASS", "SSH_ASKPASS", "GIT_PAGER", "GIT_EDITOR", "GIT_TEMPLATE_DIR",
		"GIT_CONFIG_COUNT", "GIT_CONFIG_KEY_0", "GIT_CONFIG_VALUE_0", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
		"GIT_SSL_NO_VERIFY", "GIT_SSL_CAINFO", "GIT_SSL_CAPATH",
		"PERL5LIB", "PERLLIB", "RUBYLIB", "GCONV_PATH", "GLIBC_TUNABLES", "HOSTALIASES",
		"OPENSSL_CONF", "OPENSSL_ENGINES", "OPENSSL_MODULES",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE", "CURL_HOME",
		"REQUESTS_CA_BUNDLE", "AWS_CA_BUNDLE", "PIP_CERT", "PIP_TRUSTED_HOST", "PIP_CONFIG_FILE",
		"DENO_CERT", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY",
		"PYTHONWARNINGS", "BROWSER", "SUDO_ASKPASS", "SUDO_EDITOR", "SYSTEMD_EDITOR", "SYSTEMD_PAGER",
		"DOTNET_STARTUP_HOOKS", "CORECLR_PROFILER",
		"MAKEFILES", "MAKEFLAGS", "GNUMAKEFLAGS",
		"CC", "CXX", "PKG_CONFIG", "CGO_CFLAGS", "CGO_CPPFLAGS", "CGO_CXXFLAGS", "CGO_LDFLAGS",
		"GOFLAGS", "GOENV", "GOTOOLCHAIN", "GOSUMDB", "GONOSUMDB", "GONOSUMCHECK", "GOINSECURE", "GOROOT",
		"RUSTC", "RUSTDOC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTFLAGS",
		"CARGO_ENCODED_RUSTFLAGS", "CARGO_BUILD_RUSTC", "CARGO_BUILD_RUSTFLAGS",
		"CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
		"CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER", "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER",
		"LUA_INIT", "LUA_INIT_5_4", "LUA_PATH_5_4", "LUA_CPATH_5_4",
		"CLASSPATH", "ZDOTDIR", "npm_config_registry", "NPM_CONFIG_USERCONFIG",
		"EDITOR", "VISUAL", "PAGER",
		"PATH", "IFS", "PROMPT_COMMAND", "SHELLOPTS", "PS4",
		"SEGEL_KEY", "SEGEL_IDENTITY_FILE", "SEGEL_ANYTHING",
	}
	for _, k := range blocked {
		if !IsDangerousKey(k, nil) {
			t.Fatalf("expected %q to be blocked by denylist", k)
		}
	}
	for _, safe := range []string{
		"DATABASE_URL", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "https_proxy",
		"PIP_INDEX_URL", "UV_INDEX_URL", "CARGO_TARGET_DIR", "KUBECONFIG",
	} {
		if IsDangerousKey(safe, nil) {
			t.Fatalf("%q should NOT be blocked by default denylist", safe)
		}
	}
	if IsDangerousKey("PATH", []string{"PATH"}) {
		t.Fatal("explicitly allowlisted PATH should be allowed")
	}
	if IsDangerousKey("CURL_CA_BUNDLE", []string{"CURL_CA_BUNDLE"}) {
		t.Fatal("explicitly allowlisted CURL_CA_BUNDLE should be allowed")
	}
	if !IsDangerousKey("LD_PRELOAD", []string{"PATH"}) {
		t.Fatal("non-allowlisted LD_PRELOAD must remain blocked")
	}
}

func TestFormatDotenvShellJSONAndDiff(t *testing.T) {
	entries := []Entry{
		{Key: "PLAIN", Value: "hello $WORLD"},
		{Key: "SINGLE_QUOTE", Value: "it's $100\nline2"},
		{Key: "CR_VAL", Value: "win\r\nline"},
		{Key: "SHELL_INJ", Value: "$(rm -rf /); 'echo pwned'"},
	}

	// FormatDotenv round-trip + $ warning on double-quoted fallback (both SINGLE_QUOTE and SHELL_INJ contain ' and $).
	formatted, warnings := FormatDotenv(entries)
	if len(warnings) != 2 || !strings.Contains(warnings[0], "SINGLE_QUOTE") || !strings.Contains(warnings[1], "SHELL_INJ") {
		t.Fatalf("expected 2 warnings (SINGLE_QUOTE, SHELL_INJ), got %v", warnings)
	}
	reparsed, err := Parse([]byte(formatted))
	if err != nil {
		t.Fatalf("Parse(FormatDotenv) failed: %v\n%s", err, formatted)
	}
	if len(reparsed) != len(entries) {
		t.Fatalf("round-trip count mismatch: %d vs %d", len(reparsed), len(entries))
	}
	for i := range entries {
		if reparsed[i].Key != entries[i].Key || reparsed[i].Value != entries[i].Value {
			t.Fatalf("round-trip mismatch on %q: got %q, want %q", entries[i].Key, reparsed[i].Value, entries[i].Value)
		}
	}

	// FormatShell single-quote escaping + NUL rejection.
	sh, err := FormatShell(entries)
	if err != nil {
		t.Fatalf("FormatShell failed: %v", err)
	}
	if !strings.Contains(sh, `export SHELL_INJ='$(rm -rf /); '\''echo pwned'\'''`) {
		t.Fatalf("unexpected shell export format:\n%s", sh)
	}
	if _, err := FormatShell([]Entry{{Key: "BAD", Value: "a\x00b"}}); err == nil {
		t.Fatal("expected FormatShell to reject NUL byte")
	}
	if _, err := FormatShell([]Entry{{Key: "BAD;rm -rf /", Value: "x"}}); err == nil {
		t.Fatal("expected FormatShell to reject invalid shell key")
	}

	// FormatJSON.
	js, err := FormatJSON(entries)
	if err != nil || !strings.Contains(string(js), `"PLAIN": "hello $WORLD"`) {
		t.Fatalf("FormatJSON failed: %s, err=%v", js, err)
	}

	// Diff default hides values; --values reveals them.
	diffs := Diff(
		[]Entry{{Key: "A", Value: "OLD_SECRET"}, {Key: "B", Value: "KEEP"}, {Key: "C", Value: "REMOVED_SECRET"}},
		[]Entry{{Key: "A", Value: "NEW_SECRET"}, {Key: "B", Value: "KEEP"}, {Key: "D", Value: "ADDED_SECRET"}},
	)
	keysOnly := FormatDiff(diffs, false)
	if strings.Contains(keysOnly, "SECRET") {
		t.Fatalf("keys-only diff leaked secret values:\n%s", keysOnly)
	}
	if !strings.Contains(keysOnly, "~ A\n") || !strings.Contains(keysOnly, "- C\n") || !strings.Contains(keysOnly, "+ D\n") {
		t.Fatalf("unexpected keys-only diff:\n%s", keysOnly)
	}
	withVals := FormatDiff(diffs, true)
	if !strings.Contains(withVals, "NEW_SECRET") || !strings.Contains(withVals, "ADDED_SECRET") {
		t.Fatalf("expected values in --values diff:\n%s", withVals)
	}
}

func TestMerge3WayLayoutPreserving(t *testing.T) {
	base := "# Top comment\nA=1\n# Keep comment\nB=2\nC=3\n"
	ours := "# Top comment\nA=ours_a\n# Keep comment\nB=2\nC=3\nOURS_ONLY=yes\n"
	theirs := "# Top comment\nA=1\n# Keep comment\nB=theirs_b\nTHEIRS_ONLY=yes\n" // deleted C, edited B, added THEIRS_ONLY

	merged, conflicts, err := Merge3Way([]byte(base), []byte(ours), []byte(theirs), "HEAD", "branch")
	if err != nil {
		t.Fatalf("Merge3Way clean: %v", err)
	}
	if len(conflicts) != 0 {
		t.Fatalf("expected 0 conflicts, got %+v\n%s", conflicts, merged)
	}
	if !strings.Contains(merged, "# Top comment") || !strings.Contains(merged, "# Keep comment") {
		t.Fatalf("Merge3Way dropped comments:\n%s", merged)
	}
	got, err := Parse([]byte(merged))
	if err != nil {
		t.Fatalf("merged output failed Parse: %v\n%s", err, merged)
	}
	m := toMap(got)
	if m["A"] != "ours_a" || m["B"] != "theirs_b" || m["OURS_ONLY"] != "yes" || m["THEIRS_ONLY"] != "yes" {
		t.Fatalf("unexpected merged map: %+v", m)
	}
	if _, hasC := m["C"]; hasC {
		t.Fatalf("expected C to be deleted in merge: %+v", m)
	}

	// True collision (both-modified + modify-delete + add-add).
	oursC := "A=ours_val\nB=ours_mod\nNEW=1\n"
	theirsC := "A=theirs_val\nNEW=2\n"
	mergedC, conflictsC, err := Merge3Way([]byte("A=base\nB=base\n"), []byte(oursC), []byte(theirsC), "HEAD", "feat")
	if err != nil {
		t.Fatalf("Merge3Way conflict err: %v", err)
	}
	if len(conflictsC) != 3 {
		t.Fatalf("expected 3 conflicts (A, B, NEW), got %+v\n%s", conflictsC, mergedC)
	}
	// Conflict output MUST NOT pass strict Parse (prevents sealing unresolved conflict markers!).
	if _, err := Parse([]byte(mergedC)); err == nil {
		t.Fatalf("conflict-marked output should fail Parse:\n%s", mergedC)
	}
}

func FuzzDotenvParse(f *testing.F) {
	f.Add([]byte("A=1\nB='multi\nline'\nC=\"a\\nb\"\n"))
	f.Add([]byte("export FOO=bar # baz\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		entries, err := Parse(data)
		if err == nil {
			for _, e := range entries {
				if strings.ContainsRune(e.Value, 0) || strings.ContainsRune(e.Key, 0) {
					t.Fatalf("accepted NUL byte in %+v", e)
				}
			}
		}
	})
}

func FuzzDotenvRoundTrip(f *testing.F) {
	f.Add("KEY_1", "hello $WORLD\n'quoted'\r\t\\end")
	f.Add("A", "")
	f.Fuzz(func(t *testing.T, key, val string) {
		if !reKey.MatchString(key) || strings.ContainsRune(val, 0) || !utf8.ValidString(val) {
			return
		}
		out, _ := FormatDotenv([]Entry{{Key: key, Value: val}})
		got, err := Parse([]byte(out))
		if err != nil {
			t.Fatalf("Parse(FormatDotenv) failed for key=%q val=%q: %v\nout=%q", key, val, err, out)
		}
		if len(got) != 1 || got[0].Key != key || got[0].Value != val {
			t.Fatalf("round-trip mismatch: got %+v, want (%q, %q)", got, key, val)
		}
	})
}

func FuzzMerge3Way(f *testing.F) {
	f.Add([]byte("A=1\nB=2\n"), []byte("A=1\nB=3\n"), []byte("A=4\nB=2\n"))
	f.Fuzz(func(t *testing.T, base, ours, theirs []byte) {
		_, _, _ = Merge3Way(base, ours, theirs, "HEAD", "branch")
	})
}

func TestValidateKeysForConsumption(t *testing.T) {
	for _, key := range []string{"SEGEL_KEY", "SEGEL_IDENTITY_FILE"} {
		if !IsReservedIdentityKey(key) {
			t.Errorf("%s must be reserved", key)
		}
		// Identity keys take precedence even over an earlier denied variable.
		entries := []Entry{{Key: "PATH"}, {Key: key, Value: "SECRET_CANARY"}}
		for _, allowlist := range [][]string{nil, {key}, {"PATH", key}} {
			err := ValidateKeysForConsumption(entries, allowlist)
			if err == nil || !strings.Contains(err.Error(), key) || strings.Contains(err.Error(), "SECRET_CANARY") {
				t.Errorf("expected redacted identity refusal for %s, got %v", key, err)
			}
		}
	}
	for _, key := range []string{"SEGEL_KEY_EXTRA", "SEGEL_ENV", "segel_key", "PATH"} {
		if IsReservedIdentityKey(key) {
			t.Errorf("%s should not be reserved", key)
		}
		if err := ValidateKeysForConsumption([]Entry{{Key: key}}, []string{key}); err != nil {
			t.Errorf("ordinary allowlist exception for %s: %v", key, err)
		}
	}
	if err := ValidateKeysForConsumption([]Entry{{Key: "PATH"}}, nil); err == nil {
		t.Fatal("ordinary denylist was bypassed")
	}
}
