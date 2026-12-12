package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunInject(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	// Ensure the parent's environment cannot influence these assertions.
	for _, key := range []string{"API_KEY", "DB_URL", "EMPTY"} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	mustSegel(t, dir, env, "run", "-e", "dev", "--", "sh", "-ec",
		`test "$API_KEY" = initial_api_key && test -n "$DB_URL" && test "${EMPTY+x}" = x`)
	for _, sep := range [][]string{nil, {"--"}} {
		args := append([]string{"run", "-e", "dev", "--inject", "EMPTY", "--inject=API_KEY"}, sep...)
		args = append(args, "sh", "-ec", `
			test "$API_KEY" = initial_api_key
			test "${EMPTY-unset}" = ""
			test -z "${DB_URL+x}${SEGEL_KEY+x}${SEGEL_IDENTITY_FILE+x}"
			test "$1" = --inject && test "$2" = DB_URL
		`, "child", "--inject", "DB_URL")
		mustSegel(t, dir, env, args...)
	}

	parent := append(env, "DB_URL=parent", "CI=1")
	r := mustSegel(t, dir, parent, "run", "-e", "dev", "--inject", "API_KEY", "--", "sh", "-c",
		`test "$DB_URL" = parent && test "$API_KEY" = initial_api_key`)
	if r.stderr != "" {
		t.Fatalf("unexpected warning for unselected key: %s", r.stderr)
	}
	r = runSegel(t, dir, parent, "run", "-e", "dev", "--inject", "DB_URL", "--", "echo", "ran")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "shadow selected") {
		t.Fatalf("expected CI shadow refusal: %+v", r)
	}
	mustSegel(t, dir, parent, "run", "-e", "dev", "--inject", "DB_URL", "--override", "--", "sh", "-c",
		`test "$DB_URL" = postgres://u:p@localhost/dev`)
	r = mustSegel(t, dir, append(env, "DB_URL=parent"), "run", "-e", "dev", "--inject", "DB_URL", "--", "sh", "-c",
		`test "$DB_URL" = parent`)
	if !strings.Contains(r.stderr, "shadows selected") || strings.Contains(r.stderr, "postgres://") {
		t.Fatalf("unexpected shadow warning: %s", r.stderr)
	}
}

func TestRunInjectErrorsAndCleanup(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	keyFile := strings.TrimPrefix(env[0], "SEGEL_IDENTITY_FILE=")
	for _, flags := range [][]string{
		{"--inject="}, {"--inject", ""}, {"--inject", "API_KEY", "--inject", "API_KEY"},
		{"--inject", "API_KEY,DB_URL"}, {"--inject", "API*"}, {"--inject", "API_KEY=" + plaintextCanary},
		{"--inject", "SEGEL_KEY"}, {"--inject", "SEGEL_IDENTITY_FILE"},
	} {
		args := append([]string{"run", "-e", "dev", "--consume-identity"}, flags...)
		r := runSegel(t, dir, env, append(args, "--", "echo", "ran")...)
		if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "--inject #") || strings.Contains(r.stderr, plaintextCanary) {
			t.Fatalf("unexpected usage result for %v: %+v", flags, r)
		}
		if _, err := os.Stat(keyFile); err != nil {
			t.Fatalf("usage error should leave identity untouched: %v", err)
		}
	}

	// Missing names take precedence over shadow checks. The parent cannot
	// supply a missing sealed entry. A post-load error must consume the key.
	r := runSegel(t, dir, append(env, "Z_MISSING=parent", "API_KEY=shadow"), "run", "-e", "dev",
		"--consume-identity", "--strict", "--inject", "Z_MISSING", "--inject", "API_KEY", "--inject", "A_MISSING", "--", "echo", "ran")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "A_MISSING, Z_MISSING") ||
		strings.Contains(r.stderr, "API_KEY") || strings.Contains(r.stderr, "DB_URL") {
		t.Fatalf("expected only sorted missing names: %+v", r)
	}
	if _, err := os.Stat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("expected disposable identity to be removed, stat error: %v", err)
	}
}

func TestRunInjectFileScope(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	if err := os.WriteFile(filepath.Join(dir, ".env.extra"), []byte("EXTRA_KEY=yes\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mustSegel(t, dir, env, "seal", ".env.extra", "-e", "dev", "--rm")
	r := runSegel(t, dir, env, "run", "--file", ".env.dev.segel", "--inject", "EXTRA_KEY", "--", "echo", "ran")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "missing from sealed inputs: EXTRA_KEY") {
		t.Fatalf("expected --file to limit eligible names: %+v", r)
	}
	mustSegel(t, dir, env, "run", "--file", ".env.dev.segel", "--file", ".env.extra.segel",
		"--inject", "EXTRA_KEY", "--inject", "API_KEY", "--override", "--", "sh", "-c",
		`test "$EXTRA_KEY" = yes && test "$API_KEY" = initial_api_key`)
}

func TestRunChecksAllSealedKeys(t *testing.T) {
	for _, key := range []string{"SEGEL_KEY", "SEGEL_IDENTITY_FILE", "NODE_OPTIONS"} {
		t.Run(key, func(t *testing.T) {
			dir, env, _ := setupV02Repo(t)
			if err := os.WriteFile(filepath.Join(dir, ".env.extra"), []byte(key+"="+plaintextCanary+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			mustSegel(t, dir, env, "seal", ".env.extra", "-e", "dev", "--rm")
			allowKey := func() {
				t.Helper()
				path := filepath.Join(dir, ".segel.toml")
				cfg, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				cfg = append(cfg, "\n[run]\nallow_dangerous_env = [\""+key+"\"]\n"...)
				if err := os.WriteFile(path, cfg, 0600); err != nil {
					t.Fatal(err)
				}
			}
			want := "dangerous environment variable"
			if key != "NODE_OPTIONS" {
				allowKey()
				want = "reserved Segel identity variable"
			}
			for _, flags := range [][]string{nil, {"--inject", "API_KEY"}} {
				args := append([]string{"run", "-e", "dev", "--override"}, flags...)
				r := runSegel(t, dir, env, append(args, "--", "echo", "ran")...)
				if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, want) ||
					strings.Contains(r.stderr, plaintextCanary) || (flags != nil && !strings.Contains(r.stderr, "all loaded keys")) {
					t.Fatalf("unexpected whole-input check result: %+v", r)
				}
			}
			if key == "NODE_OPTIONS" {
				// Ordinary allowlist exceptions still apply in both modes.
				allowKey()
				for _, flags := range [][]string{nil, {"--inject", key}} {
					args := append([]string{"run", "-e", "dev", "--override"}, flags...)
					mustSegel(t, dir, append(env, "NODE_OPTIONS="), append(args, "--", "sh", "-c", `test -n "$NODE_OPTIONS"`)...)
				}
			}
		})
	}
}
