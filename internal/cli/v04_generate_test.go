package cli_test

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/kairxa/segel/internal/config"
)

func TestSetGenerateUsage(t *testing.T) {
	// No repository or identity. Bad input must be rejected before either lookup.
	dir := t.TempDir()
	for _, flags := range [][]string{
		{"--generate"}, {"--generate="}, {"--generate", ""},
		{"--generate", plaintextCanary}, {"--generate=hex:" + plaintextCanary},
		{"--generate", "uuid", "--generate=" + plaintextCanary},
		{"--generate=" + plaintextCanary, "--generate", "default"},
		{"--generate", "default", "--generate", "default"},
		{"--generate", "hex:+16"}, {"--generate", "alnum:21"},
		{"--generate", "default", "--stdin"}, {"--generate", "default", "--stdin=false"},
		{"--generate", "uuid", "--raw"}, {"--generate", "uuid", "--raw=false"},
		{"--generate", "uuid", "--stdin", "--raw"},
		{"--overwrite"}, {"--overwrite=false"}, {"--stdin", "--overwrite"},
	} {
		r := runSegel(t, dir, nil, append([]string{"set", "KEY"}, flags...)...)
		if r.code != 2 || r.stdout != "" || r.stderr == "" || strings.Contains(r.stderr, plaintextCanary) {
			t.Errorf("expected redacted usage failure for %v, exit %d", flags, r.code)
		}
	}
	r := mustSegel(t, dir, nil, "set", "--generate", plaintextCanary, "--help")
	if !strings.Contains(r.stderr, "--generate <spec> [--overwrite]") || strings.Contains(r.stdout+r.stderr, plaintextCanary) {
		t.Fatal("missing generation usage or unredacted flag in help")
	}
}

func TestSetGenerate(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	for _, tc := range []struct {
		key, raw, canonical, pattern string
	}{
		{"TOKEN", "default", "base64url:32", "^[A-Za-z0-9_-]{43}$"},
		{"HEX_TOKEN", "hex:0016", "hex:16", "^[0-9a-f]{32}$"},
		{"PADDED", "base64:16", "base64:16", "^[A-Za-z0-9+/]{22}==$"},
		{"URL_TOKEN", "base64url:16", "base64url:16", "^[A-Za-z0-9_-]{22}$"},
		{"PASSWORD", "alnum:22", "alnum:22", "^[A-Za-z0-9]{22}$"},
		{"ID", "uuid", "uuid", "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"},
	} {
		r := mustSegel(t, dir, env, "set", tc.key, "-e", "dev", "--generate", tc.raw)
		value := mustSegel(t, dir, env, "get", tc.key, "-e", "dev", "--raw").stdout
		if !regexp.MustCompile(tc.pattern).MatchString(value) {
			t.Errorf("%s did not round-trip in the requested format", tc.key)
		}
		want := "Generated and set " + tc.key + " in .env.dev.segel (" + tc.canonical + ").\n"
		if r.stdout != want || strings.Contains(r.stdout+r.stderr, value) || strings.Contains(r.stdout+r.stderr, plaintextCanary) {
			t.Errorf("unexpected or unredacted output for %s", tc.key)
		}
	}
}

func TestSetGenerateOverwrite(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	sealed := filepath.Join(dir, ".env.dev.segel")
	for _, key := range []string{"API_KEY", "EMPTY"} {
		before, err := os.ReadFile(sealed)
		if err != nil {
			t.Fatal(err)
		}
		r := runSegel(t, dir, env, "--yes", "set", key, "-e", "dev", "--generate", "default")
		if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "already exists") || !strings.Contains(r.stderr, "--overwrite") {
			t.Fatalf("expected existing key refusal for %s, exit %d", key, r.code)
		}
		if after, err := os.ReadFile(sealed); err != nil || !bytes.Equal(before, after) {
			t.Fatal("refusal changed ciphertext")
		}
		mustSegel(t, dir, env, "set", key, "-e", "dev", "--generate=hex:16", "--overwrite")
		if got := mustSegel(t, dir, env, "get", key, "-e", "dev", "--raw").stdout; len(got) != 32 {
			t.Fatalf("failed to replace %s", key)
		}
	}

	if err := os.WriteFile(filepath.Join(dir, ".env.extra"), []byte("SIBLING=\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mustSegel(t, dir, env, "seal", ".env.extra", "-e", "dev", "--rm")
	r := runSegel(t, dir, env, "set", "SIBLING", "--file", ".env.dev.segel", "--generate", "uuid", "--overwrite")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "sibling file .env.extra.segel") {
		t.Fatalf("expected sibling duplicate refusal, exit %d", r.code)
	}
}

func TestSetGenerateRecipientChecks(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	_, pub := genTestIdentityFile(t, "bob")
	cfg, err := config.LoadFromRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Recipients["bob"] = config.RecipientEntry{Key: pub, Role: config.RoleHuman}
	dev := cfg.Environments["dev"]
	dev.Recipients = append(dev.Recipients, "bob")
	cfg.Environments["dev"] = dev
	drift, err := config.MarshalCanonical(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, config.ConfigFileName), drift, 0600); err != nil {
		t.Fatal(err)
	}
	args := []string{"set", "API_KEY", "-e", "dev", "--generate", "default", "--overwrite"}
	r := runSegel(t, dir, env, args...)
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "Recipient set changed") {
		t.Fatalf("missing recipient drift confirmation, exit %d", r.code)
	}
	args = append(args, "--yes")
	mustSegel(t, dir, env, args...)
	mustGit(t, dir, nil, "restore", "--", config.ConfigFileName)
	r = runSegel(t, dir, env, args...)
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "pending recipient removal") {
		t.Fatalf("expected pending rekey refusal, exit %d", r.code)
	}
}

func TestSetExportReservedIdentityKeys(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	if err := os.WriteFile(filepath.Join(dir, ".env.extra"), []byte("SEGEL_KEY="+plaintextCanary+"\nSEGEL_IDENTITY_FILE="+plaintextCanary+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mustSegel(t, dir, env, "seal", ".env.extra", "-e", "dev", "--rm")
	cfgPath := filepath.Join(dir, config.ConfigFileName)
	cfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	cfg = append(cfg, "\n[run]\nallow_dangerous_env = [\"SEGEL_KEY\", \"SEGEL_IDENTITY_FILE\"]\n"...)
	if err := os.WriteFile(cfgPath, cfg, 0600); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"SEGEL_KEY", "SEGEL_IDENTITY_FILE"} {
		for _, args := range [][]string{
			{"set", key, "--file", ".env.extra.segel"},
			{"set", key, "--file", ".env.extra.segel", "--stdin"},
			{"set", key, "--file", ".env.extra.segel", "--stdin", "--raw"},
			{"set", key, "--file", ".env.extra.segel", "--generate=default", "--overwrite"},
			{"export", "-e", "dev"},
		} {
			r := runSegelStdin(t, dir, env, []byte(plaintextCanary), args...)
			if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "reserved Segel identity variable") ||
				!strings.Contains(r.stderr, key) || strings.Contains(r.stderr, plaintextCanary) {
				t.Fatalf("expected reserved key refusal for %v, exit %d", args, r.code)
			}
		}
		if got := mustSegel(t, dir, env, "get", key, "-e", "dev", "--raw").stdout; got != plaintextCanary {
			t.Fatal("get should still permit remediation")
		}
		mustSegel(t, dir, env, "unset", key, "-e", "dev")
	}
	mustSegel(t, dir, env, "export", "-e", "dev")
}

func TestSetGenerateConcurrent(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	// LockRepo asks Git for the common directory after pre-flight. Run a
	// competing writer at exactly that point so both see an absent key, even
	// on a single CPU. Restore PATH for the second writer to avoid recursion.
	shim := t.TempDir()
	script := `#!/bin/sh
export PATH="$ORIGINAL_PATH"
case "$*" in
  *"rev-parse --git-common-dir")
    "$SEGEL_BIN" set RACE -e dev --generate hex:16 >"$WINNER" || exit 1
    ;;
esac
exec git "$@"
`
	if err := os.WriteFile(filepath.Join(shim, "git"), []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	winner := filepath.Join(shim, "winner")
	raceEnv := append(env, "PATH="+shim+":"+os.Getenv("PATH"), "ORIGINAL_PATH="+os.Getenv("PATH"),
		"SEGEL_BIN="+getSegelBin(t), "WINNER="+winner)
	r := runSegel(t, dir, raceEnv, "set", "RACE", "-e", "dev", "--generate", "uuid")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "already exists") {
		t.Fatalf("expected locked check to refuse the second write, exit %d", r.code)
	}
	if got, err := os.ReadFile(winner); err != nil || string(got) != "Generated and set RACE in .env.dev.segel (hex:16).\n" {
		t.Fatal("competing writer did not succeed")
	}
	if got := mustSegel(t, dir, env, "get", "RACE", "-e", "dev", "--raw").stdout; len(got) != 32 {
		t.Fatal("competing writer's secret was overwritten")
	}
	// On a pre-existing key the first check must fail before reaching LockRepo.
	if err := os.Remove(winner); err != nil {
		t.Fatal(err)
	}
	r = runSegel(t, dir, raceEnv, "set", "RACE", "-e", "dev", "--generate", "uuid")
	if _, err := os.Stat(winner); !os.IsNotExist(err) || r.code != 1 || !strings.Contains(r.stderr, "already exists") {
		t.Fatal("existing key was not refused during pre-flight")
	}
}

func TestSetGenerateMaxSizeOverflow(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	sealedPath := filepath.Join(dir, ".env.dev.segel")
	before, err := os.ReadFile(sealedPath)
	if err != nil {
		t.Fatal(err)
	}
	r := runSegel(t, dir, env, "--max-size", "1KiB", "set", "BIG_TOKEN", "-e", "dev", "--generate", "hex:1024")
	if r.code != 3 || r.stdout != "" || !strings.Contains(r.stderr, "payload exceeds") {
		t.Fatalf("expected payload-too-large refusal (exit 3), got exit %d stdout=%q stderr=%q", r.code, r.stdout, r.stderr)
	}
	after, err := os.ReadFile(sealedPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("ciphertext modified after max-size refusal")
	}
}
