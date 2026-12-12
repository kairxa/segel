package cli_test

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/kairxa/segel/internal/crypto"
)

func runSegelStdin(t *testing.T, dir string, extraEnv []string, stdinData []byte, args ...string) runRes {
	t.Helper()
	bin := getSegelBin(t)
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "SEGEL_") || strings.HasPrefix(kv, "CI=") || strings.HasPrefix(kv, "CI_ENVIRONMENT_NAME=") {
			continue
		}
		if strings.HasPrefix(kv, "PATH=") {
			kv = "PATH=" + filepath.Dir(bin) + ":" + strings.TrimPrefix(kv, "PATH=")
		}
		env = append(env, kv)
	}
	env = append(env, extraEnv...)
	cmd.Env = env
	cmd.Stdin = bytes.NewReader(stdinData)

	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("exec segel %v: %v", args, err)
		}
	}
	return runRes{stdout: outBuf.String(), stderr: errBuf.String(), code: code}
}

func mustSegelStdin(t *testing.T, dir string, extraEnv []string, stdinData []byte, args ...string) runRes {
	t.Helper()
	r := runSegelStdin(t, dir, extraEnv, stdinData, args...)
	if r.code != 0 {
		t.Fatalf("segel %v exited %d\nstdout:\n%s\nstderr:\n%s", args, r.code, r.stdout, r.stderr)
	}
	return r
}

func genTestIdentityFile(t *testing.T, name string) (keyPath, pub string) {
	t.Helper()
	id, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), name+".key")
	if err := crypto.SaveIdentity(p, id, "", 0, true); err != nil {
		t.Fatal(err)
	}
	return p, id.Recipient().String()
}

func setupV02Repo(t *testing.T) (repoDir string, aliceEnv []string, alicePub string) {
	t.Helper()
	repoDir = t.TempDir()
	mustGit(t, repoDir, nil, "init", "-b", "main")
	aliceKey, alicePub := genTestIdentityFile(t, "alice")
	aliceEnv = []string{"SEGEL_IDENTITY_FILE=" + aliceKey}

	mustSegel(t, repoDir, aliceEnv, "init", "--envs", "dev,prod", "--name", "alice")
	devContent := "# Secret comment: OLD_SECRET=" + plaintextCanary + "\n" +
		"export API_KEY=initial_api_key\n" +
		"DB_URL='postgres://u:p@localhost/dev'\n" +
		"EMPTY=\n"
	if err := os.WriteFile(filepath.Join(repoDir, ".env.dev"), []byte(devContent), 0600); err != nil {
		t.Fatal(err)
	}
	prodContent := "API_KEY=prod_api_key\nDB_URL='postgres://u:p@prod/db'\nEMPTY=\n"
	if err := os.WriteFile(filepath.Join(repoDir, ".env.prod"), []byte(prodContent), 0600); err != nil {
		t.Fatal(err)
	}
	mustSegel(t, repoDir, aliceEnv, "seal", ".env.dev", "-e", "dev", "--rm")
	mustSegel(t, repoDir, aliceEnv, "seal", ".env.prod", "-e", "prod", "--rm")
	mustGit(t, repoDir, nil, "add", ".")
	mustGit(t, repoDir, nil, "commit", "-m", "initial sealed envs")
	return repoDir, aliceEnv, alicePub
}

func TestV02SetUnsetGet_EndToEnd(t *testing.T) {
	repoDir, aliceEnv, _ := setupV02Repo(t)

	// 1. Refuse KEY=VAL and extra positional arg WITHOUT echoing secret value!
	r := runSegel(t, repoDir, aliceEnv, "set", "API_KEY="+plaintextCanary, "-e", "dev")
	if r.code != 2 {
		t.Fatalf("expected exit 2 for KEY=VAL, got %d: %s", r.code, r.stderr)
	}
	if strings.Contains(r.stdout+r.stderr, plaintextCanary) {
		t.Fatalf("KEY=VAL error echoed secret canary:\n%s\n%s", r.stdout, r.stderr)
	}
	r = runSegel(t, repoDir, aliceEnv, "set", "API_KEY", plaintextCanary, "-e", "dev")
	if r.code != 2 {
		t.Fatalf("expected exit 2 for extra positional arg, got %d: %s", r.code, r.stderr)
	}
	if strings.Contains(r.stdout+r.stderr, plaintextCanary) {
		t.Fatalf("extra arg error echoed secret canary:\n%s\n%s", r.stdout, r.stderr)
	}
	// Dash-prefixed secret value (pflag unknown shorthand / flag value) MUST NOT echo secret!
	for _, args := range [][]string{
		{"set", "API_KEY", "-" + plaintextCanary, "-e", "dev"},
		{"set", "API_KEY", "--stdin=" + plaintextCanary, "-e", "dev"},
		{"unset", "API_KEY=" + plaintextCanary, "-e", "dev"},
		{"get", "API_KEY=" + plaintextCanary, "-e", "dev"},
	} {
		res := runSegel(t, repoDir, aliceEnv, args...)
		if res.code != 2 {
			t.Fatalf("expected exit 2 for %v, got %d: %s", args, res.code, res.stderr)
		}
		if strings.Contains(res.stdout+res.stderr, plaintextCanary) {
			t.Fatalf("command %v echoed secret canary:\n%s\n%s", args, res.stdout, res.stderr)
		}
	}

	// 2. Refuse --raw without --stdin, invalid keys, and dangerous keys.
	if r := runSegel(t, repoDir, aliceEnv, "set", "API_KEY", "-e", "dev", "--raw"); r.code != 2 {
		t.Fatalf("expected exit 2 for --raw without --stdin, got %d", r.code)
	}
	for _, badKey := range []string{"1FOO", "FOO-BAR"} {
		if r := runSegelStdin(t, repoDir, aliceEnv, []byte("val"), "set", badKey, "-e", "dev", "--stdin"); r.code != 2 {
			t.Fatalf("expected exit 2 for invalid key %q, got %d", badKey, r.code)
		}
	}
	for _, dangerKey := range []string{"LD_PRELOAD", "npm_CONFIG_registry", "SEGEL_KEY", "PATH"} {
		r := runSegelStdin(t, repoDir, aliceEnv, []byte("val"), "set", dangerKey, "-e", "dev", "--stdin")
		if r.code == 0 {
			t.Fatalf("expected dangerous key %q to be refused", dangerKey)
		}
		if !strings.Contains(r.stderr, "dangerous") {
			t.Fatalf("expected dangerous key message for %q, got: %s", dangerKey, r.stderr)
		}
	}

	// 3. Refuse NUL and invalid UTF-8 from --stdin WITHOUT echoing secret!
	r = runSegelStdin(t, repoDir, aliceEnv, []byte(plaintextCanary+"\x00tail"), "set", "API_KEY", "-e", "dev", "--stdin")
	if r.code == 0 || strings.Contains(r.stdout+r.stderr, plaintextCanary) {
		t.Fatalf("NUL stdin should fail without echoing secret: code=%d err=%s", r.code, r.stderr)
	}
	r = runSegelStdin(t, repoDir, aliceEnv, []byte(plaintextCanary+"\xff\xfe"), "set", "API_KEY", "-e", "dev", "--stdin")
	if r.code == 0 || strings.Contains(r.stdout+r.stderr, plaintextCanary) {
		t.Fatalf("invalid UTF-8 stdin should fail without echoing secret: code=%d err=%s", r.code, r.stderr)
	}

	// 4. --stdin newline trimming rules vs --stdin --raw exact bytes!
	cases := []struct {
		name string
		raw  bool
		in   string
		want string
	}{
		{"trim_lf", false, "val_lf\n", "val_lf"},
		{"trim_crlf", false, "val_crlf\r\n", "val_crlf"},
		{"trim_only_one_lf", false, "val_two\n\n", "val_two\n"},
		{"preserve_trailing_spaces", false, "val_spaces  \n", "val_spaces  "},
		{"raw_preserves_lf", true, "raw_val\n", "raw_val\n"},
		{"raw_empty_value", true, "", ""},
		{"multiline_pem_and_dollar", true, "-----BEGIN CERT-----\n$HOME 'quote' \"dq\" #hash \\esc\n-----END CERT-----\n", "-----BEGIN CERT-----\n$HOME 'quote' \"dq\" #hash \\esc\n-----END CERT-----\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"set", "TEST_VAL", "-e", "dev", "--stdin"}
			if tc.raw {
				args = append(args, "--raw")
			}
			mustSegelStdin(t, repoDir, aliceEnv, []byte(tc.in), args...)

			got := mustSegel(t, repoDir, aliceEnv, "get", "TEST_VAL", "-e", "dev", "--raw")
			if got.stdout != tc.want {
				t.Fatalf("get --raw mismatch: got %q want %q", got.stdout, tc.want)
			}
		})
	}

	// 5. Round trip: `get K | set K --stdin` and `get --raw K | set K --stdin --raw`.
	g1 := mustSegel(t, repoDir, aliceEnv, "get", "DB_URL", "-e", "dev")
	mustSegelStdin(t, repoDir, aliceEnv, []byte(g1.stdout), "set", "DB_URL_COPY", "-e", "dev", "--stdin")
	g2 := mustSegel(t, repoDir, aliceEnv, "get", "DB_URL_COPY", "-e", "dev", "--raw")
	if g2.stdout != "postgres://u:p@localhost/dev" {
		t.Fatalf("round-trip DB_URL_COPY got %q", g2.stdout)
	}
	gRaw := mustSegel(t, repoDir, aliceEnv, "get", "TEST_VAL", "-e", "dev", "--raw")
	mustSegelStdin(t, repoDir, aliceEnv, []byte(gRaw.stdout), "set", "TEST_VAL_COPY", "-e", "dev", "--stdin", "--raw")
	gRaw2 := mustSegel(t, repoDir, aliceEnv, "get", "TEST_VAL_COPY", "-e", "dev", "--raw")
	if gRaw2.stdout != gRaw.stdout {
		t.Fatalf("raw round-trip mismatch: got %q want %q", gRaw2.stdout, gRaw.stdout)
	}

	// 6. Unchanged value is a no-op (ciphertext bytes identical!).
	sealedPath := filepath.Join(repoDir, ".env.dev.segel")
	beforeNoop, err := os.ReadFile(sealedPath)
	if err != nil {
		t.Fatal(err)
	}
	resNoop := mustSegelStdin(t, repoDir, aliceEnv, []byte("postgres://u:p@localhost/dev\n"), "set", "DB_URL", "-e", "dev", "--stdin")
	if !strings.Contains(resNoop.stdout, "No changes made") {
		t.Fatalf("expected no-op message, got: %s", resNoop.stdout)
	}
	afterNoop, _ := os.ReadFile(sealedPath)
	if !bytes.Equal(beforeNoop, afterNoop) {
		t.Fatal("unchanged set rewrote ciphertext bytes")
	}

	// 7. --max-size enforced on BOTH oversized stdin AND combined existing+new payload > MaxSize!
	r = runSegelStdin(t, repoDir, aliceEnv, bytes.Repeat([]byte("A"), 200), "--max-size", "128", "set", "BIG", "-e", "dev", "--stdin")
	if r.code != 3 {
		t.Fatalf("expected exit 3 for oversized stdin, got %d: %s", r.code, r.stderr)
	}
	// Combined payload cap: existing file is ~300 bytes; set --max-size 340 and add 100 bytes so stdin<=340, existing<=340, combined>340!
	dec := mustSegel(t, repoDir, aliceEnv, "decrypt", ".env.dev.segel")
	curLen := len(dec.stdout)
	capVal := curLen + 40
	r = runSegelStdin(t, repoDir, aliceEnv, bytes.Repeat([]byte("B"), 80), "--max-size", itoa(capVal), "set", "COMBINED_OVERFLOW", "-e", "dev", "--stdin")
	if r.code != 3 {
		t.Fatalf("expected exit 3 for combined payload > max-size (curLen=%d cap=%d), got %d: %s", curLen, capVal, r.code, r.stderr)
	}

	// 8. SEGEL_ENV prints explicit stderr notice; CI_ENVIRONMENT_NAME is ignored for writes!
	resEnv := mustSegelStdin(t, repoDir, append(aliceEnv, "SEGEL_ENV=dev"), []byte("via_env"), "set", "VIA_SEGEL_ENV", "--stdin")
	if !strings.Contains(resEnv.stderr, "Using env=dev (from SEGEL_ENV)") {
		t.Fatalf("expected explicit SEGEL_ENV stderr notice, got: %s", resEnv.stderr)
	}
	r = runSegelStdin(t, repoDir, append(aliceEnv, "CI_ENVIRONMENT_NAME=prod"), []byte("nope"), "set", "NO_CI_REDIRECT", "--stdin")
	if r.code != 2 {
		t.Fatalf("expected CI_ENVIRONMENT_NAME to be ignored on write (exit 2), got %d: %s", r.code, r.stderr)
	}

	// 9. `get` distinguishes EMPTY= (exit 0) from missing key (exit 1, key name only).
	gEmpty := mustSegel(t, repoDir, aliceEnv, "get", "EMPTY", "-e", "dev")
	if gEmpty.stdout != "\n" {
		t.Fatalf("expected single newline for EMPTY=, got %q", gEmpty.stdout)
	}
	gEmptyRaw := mustSegel(t, repoDir, aliceEnv, "get", "EMPTY", "-e", "dev", "--raw")
	if gEmptyRaw.stdout != "" {
		t.Fatalf("expected empty output for get --raw EMPTY, got %q", gEmptyRaw.stdout)
	}
	r = runSegel(t, repoDir, aliceEnv, "get", "DOES_NOT_EXIST", "-e", "dev")
	if r.code != 1 || !strings.Contains(r.stderr, "DOES_NOT_EXIST") {
		t.Fatalf("expected exit 1 naming missing key, got code=%d stderr=%s", r.code, r.stderr)
	}

	// 10. `unset` removes existing key, fails exit 1 when missing, AND CAN remove a dangerous key (`PATH`)!
	mustSegel(t, repoDir, aliceEnv, "unset", "VIA_SEGEL_ENV", "-e", "dev")
	if r := runSegel(t, repoDir, aliceEnv, "unset", "VIA_SEGEL_ENV", "-e", "dev"); r.code != 1 {
		t.Fatalf("expected exit 1 unsetting missing key, got %d", r.code)
	}
	// Seal a dangerous key into a second env file or via seal, then prove `unset` removes it cleanly!
	decDev := mustSegel(t, repoDir, aliceEnv, "decrypt", ".env.dev.segel")
	if err := os.WriteFile(filepath.Join(repoDir, ".env.dev"), []byte(decDev.stdout+"PATH=/evil/bin\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mustSegel(t, repoDir, aliceEnv, "seal", ".env.dev", "-e", "dev", "--rm")
	mustSegel(t, repoDir, aliceEnv, "unset", "PATH", "-e", "dev")
	if r := runSegel(t, repoDir, aliceEnv, "get", "PATH", "-e", "dev"); r.code != 1 {
		t.Fatalf("expected PATH to be removed, got %d", r.code)
	}

	// 11. Concurrent `set` calls on different keys both land without losing updates!
	var wg sync.WaitGroup
	errs := make(chan string, 2)
	wg.Add(2)
	go func() {
		defer wg.Done()
		res := runSegelStdin(t, repoDir, aliceEnv, []byte("val_c1"), "set", "CONC_ONE", "-e", "dev", "--stdin")
		if res.code != 0 {
			errs <- "CONC_ONE failed: " + res.stderr
		}
	}()
	go func() {
		defer wg.Done()
		res := runSegelStdin(t, repoDir, aliceEnv, []byte("val_c2"), "set", "CONC_TWO", "-e", "dev", "--stdin")
		if res.code != 0 {
			errs <- "CONC_TWO failed: " + res.stderr
		}
	}()
	wg.Wait()
	close(errs)
	for msg := range errs {
		t.Fatal(msg)
	}
	if got := mustSegel(t, repoDir, aliceEnv, "get", "CONC_ONE", "-e", "dev", "--raw").stdout; got != "val_c1" {
		t.Fatalf("CONC_ONE lost: got %q", got)
	}
	if got := mustSegel(t, repoDir, aliceEnv, "get", "CONC_TWO", "-e", "dev", "--raw").stdout; got != "val_c2" {
		t.Fatalf("CONC_TWO lost: got %q", got)
	}

	assertNoCanaryInRepo(t, repoDir)
}

func TestV02SetUnsetGet_RecipientDriftAndPendingRekey(t *testing.T) {
	repoDir, aliceEnv, _ := setupV02Repo(t)
	bobKey, bobPub := genTestIdentityFile(t, "bob")
	bobEnv := []string{"SEGEL_IDENTITY_FILE=" + bobKey}
	carolKey, carolPub := genTestIdentityFile(t, "carol")
	_ = carolKey

	// Add bob to dev+prod (rekeys both), commit.
	mustSegel(t, repoDir, aliceEnv, "--yes", "recipient", "add", "bob", bobPub, "--env", "dev,prod")
	mustGit(t, repoDir, nil, "add", ".")
	mustGit(t, repoDir, nil, "commit", "-m", "add bob")

	// Add carol to dev in .segel.toml WITHOUT rekeying .env.dev.segel (simulate added-recipient drift).
	cfgPath := filepath.Join(repoDir, ".segel.toml")
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	driftedCfg := strings.Replace(string(rawCfg),
		`bob = "`+bobPub+`"`,
		`bob = "`+bobPub+"\"\ncarol = \""+carolPub+`"`, 1)
	driftedCfg = strings.Replace(driftedCfg,
		`recipients = ["alice", "bob"]`,
		`recipients = ["alice", "bob", "carol"]`, 1)
	if err := os.WriteFile(cfgPath, []byte(driftedCfg), 0644); err != nil {
		t.Fatal(err)
	}

	// `get` under CI=true MUST fail closed on recipient drift!
	r := runSegel(t, repoDir, append(aliceEnv, "CI=true"), "get", "API_KEY", "-e", "dev")
	if r.code == 0 {
		t.Fatal("expected `get` under CI=true to reject recipient drift")
	}

	// `set` non-interactive without --yes MUST fail on added-recipient drift, and succeed with --yes!
	r = runSegelStdin(t, repoDir, aliceEnv, []byte("v1"), "set", "DRIFT_KEY", "-e", "dev", "--stdin")
	if r.code == 0 {
		t.Fatal("expected non-interactive set without --yes to fail on added-recipient drift")
	}
	mustSegelStdin(t, repoDir, aliceEnv, []byte("v1"), "--yes", "set", "DRIFT_KEY", "-e", "dev", "--stdin")

	// Now remove carol from dev WITHOUT rekeying (PENDING REKEY state: carol is in header.rcpt but removed from .segel.toml).
	if err := os.WriteFile(cfgPath, rawCfg, 0644); err != nil {
		t.Fatal(err)
	}
	sealedPath := filepath.Join(repoDir, ".env.dev.segel")
	beforePending, err := os.ReadFile(sealedPath)
	if err != nil {
		t.Fatal(err)
	}

	// Both `set` AND `unset` MUST fail closed on PENDING REKEY, leaving file byte-identical!
	r = runSegelStdin(t, repoDir, aliceEnv, []byte("blocked"), "--yes", "set", "API_KEY", "-e", "dev", "--stdin")
	if r.code == 0 || !strings.Contains(r.stderr, "pending recipient removal") {
		t.Fatalf("expected PENDING REKEY block on set, got code=%d stderr=%s", r.code, r.stderr)
	}
	r = runSegel(t, repoDir, aliceEnv, "--yes", "unset", "DRIFT_KEY", "-e", "dev")
	if r.code == 0 || !strings.Contains(r.stderr, "pending recipient removal") {
		t.Fatalf("expected PENDING REKEY block on unset, got code=%d stderr=%s", r.code, r.stderr)
	}
	afterPending, _ := os.ReadFile(sealedPath)
	if !bytes.Equal(beforePending, afterPending) {
		t.Fatal("PENDING REKEY failure modified sealed file!")
	}

	// Rekey clears PENDING REKEY (rotates env_token), and bob can still decrypt!
	mustSegel(t, repoDir, aliceEnv, "--yes", "rekey", "-e", "dev", "--allow-dirty")
	if got := mustSegel(t, repoDir, bobEnv, "get", "DRIFT_KEY", "-e", "dev", "--raw").stdout; got != "v1" {
		t.Fatalf("bob get after rekey got %q", got)
	}
}

func TestV02MultiFileEnv_SetAndUnset(t *testing.T) {
	repoDir, aliceEnv, _ := setupV02Repo(t)

	// Add a second kind=env file and a kind=file file to dev!
	if err := os.WriteFile(filepath.Join(repoDir, ".env.dev.extra"), []byte("EXTRA_ONLY=hello\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repoDir, "cert.json"), []byte(`{"k":"v"}`), 0600); err != nil {
		t.Fatal(err)
	}
	mustSegel(t, repoDir, aliceEnv, "seal", ".env.dev.extra", "-e", "dev", "--kind", "env", "--rm")
	mustSegel(t, repoDir, aliceEnv, "seal", "cert.json", "-e", "dev", "--kind", "file", "--rm")

	// 1. `set` without --file fails on multi-file env.
	if r := runSegelStdin(t, repoDir, aliceEnv, []byte("x"), "set", "NEW_K", "-e", "dev", "--stdin"); r.code != 2 {
		t.Fatalf("expected exit 2 for set without --file on multi-file env, got %d: %s", r.code, r.stderr)
	}

	// 2. `set` with --file refuses creating sibling duplicate key!
	r := runSegelStdin(t, repoDir, aliceEnv, []byte("dup"), "set", "API_KEY", "-e", "dev", "--file", ".env.dev.extra.segel", "--stdin")
	if r.code == 0 || !strings.Contains(r.stderr, "already exists in sibling file") {
		t.Fatalf("expected sibling duplicate refusal, got code=%d stderr=%s", r.code, r.stderr)
	}

	// 3. `set` refuses --file with wrong env, kind=file, or undeclared path!
	for _, args := range [][]string{
		{"set", "K", "-e", "dev", "--file", ".env.prod.segel", "--stdin"},
		{"set", "K", "-e", "dev", "--file", "cert.json.segel", "--stdin"},
		{"set", "K", "-e", "dev", "--file", "undeclared.segel", "--stdin"},
	} {
		if res := runSegelStdin(t, repoDir, aliceEnv, []byte("x"), args...); res.code == 0 {
			t.Fatalf("expected failure for %v", args)
		}
	}

	// 4. `unset` without --file auto-discovers key in `.env.dev.extra.segel`!
	mustSegel(t, repoDir, aliceEnv, "unset", "EXTRA_ONLY", "-e", "dev")
	if r := runSegel(t, repoDir, aliceEnv, "get", "EXTRA_ONLY", "-e", "dev"); r.code != 1 {
		t.Fatalf("expected EXTRA_ONLY removed, got %d", r.code)
	}

	// 5. If an existing cross-file duplicate exists (e.g. sealed directly), `unset` without --file fails naming BOTH files!
	if err := os.WriteFile(filepath.Join(repoDir, ".env.dev.extra"), []byte("API_KEY=dup_val\n"), 0600); err != nil {
		t.Fatal(err)
	}
	mustSegel(t, repoDir, aliceEnv, "seal", ".env.dev.extra", "-e", "dev", "--kind", "env", "--rm")
	r = runSegel(t, repoDir, aliceEnv, "unset", "API_KEY", "-e", "dev")
	if r.code == 0 || !strings.Contains(r.stderr, ".env.dev.segel") || !strings.Contains(r.stderr, ".env.dev.extra.segel") {
		t.Fatalf("expected unset duplicate error naming both files, got code=%d stderr=%s", r.code, r.stderr)
	}
	// Specifying --file resolves the duplicate cleanly!
	mustSegel(t, repoDir, aliceEnv, "unset", "API_KEY", "-e", "dev", "--file", ".env.dev.extra.segel")
}

func TestV02EnvSyncExampleAndCheckKeys(t *testing.T) {
	repoDir, aliceEnv, _ := setupV02Repo(t)
	bobKey, bobPub := genTestIdentityFile(t, "bob")
	bobEnv := []string{"SEGEL_IDENTITY_FILE=" + bobKey}
	strangerKey, _ := genTestIdentityFile(t, "stranger")
	strangerEnv := []string{"SEGEL_IDENTITY_FILE=" + strangerKey}

	// Give bob access ONLY to dev (NOT prod) to test partial-access `--all`!
	mustSegel(t, repoDir, aliceEnv, "--yes", "recipient", "add", "bob", bobPub, "--env", "dev")

	// 1. `env sync-example` creates 0644 `.env.example` with ONLY key names — NEVER copying
	// comments or secret values from `.env.dev.segel` (including plaintextCanary in comment)!
	mustSegel(t, repoDir, aliceEnv, "env", "sync-example", "-e", "dev")
	exPath := filepath.Join(repoDir, ".env.example")
	fi, err := os.Lstat(exPath)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0644 {
		t.Fatalf("expected .env.example mode 0644, got %04o", fi.Mode().Perm())
	}
	exBytes, err := os.ReadFile(exPath)
	if err != nil {
		t.Fatal(err)
	}
	exStr := string(exBytes)
	if strings.Contains(exStr, plaintextCanary) || strings.Contains(exStr, "OLD_SECRET") || strings.Contains(exStr, "initial_api_key") {
		t.Fatalf("sync-example leaked encrypted comment or secret value:\n%s", exStr)
	}
	for _, k := range []string{"API_KEY=\n", "DB_URL=\n", "EMPTY=\n"} {
		if !strings.Contains(exStr, k) {
			t.Fatalf("missing %q in synced .env.example:\n%s", k, exStr)
		}
	}

	// 2. Preserve user comments & placeholders in `.env.example`, drop deleted multiline key, append new key!
	customEx := "# Public docs for teammates\nAPI_KEY=your-dev-key\nDELETED_MULTI='line1\nline2'\nDB_URL=postgres://localhost/app\n"
	if err := os.WriteFile(exPath, []byte(customEx), 0644); err != nil {
		t.Fatal(err)
	}
	mustSegelStdin(t, repoDir, aliceEnv, []byte(plaintextCanary), "set", "STRIPE_KEY", "-e", "dev", "--stdin")
	mustSegel(t, repoDir, aliceEnv, "env", "sync-example", "-e", "dev")
	exAfterBytes, _ := os.ReadFile(exPath)
	exAfter := string(exAfterBytes)
	if !strings.Contains(exAfter, "# Public docs for teammates\nAPI_KEY=your-dev-key\nDB_URL=postgres://localhost/app\nEMPTY=\nSTRIPE_KEY=\n") {
		t.Fatalf("unexpected synced .env.example:\n%s", exAfter)
	}
	if strings.Contains(exAfter, "DELETED_MULTI") || strings.Contains(exAfter, plaintextCanary) {
		t.Fatalf("deleted key or canary leaked:\n%s", exAfter)
	}

	// 3. `env sync-example` refuses dangerous targets, symlinks, dirs, and private keys!
	for _, badOut := range []string{".env", ".env.dev", ".env.dev.segel", ".segel.toml", "custom.txt"} {
		if r := runSegel(t, repoDir, aliceEnv, "env", "sync-example", "-e", "dev", "-o", badOut); r.code == 0 {
			t.Fatalf("expected sync-example to refuse -o %q", badOut)
		}
	}
	// Symlink target at .env.example refused!
	symTarget := filepath.Join(t.TempDir(), "outside.txt")
	_ = os.WriteFile(symTarget, []byte("untouched"), 0600)
	_ = os.Remove(exPath)
	if err := os.Symlink(symTarget, exPath); err != nil {
		t.Fatal(err)
	}
	if r := runSegel(t, repoDir, aliceEnv, "env", "sync-example", "-e", "dev"); r.code == 0 {
		t.Fatal("expected sync-example to refuse symlink .env.example")
	}
	_ = os.Remove(exPath)

	// Directory at .env.example refused!
	if err := os.Mkdir(exPath, 0755); err != nil {
		t.Fatal(err)
	}
	if r := runSegel(t, repoDir, aliceEnv, "env", "sync-example", "-e", "dev"); r.code == 0 {
		t.Fatal("expected sync-example to refuse directory .env.example")
	}
	_ = os.Remove(exPath)

	// Existing .env.example containing a private key marker refused (both on a kept key AND on a removed key!).
	for _, pemPlaceholder := range []string{
		"API_KEY='-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----'\n",
		"REMOVED_KEY='-----BEGIN PRIVATE KEY-----\nfake\n-----END PRIVATE KEY-----'\n",
	} {
		if err := os.WriteFile(exPath, []byte(pemPlaceholder), 0644); err != nil {
			t.Fatal(err)
		}
		if r := runSegel(t, repoDir, aliceEnv, "env", "sync-example", "-e", "dev"); r.code == 0 {
			t.Fatalf("expected sync-example to refuse file with private key PEM: %q", pemPlaceholder)
		}
	}

	// Restore clean synced .env.example for check-keys tests!
	_ = os.Remove(exPath)
	mustSegel(t, repoDir, aliceEnv, "env", "sync-example", "-e", "dev")

	// 4. `env check-keys`:
	// - dev matches `.env.example` -> exit 0!
	mustSegel(t, repoDir, aliceEnv, "env", "check-keys", "-e", "dev")
	// - prod is missing STRIPE_KEY -> exit 1 naming STRIPE_KEY (and zero secret values)!
	r := runSegel(t, repoDir, aliceEnv, "env", "check-keys", "-e", "prod")
	if r.code != 1 || !strings.Contains(r.stderr, "STRIPE_KEY") {
		t.Fatalf("expected exit 1 naming STRIPE_KEY on prod, got code=%d stderr=%s", r.code, r.stderr)
	}
	if strings.Contains(r.stdout+r.stderr, "prod_api_key") || strings.Contains(r.stdout+r.stderr, plaintextCanary) {
		t.Fatalf("check-keys leaked secret values:\n%s\n%s", r.stdout, r.stderr)
	}

	// - Add STRIPE_KEY and an EXTRA_ONLY_PROD key to prod:
	//   default check-keys warns + exits 0; `--strict` exits 1!
	mustSegelStdin(t, repoDir, aliceEnv, []byte("prod_stripe"), "set", "STRIPE_KEY", "-e", "prod", "--stdin")
	mustSegelStdin(t, repoDir, aliceEnv, []byte("prod_extra_secret"), "set", "EXTRA_ONLY_PROD", "-e", "prod", "--stdin")
	r = runSegel(t, repoDir, aliceEnv, "env", "check-keys", "-e", "prod")
	if r.code != 0 || !strings.Contains(r.stderr, "EXTRA_ONLY_PROD") {
		t.Fatalf("expected warning + exit 0 for extra key without --strict, got code=%d stderr=%s", r.code, r.stderr)
	}
	if strings.Contains(r.stdout+r.stderr, "prod_extra_secret") {
		t.Fatal("check-keys leaked extra secret value")
	}
	r = runSegel(t, repoDir, aliceEnv, "env", "check-keys", "-e", "prod", "--strict")
	if r.code != 1 || !strings.Contains(r.stderr, "EXTRA_ONLY_PROD") {
		t.Fatalf("expected exit 1 with --strict, got code=%d stderr=%s", r.code, r.stderr)
	}

	// - `--all` with partial access (bob has dev, not prod): checks dev, prints skipped prod, exits 0!
	r = mustSegel(t, repoDir, bobEnv, "env", "check-keys", "--all")
	if !strings.Contains(r.stderr, "Skipped environments (no decrypt access): prod") {
		t.Fatalf("expected skipped prod notice for bob, got stderr:\n%s", r.stderr)
	}
	// - `--all` with 0 accessible envs (stranger) fails closed (exit 3)!
	r = runSegel(t, repoDir, strangerEnv, "env", "check-keys", "--all")
	if r.code != 3 {
		t.Fatalf("expected exit 3 for stranger --all, got %d: %s", r.code, r.stderr)
	}

	// - `--against` symlink refused!
	symSchema := filepath.Join(t.TempDir(), "schema.link")
	if err := os.Symlink(exPath, symSchema); err != nil {
		t.Fatal(err)
	}
	if r := runSegel(t, repoDir, aliceEnv, "env", "check-keys", "-e", "dev", "--against", symSchema); r.code == 0 {
		t.Fatal("expected check-keys to refuse symlink --against")
	}

	// - `--all` fails closed (exit 3) when an authorized env's ciphertext is tampered (never silently skipped!).
	devSealed := filepath.Join(repoDir, ".env.dev.segel")
	origDevCT, err := os.ReadFile(devSealed)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), origDevCT...)
	tampered[len(tampered)-1] ^= 0xff
	if err := os.WriteFile(devSealed, tampered, 0644); err != nil {
		t.Fatal(err)
	}
	r = runSegel(t, repoDir, bobEnv, "env", "check-keys", "--all")
	if r.code != 3 {
		t.Fatalf("expected exit 3 when authorized env is tampered under --all, got %d: %s", r.code, r.stderr)
	}
	if err := os.WriteFile(devSealed, origDevCT, 0644); err != nil {
		t.Fatal(err)
	}

	// Final `segel check --all` passes with synced `.env.example` tracked!
	mustGit(t, repoDir, nil, "add", ".env.example")
	mustSegel(t, repoDir, aliceEnv, "check", "--all")
	assertNoCanaryInRepo(t, repoDir)
}

func TestV02CompletionStaticAndSyntax(t *testing.T) {
	dir := t.TempDir()
	requiredTokens := []string{
		"keygen", "pubkey", "key", "init", "seal", "set", "unset", "get",
		"edit", "decrypt", "export", "run", "diff", "merge", "recipient",
		"env", "rekey", "status", "doctor", "prod-public-key", "recovery", "check", "completion", "version", "help",
		"check-keys", "sync-example", "rename", "rotate", "remove", "list",
	}

	for _, shell := range []string{"bash", "zsh", "fish"} {
		res := mustSegel(t, dir, nil, "completion", shell)
		out := res.stdout
		injectFlag := map[string]string{"bash": "--inject", "zsh": "*--inject", "fish": "-l inject -x"}[shell]
		if !strings.Contains(out, injectFlag) {
			t.Fatalf("completion %s missing %q", shell, injectFlag)
		}
		for _, tok := range requiredTokens {
			if !strings.Contains(out, tok) {
				t.Fatalf("completion %s missing token %q", shell, tok)
			}
		}
		// Security invariant: ZERO dynamic completion command substitution!
		if strings.Contains(out, "__complete") || strings.Contains(out, `compgen -W "$(`) {
			t.Fatalf("completion %s contains forbidden dynamic completion hooks", shell)
		}
		if shell == "bash" {
			if bashPath, err := exec.LookPath("bash"); err == nil {
				cmd := exec.Command(bashPath, "-n")
				cmd.Stdin = strings.NewReader(out)
				if bOut, bErr := cmd.CombinedOutput(); bErr != nil {
					t.Fatalf("bash -n syntax check failed on completion bash: %v\n%s", bErr, bOut)
				}
			}
		}
	}

	// Reject unknown shell.
	if r := runSegel(t, dir, nil, "completion", "powershell"); r.code != 2 {
		t.Fatalf("expected exit 2 for unsupported shell, got %d", r.code)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [32]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
