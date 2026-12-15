package cli_test

import (
	"bytes"
	"compress/zlib"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
)

const plaintextCanary = "CANARY_SECRET_7f9a3e8c2d1b4f60_NEVER_LEAK"

var (
	buildOnce sync.Once
	segelBin  string
	buildErr  error
)

func getSegelBin(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "segel-e2e-bin-*")
		if err != nil {
			buildErr = err
			return
		}
		segelBin = filepath.Join(dir, "segel")
		cmd := exec.Command("go", "build", "-o", segelBin, "../../cmd/segel")
		out, err := cmd.CombinedOutput()
		if err != nil {
			buildErr = &exec.ExitError{}
			panic("failed to build segel binary: " + err.Error() + "\n" + string(out))
		}
	})
	if buildErr != nil {
		t.Fatalf("build segel binary: %v", buildErr)
	}
	return segelBin
}

type runRes struct {
	stdout string
	stderr string
	code   int
}

func runSegel(t *testing.T, dir string, extraEnv []string, args ...string) runRes {
	t.Helper()
	bin := getSegelBin(t)
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	// Detach from any controlling TTY so non-interactive tests never hang reading /dev/tty.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	// Clean inherited SEGEL_* / CI env so tests are 100% hermetic!
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "SEGEL_") || strings.HasPrefix(kv, "CI=") || strings.HasPrefix(kv, "CI_ENVIRONMENT_NAME=") ||
			strings.HasPrefix(kv, "HOME=") || strings.HasPrefix(kv, "XDG_CONFIG_HOME=") {
			continue
		}
		env = append(env, kv)
	}
	// Prepend built binary directory to PATH so pre-commit hook (`exec segel check --staged`) finds it!
	for i, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			env[i] = "PATH=" + filepath.Dir(bin) + ":" + strings.TrimPrefix(kv, "PATH=")
			break
		}
	}
	// os/exec keeps the last occurrence, so explicit test overrides win.
	env = append(env, "HOME="+t.TempDir(), "XDG_CONFIG_HOME=")
	env = append(env, extraEnv...)
	cmd.Env = env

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

func mustSegel(t *testing.T, dir string, extraEnv []string, args ...string) runRes {
	t.Helper()
	r := runSegel(t, dir, extraEnv, args...)
	if r.code != 0 {
		t.Fatalf("segel %v exited %d\nstdout:\n%s\nstderr:\n%s", args, r.code, r.stdout, r.stderr)
	}
	return r
}

func runGit(t *testing.T, dir string, extraEnv []string, args ...string) runRes {
	t.Helper()
	bin := getSegelBin(t)
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "SEGEL_") || strings.HasPrefix(kv, "CI=") {
			continue
		}
		if strings.HasPrefix(kv, "PATH=") {
			kv = "PATH=" + filepath.Dir(bin) + ":" + strings.TrimPrefix(kv, "PATH=")
		}
		env = append(env, kv)
	}
	env = append(env,
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"LC_ALL=C",
	)
	env = append(env, extraEnv...)
	cmd.Env = env
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("exec git %v: %v", args, err)
		}
	}
	return runRes{stdout: outBuf.String(), stderr: errBuf.String(), code: code}
}

func mustGit(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	r := runGit(t, dir, extraEnv, args...)
	if r.code != 0 {
		t.Fatalf("git %v exited %d\nstdout:\n%s\nstderr:\n%s", args, r.code, r.stdout, r.stderr)
	}
	return strings.TrimSpace(r.stdout)
}

// assertNoCanaryInRepo walks the entire repository INCLUDING .git/ (loose zlib
// objects, packfiles, index, logs) and asserts plaintextCanary NEVER appears!
func assertNoCanaryInRepo(t *testing.T, repoDir string) {
	t.Helper()
	canaryBytes := []byte(plaintextCanary)
	err := filepath.WalkDir(repoDir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		if bytes.Contains(raw, canaryBytes) {
			t.Fatalf("PLAINTEXT CANARY LEAKED directly in %s!", p)
		}
		// Also inflate zlib-compressed git loose objects inside .git/objects/!
		if strings.Contains(filepath.ToSlash(p), "/.git/objects/") {
			if zr, zerr := zlib.NewReader(bytes.NewReader(raw)); zerr == nil {
				inflated, _ := io.ReadAll(zr)
				_ = zr.Close()
				if bytes.Contains(inflated, canaryBytes) {
					t.Fatalf("PLAINTEXT CANARY LEAKED inside git object %s!", p)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repo for canary: %v", err)
	}
	assertNoCanaryInTempRoots(t)
}

// assertNoCanaryInTempRoots walks /dev/shm, $XDG_RUNTIME_DIR, and os.TempDir()
// for any `segel-*` entries and asserts plaintextCanary NEVER leaked there!
func assertNoCanaryInTempRoots(t *testing.T) {
	t.Helper()
	canaryBytes := []byte(plaintextCanary)
	roots := []string{"/dev/shm", os.TempDir()}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" {
		roots = append(roots, xdg)
	}
	for _, root := range roots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if !strings.HasPrefix(e.Name(), "segel-") {
				continue
			}
			base := filepath.Join(root, e.Name())
			_ = filepath.WalkDir(base, func(p string, d fs.DirEntry, werr error) error {
				if werr != nil || d.IsDir() {
					return nil
				}
				if raw, rerr := os.ReadFile(p); rerr == nil && bytes.Contains(raw, canaryBytes) {
					t.Fatalf("PLAINTEXT CANARY LEAKED in temp root %s!", p)
				}
				return nil
			})
		}
	}
}

func TestE2EFullTeamLifecycleAndSecurityCanary(t *testing.T) {
	homeDir := t.TempDir()
	keysDir := t.TempDir()
	repoDir := t.TempDir()
	mustGit(t, repoDir, nil, "init", "-b", "main")

	// 1. Keygen for Alice, Bob, Charlie, and CI (--ci temp file + --stdout).
	aliceKey := filepath.Join(keysDir, "alice.key")
	bobKey := filepath.Join(keysDir, "bob.key")
	charlieKey := filepath.Join(keysDir, "charlie.key")
	aliceEnv := []string{"HOME=" + homeDir, "XDG_CONFIG_HOME=" + filepath.Join(homeDir, ".config")}

	alicePub := strings.TrimSpace(mustSegel(t, repoDir, aliceEnv, "keygen", "-o", aliceKey).stdout)
	bobPub := strings.TrimSpace(mustSegel(t, repoDir, aliceEnv, "keygen", "-o", bobKey).stdout)
	charliePub := strings.TrimSpace(mustSegel(t, repoDir, aliceEnv, "keygen", "-o", charlieKey).stdout)

	if !strings.HasPrefix(alicePub, "age1pq1") {
		t.Fatalf("expected age1pq1 pubkey, got %q", alicePub)
	}
	if got := strings.TrimSpace(mustSegel(t, repoDir, aliceEnv, "pubkey", "-i", aliceKey).stdout); got != alicePub {
		t.Fatalf("pubkey mismatch: %q != %q", got, alicePub)
	}
	if v := mustSegel(t, repoDir, aliceEnv, "version").stdout; !strings.Contains(v, "ML-KEM-768") {
		t.Fatalf("unexpected version output: %q", v)
	}

	// keygen --ci writes 0600 file in 0700 temp dir (not printing secret to stdout!).
	ciRes := mustSegel(t, repoDir, aliceEnv, "keygen", "--ci")
	if strings.Contains(ciRes.stdout, "AGE-SECRET-KEY-") {
		t.Fatal("keygen --ci leaked private key to stdout without --stdout")
	}
	// Clean up the generated CI temp directory after verifying it exists.
	for _, ln := range strings.Split(ciRes.stderr, "\n") {
		trim := strings.TrimSpace(ln)
		if strings.HasSuffix(trim, "ci-identity.key") {
			ciDir := filepath.Dir(trim)
			t.Cleanup(func() { _ = os.RemoveAll(ciDir) })
			break
		}
	}
	// keygen --ci --stdout prints secret to stdout and pubkey to stderr.
	ciStdoutRes := mustSegel(t, repoDir, aliceEnv, "keygen", "--ci", "--stdout")
	ciSecret := strings.TrimSpace(ciStdoutRes.stdout)
	if !strings.HasPrefix(ciSecret, "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("expected PQ secret from --ci --stdout, got %q", ciSecret)
	}
	ciPub := strings.TrimSpace(mustSegel(t, repoDir, append(aliceEnv, "SEGEL_KEY="+ciSecret), "pubkey").stdout)

	// 2. Init repo + hook install (also verify refusal to clobber existing foreign hook!).
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "--yes", "init", "--envs", "dev,staging,prod", "--name", "alice", "--no-hook")
	hookPath := filepath.Join(repoDir, ".git", "hooks", "pre-commit")
	_ = os.WriteFile(hookPath, []byte("#!/bin/sh\necho custom-hook\n"), 0755)
	if r := runSegel(t, repoDir, aliceEnv, "hook", "install"); r.code == 0 {
		t.Fatal("expected hook install to refuse clobbering foreign pre-commit hook without --force")
	}
	mustSegel(t, repoDir, aliceEnv, "hook", "install", "--force")

	// 3. Seal .env.dev, .env.prod, config/sa.json with --rm, containing plaintextCanary!
	_ = os.WriteFile(filepath.Join(repoDir, ".env.dev"), []byte("# Dev secrets\nOLD_HISTORICAL_KEY=hist1\nDB_PASS="+plaintextCanary+"\nBCRYPT='$2a$12$abc${NO_INTERP}$(id)'\n"), 0600)
	_ = os.WriteFile(filepath.Join(repoDir, ".env.prod"), []byte("PROD_TOKEN="+plaintextCanary+"\nAPI_KEY=prod-1\n"), 0600)
	_ = os.MkdirAll(filepath.Join(repoDir, "config"), 0755)
	_ = os.WriteFile(filepath.Join(repoDir, "config", "sa.json"), []byte(`{"private_key":"`+plaintextCanary+`"}`+"\n"), 0600)

	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "seal", ".env.dev", "-e", "dev", "--rm")
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "seal", ".env.prod", "-e", "prod", "--rm")
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "seal", "config/sa.json", "-e", "prod", "--kind", "file", "--rm")

	// Verify --rm removed all plaintext sources!
	for _, p := range []string{".env.dev", ".env.prod", "config/sa.json"} {
		if _, err := os.Lstat(filepath.Join(repoDir, p)); !os.IsNotExist(err) {
			t.Fatalf("--rm failed to delete %s", p)
		}
	}

	// Double-seal refusal (.segel suffix and age-encryption.org/v1 header)!
	if r := runSegel(t, repoDir, aliceEnv, "-i", aliceKey, "seal", ".env.dev.segel", "-e", "dev"); r.code == 0 {
		t.Fatal("expected double-seal of .segel file to fail")
	}
	rawAgeCopy, _ := os.ReadFile(filepath.Join(repoDir, ".env.dev.segel"))
	_ = os.WriteFile(filepath.Join(repoDir, "disguised.txt"), rawAgeCopy, 0600)
	if r := runSegel(t, repoDir, aliceEnv, "-i", aliceKey, "seal", "disguised.txt", "-e", "dev"); r.code == 0 {
		t.Fatal("expected double-seal of age-header file to fail")
	}
	_ = os.Remove(filepath.Join(repoDir, "disguised.txt"))

	// Commit with active pre-commit hook!
	mustGit(t, repoDir, nil, "add", ".")
	mustGit(t, repoDir, nil, "commit", "-m", "initial sealed repo")

	// Pre-commit hook MUST block committing a plaintext secret!
	_ = os.WriteFile(filepath.Join(repoDir, ".env.leak"), []byte("LEAK=1\n"), 0600)
	mustGit(t, repoDir, nil, "add", "-f", ".env.leak")
	if r := runGit(t, repoDir, nil, "commit", "-m", "should fail"); r.code == 0 {
		t.Fatal("pre-commit hook failed to block staged plaintext .env.leak")
	}
	mustGit(t, repoDir, nil, "reset", "HEAD", "--", ".env.leak")
	_ = os.Remove(filepath.Join(repoDir, ".env.leak"))

	// 4. Onboard Bob (dev,staging), Charlie (dev,prod), CI (prod --role ci).
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "--yes", "recipient", "add", "bob", bobPub, "--role", "human", "--env", "dev,staging")
	// Without committing or --allow-dirty, a second multi-file mutation MUST refuse dirty tree!
	if r := runSegel(t, repoDir, aliceEnv, "-i", aliceKey, "--yes", "recipient", "add", "charlie", charliePub, "--role", "human", "--env", "dev,prod"); r.code == 0 {
		t.Fatal("expected dirty working tree to block second recipient add")
	}
	mustGit(t, repoDir, nil, "commit", "-am", "onboard bob")
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "--yes", "recipient", "add", "charlie", charliePub, "--role", "human", "--env", "dev,prod")
	mustGit(t, repoDir, nil, "commit", "-am", "onboard charlie")
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "--yes", "recipient", "add", "ci-prod", ciPub, "--role", "ci", "--env", "prod")
	mustGit(t, repoDir, nil, "commit", "-am", "onboard ci-prod")

	// Non-keyholder Bob CANNOT seal a new file into non-empty prod (T6 capability boundary)!
	_ = os.WriteFile(filepath.Join(repoDir, ".env.forged"), []byte("EVIL=1\n"), 0600)
	if r := runSegel(t, repoDir, aliceEnv, "-i", bobKey, "seal", ".env.forged", "-e", "prod"); r.code == 0 {
		t.Fatal("expected non-keyholder Bob to be blocked from sealing into non-empty prod")
	}
	_ = os.Remove(filepath.Join(repoDir, ".env.forged"))

	// Status & recipient list work cleanly.
	stOut := mustSegel(t, repoDir, aliceEnv, "-i", bobKey, "status").stdout
	if !strings.Contains(stOut, "dev          decryptable") || !strings.Contains(stOut, "prod         no-access") {
		t.Fatalf("unexpected status output for bob:\n%s", stOut)
	}
	rcptOut := mustSegel(t, repoDir, aliceEnv, "recipient", "list").stdout
	if !strings.Contains(rcptOut, "ci-prod") || !strings.Contains(rcptOut, "ci") {
		t.Fatalf("unexpected recipient list:\n%s", rcptOut)
	}

	// 5. `segel run`: execve, SEGEL_KEY/SEGEL_IDENTITY_FILE stripped, literal $ preserved,
	//    SetInterspersed(false), shadowing vs --override vs CI strict, exit codes 42/127,
	//    AND --consume-identity wipes & unlinks SEGEL_IDENTITY_FILE before execve!
	runOut := mustSegel(t, repoDir, append(aliceEnv, "SEGEL_KEY="+ciSecret),
		"run", "-e", "prod", "--", "sh", "-c",
		`printf 'PROD_TOKEN=%s\nSEGEL_KEY=%s\nSEGEL_IDENTITY_FILE=%s\n' "$PROD_TOKEN" "${SEGEL_KEY:-UNSET}" "${SEGEL_IDENTITY_FILE:-UNSET}"`,
	).stdout
	if !strings.Contains(runOut, "PROD_TOKEN="+plaintextCanary) ||
		!strings.Contains(runOut, "SEGEL_KEY=UNSET") ||
		!strings.Contains(runOut, "SEGEL_IDENTITY_FILE=UNSET") {
		t.Fatalf("unexpected segel run output:\n%s", runOut)
	}

	// SetInterspersed(false): `-e` after `<cmd>` passes through to child!
	interspersed := mustSegel(t, repoDir, aliceEnv, "-i", bobKey, "run", "-e", "dev", "--", "sh", "-c", `echo "BCRYPT=$BCRYPT" "$1"`, "--", "-e").stdout
	if !strings.Contains(interspersed, `BCRYPT=$2a$12$abc${NO_INTERP}$(id) -e`) {
		t.Fatalf("SetInterspersed/literal-$ check failed: %q", interspersed)
	}

	// Shadowing under CI=true fails closed by default; --override succeeds!
	if r := runSegel(t, repoDir, append(aliceEnv, "SEGEL_KEY="+ciSecret, "CI=true", "API_KEY=stale-gitlab-var"),
		"run", "-e", "prod", "--", "true"); r.code == 0 {
		t.Fatal("expected CI=true default --strict to fail on shadowed API_KEY")
	}
	ovOut := mustSegel(t, repoDir, append(aliceEnv, "SEGEL_KEY="+ciSecret, "CI=true", "API_KEY=stale-gitlab-var"),
		"run", "-e", "prod", "--override", "--", "sh", "-c", `echo "$API_KEY"`).stdout
	if strings.TrimSpace(ovOut) != "prod-1" {
		t.Fatalf("expected --override to win with prod-1, got %q", ovOut)
	}

	// Exit code propagation (42) and missing command (127).
	if r := runSegel(t, repoDir, aliceEnv, "-i", bobKey, "run", "-e", "dev", "--", "sh", "-c", "exit 42"); r.code != 42 {
		t.Fatalf("expected exit 42, got %d", r.code)
	}
	if r := runSegel(t, repoDir, aliceEnv, "-i", bobKey, "run", "-e", "dev", "--", "nonexistent_segel_cmd_xyz"); r.code != 127 {
		t.Fatalf("expected exit 127 for missing command, got %d", r.code)
	}

	// --consume-identity: refuses --identity flag, SUCCEEDS with SEGEL_IDENTITY_FILE and wipes+unlinks BEFORE execve!
	if r := runSegel(t, repoDir, aliceEnv, "-i", aliceKey, "run", "-e", "prod", "--consume-identity", "--", "true"); r.code == 0 {
		t.Fatal("expected --consume-identity with --identity flag to be refused")
	}
	ciFile := filepath.Join(t.TempDir(), "gitlab-ci-key")
	_ = os.WriteFile(ciFile, []byte(ciSecret+"\n"), 0600)
	consumeOut := mustSegel(t, repoDir, append(aliceEnv, "SEGEL_IDENTITY_FILE="+ciFile),
		"run", "-e", "prod", "--consume-identity", "--", "sh", "-c",
		`test ! -e "$1" && echo "CONSUMED_BEFORE_EXEC"`, "--", ciFile).stdout
	if strings.TrimSpace(consumeOut) != "CONSUMED_BEFORE_EXEC" {
		t.Fatalf("SEGEL_IDENTITY_FILE was not deleted before execve: %q", consumeOut)
	}

	// 6. `segel export` & `segel decrypt` + gitignore safety + mode validation + --max-size!
	if r := runSegel(t, repoDir, aliceEnv, "-i", bobKey, "export", "-e", "dev", "-o", filepath.Join(repoDir, "unignored.txt")); r.code == 0 {
		t.Fatal("expected export -o to unignored repo file to fail")
	}
	extOut := filepath.Join(t.TempDir(), "exported.env")
	mustSegel(t, repoDir, aliceEnv, "-i", bobKey, "export", "-e", "dev", "--format", "dotenv", "-o", extOut)
	info, _ := os.Stat(extOut)
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 export file, got %04o", info.Mode().Perm())
	}
	shExp := mustSegel(t, repoDir, aliceEnv, "-i", bobKey, "export", "-e", "dev", "--format", "shell").stdout
	if !strings.Contains(shExp, "export DB_PASS=") {
		t.Fatalf("unexpected shell export:\n%s", shExp)
	}
	jsonExp := mustSegel(t, repoDir, aliceEnv, "-i", bobKey, "export", "-e", "dev", "--format", "json").stdout
	if !strings.Contains(jsonExp, `"DB_PASS"`) {
		t.Fatalf("unexpected json export:\n%s", jsonExp)
	}
	if r := runSegel(t, repoDir, aliceEnv, "-i", aliceKey, "decrypt", "config/sa.json.segel", "-o", filepath.Join(t.TempDir(), "x"), "--mode", "4755"); r.code == 0 {
		t.Fatal("expected decrypt --mode 4755 to be rejected")
	}
	if r := runSegel(t, repoDir, aliceEnv, "-i", aliceKey, "--max-size", "10B", "decrypt", "config/sa.json.segel"); r.code == 0 {
		t.Fatal("expected --max-size 10B to reject larger payload")
	}
	decOut := mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "decrypt", "config/sa.json.segel").stdout
	if !strings.Contains(decOut, plaintextCanary) {
		t.Fatalf("decrypt stdout missing payload: %q", decOut)
	}

	// 7. `segel edit` (with fake atomic-save editor + concurrency conflict preservation) + `segel diff` (keys-only default!).
	edScript := filepath.Join(t.TempDir(), "ed.sh")
	_ = os.WriteFile(edScript, []byte("#!/bin/sh\nsed 's/OLD_HISTORICAL_KEY=hist1/NEW_DEV_KEY=newval/' \"$1\" > \"$1.tmp\"\nmv \"$1.tmp\" \"$1\"\n"), 0755)
	mustSegel(t, repoDir, append(aliceEnv, "EDITOR="+edScript), "-i", aliceKey, "edit", ".env.dev.segel")

	// Default diff MUST NOT print secret values (neither canary nor newval)!
	diffKeysOnly := mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "diff", ".env.dev.segel").stdout
	if strings.Contains(diffKeysOnly, plaintextCanary) || strings.Contains(diffKeysOnly, "newval") || strings.Contains(diffKeysOnly, "hist1") {
		t.Fatalf("default keys-only diff leaked secret values:\n%s", diffKeysOnly)
	}
	if !strings.Contains(diffKeysOnly, "- OLD_HISTORICAL_KEY") || !strings.Contains(diffKeysOnly, "+ NEW_DEV_KEY") {
		t.Fatalf("unexpected keys-only diff:\n%s", diffKeysOnly)
	}
	diffWithVals := mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "diff", ".env.dev.segel", "--values").stdout
	if !strings.Contains(diffWithVals, "newval") {
		t.Fatalf("--values diff missing expected value:\n%s", diffWithVals)
	}
	mustGit(t, repoDir, nil, "commit", "-am", "edit dev secrets")

	// 7b. `segel edit` optimistic concurrency conflict: mutate .env.dev.segel while editor runs -> MUST abort & preserve 0600 buffer!
	concEd := filepath.Join(t.TempDir(), "conc-ed.sh")
	_ = os.WriteFile(concEd, []byte("#!/bin/sh\necho 'CONCURRENT_EDIT=1' >> \"$1\"\nprintf 'corrupted-concurrent-write' > .env.dev.segel\n"), 0755)
	savedDevCT, _ := os.ReadFile(filepath.Join(repoDir, ".env.dev.segel"))
	concRes := runSegel(t, repoDir, append(aliceEnv, "EDITOR="+concEd), "-i", aliceKey, "edit", ".env.dev.segel")
	// Restore .env.dev.segel right away so subsequent tests stay valid.
	_ = os.WriteFile(filepath.Join(repoDir, ".env.dev.segel"), savedDevCT, 0644)
	if concRes.code == 0 || !strings.Contains(concRes.stderr, "preserved at ") {
		t.Fatalf("expected optimistic concurrency abort preserving edit buffer, got code=%d stderr:\n%s", concRes.code, concRes.stderr)
	}
	// Clean up preserved buffer directory so no leftover temp files remain.
	if idx := strings.Index(concRes.stderr, "preserved at "); idx >= 0 {
		rest := concRes.stderr[idx+len("preserved at "):]
		if end := strings.Index(rest, " (delete"); end > 0 {
			preservedPath := strings.TrimSpace(rest[:end])
			if _, serr := os.Stat(preservedPath); serr != nil {
				t.Fatalf("preserved edit buffer missing at %q: %v", preservedPath, serr)
			}
			_ = os.RemoveAll(filepath.Dir(preservedPath))
		}
	}

	// 8. `segel mv` + `segel env rename` + `segel rm`!
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "--yes", "mv", "config/sa.json.segel", "deploy/sa.json.segel")
	mustGit(t, repoDir, nil, "add", "-A")
	mustGit(t, repoDir, nil, "commit", "-m", "mv sa.json")
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "--yes", "env", "rename", "staging", "qa")
	mustGit(t, repoDir, nil, "commit", "-am", "rename staging to qa")

	// 9. `segel recipient remove` partial-access offboarding + history-aware upstream rotation checklist + `rekey`!
	// Self-removal without --confirm-self-removal MUST fail!
	if r := runSegel(t, repoDir, aliceEnv, "-i", bobKey, "--yes", "recipient", "remove", "bob", "--all"); r.code == 0 {
		t.Fatal("expected self-removal without --confirm-self-removal to fail")
	}

	// Bob (dev-only) removes Charlie across --all -> dev re-sealed + rotated, prod marked PENDING REKEY!
	// Also prints Upstream Rotation Checklist including OLD_HISTORICAL_KEY (from commit 1!) WITHOUT any values!
	baseBeforeRemove := mustGit(t, repoDir, nil, "rev-parse", "HEAD")
	rmRes := mustSegel(t, repoDir, aliceEnv, "-i", bobKey, "--yes", "recipient", "remove", "charlie", "--all")
	if !strings.Contains(rmRes.stderr, "PENDING REKEY") {
		t.Fatalf("expected PENDING REKEY warning for prod, got stderr:\n%s", rmRes.stderr)
	}
	if !strings.Contains(rmRes.stdout, "OLD_HISTORICAL_KEY") || !strings.Contains(rmRes.stdout, "NEW_DEV_KEY") || !strings.Contains(rmRes.stdout, "deploy/sa.json.segel") {
		t.Fatalf("expected history-aware rotation checklist to include OLD_HISTORICAL_KEY, NEW_DEV_KEY, and deploy/sa.json.segel:\n%s", rmRes.stdout)
	}
	if !strings.Contains(rmRes.stdout, "INCOMPLETE CHECKLIST") {
		t.Fatalf("expected INCOMPLETE CHECKLIST notice for pending prod env:\n%s", rmRes.stdout)
	}
	if strings.Contains(rmRes.stdout, plaintextCanary) || strings.Contains(rmRes.stderr, plaintextCanary) {
		t.Fatal("rotation checklist leaked plaintext canary!")
	}
	// Pre-commit hook MUST fail on Bob's pending-rekey commit (stanza mismatch on prod),
	// so Bob commits with --no-verify to open the MR for Alice to finish `segel rekey -e prod`!
	if r := runGit(t, repoDir, nil, "commit", "-am", "should fail pending rekey"); r.code == 0 || !strings.Contains(r.stderr, "PQ stanzas") {
		t.Fatalf("expected pre-commit hook to catch pending rekey stanza mismatch, got code=%d stderr:\n%s", r.code, r.stderr)
	}
	mustGit(t, repoDir, nil, "commit", "--no-verify", "-am", "c1 bob removes charlie (prod pending)")

	// B1 REGRESSION: Alice MUST NOT be able to `edit` or `seal` prod while charlie removal is PENDING REKEY
	// (would reuse old env_token T0 and silently disarm PENDING REKEY)!
	if r := runSegel(t, repoDir, append(aliceEnv, "EDITOR=true"), "-i", aliceKey, "--yes", "edit", ".env.prod.segel"); r.code == 0 || !strings.Contains(r.stderr, "pending recipient removal") {
		t.Fatalf("expected segel edit to block while recipient removal is pending, got code=%d stderr:\n%s", r.code, r.stderr)
	}
	_ = os.WriteFile(filepath.Join(repoDir, ".env.prod.extra"), []byte("X=1\n"), 0600)
	if r := runSegel(t, repoDir, aliceEnv, "-i", aliceKey, "--yes", "seal", ".env.prod.extra", "-e", "prod"); r.code == 0 || !strings.Contains(r.stderr, "pending recipient removal") {
		t.Fatalf("expected segel seal to block while recipient removal is pending, got code=%d stderr:\n%s", r.code, r.stderr)
	}
	_ = os.Remove(filepath.Join(repoDir, ".env.prod.extra"))

	// Alice finishes prod rekey (auto-rotates env_token!).
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "--yes", "rekey", "-e", "prod")
	mustGit(t, repoDir, nil, "commit", "-am", "c2 alice rekeys prod")

	// Charlie can NO LONGER decrypt prod or dev!
	if r := runSegel(t, repoDir, aliceEnv, "-i", charlieKey, "decrypt", ".env.prod.segel"); r.code == 0 {
		t.Fatal("removed charlie should no longer decrypt .env.prod.segel")
	}

	// Multi-commit partial-access MR MUST PASS `segel check --range <base>..HEAD --base <base> --decrypt -e prod`!
	chkRes := mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "check", "--range", baseBeforeRemove+"..HEAD", "--base", baseBeforeRemove, "--decrypt", "-e", "prod")
	if !strings.Contains(chkRes.stdout, "OK") || !strings.Contains(chkRes.stderr, "Security-relevant .segel.toml changes") {
		t.Fatalf("unexpected check --range output:\nstdout:\n%s\nstderr:\n%s", chkRes.stdout, chkRes.stderr)
	}

	// 10. Recipient rotate (Alice rotates her own key repo-wide without lockout!).
	aliceKey2 := filepath.Join(keysDir, "alice2.key")
	alicePub2 := strings.TrimSpace(mustSegel(t, repoDir, aliceEnv, "keygen", "-o", aliceKey2).stdout)
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey, "--yes", "recipient", "rotate", "alice", alicePub2)
	mustGit(t, repoDir, nil, "commit", "-am", "alice rotates key")
	if r := runSegel(t, repoDir, aliceEnv, "-i", aliceKey, "decrypt", ".env.prod.segel"); r.code == 0 {
		t.Fatal("old alice key should fail after rotate")
	}
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey2, "check", "--all", "--decrypt", "-e", "prod")

	// 11. `segel rm` removes deploy/sa.json.segel cleanly!
	mustSegel(t, repoDir, aliceEnv, "-i", aliceKey2, "rm", "deploy/sa.json.segel")
	mustGit(t, repoDir, nil, "add", "-A")
	mustGit(t, repoDir, nil, "commit", "-m", "rm sa.json")
	mustSegel(t, repoDir, aliceEnv, "check", "--all")

	// GLOBAL CANARY ASSERTION: verify ZERO traces of plaintextCanary anywhere in repo or .git/!
	assertNoCanaryInRepo(t, repoDir)
}

func TestE2EGitHooksWorktreeAndMergeModes(t *testing.T) {
	homeDir := t.TempDir()
	keysDir := t.TempDir()
	repoDir := t.TempDir()
	mustGit(t, repoDir, nil, "init", "-b", "main")

	baseEnv := []string{"HOME=" + homeDir, "XDG_CONFIG_HOME=" + filepath.Join(homeDir, ".config")}
	aliceKey := filepath.Join(keysDir, "alice.key")
	mustSegel(t, repoDir, baseEnv, "keygen", "-o", aliceKey)
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "--yes", "init", "--single", "--name", "alice")

	// Seal initial .env and raw file with canary.
	_ = os.WriteFile(filepath.Join(repoDir, ".env"), []byte("# header\nA=1\nB="+plaintextCanary+"\nC=3\n"), 0600)
	_ = os.WriteFile(filepath.Join(repoDir, "cert.txt"), []byte("line1\n"+plaintextCanary+"\nline3\n"), 0600)
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "seal", ".env", "--rm")
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "seal", "cert.txt", "--kind", "file", "--rm")
	_ = os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("v1\n"), 0644)
	mustGit(t, repoDir, nil, "add", ".")
	mustGit(t, repoDir, nil, "commit", "-m", "initial")

	// 1. Test `git commit -a`, `git commit <path>`, `--amend`, AND linked worktree with active pre-commit hook!
	_ = os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("v2\n"), 0644)
	mustGit(t, repoDir, nil, "commit", "-am", "commit -a passes hook")
	_ = os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("v3\n"), 0644)
	mustGit(t, repoDir, nil, "commit", "-m", "commit <path> passes hook", "README.md")
	mustGit(t, repoDir, nil, "commit", "--amend", "--no-edit")

	wtDir := filepath.Join(t.TempDir(), "wt")
	mustGit(t, repoDir, nil, "worktree", "add", "-b", "wt-branch", wtDir)
	_ = os.WriteFile(filepath.Join(wtDir, "README.md"), []byte("v4-wt\n"), 0644)
	mustGit(t, wtDir, nil, "commit", "-am", "worktree commit passes hook")
	// Planting plaintext in linked worktree MUST be caught by pre-commit hook!
	_ = os.WriteFile(filepath.Join(wtDir, ".env.wt-leak"), []byte("LEAK=1\n"), 0600)
	mustGit(t, wtDir, nil, "add", "-f", ".env.wt-leak")
	if r := runGit(t, wtDir, nil, "commit", "-m", "wt leak blocked"); r.code == 0 {
		t.Fatal("pre-commit hook failed to block plaintext leak inside linked worktree")
	}
	mustGit(t, wtDir, nil, "reset", "HEAD", "--", ".env.wt-leak")
	_ = os.Remove(filepath.Join(wtDir, ".env.wt-leak"))
	mustGit(t, repoDir, nil, "worktree", "remove", wtDir)

	// 2. Test `segel merge` on MERGE_HEAD (disjoint .env auto-merge preserves comments!).
	mustGit(t, repoDir, nil, "checkout", "-b", "feat-merge")
	edTheirs := filepath.Join(t.TempDir(), "ed-theirs.sh")
	_ = os.WriteFile(edTheirs, []byte("#!/bin/sh\nsed 's/C=3/C=theirs_3/' \"$1\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"\n"), 0755)
	mustSegel(t, repoDir, append(baseEnv, "EDITOR="+edTheirs), "-i", aliceKey, "edit", ".env.segel")
	mustGit(t, repoDir, nil, "commit", "-am", "theirs edit C")

	mustGit(t, repoDir, nil, "checkout", "main")
	edOurs := filepath.Join(t.TempDir(), "ed-ours.sh")
	_ = os.WriteFile(edOurs, []byte("#!/bin/sh\nsed 's/A=1/A=ours_1/' \"$1\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"\n"), 0755)
	mustSegel(t, repoDir, append(baseEnv, "EDITOR="+edOurs), "-i", aliceKey, "edit", ".env.segel")
	mustGit(t, repoDir, nil, "commit", "-am", "ours edit A")

	// Binary `.env.segel` conflicts cleanly on git merge!
	if r := runGit(t, repoDir, nil, "merge", "feat-merge"); r.code == 0 {
		t.Fatal("expected binary conflict on .env.segel")
	}
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "merge", ".env.segel")
	mustGit(t, repoDir, nil, "commit", "--no-edit")

	mergedPlain := mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "decrypt", ".env.segel").stdout
	if !strings.Contains(mergedPlain, "# header") || !strings.Contains(mergedPlain, "A=ours_1") || !strings.Contains(mergedPlain, "C='theirs_3'") {
		t.Fatalf("unexpected 3-way merged .env:\n%s", mergedPlain)
	}

	// 3. Test `segel merge` on CHERRY_PICK_HEAD (with `--theirs` and `--ours`!).
	mustGit(t, repoDir, nil, "checkout", "-b", "cp-src")
	edCP1 := filepath.Join(t.TempDir(), "ed-cp1.sh")
	_ = os.WriteFile(edCP1, []byte("#!/bin/sh\nsed 's/A=ours_1/A=cp1/' \"$1\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"\n"), 0755)
	mustSegel(t, repoDir, append(baseEnv, "EDITOR="+edCP1), "-i", aliceKey, "edit", ".env.segel")
	mustGit(t, repoDir, nil, "commit", "-am", "cp1")
	edCP2 := filepath.Join(t.TempDir(), "ed-cp2.sh")
	_ = os.WriteFile(edCP2, []byte("#!/bin/sh\nsed \"s/C='theirs_3'/C=cp2/\" \"$1\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"\n"), 0755)
	mustSegel(t, repoDir, append(baseEnv, "EDITOR="+edCP2), "-i", aliceKey, "edit", ".env.segel")
	mustGit(t, repoDir, nil, "commit", "-am", "cp2")
	cp2SHA := mustGit(t, repoDir, nil, "rev-parse", "HEAD")

	mustGit(t, repoDir, nil, "checkout", "main")
	if r := runGit(t, repoDir, nil, "cherry-pick", cp2SHA); r.code == 0 {
		t.Fatal("expected binary conflict on cherry-pick")
	}
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "merge", ".env.segel")
	mustGit(t, repoDir, nil, "cherry-pick", "--continue", "--no-edit")
	afterCP := mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "decrypt", ".env.segel").stdout
	if !strings.Contains(afterCP, "A=ours_1") || !strings.Contains(afterCP, "C='cp2'") {
		t.Fatalf("CHERRY_PICK_HEAD merge used wrong base (expected A=ours_1 and C='cp2'):\n%s", afterCP)
	}

	// 4. Test `segel merge` on REBASE_HEAD AND REVERT_HEAD!
	mustGit(t, repoDir, nil, "checkout", "-b", "rb-branch", "cp-src~1")
	edRB := filepath.Join(t.TempDir(), "ed-rb.sh")
	_ = os.WriteFile(edRB, []byte("#!/bin/sh\nprintf '\\nRB_VAR=rebased\\n' >> \"$1\"\n"), 0755)
	mustSegel(t, repoDir, append(baseEnv, "EDITOR="+edRB), "-i", aliceKey, "edit", ".env.segel")
	mustGit(t, repoDir, nil, "commit", "-am", "rb commit")
	if r := runGit(t, repoDir, nil, "rebase", "main"); r.code == 0 {
		t.Fatal("expected binary conflict on rebase")
	}
	// Resolve commit 1/2 (cp1) then commit 2/2 (rb commit) during multi-commit rebase!
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "merge", ".env.segel", "--theirs")
	if r := runGit(t, repoDir, []string{"GIT_EDITOR=true"}, "rebase", "--continue"); r.code != 0 {
		// Commit 2/2 (`rb commit`) now conflicts cleanly -> auto-merge with `segel merge`!
		mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "merge", ".env.segel")
		mustGit(t, repoDir, []string{"GIT_EDITOR=true"}, "rebase", "--continue")
	}
	afterRB := mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "decrypt", ".env.segel").stdout
	if !strings.Contains(afterRB, "RB_VAR='rebased'") {
		t.Fatalf("expected RB_VAR='rebased' after 2-commit rebase merge, got:\n%s", afterRB)
	}
	mustGit(t, repoDir, nil, "checkout", "main")

	// REVERT_HEAD test: revert the cherry-pick commit cleanly!
	cpApplied := mustGit(t, repoDir, nil, "rev-parse", "HEAD")
	edMainNext := filepath.Join(t.TempDir(), "ed-main-next.sh")
	_ = os.WriteFile(edMainNext, []byte("#!/bin/sh\nprintf '\\nEXTRA_MAIN=yes\\n' >> \"$1\"\n"), 0755)
	mustSegel(t, repoDir, append(baseEnv, "EDITOR="+edMainNext), "-i", aliceKey, "edit", ".env.segel")
	mustGit(t, repoDir, nil, "commit", "-am", "add EXTRA_MAIN")
	if r := runGit(t, repoDir, nil, "revert", cpApplied); r.code == 0 {
		t.Fatal("expected binary conflict on revert")
	}
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "merge", ".env.segel")
	mustGit(t, repoDir, nil, "revert", "--continue", "--no-edit")
	afterRev := mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "decrypt", ".env.segel").stdout
	if !strings.Contains(afterRev, "C='theirs_3'") || !strings.Contains(afterRev, "EXTRA_MAIN=yes") {
		t.Fatalf("REVERT_HEAD merge unexpected result:\n%s", afterRev)
	}

	// 5. Anti-RCE denylist in `segel run` MUST block GIT_CONFIG_PARAMETERS!
	edRCE := filepath.Join(t.TempDir(), "ed-rce.sh")
	_ = os.WriteFile(edRCE, []byte("#!/bin/sh\nprintf '\\nGIT_CONFIG_PARAMETERS=evil\\n' >> \"$1\"\n"), 0755)
	mustSegel(t, repoDir, append(baseEnv, "EDITOR="+edRCE), "-i", aliceKey, "edit", ".env.segel")
	if r := runSegel(t, repoDir, baseEnv, "-i", aliceKey, "run", "--", "true"); r.code == 0 || !strings.Contains(r.stderr, "dangerous environment variable") {
		t.Fatalf("expected segel run to block GIT_CONFIG_PARAMETERS, got code=%d stderr:\n%s", r.code, r.stderr)
	}

	// GLOBAL CANARY ASSERTION: verify ZERO plaintext canary anywhere in repo or .git/!
	assertNoCanaryInRepo(t, repoDir)
}

func TestE2EAdversarialSecurityAndRecovery(t *testing.T) {
	homeDir := t.TempDir()
	keysDir := t.TempDir()
	repoDir := t.TempDir()
	mustGit(t, repoDir, nil, "init", "-b", "main")

	baseEnv := []string{"HOME=" + homeDir, "XDG_CONFIG_HOME=" + filepath.Join(homeDir, ".config")}
	aliceKey := filepath.Join(keysDir, "alice.key")
	bobKey := filepath.Join(keysDir, "bob.key")
	mustSegel(t, repoDir, baseEnv, "keygen", "-o", aliceKey)
	bobPub := strings.TrimSpace(mustSegel(t, repoDir, baseEnv, "keygen", "-o", bobKey).stdout)
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "--yes", "init", "--single", "--name", "alice", "--no-hook")

	_ = os.WriteFile(filepath.Join(repoDir, ".env"), []byte("SECRET="+plaintextCanary+"\n"), 0600)
	_ = os.WriteFile(filepath.Join(repoDir, "app.conf"), []byte("line1\nvalue="+plaintextCanary+"\n"), 0600)
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "seal", ".env", "--rm")
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "seal", "app.conf", "--kind", "file", "--rm")
	mustGit(t, repoDir, nil, "add", ".")
	mustGit(t, repoDir, nil, "commit", "-m", "init")

	// 1. Standard `age` escape hatch: decrypt with pure filippo.io/age + strip line 1!
	rawKey, _ := os.ReadFile(aliceKey)
	id, err := age.ParseHybridIdentity(strings.TrimSpace(string(rawKey)))
	if err != nil {
		t.Fatal(err)
	}
	sealedBytes, _ := os.ReadFile(filepath.Join(repoDir, ".env.segel"))
	ar, err := age.Decrypt(bytes.NewReader(sealedBytes), id)
	if err != nil {
		t.Fatalf("standard age.Decrypt escape hatch failed: %v", err)
	}
	allPlain, err := io.ReadAll(ar)
	if err != nil {
		t.Fatal(err)
	}
	firstNL := bytes.IndexByte(allPlain, '\n')
	if firstNL < 0 || !bytes.HasPrefix(allPlain[:firstNL], []byte("SEGEL-V1 ")) {
		t.Fatalf("missing SEGEL-V1 single-line header: %q", allPlain)
	}
	if string(allPlain[firstNL+1:]) != "SECRET="+plaintextCanary+"\n" {
		t.Fatalf("escape hatch payload mismatch: %q", allPlain[firstNL+1:])
	}

	// 2. Global flags accepted BOTH before AND after subcommand!
	outBefore := mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "decrypt", ".env.segel").stdout
	outAfter := mustSegel(t, repoDir, baseEnv, "decrypt", "-i", aliceKey, ".env.segel").stdout
	if outBefore != outAfter {
		t.Fatalf("global flag ordering mismatch: %q vs %q", outBefore, outAfter)
	}

	// 3. Raw `git mv` breaks decryption (context path binding)!
	mustGit(t, repoDir, nil, "mv", "app.conf.segel", "moved.conf.segel")
	if r := runSegel(t, repoDir, baseEnv, "-i", aliceKey, "decrypt", "moved.conf.segel"); r.code == 0 {
		t.Fatal("raw git mv should fail decryption")
	}
	mustGit(t, repoDir, nil, "mv", "moved.conf.segel", "app.conf.segel")

	// 4. `RLIMIT_CORE` restored in `segel run` child process!
	bin := getSegelBin(t)
	rlimCmd := exec.Command("sh", "-c", `ulimit -S -c 1024 && "$1" -i "$2" run -- sh -c 'ulimit -S -c'`, "--", bin, aliceKey)
	rlimCmd.Dir = repoDir
	rlimOut, err := rlimCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("rlimit check failed: %v\n%s", err, rlimOut)
	}
	if strings.TrimSpace(string(rlimOut)) != "1024" {
		t.Fatalf("expected child RLIMIT_CORE restored to 1024, got %q", strings.TrimSpace(string(rlimOut)))
	}

	// 5. `segel merge` on `kind=file` refuses to seal unresolved conflict markers!
	mustGit(t, repoDir, nil, "checkout", "-b", "conf-b")
	edB := filepath.Join(t.TempDir(), "ed-b.sh")
	_ = os.WriteFile(edB, []byte("#!/bin/sh\nsed 's/line1/line1-theirs/' \"$1\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"\n"), 0755)
	mustSegel(t, repoDir, append(baseEnv, "EDITOR="+edB), "-i", aliceKey, "edit", "app.conf.segel")
	mustGit(t, repoDir, nil, "commit", "-am", "b edit")

	mustGit(t, repoDir, nil, "checkout", "main")
	edA := filepath.Join(t.TempDir(), "ed-a.sh")
	_ = os.WriteFile(edA, []byte("#!/bin/sh\nsed 's/line1/line1-ours/' \"$1\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"\n"), 0755)
	mustSegel(t, repoDir, append(baseEnv, "EDITOR="+edA), "-i", aliceKey, "edit", "app.conf.segel")
	mustGit(t, repoDir, nil, "commit", "-am", "a edit")

	_ = runGit(t, repoDir, nil, "merge", "conf-b")
	// Fake editor leaves conflict markers intact -> segel merge MUST refuse!
	noopEd := filepath.Join(t.TempDir(), "noop-ed.sh")
	_ = os.WriteFile(noopEd, []byte("#!/bin/sh\nexit 0\n"), 0755)
	if r := runSegel(t, repoDir, append(baseEnv, "EDITOR="+noopEd), "-i", aliceKey, "merge", "app.conf.segel"); r.code == 0 || !strings.Contains(r.stderr, "conflict markers") {
		t.Fatalf("expected kind=file merge to refuse unresolved conflict markers, got code=%d stderr:\n%s", r.code, r.stderr)
	}
	mustGit(t, repoDir, nil, "merge", "--abort")

	// 6. CI=true fails closed on recipient-set drift during `segel run` and `segel decrypt`!
	cfgBefore, err := config.LoadFromRoot(repoDir)
	if err != nil {
		t.Fatal(err)
	}
	cfgDrift := *cfgBefore
	cfgDrift.Recipients = map[string]config.RecipientEntry{
		"alice": cfgBefore.Recipients["alice"],
		"bob":   {Key: bobPub, Role: config.RoleHuman},
	}
	defEnv := cfgBefore.Environments["default"]
	defEnv.Recipients = []string{"alice", "bob"}
	cfgDrift.Environments = map[string]config.EnvConfig{"default": defEnv}
	rawDrift, _ := config.MarshalCanonical(&cfgDrift)
	_ = os.WriteFile(filepath.Join(repoDir, ".segel.toml"), rawDrift, 0644)
	if r := runSegel(t, repoDir, append(baseEnv, "CI=true"), "-i", aliceKey, "run", "--", "true"); r.code == 0 || !strings.Contains(r.stderr, "recipient set mismatch") {
		t.Fatalf("expected CI=true segel run to fail closed on recipient drift, got code=%d stderr:\n%s", r.code, r.stderr)
	}
	if r := runSegel(t, repoDir, append(baseEnv, "CI=true"), "-i", aliceKey, "decrypt", ".env.segel"); r.code == 0 || !strings.Contains(r.stderr, "recipient set mismatch") {
		t.Fatalf("expected CI=true segel decrypt to fail closed on recipient drift, got code=%d stderr:\n%s", r.code, r.stderr)
	}
	// B2 REGRESSION: CI=true `decrypt -o <existing>` MUST fail closed BEFORE writing or clobbering `<existing>`!
	existingOut := filepath.Join(t.TempDir(), "keep-me.env")
	_ = os.WriteFile(existingOut, []byte("PREEXISTING_CONTENT\n"), 0600)
	if r := runSegel(t, repoDir, append(baseEnv, "CI=true"), "-i", aliceKey, "decrypt", ".env.segel", "-o", existingOut); r.code == 0 {
		t.Fatal("expected CI=true decrypt -o to fail closed on recipient drift")
	}
	if got, _ := os.ReadFile(existingOut); string(got) != "PREEXISTING_CONTENT\n" {
		t.Fatalf("CI=true decrypt -o clobbered or deleted pre-existing file before failing: %q", got)
	}
	mustGit(t, repoDir, nil, "checkout", "--", ".segel.toml")

	// 6b. High-value fixes: subcommand --help exits 0; --mode 100600 rejected; decrypt -o .git/.env rejected;
	//     --consume-identity wipes file even on pre-exec error; symlinked workspace mv/seal into new subdir works;
	//     recipient add preserves existing role when --role omitted; SIGHUP/SIGTERM during edit & merge wipe temp dirs!
	if r := runSegel(t, repoDir, baseEnv, "run", "--help"); r.code != 0 {
		t.Fatalf("expected `segel run --help` exit 0, got %d", r.code)
	}
	if r := runSegel(t, repoDir, baseEnv, "-i", aliceKey, "decrypt", ".env.segel", "-o", filepath.Join(t.TempDir(), "m"), "--mode", "100600"); r.code == 0 {
		t.Fatal("expected --mode 100600 to be rejected")
	}
	if r := runSegel(t, repoDir, baseEnv, "-i", aliceKey, "decrypt", ".env.segel", "-o", filepath.Join(repoDir, ".git", ".env")); r.code == 0 {
		t.Fatal("expected decrypt -o .git/.env to be rejected even though .env is gitignored")
	}

	// --consume-identity wipes SEGEL_IDENTITY_FILE even when segel run fails before execve (e.g. CI shadow refusal)!
	ciFailKey := filepath.Join(t.TempDir(), "ci-fail.key")
	_ = os.WriteFile(ciFailKey, rawKey, 0600)
	if r := runSegel(t, repoDir, append(baseEnv, "SEGEL_IDENTITY_FILE="+ciFailKey, "CI=true", "SECRET=shadowed"), "run", "--consume-identity", "--", "true"); r.code == 0 {
		t.Fatal("expected CI shadow refusal")
	}
	if _, err := os.Lstat(ciFailKey); !os.IsNotExist(err) {
		t.Fatal("expected --consume-identity to wipe & unlink SEGEL_IDENTITY_FILE even on pre-exec refusal")
	}

	// B4 REGRESSION: symlinked workspace `segel seal --out` & `segel mv` into brand-new subdirs!
	symWorkspace := filepath.Join(t.TempDir(), "sym-repo")
	if err := os.Symlink(repoDir, symWorkspace); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(symWorkspace, "plain.txt"), []byte("hello\n"), 0600)
	mustSegel(t, symWorkspace, baseEnv, "-i", aliceKey, "seal", "plain.txt", "--kind", "file", "--out", "brandnew/sub/plain.txt.segel", "--rm")
	mustGit(t, repoDir, nil, "add", ".")
	mustGit(t, repoDir, nil, "commit", "-m", "seal via symlinked workspace")
	mustSegel(t, symWorkspace, baseEnv, "-i", aliceKey, "--yes", "mv", "brandnew/sub/plain.txt.segel", "othernew/plain.txt.segel")
	mustGit(t, repoDir, nil, "add", "-A")
	mustGit(t, repoDir, nil, "commit", "-m", "mv via symlinked workspace")

	// B3 REGRESSION: SIGHUP & SIGTERM during `segel edit` AND `segel merge` MUST wipe temp dirs cleanly!
	for _, sigName := range []string{"HUP", "TERM"} {
		sigEd := filepath.Join(t.TempDir(), "sig-"+sigName+".sh")
		_ = os.WriteFile(sigEd, []byte("#!/bin/sh\nkill -"+sigName+" $PPID\nsleep 2\n"), 0755)
		r := runSegel(t, repoDir, append(baseEnv, "EDITOR="+sigEd), "-i", aliceKey, "edit", ".env.segel")
		if r.code == 0 {
			t.Fatalf("expected non-zero exit on SIG%s during edit", sigName)
		}
		assertNoCanaryInTempRoots(t)
	}
	// SIGHUP during `segel merge` conflict editor MUST also wipe temp dir cleanly!
	_ = runGit(t, repoDir, nil, "merge", "conf-b")
	hupEd := filepath.Join(t.TempDir(), "hup-merge.sh")
	_ = os.WriteFile(hupEd, []byte("#!/bin/sh\nkill -HUP $PPID\nsleep 2\n"), 0755)
	if r := runSegel(t, repoDir, append(baseEnv, "EDITOR="+hupEd), "-i", aliceKey, "merge", "app.conf.segel"); r.code == 0 {
		t.Fatal("expected non-zero exit on SIGHUP during merge")
	}
	assertNoCanaryInTempRoots(t)
	mustGit(t, repoDir, nil, "merge", "--abort")

	// 7. B6 Mixed-Token Skew Recovery CLI gate:
	//    Save T0 from .env.segel, rotate env_token (T0 -> T1), then plant a skewed file under T0 (committed) vs forged token!
	sf0, err := crypto.Open(bytes.NewReader(sealedBytes), id, crypto.DefaultMaxPayloadBytes)
	if err != nil {
		t.Fatal(err)
	}
	oldTok := sf0.Header.EnvToken
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "--yes", "rekey", "--rotate-token")
	mustGit(t, repoDir, nil, "commit", "-am", "rotate token T0->T1")

	curCfg, _ := config.LoadFromRoot(repoDir)
	// Plant skewed file with legitimate historical T0!
	skewCT, _ := crypto.Seal(crypto.Header{
		RepoID: curCfg.RepoID, Env: "default", Path: "app.conf.segel", Kind: crypto.KindFile, EnvToken: oldTok,
	}, []byte("skewed-ok\n"), []*age.HybridRecipient{id.Recipient()})
	_ = os.WriteFile(filepath.Join(repoDir, "app.conf.segel"), skewCT, 0644)
	mustGit(t, repoDir, nil, "commit", "-am", "simulate B6 skew under historical T0")

	// Plain --yes MUST NOT bypass --confirm-token-recovery!
	if r := runSegel(t, repoDir, baseEnv, "-i", aliceKey, "--yes", "rekey", "--rotate-token", "--recover-token-mismatch"); r.code == 0 {
		t.Fatal("expected plain --yes to be refused for --recover-token-mismatch")
	}
	// --confirm-token-recovery SUCCEEDS!
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "rekey", "--rotate-token", "--recover-token-mismatch", "--confirm-token-recovery")
	mustGit(t, repoDir, nil, "commit", "-am", "recovered B6 skew")

	// Fabricated never-committed token MUST be unconditionally refused even with --confirm-token-recovery!
	forgedTok, _ := crypto.GenerateEnvToken()
	forgedCT, _ := crypto.Seal(crypto.Header{
		RepoID: curCfg.RepoID, Env: "default", Path: "app.conf.segel", Kind: crypto.KindFile, EnvToken: forgedTok,
	}, []byte("forged\n"), []*age.HybridRecipient{id.Recipient()})
	_ = os.WriteFile(filepath.Join(repoDir, "app.conf.segel"), forgedCT, 0644)
	mustGit(t, repoDir, nil, "commit", "-am", "plant forged token")
	if r := runSegel(t, repoDir, baseEnv, "-i", aliceKey, "rekey", "--rotate-token", "--recover-token-mismatch", "--confirm-token-recovery"); r.code == 0 || !strings.Contains(r.stderr, "FORGERY ALERT") {
		t.Fatalf("expected FORGERY ALERT refusing fabricated token, got code=%d stderr:\n%s", r.code, r.stderr)
	}

	assertNoCanaryInRepo(t, repoDir)
}

type unlabeledE2EHybridRecipient struct {
	r *age.HybridRecipient
}

func (u unlabeledE2EHybridRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	return u.r.Wrap(fileKey)
}

func TestHardeningPQParityDenylistAndChecklist(t *testing.T) {
	repoDir := t.TempDir()
	homeDir := t.TempDir()
	baseEnv := []string{"HOME=" + homeDir, "XDG_CONFIG_HOME=" + filepath.Join(homeDir, ".config")}

	mustGit(t, repoDir, nil, "init")
	mustGit(t, repoDir, nil, "config", "user.email", "alice@example.com")
	mustGit(t, repoDir, nil, "config", "user.name", "Alice")

	aliceKey := filepath.Join(homeDir, "alice.key")
	bobKey := filepath.Join(homeDir, "bob.key")
	mustSegel(t, repoDir, baseEnv, "keygen", "-o", aliceKey)
	mustSegel(t, repoDir, baseEnv, "keygen", "-o", bobKey)
	bobPub := strings.TrimSpace(mustSegel(t, repoDir, baseEnv, "-i", bobKey, "pubkey").stdout)

	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "init", "--envs", "dev", "--name", "alice")
	mustGit(t, repoDir, nil, "add", ".")
	mustGit(t, repoDir, nil, "commit", "-m", "init")

	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "recipient", "add", "bob", bobPub, "--role", "human", "--env", "dev")
	mustGit(t, repoDir, nil, "add", ".")
	mustGit(t, repoDir, nil, "commit", "-m", "add bob")

	// Seal a valid .env.dev containing a newly denylisted key (CURL_CA_BUNDLE) + normal key.
	_ = os.WriteFile(filepath.Join(repoDir, ".env.dev"), []byte("APP_KEY=ok\nCURL_CA_BUNDLE=/tmp/ca.pem\n"), 0600)
	_ = os.WriteFile(filepath.Join(repoDir, ".env.example"), []byte("APP_KEY=\nCURL_CA_BUNDLE=\n"), 0644)
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "seal", ".env.dev", "-e", "dev", "--rm")
	mustGit(t, repoDir, nil, "add", ".")
	mustGit(t, repoDir, nil, "commit", "-m", "seal env with CURL_CA_BUNDLE")

	// 1. Denylist scope: read-only `get` and `env check-keys` SUCCEED on legacy CURL_CA_BUNDLE,
	//    while `run` and `export` REFUSE it unless allowlisted in [run].allow_dangerous_env.
	if got := strings.TrimSpace(mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "get", "CURL_CA_BUNDLE", "-e", "dev").stdout); got != "/tmp/ca.pem" {
		t.Fatalf("expected segel get to read CURL_CA_BUNDLE, got %q", got)
	}
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "env", "check-keys", "-e", "dev", "--against", ".env.example", "--strict")
	if r := runSegel(t, repoDir, baseEnv, "-i", aliceKey, "run", "-e", "dev", "--", "true"); r.code == 0 || !strings.Contains(r.stderr, "CURL_CA_BUNDLE") {
		t.Fatalf("expected segel run to refuse CURL_CA_BUNDLE, got code=%d stderr=%s", r.code, r.stderr)
	}
	if r := runSegel(t, repoDir, baseEnv, "-i", aliceKey, "export", "-e", "dev"); r.code == 0 || !strings.Contains(r.stderr, "CURL_CA_BUNDLE") {
		t.Fatalf("expected segel export to refuse CURL_CA_BUNDLE, got code=%d stderr=%s", r.code, r.stderr)
	}

	// Clean up CURL_CA_BUNDLE so remaining subtests run cleanly.
	mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "unset", "CURL_CA_BUNDLE", "-e", "dev")
	mustGit(t, repoDir, nil, "commit", "-am", "unset CURL_CA_BUNDLE")

	// 2. Plant a mixed PQ + classical X25519 commit in history, then restore a clean commit on HEAD,
	//    so we can verify BOTH:
	//    (a) live exit code 3 (ExitCryptoOrAuth) across cryptoErr AND mapErr-routed commands, and
	//    (b) collectUpstreamRotationChecklist surfacing the tampered historical blob during `recipient remove`.
	aliceLoaded, err := crypto.LoadIdentityFromFile(aliceKey, crypto.SourceFlag, crypto.ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	bobLoaded, err := crypto.LoadIdentityFromFile(bobKey, crypto.SourceFlag, crypto.ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cleanBytes, err := os.ReadFile(filepath.Join(repoDir, ".env.dev.segel"))
	if err != nil {
		t.Fatal(err)
	}
	sfClean, err := crypto.Open(bytes.NewReader(cleanBytes), aliceLoaded.Identity, crypto.DefaultMaxPayloadBytes)
	if err != nil {
		t.Fatal(err)
	}
	rawHdrJSON, err := crypto.MarshalCanonicalHeader(sfClean.Header)
	if err != nil {
		t.Fatal(err)
	}
	inner := append(append([]byte(crypto.HeaderPrefix), rawHdrJSON...), '\n')
	inner = append(inner, []byte("TAMPERED_KEY=secret\n")...)

	xid, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	var mixedBuf bytes.Buffer
	mw, err := age.Encrypt(
		&mixedBuf,
		unlabeledE2EHybridRecipient{r: aliceLoaded.Identity.Recipient()},
		unlabeledE2EHybridRecipient{r: bobLoaded.Identity.Recipient()},
		xid.Recipient(),
	)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = mw.Write(inner)
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	mixedCT := mixedBuf.Bytes()

	// Write mixedCT on disk and commit it (bypassing hook) to test live commands + historical checklist.
	_ = os.WriteFile(filepath.Join(repoDir, ".env.dev.segel"), mixedCT, 0644)
	mustGit(t, repoDir, nil, "commit", "--no-verify", "-am", "plant tampered hybrid+classical blob")

	// (a) Verify exit code 3 (ExitCryptoOrAuth) on BOTH cryptoErr commands (run, decrypt)
	//     AND mapErr-routed commands (rekey, set --stdin)!
	for _, tc := range []struct {
		name  string
		stdin string
		args  []string
	}{
		{"run", "", []string{"-i", aliceKey, "run", "-e", "dev", "--", "true"}},
		{"decrypt", "", []string{"-i", aliceKey, "decrypt", ".env.dev.segel"}},
		{"rekey", "", []string{"-i", aliceKey, "--yes", "rekey", "-e", "dev"}},
		{"set", "val\n", []string{"-i", aliceKey, "set", "NEW_KEY", "-e", "dev", "--stdin"}},
	} {
		cmd := exec.Command(getSegelBin(t), tc.args...)
		cmd.Dir = repoDir
		cmd.Env = append(os.Environ(), baseEnv...)
		if tc.stdin != "" {
			cmd.Stdin = strings.NewReader(tc.stdin)
		}
		var stdout, stderr bytes.Buffer
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
		err := cmd.Run()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				t.Fatalf("%s: unexpected exec err: %v", tc.name, err)
			}
		}
		if code != 3 {
			t.Fatalf("%s on tampered hybrid+classical file: expected exit code 3 (ExitCryptoOrAuth), got %d; stderr:\n%s", tc.name, code, stderr.String())
		}
	}

	// (b) Restore clean .env.dev.segel on HEAD (leaving the tampered blob in git history!),
	//     then remove bob and verify the upstream rotation checklist surfaces the tampered historical blob!
	_ = os.WriteFile(filepath.Join(repoDir, ".env.dev.segel"), cleanBytes, 0644)
	mustGit(t, repoDir, nil, "commit", "-am", "restore clean .env.dev.segel")

	rmRes := mustSegel(t, repoDir, baseEnv, "-i", aliceKey, "--yes", "recipient", "remove", "bob", "--all")
	combined := rmRes.stdout + "\n" + rmRes.stderr
	if !strings.Contains(combined, ".env.dev.segel (unverifiable envelope — rotate all keys in this file)") {
		t.Fatalf("expected rotation checklist to surface tampered historical blob, got:\n%s", combined)
	}
}
