package cli_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kairxa/segel/internal/crypto"
)

func TestRecoveryDrill(t *testing.T) {
	dir := t.TempDir()
	mustGit(t, dir, nil, "init", "-b", "main")
	mustGit(t, dir, nil, "config", "core.hooksPath", ".git/hooks")
	owner, _ := genTestIdentityFile(t, "owner")
	backup, pub := genTestIdentityFile(t, "backup")
	env := []string{"SEGEL_IDENTITY_FILE=" + owner}
	mustSegel(t, dir, env, "--yes", "init", "--name", "owner", "--single")
	drill := []string{"-i", backup, "check", "--recovery", "-e", "default"}
	refuse := func(args []string, want string) {
		t.Helper()
		r := runSegel(t, dir, env, args...)
		if r.code == 0 || r.stdout != "" || !strings.Contains(r.stderr, want) || strings.Contains(r.stderr, plaintextCanary) {
			t.Fatalf("expected refusal containing %q, exit %d", want, r.code)
		}
	}
	refuse(drill, "no commits")
	mustGit(t, dir, nil, "add", ".")
	mustGit(t, dir, nil, "commit", "-m", "init")
	mustSegel(t, dir, env, "--yes", "recipient", "add", "backup", pub, "--role", "recovery", "--all")
	mustGit(t, dir, nil, "commit", "-am", "register recovery")
	refuse(drill, "at least one committed")
	// Preserve ordinary --decrypt semantics for empty environments.
	mustSegel(t, dir, env, "check", "--all", "--decrypt", "-e", "default")
	for name, data := range map[string]string{".env": "TEST=" + plaintextCanary + "\n", "example.bin": "binary\x00" + plaintextCanary} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		mustSegel(t, dir, env, "seal", name, "--rm")
	}
	mustGit(t, dir, nil, "add", ".")
	mustGit(t, dir, nil, "commit", "-m", "two files")
	commit := mustGit(t, dir, nil, "rev-parse", "HEAD")
	mustSegel(t, dir, env, "doctor", "--strict")
	refuse([]string{"-i", owner, "check", "--recovery", "-e", "default"}, "not a recovery recipient")
	refuse([]string{"-i", backup, "check", "--recovery", "-e", "other"}, "at least one committed")

	// The drill must ignore both staged and unstaged edits.
	if err := os.WriteFile(filepath.Join(dir, ".segel.toml"), []byte("invalid"), 0600); err != nil {
		t.Fatal(err)
	}
	mustGit(t, dir, nil, "add", ".segel.toml")
	path := filepath.Join(dir, "example.bin.segel")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 1
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	r := mustSegel(t, dir, env, drill...)
	if !strings.Contains(r.stdout, commit) || !strings.Contains(r.stdout, "2 sealed files") ||
		strings.Contains(r.stdout+r.stderr, plaintextCanary) || strings.Contains(r.stdout, pub) {
		t.Fatal("invalid recovery confirmation")
	}
	mustGit(t, dir, nil, "restore", "--staged", "--worktree", ".segel.toml")
	mustGit(t, dir, nil, "add", "example.bin.segel")
	mustGit(t, dir, nil, "commit", "-m", "unreadable second file")
	refuse(drill, "failed to decrypt")
}

func TestRecoveryRequiresExplicitPrivateFile(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	key, _ := genTestIdentityFile(t, "backup")
	for _, flags := range [][]string{
		{"-e", "dev"}, {"-i", key}, {"-i", "/dev/fd/0", "-e", "dev"},
		{"-i", "/proc/self/fd/0", "-e", "dev"}, {"-i", key, "-e", "dev", "--staged"},
		{"-i", key, "-e", "dev", "--base", "HEAD"}, {"-i", key, "-e", "dev", "--range", "HEAD..HEAD"},
	} {
		if r := runSegel(t, dir, env, append([]string{"check", "--recovery"}, flags...)...); r.code != 2 {
			t.Fatalf("expected usage error for %v, got %d", flags, r.code)
		}
	}
	drill := []string{"check", "--recovery", "-i", key, "-e", "dev"}
	if err := os.Chmod(key, 0644); err != nil {
		t.Fatal(err)
	}
	r := runSegel(t, dir, append(env, "CI=true"), drill...)
	if r.code != 3 || !strings.Contains(r.stderr, "readable") {
		t.Fatal("recovery must require private permissions even in CI")
	}
	id, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.SaveIdentity(key, id, "test-only", 10, true); err != nil {
		t.Fatal(err)
	}
	r = runSegel(t, dir, env, drill...)
	if r.code != 3 || !strings.Contains(r.stderr, "/dev/tty") {
		t.Fatal("protected backup must require a terminal")
	}
}

func TestRecoveryRoleIsEnvironmentSpecific(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	backup, pub := genTestIdentityFile(t, "backup")
	mustSegel(t, dir, env, "--yes", "recipient", "add", "backup", pub, "--role", "recovery", "--env", "dev")
	mustGit(t, dir, nil, "commit", "-am", "development recovery only")
	mustSegel(t, dir, nil, "-i", backup, "check", "--all", "--decrypt", "--recovery", "-e", "dev")
	r := runSegel(t, dir, nil, "-i", backup, "check", "--recovery", "-e", "prod")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "not a recovery recipient") {
		t.Fatal("development backup should not qualify for a production drill")
	}

	// Doctor checks current configuration independently of the committed drill.
	mustSegel(t, dir, env, "--yes", "recipient", "add", "backup", pub, "--role", "recovery", "--env", "prod")
	if r := mustSegel(t, dir, env, "doctor"); !strings.Contains(r.stdout, "backup also has access to dev") {
		t.Fatalf("missing warning for shared backup: %s", r.stdout)
	}
	r = runSegel(t, dir, nil, "-i", backup, "check", "--recovery", "-e", "prod")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "not a recovery recipient") {
		t.Fatal("uncommitted recovery enrollment should not count")
	}
}
