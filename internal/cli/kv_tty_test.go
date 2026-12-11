package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kairxa/segel/internal/crypto"
)

func newInProcApp(out, errBuf *bytes.Buffer, promptFn func(string) ([]byte, error)) *App {
	return &App{
		Stdin:            strings.NewReader(""),
		Stdout:           out,
		Stderr:           errBuf,
		Globals:          GlobalOpts{MaxSize: SizeValue(crypto.DefaultMaxPayloadBytes)},
		secretPromptFunc: promptFn,
	}
}

func initTestRepoInProc(t *testing.T) (repoDir, keyFile string, pub string) {
	t.Helper()
	repoDir = t.TempDir()
	cmd := exec.Command("git", "init", "-b", "main", repoDir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	keyFile = filepath.Join(t.TempDir(), "alice.key")
	id, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.SaveIdentity(keyFile, id, "", 0, true); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEGEL_IDENTITY_FILE", keyFile)
	t.Setenv("SEGEL_KEY", "")
	t.Setenv("CI", "")
	t.Chdir(repoDir)

	var out, errBuf bytes.Buffer
	app := newInProcApp(&out, &errBuf, nil)
	app.Globals.Yes = true
	if err := app.cmdInit([]string{"--envs", "dev", "--name", "alice"}); err != nil {
		t.Fatalf("init failed: %v (%s %s)", err, out.String(), errBuf.String())
	}
	if err := os.WriteFile(filepath.Join(repoDir, ".env.dev"), []byte("A=1\nB=2\n"), 0600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errBuf.Reset()
	app = newInProcApp(&out, &errBuf, nil)
	if err := app.cmdSeal([]string{".env.dev", "-e", "dev", "--rm"}); err != nil {
		t.Fatalf("seal failed: %v (%s %s)", err, out.String(), errBuf.String())
	}
	return repoDir, keyFile, id.Recipient().String()
}

func TestCmdSet_TTYDoublePromptAndPreflight(t *testing.T) {
	repoDir, aliceKey, _ := initTestRepoInProc(t)
	sealedPath := filepath.Join(repoDir, ".env.dev.segel")
	origCT, err := os.ReadFile(sealedPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Empty value rejected on first TTY prompt (second prompt never called).
	calls := 0
	var out, errBuf bytes.Buffer
	app := newInProcApp(&out, &errBuf, func(prompt string) ([]byte, error) {
		calls++
		return []byte{}, nil
	})
	err = app.cmdSet([]string{"NEW_KEY", "-e", "dev"})
	if err == nil {
		t.Fatal("expected empty TTY value to fail")
	}
	if calls != 1 {
		t.Fatalf("expected 1 prompt call for empty value, got %d", calls)
	}
	if !strings.Contains(err.Error(), "empty value rejected") {
		t.Fatalf("unexpected error: %v", err)
	}

	// 2. Mismatched double-prompt aborts without modifying sealed file.
	calls = 0
	out.Reset()
	errBuf.Reset()
	responses := []string{"first-val", "second-val"}
	app = newInProcApp(&out, &errBuf, func(prompt string) ([]byte, error) {
		v := responses[calls]
		calls++
		return []byte(v), nil
	})
	err = app.cmdSet([]string{"NEW_KEY", "-e", "dev"})
	if err == nil {
		t.Fatal("expected mismatched double prompt to fail")
	}
	if calls != 2 || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("expected 2 calls + mismatch error, got calls=%d err=%v", calls, err)
	}
	afterCT, _ := os.ReadFile(sealedPath)
	if !bytes.Equal(origCT, afterCT) {
		t.Fatal("sealed file modified on mismatched prompt")
	}

	// 3. Matching double-prompt succeeds and value round-trips via `get`.
	calls = 0
	out.Reset()
	errBuf.Reset()
	app = newInProcApp(&out, &errBuf, func(prompt string) ([]byte, error) {
		calls++
		return []byte("tty-confirmed-secret"), nil
	})
	if err := app.cmdSet([]string{"NEW_KEY", "-e", "dev"}); err != nil {
		t.Fatalf("expected matching TTY set to succeed, got: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 2 prompt calls, got %d", calls)
	}
	out.Reset()
	errBuf.Reset()
	app = newInProcApp(&out, &errBuf, nil)
	if err := app.cmdGet([]string{"NEW_KEY", "-e", "dev"}); err != nil {
		t.Fatalf("get failed: %v", err)
	}
	if out.String() != "tty-confirmed-secret\n" {
		t.Fatalf("get got %q", out.String())
	}

	// 4. Non-recipient fails pre-flight decrypt BEFORE secretPromptFunc is ever called!
	otherKey := filepath.Join(t.TempDir(), "stranger.key")
	otherID, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.SaveIdentity(otherKey, otherID, "", 0, true); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SEGEL_IDENTITY_FILE", otherKey)
	calls = 0
	out.Reset()
	errBuf.Reset()
	app = newInProcApp(&out, &errBuf, func(prompt string) ([]byte, error) {
		calls++
		return []byte("should-never-prompt"), nil
	})
	if err := app.cmdSet([]string{"A", "-e", "dev"}); err == nil {
		t.Fatal("expected non-recipient set to fail")
	}
	if calls != 0 {
		t.Fatalf("secretPromptFunc was called %d times for non-recipient; expected 0!", calls)
	}

	t.Setenv("SEGEL_IDENTITY_FILE", aliceKey)
}
