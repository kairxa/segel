//go:build unix

package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/proc"
)

func TestFileEnvEarlySetupClearsEnvironment(t *testing.T) {
	app := newInProcApp(&bytes.Buffer{}, &bytes.Buffer{}, nil)
	missing := filepath.Join(t.TempDir(), "missing")
	for _, ignored := range []map[os.Signal]bool{nil, {syscall.SIGINT: true}} {
		opts := proc.SuperviseOptions{Env: []string{"TEST_SECRET=value"}, IgnoredSigs: ignored}
		err := app.runSupervised(missing, nil, false, opts, nil, nil)
		if !errors.Is(err, os.ErrNotExist) || opts.Env[0] != "" {
			t.Fatalf("expected missing root and cleared environment, got %v, cleared=%t", err, opts.Env[0] == "")
		}
	}
}

func TestFileEnvConsumeOnEarlyFailure(t *testing.T) {
	for _, tc := range []struct {
		name, target, want string
		pid                int
		hardened           bool
	}{
		{"hardening", "one.segel", "hardening", 2, false},
		{"bad target", ".env.dev.segel", "kind=file", 2, true},
		{"PID 1", "one.segel", "PID 1", 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, key, _ := initTestRepoInProc(t)
			var out, stderr bytes.Buffer
			app := newInProcApp(&out, &stderr, nil)
			if err := os.WriteFile("one", []byte("sensitive"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := app.cmdSeal([]string{"one", "-e", "dev", "--kind", "file", "--rm"}); err != nil {
				t.Fatal(err)
			}
			held, err := os.Open(key)
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			app.OrigCore = proc.CoreLimitState{Saved: true, Hardened: tc.hardened}
			out.Reset()
			args := []string{"--file-env", "TEST_FIRST=" + tc.target, "--consume-identity", "--", "/bin/sh", "-c", "echo ran"}
			if err := app.cmdRunWithPID(args, tc.pid); err == nil || !strings.Contains(err.Error(), tc.want) || out.Len() != 0 {
				t.Fatalf("expected %q before launch, got %v, stdout %q", tc.want, err, out.String())
			}
			if _, err := os.Lstat(key); !os.IsNotExist(err) {
				t.Errorf("identity not removed: %v", err)
			}
			if data, err := io.ReadAll(held); err != nil || len(bytes.Trim(data, "\x00")) != 0 {
				t.Errorf("identity not wiped: %v", err)
			}
		})
	}
}

func TestFileEnvPartialCleanup(t *testing.T) {
	_, key, _ := initTestRepoInProc(t)
	var out, stderr bytes.Buffer
	app := newInProcApp(&out, &stderr, nil)
	app.StartupIgnoredSigs = proc.CaptureIgnoredSignals()
	for _, name := range []string{"one", "two"} {
		if err := os.WriteFile(name, []byte("sensitive"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := app.cmdSeal([]string{name, "-e", "dev", "--kind", "file", "--rm"}); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--file-env", "TEST_FIRST=one.segel", "--file-env", "TEST_SECOND=two.segel", "--consume-identity", "--", "/bin/sh", "-c", "echo ran"}
	app.OrigCore = proc.CoreLimitState{Saved: true, Hardened: true}
	var dir string
	var held []*os.File
	app.writeRunFile = func(d *fsutil.EphemeralDir, i int, name string, p []byte) (string, error) {
		dir = d.DirPath
		if i == 1 {
			d.WriteFunc = func(f *os.File, buf []byte) (int, error) {
				if len(buf) <= 3 {
					t.Fatal("expected a longer payload")
				}
				n, err := f.Write(buf[:3])
				if err != nil {
					t.Fatal(err)
				}
				return n, syscall.ENOSPC
			}
		}
		path, err := d.WriteFile(i, name, p)
		if i == 1 {
			if !errors.Is(err, syscall.ENOSPC) || len(d.Files) != 2 || d.Files[i].Written != 3 {
				t.Fatalf("expected a registered partial write: %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		f, openErr := os.Open(d.Files[i].Path)
		if openErr != nil {
			t.Fatal(openErr)
		}
		t.Cleanup(func() { f.Close() })
		held = append(held, f)
		return path, err
	}
	out.Reset()
	if err := app.cmdRun(args); !errors.Is(err, syscall.ENOSPC) || len(held) != 2 || out.Len() != 0 {
		t.Fatal(err, len(held), out.String())
	}
	for _, f := range held {
		if st, err := f.Stat(); err != nil || st.Size() != 0 {
			t.Fatalf("retained file not truncated %v %v", st, err)
		}
	}
	for _, p := range []string{key, held[0].Name(), held[1].Name(), dir} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("left behind %s: %v", p, err)
		}
	}
}
