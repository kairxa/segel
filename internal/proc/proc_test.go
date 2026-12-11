//go:build unix

package proc

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHardenAndRestoreCoreLimit(t *testing.T) {
	var before unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &before); err != nil {
		t.Fatalf("getrlimit: %v", err)
	}
	// Ensure a non-zero soft limit if Max permits, so we actually test lowering + restoring.
	if before.Max > 0 && before.Cur == 0 {
		set := unix.Rlimit{Cur: min(before.Max, 4096), Max: before.Max}
		if err := unix.Setrlimit(unix.RLIMIT_CORE, &set); err == nil {
			before = set
			defer func() {
				_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: before.Max})
			}()
		}
	}

	state, err := HardenProcess()
	if err != nil {
		t.Fatalf("HardenProcess: %v", err)
	}

	var during unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &during); err != nil {
		t.Fatalf("getrlimit during: %v", err)
	}
	if during.Cur != 0 {
		t.Fatalf("expected soft RLIMIT_CORE=0, got %d", during.Cur)
	}
	if during.Max != before.Max {
		t.Fatalf("hard RLIMIT_CORE changed: got %d, want %d", during.Max, before.Max)
	}

	if runtime.GOOS == "linux" {
		dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
		if err != nil {
			t.Fatalf("prctl PR_GET_DUMPABLE: %v", err)
		}
		if dumpable != 0 {
			t.Fatalf("expected PR_GET_DUMPABLE=0, got %d", dumpable)
		}
	}

	if err := RestoreCoreLimit(state); err != nil {
		t.Fatalf("RestoreCoreLimit failed (did HardenProcess lower Max?): %v", err)
	}
	var after unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &after); err != nil {
		t.Fatalf("getrlimit after: %v", err)
	}
	if after.Cur != before.Cur || after.Max != before.Max {
		t.Fatalf("RLIMIT_CORE not restored: got (%d,%d), want (%d,%d)", after.Cur, after.Max, before.Cur, before.Max)
	}
}

func TestResolveCommand(t *testing.T) {
	dir := t.TempDir()
	execPath := filepath.Join(dir, "mytool")
	if err := os.WriteFile(execPath, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	nonExecPath := filepath.Join(dir, "notexec")
	if err := os.WriteFile(nonExecPath, []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	subDir := filepath.Join(dir, "adir")
	if err := os.Mkdir(subDir, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. Found in PATH
	got, code, err := ResolveCommand("mytool", dir)
	if err != nil || code != 0 || got != execPath {
		t.Fatalf("expected %s (code 0), got %q (code %d, err %v)", execPath, got, code, err)
	}

	// 2. Explicit absolute path
	got, code, err = ResolveCommand(execPath, "")
	if err != nil || code != 0 || got != execPath {
		t.Fatalf("absolute path failed: %q, %d, %v", got, code, err)
	}

	// 3. Not found -> 127
	_, code, err = ResolveCommand("does-not-exist-xyz", dir)
	if err == nil || code != 127 {
		t.Fatalf("expected exit 127 for missing cmd, got code %d err %v", code, err)
	}

	// 4. Not executable -> 126
	_, code, err = ResolveCommand("notexec", dir)
	if err == nil || code != 126 {
		t.Fatalf("expected exit 126 for non-executable, got code %d err %v", code, err)
	}

	// 5. Directory by explicit path -> 126; directory matching cmd name in PATH -> 127.
	_, code, err = ResolveCommand(subDir, dir)
	if err == nil || code != 126 {
		t.Fatalf("expected exit 126 for explicit directory, got code %d err %v", code, err)
	}
	_, code, err = ResolveCommand("adir", dir)
	if err == nil || code != 127 {
		t.Fatalf("expected exit 127 for directory matching cmd in PATH, got code %d err %v", code, err)
	}

	// 6. ErrDot rejection for "." and empty PATH segment
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	_, code, err = ResolveCommand("mytool", ".")
	if !errors.Is(err, exec.ErrDot) || code != 126 {
		t.Fatalf("expected ErrDot + code 126 for PATH=., got code %d err %v", code, err)
	}
	_, code, err = ResolveCommand("mytool", ":"+filepath.Join(dir, "empty"))
	if !errors.Is(err, exec.ErrDot) || code != 126 {
		t.Fatalf("expected ErrDot + code 126 for empty PATH entry, got code %d err %v", code, err)
	}
}
