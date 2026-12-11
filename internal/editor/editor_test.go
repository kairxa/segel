package editor

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSplitCommandAndBuildArgs(t *testing.T) {
	parts, err := SplitCommand(`"/opt/My Editor/code" --wait --new-window`)
	if err != nil {
		t.Fatalf("SplitCommand: %v", err)
	}
	want := []string{"/opt/My Editor/code", "--wait", "--new-window"}
	if !slices.Equal(parts, want) {
		t.Fatalf("SplitCommand = %#v, want %#v", parts, want)
	}
	if _, err := SplitCommand(`"unclosed`); err == nil {
		t.Fatal("expected unclosed quote error")
	}

	// vim / vim.basic / nvim get hardened flags, NO shada=.
	for _, ed := range []string{"vim", "/usr/bin/vim.basic", "nvim"} {
		_, args, warn, err := BuildArgs(ed, "/tmp/f.env")
		if err != nil || warn != "" {
			t.Fatalf("BuildArgs(%s): err=%v warn=%q", ed, err, warn)
		}
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "-n -i NONE") || !strings.Contains(joined, "nomodeline") || !strings.Contains(joined, "silent! setlocal nobackup nowritebackup noundofile noswapfile nomodeline") {
			t.Fatalf("missing vim hardening flags for %s: %v", ed, args)
		}
		if strings.Contains(joined, "shada") {
			t.Fatalf("must not pass shada= to %s: %v", ed, args)
		}
	}

	// gvim / mvim also get -f foreground flag.
	for _, ed := range []string{"gvim", "mvim"} {
		_, args, _, err := BuildArgs(ed, "/tmp/f.env")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(args, "-f") {
			t.Fatalf("expected -f for %s, got %v", ed, args)
		}
	}

	// Unknown / custom editor does NOT get `--` injected blindly (avoids breaking custom wrapper scripts),
	// and symlink `vi -> vim.basic` IS detected and hardened!
	tmpBin := t.TempDir()
	fakeVim := filepath.Join(tmpBin, "vim.basic")
	_ = os.WriteFile(fakeVim, []byte("#!/bin/sh\n"), 0755)
	viSym := filepath.Join(tmpBin, "vi")
	_ = os.Symlink(fakeVim, viSym)
	_, viSymArgs, _, err := BuildArgs(viSym, "/tmp/f.env")
	if err != nil || !strings.Contains(strings.Join(viSymArgs, " "), "-n -i NONE") {
		t.Fatalf("expected symlink vi -> vim.basic to receive vim hardening, got args=%v err=%v", viSymArgs, err)
	}

	// Non-symlink custom editor passes path directly without `--`.
	customEd := filepath.Join(tmpBin, "my-editor")
	_ = os.WriteFile(customEd, []byte("#!/bin/sh\n"), 0755)
	_, customArgs, customWarn, err := BuildArgs(customEd, "/tmp/f.env")
	if err != nil || customWarn != "" {
		t.Fatalf("BuildArgs(custom): err=%v warn=%q", err, customWarn)
	}
	if !slices.Equal(customArgs, []string{"/tmp/f.env"}) {
		t.Fatalf("custom editor should only get [/tmp/f.env], got %v", customArgs)
	}

	// EDITOR="vim --" MUST be rejected so hardening flags cannot be swallowed as filenames!
	if _, _, _, err := BuildArgs("vim --", "/tmp/f.env"); err == nil {
		t.Fatal("expected EDITOR='vim --' to be rejected")
	}

	// GUI editor emits warning.
	_, codeArgs, codeWarn, err := BuildArgs("code --wait", "/tmp/f.env")
	if err != nil || codeWarn == "" {
		t.Fatalf("expected GUI warning for code, got warn=%q err=%v", codeWarn, err)
	}
	if !slices.Equal(codeArgs, []string{"--wait", "/tmp/f.env"}) {
		t.Fatalf("unexpected code args: %v", codeArgs)
	}
}

func TestRunnerImmediateExitAndAtomicSave(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "fake-ed.sh")
	// Script that performs atomic save via rename (like vim/nano/VS Code).
	err := os.WriteFile(script, []byte("#!/bin/sh\nfile=\"$1\"\nprintf 'EDITED=yes\\n' > \"$file.new\"\nmv \"$file.new\" \"$file\"\n"), 0755)
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, ".env.dev")
	_ = os.WriteFile(target, []byte("ORIG=1\n"), 0600)

	// Deterministic fake clock: 100ms elapsed -> ImmediateExit == true!
	calls := 0
	base := time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC)
	r := &Runner{
		Now: func() time.Time {
			calls++
			if calls == 1 {
				return base
			}
			return base.Add(100 * time.Millisecond)
		},
		Stderr: &bytes.Buffer{},
	}
	res, err := r.Run(script, target)
	if err != nil {
		t.Fatalf("Runner.Run: %v", err)
	}
	if !res.ImmediateExit {
		t.Fatalf("expected ImmediateExit=true for 100ms elapsed, got %+v", res)
	}
	got, _ := os.ReadFile(target)
	if string(got) != "EDITED=yes\n" {
		t.Fatalf("expected atomic-saved content, got %q", got)
	}

	// Deterministic fake clock: 2s elapsed -> ImmediateExit == false!
	calls = 0
	r.Now = func() time.Time {
		calls++
		if calls == 1 {
			return base
		}
		return base.Add(2 * time.Second)
	}
	res2, err := r.Run(script, target)
	if err != nil || res2.ImmediateExit {
		t.Fatalf("expected ImmediateExit=false for 2s elapsed, got %+v err=%v", res2, err)
	}
}
