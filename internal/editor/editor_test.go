package editor

import (
	"bytes"
	"os"
	"os/exec"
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

	// vim / vim.basic / nvim get hardened flags (-u NONE --noplugin -n -i NONE,
	// split nocompatible FIRST then security options then noundofile), NO shada=.
	for _, ed := range []string{"vim", "/usr/bin/vim.basic", "nvim"} {
		_, args, warn, err := BuildArgs(ed, "/tmp/f.env")
		if err != nil || warn != "" {
			t.Fatalf("BuildArgs(%s): err=%v warn=%q", ed, err, warn)
		}
		joined := strings.Join(args, " ")
		if !strings.Contains(joined, "-u NONE --noplugin -n -i NONE") {
			t.Fatalf("missing plugin/init isolation flags for %s: %v", ed, args)
		}
		wantPre := "silent! set nocompatible backspace=indent,eol,start | silent! set nobackup nowritebackup noswapfile nomodeline | silent! set noundofile | silent! autocmd BufReadPre * setlocal nomodeline"
		wantPost := "silent! setlocal nobackup nowritebackup noswapfile nomodeline | silent! setlocal noundofile"
		if !strings.Contains(joined, wantPre) || !strings.Contains(joined, wantPost) {
			t.Fatalf("missing split vim hardening commands for %s: %v", ed, args)
		}
		if slices.Contains(args, "-U") {
			t.Fatalf("unexpected -U flag for %s: %v", ed, args)
		}
		if strings.Contains(joined, "shada") {
			t.Fatalf("must not pass shada= to %s: %v", ed, args)
		}
	}

	// `vim -g` gets `-U NONE`, while `nvim -g` does NOT.
	_, vimGArgs, _, err := BuildArgs("vim -g", "/tmp/f.env")
	if err != nil || !strings.Contains(strings.Join(vimGArgs, " "), "-U NONE -u NONE --noplugin") {
		t.Fatalf("expected -U NONE for vim -g, got args=%v err=%v", vimGArgs, err)
	}
	_, nvimGArgs, _, err := BuildArgs("nvim -g", "/tmp/f.env")
	if err != nil || slices.Contains(nvimGArgs, "-U") {
		t.Fatalf("must not pass -U to nvim, got args=%v err=%v", nvimGArgs, err)
	}

	// gvim / mvim get -f, -u NONE, -U NONE, --noplugin.
	for _, ed := range []string{"gvim", "mvim"} {
		_, args, _, err := BuildArgs(ed, "/tmp/f.env")
		if err != nil {
			t.Fatal(err)
		}
		joined := strings.Join(args, " ")
		if !slices.Contains(args, "-f") || !strings.Contains(joined, "-u NONE -U NONE --noplugin") {
			t.Fatalf("expected -f -u NONE -U NONE --noplugin for %s, got %v", ed, args)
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
	if err != nil || !strings.Contains(strings.Join(viSymArgs, " "), "-u NONE --noplugin -n -i NONE") {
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

	// GUI / AI IDE / backup-writing editors (including moved nvim-qt) emit warnings and get no vim flags.
	for _, tc := range []struct {
		cmd  string
		want []string
	}{
		{"code --wait", []string{"--wait", "/tmp/f.env"}},
		{"windsurf --wait", []string{"--wait", "/tmp/f.env"}},
		{"vscodium --wait", []string{"--wait", "/tmp/f.env"}},
		{"nvim-qt", []string{"/tmp/f.env"}},
		{"emacs", []string{"/tmp/f.env"}},
		{"pycharm", []string{"/tmp/f.env"}},
	} {
		_, gotArgs, gotWarn, err := BuildArgs(tc.cmd, "/tmp/f.env")
		if err != nil || gotWarn == "" {
			t.Fatalf("expected GUI warning for %q, got warn=%q err=%v", tc.cmd, gotWarn, err)
		}
		if !slices.Equal(gotArgs, tc.want) {
			t.Fatalf("unexpected args for %q: got %v, want %v", tc.cmd, gotArgs, tc.want)
		}
	}
}

func TestVimNeovimPluginIsolationBehavioral(t *testing.T) {
	home := t.TempDir()
	xdgConfig := filepath.Join(home, ".config")
	xdgData := filepath.Join(home, ".local", "share")
	xdgState := filepath.Join(home, ".local", "state")
	markerDir := filepath.Join(home, "markers")
	for _, d := range []string{
		markerDir,
		filepath.Join(home, ".vim", "plugin"),
		filepath.Join(home, ".vim", "pack", "t", "start", "p", "plugin"),
		filepath.Join(xdgConfig, "nvim", "plugin"),
		filepath.Join(xdgConfig, "nvim", "pack", "t", "start", "p", "plugin"),
		xdgData,
		xdgState,
	} {
		if err := os.MkdirAll(d, 0700); err != nil {
			t.Fatal(err)
		}
	}

	vimMarker := func(name string) string {
		p := filepath.Join(markerDir, name)
		return "silent! call writefile(['hit'], '" + p + "')\n"
	}
	luaMarker := func(name string) string {
		p := filepath.Join(markerDir, name)
		return "local f = io.open('" + p + "', 'w'); if f then f:write('hit'); f:close() end\n"
	}

	_ = os.WriteFile(filepath.Join(home, ".vimrc"), []byte(vimMarker("vimrc")), 0600)
	_ = os.WriteFile(filepath.Join(home, ".vim", "plugin", "p.vim"), []byte(vimMarker("vim-plugin")), 0600)
	_ = os.WriteFile(filepath.Join(home, ".vim", "pack", "t", "start", "p", "plugin", "p.vim"), []byte(vimMarker("vim-pack")), 0600)
	_ = os.WriteFile(filepath.Join(xdgConfig, "nvim", "init.lua"), []byte(luaMarker("nvim-init")), 0600)
	_ = os.WriteFile(filepath.Join(xdgConfig, "nvim", "plugin", "p.lua"), []byte(luaMarker("nvim-plugin")), 0600)
	_ = os.WriteFile(filepath.Join(xdgConfig, "nvim", "pack", "t", "start", "p", "plugin", "p.lua"), []byte(luaMarker("nvim-pack")), 0600)

	target := filepath.Join(t.TempDir(), ".env.prod")
	if err := os.WriteFile(target, []byte("SECRET=1\n"), 0600); err != nil {
		t.Fatal(err)
	}

	env := append(os.Environ(),
		"HOME="+home,
		"XDG_CONFIG_HOME="+xdgConfig,
		"XDG_DATA_HOME="+xdgData,
		"XDG_STATE_HOME="+xdgState,
	)
	clearMarkers := func() {
		entries, _ := os.ReadDir(markerDir)
		for _, e := range entries {
			_ = os.Remove(filepath.Join(markerDir, e.Name()))
		}
	}
	markerNames := func() []string {
		entries, _ := os.ReadDir(markerDir)
		out := make([]string, 0, len(entries))
		for _, e := range entries {
			out = append(out, e.Name())
		}
		return out
	}

	// 1. Test Vim (and vim.tiny if available).
	for _, binName := range []string{"vim", "vim.tiny"} {
		binPath, err := exec.LookPath(binName)
		if err != nil {
			continue
		}
		// Positive control (without hardening flags) for full vim: prove markers DO fire when unhardened.
		if binName == "vim" {
			clearMarkers()
			ctrl := exec.Command(binPath, "-es", "-u", filepath.Join(home, ".vimrc"), target)
			ctrl.Env = env
			ctrl.Stdin = strings.NewReader("qa!\n")
			_ = ctrl.Run()
			if len(markerNames()) == 0 {
				t.Fatalf("positive control failed: unhardened %s did not trigger planted vimrc/plugin markers", binName)
			}
		}

		// Hardened run via BuildArgs: ZERO markers + exit 0 + global & local nomodeline off.
		clearMarkers()
		builtBin, builtArgs, _, err := BuildArgs(binPath, target)
		if err != nil {
			t.Fatalf("BuildArgs(%s): %v", binName, err)
		}
		runArgs := append([]string{"-es"}, builtArgs...)
		cmd := exec.Command(builtBin, runArgs...)
		cmd.Env = env
		cmd.Stdin = strings.NewReader("qa!\n")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("hardened %s failed: %v\noutput: %s", binName, err, out)
		}
		if got := markerNames(); len(got) > 0 {
			t.Fatalf("hardened %s executed user config/plugins: markers=%v", binName, got)
		}

		// Verify BOTH global and buffer-local modeline are OFF (catches nocompatible-after-nomodeline bug).
		sepIdx := slices.Index(builtArgs, "--")
		probeArgs := make([]string, 0, len(builtArgs)+5)
		probeArgs = append(probeArgs, "-es")
		probeArgs = append(probeArgs, builtArgs[:sepIdx]...)
		probeArgs = append(probeArgs, "-c", "setglobal modeline? | setlocal modeline?", "--", target)
		probe := exec.Command(builtBin, probeArgs...)
		probe.Env = env
		probe.Stdin = strings.NewReader("qa!\n")
		probeOut, err := probe.CombinedOutput()
		if err != nil {
			t.Fatalf("modeline probe on %s failed: %v\noutput: %s", binName, err, probeOut)
		}
		if strings.Count(string(probeOut), "nomodeline") < 2 {
			t.Fatalf("expected BOTH global and local nomodeline on %s, got: %q", binName, string(probeOut))
		}
	}

	// 2. Test Neovim if installed.
	if nvimPath, err := exec.LookPath("nvim"); err == nil {
		// Positive control: prove unhardened nvim loads init.lua / plugins.
		clearMarkers()
		ctrl := exec.Command(nvimPath, "--headless", "--cmd", "autocmd VimEnter * qa!", target)
		ctrl.Env = env
		_ = ctrl.Run()
		if len(markerNames()) == 0 {
			t.Fatal("positive control failed: unhardened nvim did not trigger planted init.lua/plugin markers")
		}

		// Hardened run via BuildArgs: ZERO markers + exit 0 + empty stderr (exercises both vimPreCmd & vimPostCmd).
		clearMarkers()
		builtBin, builtArgs, _, err := BuildArgs(nvimPath+" --headless --cmd 'autocmd VimEnter * qa!'", target)
		if err != nil {
			t.Fatalf("BuildArgs(nvim): %v", err)
		}
		var stderr bytes.Buffer
		cmd := exec.Command(builtBin, builtArgs...)
		cmd.Env = env
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("hardened nvim failed: %v\nstderr: %s", err, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("hardened nvim emitted unexpected stderr: %q", stderr.String())
		}
		if got := markerNames(); len(got) > 0 {
			t.Fatalf("hardened nvim executed user config/plugins: markers=%v", got)
		}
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
