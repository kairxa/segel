package editor

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// SignalError is returned when the editor session is terminated by SIGTERM,
// SIGHUP, or SIGQUIT after forwarding the signal to the child editor and
// waiting for it to exit so callers can wipe temp directories safely.
type SignalError struct {
	Signal syscall.Signal
}

func (e SignalError) Error() string {
	return fmt.Sprintf("editor session interrupted by signal %v", e.Signal)
}

func (e SignalError) ExitCode() int {
	return 128 + int(e.Signal)
}

const ImmediateExitThreshold = 500 * time.Millisecond

var guiEditors = map[string]bool{
	"code":              true,
	"code-insiders":     true,
	"code-oss":          true,
	"codium":            true,
	"vscodium":          true,
	"cursor":            true,
	"windsurf":          true,
	"positron":          true,
	"kiro":              true,
	"trae":              true,
	"subl":              true,
	"sublime_text":      true,
	"idea":              true,
	"goland":            true,
	"webstorm":          true,
	"pycharm":           true,
	"phpstorm":          true,
	"rubymine":          true,
	"clion":             true,
	"rider":             true,
	"rustrover":         true,
	"fleet":             true,
	"zed":               true,
	"atom":              true,
	"nvim-qt":           true,
	"gedit":             true,
	"gnome-text-editor": true,
	"kate":              true,
	"emacs":             true,
	"emacsclient":       true,
	"micro":             true, // writes backups under ~/.config/micro/backups
}

// Runner executes an interactive editor with hardening flags and injectable clock.
type Runner struct {
	Now    func() time.Time
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Result reports timing and warnings from an editor session.
type Result struct {
	Elapsed       time.Duration
	ImmediateExit bool
	GUIWarning    string
}

// ResolveEditorCmd resolves the user's editor command string from $VISUAL,
// $EDITOR, or fallback "vi".
func ResolveEditorCmd() string {
	if v := strings.TrimSpace(os.Getenv("VISUAL")); v != "" {
		return v
	}
	if e := strings.TrimSpace(os.Getenv("EDITOR")); e != "" {
		return e
	}
	return "vi"
}

// SplitCommand tokenizes an editor command string using quote-aware POSIX
// splitting (supporting single quotes, double quotes, and backslash escapes)
// without ever invoking a shell (`sh -c`).
func SplitCommand(cmdStr string) ([]string, error) {
	var args []string
	var cur strings.Builder
	inToken := false
	inSingle := false
	inDouble := false

	for i := 0; i < len(cmdStr); i++ {
		c := cmdStr[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
			} else {
				cur.WriteByte(c)
			}
		case inDouble:
			if c == '"' {
				inDouble = false
			} else if c == '\\' && i+1 < len(cmdStr) {
				next := cmdStr[i+1]
				if next == '"' || next == '\\' || next == '$' || next == '`' {
					cur.WriteByte(next)
					i++
				} else {
					cur.WriteByte(c)
				}
			} else {
				cur.WriteByte(c)
			}
		default:
			switch c {
			case ' ', '\t', '\n', '\r':
				if inToken {
					args = append(args, cur.String())
					cur.Reset()
					inToken = false
				}
			case '\'':
				inSingle = true
				inToken = true
			case '"':
				inDouble = true
				inToken = true
			case '\\':
				if i+1 >= len(cmdStr) {
					return nil, errors.New("trailing backslash in editor command")
				}
				cur.WriteByte(cmdStr[i+1])
				i++
				inToken = true
			default:
				cur.WriteByte(c)
				inToken = true
			}
		}
	}
	if inSingle || inDouble {
		return nil, errors.New("unclosed quote in editor command")
	}
	if inToken {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, errors.New("empty editor command")
	}
	return args, nil
}

// resolveEffectiveBase checks both the invoked basename and (via LookPath +
// EvalSymlinks) the real binary target basename so `vi` -> `vim.basic`/`nvim`
// on Debian/macOS IS hardened while BusyBox `vi` and BSD `nvi` stay untouched.
func resolveEffectiveBase(bin string) string {
	invoked := strings.ToLower(filepath.Base(bin))
	if isVimFamily(invoked) || isGuiVim(invoked) {
		return invoked
	}
	if looked, err := exec.LookPath(bin); err == nil {
		if realPath, eerr := filepath.EvalSymlinks(looked); eerr == nil {
			resolved := strings.ToLower(filepath.Base(realPath))
			if isVimFamily(resolved) || isGuiVim(resolved) {
				return resolved
			}
		}
	}
	return invoked
}

func isVimFamily(base string) bool {
	return base == "vim" || strings.HasPrefix(base, "vim.") ||
		base == "nvim" || base == "lvim" || base == "view" || base == "vimdiff" ||
		base == "rvim" || base == "ex" || base == "vimx"
}

func isGuiVim(base string) bool {
	return base == "gvim" || base == "mvim"
}

// BuildArgs builds the hardened executable and argument vector for editing
// filePath. Rejects `--` in userArgs (which would neutralize appended flags),
// hardens vim/nvim/gvim/mvim (including when `vi` symlinks to vim/nvim) with
// `-u NONE --noplugin`, `nomodeline`, and split `silent! set ...` commands
// (compatible with vim.tiny without +persistent_undo), and warns on GUI or
// backup-writing editors.
func BuildArgs(editorCmd, filePath string) (bin string, args []string, guiWarn string, err error) {
	parts, err := SplitCommand(editorCmd)
	if err != nil {
		return "", nil, "", err
	}
	bin = parts[0]
	userArgs := parts[1:]
	if slices.Contains(userArgs, "--") {
		return "", nil, "", errors.New("editor command must not contain '--' (would disable hardening flags)")
	}
	base := resolveEffectiveBase(bin)

	const (
		// Run nocompatible FIRST (in its own `|` segment) because switching from
		// compatible -> nocompatible under `-u NONE` resets Vim's global `modeline`
		// back to on. Keep security options in a separate segment from `noundofile`
		// so an E518 unknown-option error in stripped builds can never abort them.
		vimPreCmd  = "silent! set nocompatible backspace=indent,eol,start | silent! set nobackup nowritebackup noswapfile nomodeline | silent! set noundofile | silent! autocmd BufReadPre * setlocal nomodeline"
		vimPostCmd = "silent! setlocal nobackup nowritebackup noswapfile nomodeline | silent! setlocal noundofile"
	)

	switch {
	case isVimFamily(base):
		args = append(args, userArgs...)
		if !strings.HasPrefix(base, "nvim") && base != "lvim" && slices.Contains(userArgs, "-g") {
			args = append(args, "-U", "NONE")
		}
		args = append(args,
			"-u", "NONE",
			"--noplugin",
			"-n", "-i", "NONE",
			"--cmd", vimPreCmd,
			"-c", vimPostCmd,
			"--", filePath,
		)
	case isGuiVim(base):
		args = append(args, userArgs...)
		args = append(args,
			"-f",
			"-u", "NONE",
			"-U", "NONE",
			"--noplugin",
			"-n", "-i", "NONE",
			"--cmd", vimPreCmd,
			"-c", vimPostCmd,
			"--", filePath,
		)
	default:
		if guiEditors[base] {
			guiWarn = fmt.Sprintf("editor %q may cache plaintext in local history/backup buffers; consider using vim/nvim/nano for secrets", base)
		}
		args = append(args, userArgs...)
		args = append(args, filePath)
	}
	return bin, args, guiWarn, nil
}

// Run launches editorCmd on filePath and returns timing & GUI warning metadata.
func (r *Runner) Run(editorCmd, filePath string) (Result, error) {
	now := r.Now
	if now == nil {
		now = time.Now
	}
	bin, args, guiWarn, err := BuildArgs(editorCmd, filePath)
	if err != nil {
		return Result{}, err
	}
	if guiWarn != "" && r.Stderr != nil {
		fmt.Fprintf(r.Stderr, "segel: warning: %s\n", guiWarn)
	}

	cmd := exec.Command(bin, args...)
	cmd.Stdin = r.Stdin
	cmd.Stdout = r.Stdout
	cmd.Stderr = r.Stderr

	start := now()
	if err := cmd.Start(); err != nil {
		return Result{GUIWarning: guiWarn}, fmt.Errorf("start editor %q: %w", bin, err)
	}

	// Coordinate terminal/termination signals while the editor owns the TTY:
	// - SIGINT: do NOT kill or wipe while the editor runs; the editor in the
	//   same process group handles Ctrl-C directly (prevents losing edits in
	//   cooked-mode editors like `code --wait` or `ed`).
	// - SIGTERM / SIGHUP / SIGQUIT: forward to the child editor, wait for it
	//   to exit (with a 2s SIGKILL fallback if it ignores termination), and
	//   return SignalError so the caller's deferred temp-dir wipe runs safely
	//   on the main goroutine AFTER the editor is gone.
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	var runErr error
	var caughtSig syscall.Signal
	for {
		select {
		case runErr = <-waitCh:
			goto waited
		case s := <-sigCh:
			sysSig, ok := s.(syscall.Signal)
			if !ok {
				continue
			}
			if sysSig == syscall.SIGINT {
				// Let the foreground editor handle SIGINT.
				continue
			}
			caughtSig = sysSig
			if cmd.Process != nil {
				_ = cmd.Process.Signal(sysSig)
			}
			select {
			case runErr = <-waitCh:
			case <-time.After(2 * time.Second):
				if cmd.Process != nil {
					_ = cmd.Process.Kill()
				}
				runErr = <-waitCh
			}
			goto waited
		}
	}

waited:
	signal.Stop(sigCh)
	elapsed := now().Sub(start)

	res := Result{
		Elapsed:       elapsed,
		ImmediateExit: caughtSig == 0 && runErr == nil && elapsed < ImmediateExitThreshold,
		GUIWarning:    guiWarn,
	}
	if caughtSig != 0 {
		return res, SignalError{Signal: caughtSig}
	}
	if runErr != nil {
		return res, fmt.Errorf("editor %q exited with error: %w", bin, runErr)
	}
	return res, nil
}
