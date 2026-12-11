//go:build unix

package proc

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// ResolveCommand resolves cmd against pathEnv (never searching implicit "."
// unless explicitly present as "./cmd" or absolute path, matching Go's ErrDot
// rules). Returns the resolved path, a POSIX exit code on failure (127 not
// found, 126 not executable/permission denied), and any error.
func ResolveCommand(cmd, pathEnv string) (string, int, error) {
	if cmd == "" {
		return "", 127, errors.New("empty command")
	}
	if strings.ContainsRune(cmd, '/') {
		if err := checkExecutable(cmd); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return "", 127, fmt.Errorf("command not found: %s: %w", cmd, err)
			}
			return "", 126, fmt.Errorf("command not executable: %s: %w", cmd, err)
		}
		return cmd, 0, nil
	}

	var permErr error
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" || dir == "." {
			candidate := filepath.Join(".", cmd)
			if err := checkExecutable(candidate); err == nil {
				return "", 126, fmt.Errorf("refusing to execute %q from current directory in PATH (%w)", cmd, exec.ErrDot)
			}
			continue
		}
		candidate := filepath.Join(dir, cmd)
		err := checkExecutable(candidate)
		if err == nil {
			if !filepath.IsAbs(candidate) {
				return "", 126, fmt.Errorf("refusing to execute %q from relative PATH entry %q (%w)", cmd, dir, exec.ErrDot)
			}
			return candidate, 0, nil
		}
		if (errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EACCES)) && permErr == nil {
			permErr = err
		}
	}

	if permErr != nil {
		return "", 126, fmt.Errorf("command %q is not executable: %w", cmd, permErr)
	}
	return "", 127, fmt.Errorf("command not found in PATH: %q", cmd)
}

func checkExecutable(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return syscall.EISDIR
	}
	if !info.Mode().IsRegular() {
		return syscall.EACCES
	}
	if info.Mode().Perm()&0111 == 0 {
		return os.ErrPermission
	}
	return unix.Access(path, unix.X_OK)
}

// Exec resets signal dispositions, restores the soft RLIMIT_CORE, and replaces
// the current process via execve. On execve failure, re-lowers soft RLIMIT_CORE
// to 0 before returning the POSIX exit code (126/127) and error.
func Exec(resolvedPath string, argv, env []string, coreState CoreLimitState) (int, error) {
	if err := RestoreCoreLimit(coreState); err != nil {
		return 1, err
	}
	signal.Reset()
	err := syscall.Exec(resolvedPath, argv, env)
	// execve failed: re-harden soft RLIMIT_CORE while secrets remain in memory.
	if coreState.Saved && coreState.OrigCur != 0 {
		_ = unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: coreState.Max})
	}
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOENT) {
		return 127, fmt.Errorf("exec %s: %w", resolvedPath, err)
	}
	return 126, fmt.Errorf("exec %s: %w", resolvedPath, err)
}
