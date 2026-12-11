//go:build unix

package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/kairxa/segel/internal/fsutil"
	"golang.org/x/sys/unix"
)

const (
	MaxConfigBytes            = 2 * 1024 * 1024 // 2 MiB safety cap for .segel.toml
	EnvAllowUntrustedOwner    = "SEGEL_ALLOW_UNTRUSTED_OWNER"
)

func allowUntrustedOwner() bool {
	v := strings.TrimSpace(os.Getenv(EnvAllowUntrustedOwner))
	return v == "1" || v == "true"
}

// checkTrustedConfigDirAndFile prevents CVE-2022-24765-style config hijacking
// (e.g. another user planting /tmp/.segel.toml): refuses world-writable or
// sticky shared directories (unless owned by euid) and refuses .segel.toml
// owned by a uid other than euid or root (overrideable via
// SEGEL_ALLOW_UNTRUSTED_OWNER=1 for Docker bind mounts).
func checkTrustedDir(dir string) error {
	if allowUntrustedOwner() {
		return nil
	}
	var dst unix.Stat_t
	if err := unix.Stat(dir, &dst); err != nil {
		return fmt.Errorf("stat dir %q: %w", dir, err)
	}
	euid := uint32(os.Geteuid())
	isWorldWritable := (dst.Mode & 0002) != 0
	isSticky := (dst.Mode & unix.S_ISVTX) != 0
	if isWorldWritable || (isSticky && dst.Uid != euid) {
		return fmt.Errorf("refusing .segel.toml in shared/world-writable directory %q (set %s=1 to override)", dir, EnvAllowUntrustedOwner)
	}
	return nil
}

func checkTrustedOwner(uid uint32, target string) error {
	if allowUntrustedOwner() {
		return nil
	}
	euid := uint32(os.Geteuid())
	if euid != 0 && uid != euid && uid != 0 {
		return fmt.Errorf("refusing untrusted %q owned by uid %d (expected uid %d or root; set %s=1 to override)", target, uid, euid, EnvAllowUntrustedOwner)
	}
	return nil
}

// FindRepoRoot walks upward from startDir looking for a trusted, non-symlink .segel.toml.
func FindRepoRoot(startDir string) (string, error) {
	if startDir == "" {
		var err error
		startDir, err = os.Getwd()
		if err != nil {
			return "", fmt.Errorf("getwd: %w", err)
		}
	}
	cur, err := filepath.Abs(startDir)
	if err != nil {
		return "", fmt.Errorf("abs %q: %w", startDir, err)
	}
	for {
		candidate := filepath.Join(cur, ConfigFileName)
		var st unix.Stat_t
		err := unix.Lstat(candidate, &st)
		if err == nil {
			switch st.Mode & unix.S_IFMT {
			case unix.S_IFLNK:
				return "", fmt.Errorf("refusing symlink %q", candidate)
			case unix.S_IFREG:
				if err := checkTrustedDir(cur); err != nil {
					return "", err
				}
				if err := checkTrustedOwner(st.Uid, candidate); err != nil {
					return "", err
				}
				return cur, nil
			default:
				return "", fmt.Errorf("%q is not a regular file", candidate)
			}
		}
		if !errors.Is(err, syscall.ENOENT) {
			return "", fmt.Errorf("lstat %q: %w", candidate, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return "", fmt.Errorf("%s not found in %q or any parent directory (run 'segel init')", ConfigFileName, startDir)
		}
		cur = parent
	}
}

// LoadFromRoot opens .segel.toml from repoRoot without following symlinks,
// re-verifies directory and fd owner via fstat, and validates it strictly.
func LoadFromRoot(repoRoot string) (*Config, error) {
	if err := checkTrustedDir(repoRoot); err != nil {
		return nil, err
	}
	f, err := fsutil.OpenFileNoFollow(repoRoot, ConfigFileName, unix.O_RDONLY, 0)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", ConfigFileName, err)
	}
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(int(f.Fd()), &st); err != nil {
		return nil, fmt.Errorf("fstat %s: %w", ConfigFileName, err)
	}
	if err := checkTrustedOwner(st.Uid, filepath.Join(repoRoot, ConfigFileName)); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxConfigBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", ConfigFileName, err)
	}
	if int64(len(raw)) > MaxConfigBytes {
		return nil, fmt.Errorf("%s exceeds maximum allowed size (%d bytes)", ConfigFileName, MaxConfigBytes)
	}
	return Decode(raw)
}
