package git

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/kairxa/segel/internal/fsutil"
)

// IsTrackedOrUnignored checks whether destPath resolves inside segelRoot AND
// is either tracked by Git or NOT matched by `.gitignore`.
//   - Resolves symlinks on BOTH segelRoot and destPath's nearest existing
//     ancestor directory (handling macOS /tmp -> /private/tmp and non-existent
//     target files), plus Lstat + Readlink on dangling symlinks!
//   - If resolved destPath lies strictly outside segelRoot, returns (false, "", nil)
//     WITHOUT calling git (Docker-friendly).
//   - Treats `git check-ignore` exit code 128 as a hard error.
func IsTrackedOrUnignored(segelRoot, destPath string) (bool, string, error) {
	absRoot, err := filepath.Abs(segelRoot)
	if err != nil {
		return true, "", fmt.Errorf("abs repo root: %w", err)
	}
	realRoot, err := filepath.EvalSymlinks(absRoot)
	if err != nil {
		return true, "", fmt.Errorf("eval symlinks on repo root: %w", err)
	}

	absDest, err := filepath.Abs(destPath)
	if err != nil {
		return true, "", fmt.Errorf("abs dest path: %w", err)
	}
	// Check if destPath itself is an existing symlink (live OR dangling!).
	if info, lerr := os.Lstat(absDest); lerr == nil && info.Mode()&os.ModeSymlink != 0 {
		resolvedTarget, eerr := filepath.EvalSymlinks(absDest)
		if eerr == nil {
			if isInsideDir(realRoot, resolvedTarget) {
				return true, "symlink destination resolves inside repository", nil
			}
		} else {
			// Dangling symlink: resolve link target via Readlink + ancestor EvalSymlinks (fail closed on error).
			linkDest, rerr := os.Readlink(absDest)
			if rerr != nil {
				return true, "", fmt.Errorf("readlink on destination %q: %w", destPath, rerr)
			}
			if !filepath.IsAbs(linkDest) {
				linkDest = filepath.Join(filepath.Dir(absDest), linkDest)
			}
			realTarget, perr := resolvePathWithNonExistentLeaf(filepath.Clean(linkDest))
			if perr != nil {
				return true, "", fmt.Errorf("resolve dangling symlink destination %q: %w", destPath, perr)
			}
			if isInsideDir(realRoot, realTarget) {
				return true, "dangling symlink destination points inside repository", nil
			}
		}
	}
	realDest, err := resolvePathWithNonExistentLeaf(absDest)
	if err != nil {
		return true, "", fmt.Errorf("resolve dest path %q: %w", destPath, err)
	}

	if !isInsideDir(realRoot, realDest) {
		return false, "", nil
	}

	rel, err := filepath.Rel(realRoot, realDest)
	if err != nil {
		return true, "", err
	}
	relPOSIX := filepath.ToSlash(rel)

	// Never allow writing plaintext inside `.git/` even if the filename matches `.gitignore` (e.g. `.git/.env`).
	if fsutil.HasGitPathSegment(relPOSIX) {
		return true, fmt.Sprintf("%q is inside the .git directory", relPOSIX), nil
	}

	// Inside repo root: check if tracked by git.
	lsCmd := newGitCmd(realRoot, "ls-files", "--error-unmatch", "--", relPOSIX)
	if err := lsCmd.Run(); err == nil {
		return true, fmt.Sprintf("%q is tracked by git", relPOSIX), nil
	} else {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
			return true, "", fmt.Errorf("git ls-files check failed for %q: %w", relPOSIX, err)
		}
	}

	// Not tracked: must be explicitly matched by .gitignore (`git check-ignore -q --stdin -z`).
	// Note: `git check-ignore` rejects GIT_LITERAL_PATHSPECS=1 with exit 128, so
	// strip that env var for check-ignore and feed the path NUL-terminated via stdin.
	ignCmd := newGitCmd(realRoot, "check-ignore", "-q", "--stdin", "-z")
	ignCmd.Env = withoutEnvKey(ignCmd.Env, "GIT_LITERAL_PATHSPECS")
	// Prefix "./" so paths starting with ':' (e.g. ":/x") are never parsed as git pathspec magic!
	ignCmd.Stdin = bytes.NewReader(append([]byte("./"+relPOSIX), 0))
	var ignStderr bytes.Buffer
	ignCmd.Stderr = &ignStderr
	err = ignCmd.Run()
	if err == nil {
		return false, "", nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if exitErr.ExitCode() == 1 {
			return true, fmt.Sprintf("%q is inside the git repo and NOT ignored by .gitignore", relPOSIX), nil
		}
		msg := strings.TrimSpace(ignStderr.String())
		if msg != "" {
			return true, "", fmt.Errorf("git check-ignore failed with exit code %d for %q (%s)", exitErr.ExitCode(), relPOSIX, msg)
		}
		return true, "", fmt.Errorf("git check-ignore failed with exit code %d for %q", exitErr.ExitCode(), relPOSIX)
	}
	return true, "", fmt.Errorf("git check-ignore failed for %q: %w", relPOSIX, err)
}

func withoutEnvKey(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, prefix) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func resolvePathWithNonExistentLeaf(absPath string) (string, error) {
	cur := absPath
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(absPath), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func isInsideDir(root, target string) bool {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// DirtyPaths checks whether any of relPaths have uncommitted modifications in
// Git. On unborn HEAD (no commits yet), returns nil to allow initial repo
// bootstrap (`git init` -> `segel init` -> `segel seal` -> `segel recipient add`).
func DirtyPaths(repoRoot string, relPaths []string) ([]string, error) {
	if len(relPaths) == 0 {
		return nil, nil
	}
	hasHead, err := HasHeadCommit(repoRoot)
	if err != nil {
		return nil, err
	}
	if !hasHead {
		return nil, nil
	}
	args := append([]string{"status", "--porcelain", "-z", "--"}, relPaths...)
	raw, err := runGit(repoRoot, args...)
	if err != nil {
		return nil, err
	}
	var dirty []string
	records := bytes.Split(raw, []byte{0})
	for i := 0; i < len(records); i++ {
		rec := records[i]
		if len(rec) < 4 {
			continue
		}
		x, y := rec[0], rec[1]
		dirty = append(dirty, string(rec[3:]))
		// In porcelain -z, rename/copy entries emit an extra NUL-terminated original path right after.
		if x == 'R' || x == 'C' || y == 'R' || y == 'C' {
			i++
		}
	}
	return dirty, nil
}

// HooksDir returns the effective Git hooks directory (honoring core.hooksPath and worktrees).
func HooksDir(repoRoot string) (string, error) {
	return GitPath(repoRoot, "hooks")
}
