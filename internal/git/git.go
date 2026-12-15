package git

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// gitEnv returns a clean environment for git subprocesses that preserves
// GIT_INDEX_FILE, GIT_DIR, and GIT_WORK_TREE (essential for pre-commit hooks
// under `git commit -a`, `git commit <path>`, `--amend`, and linked worktrees)
// while hardening locale, prompts, locks, pathspecs, and replace-objects.
func gitEnv() []string {
	overrides := map[string]string{
		"LC_ALL":                 "C",
		"GIT_TERMINAL_PROMPT":    "0",
		"GIT_OPTIONAL_LOCKS":     "0",
		"GIT_NO_REPLACE_OBJECTS": "1",
		"GIT_LITERAL_PATHSPECS":  "1",
	}
	base := os.Environ()
	out := make([]string, 0, len(base)+len(overrides))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if _, ov := overrides[k]; ov {
			continue
		}
		out = append(out, kv)
	}
	for k, v := range overrides {
		out = append(out, k+"="+v)
	}
	return out
}

func newGitCmd(repoRoot string, args ...string) *exec.Cmd {
	fullArgs := make([]string, 0, len(args)+6)
	if repoRoot != "" {
		fullArgs = append(fullArgs, "-C", repoRoot)
	}
	fullArgs = append(fullArgs, "-c", "core.fsmonitor=false", "-c", "log.showSignature=false")
	fullArgs = append(fullArgs, args...)
	cmd := exec.Command("git", fullArgs...)
	cmd.Env = gitEnv()
	return cmd
}

func runGit(repoRoot string, args ...string) ([]byte, error) {
	cmd := newGitCmd(repoRoot, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return stdout.Bytes(), fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, msg)
		}
		return stdout.Bytes(), fmt.Errorf("git %s: %w", strings.Join(args, " "), err)
	}
	return stdout.Bytes(), nil
}

// ErrNotGitRepo is returned when a directory is genuinely not inside a Git work tree.
var ErrNotGitRepo = errors.New("not inside a git repository")

// Toplevel returns the canonical Git repository root containing dir.
func Toplevel(dir string) (string, error) {
	out, err := runGit(dir, "rev-parse", "--show-toplevel")
	if err != nil {
		if strings.Contains(err.Error(), "not a git repository") {
			return "", fmt.Errorf("%w: %v", ErrNotGitRepo, err)
		}
		return "", err
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

// VerifyToplevelMatches fails closed if segelRoot does not match the Git
// repository's toplevel directory (after resolving symlinks). Returns wrapped
// ErrNotGitRepo ONLY when segelRoot is genuinely outside any Git repository.
func VerifyToplevelMatches(segelRoot string) error {
	top, err := Toplevel(segelRoot)
	if err != nil {
		return err
	}
	realSegel, err := filepath.EvalSymlinks(segelRoot)
	if err != nil {
		return fmt.Errorf("resolve segel root %q: %w", segelRoot, err)
	}
	realTop, err := filepath.EvalSymlinks(top)
	if err != nil {
		return fmt.Errorf("resolve git toplevel %q: %w", top, err)
	}
	if realSegel != realTop {
		return fmt.Errorf(".segel.toml root (%s) must match git repository toplevel (%s)", realSegel, realTop)
	}
	return nil
}

// CommonDir returns the absolute path to git's common dir (shared across
// linked worktrees), suitable for placing a stable `segel.lock` file.
func CommonDir(repoRoot string) (string, error) {
	out, err := runGit(repoRoot, "rev-parse", "--git-common-dir")
	if err != nil {
		return "", err
	}
	p := strings.TrimRight(string(out), "\r\n")
	if !filepath.IsAbs(p) {
		p = filepath.Join(repoRoot, p)
	}
	return filepath.Clean(p), nil
}

// GitPath resolves a git-dir-relative path (e.g. "hooks", "MERGE_HEAD") using
// `git rev-parse --git-path`, respecting worktrees and core.hooksPath.
func GitPath(repoRoot, rel string) (string, error) {
	out, err := runGit(repoRoot, "rev-parse", "--git-path", rel)
	if err != nil {
		return "", err
	}
	p := strings.TrimRight(string(out), "\r\n")
	if !filepath.IsAbs(p) {
		p = filepath.Join(repoRoot, p)
	}
	return filepath.Clean(p), nil
}

// HasHeadCommit returns true if HEAD resolves to an existing commit (false on unborn HEAD).
func HasHeadCommit(repoRoot string) (bool, error) {
	cmd := newGitCmd(repoRoot, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && exitErr.ExitCode() == 1 {
		return false, nil
	}
	return false, err
}

// VerifyCommitRev validates rev as a commit without allowing option injection.
func VerifyCommitRev(repoRoot, rev string) (string, error) {
	if rev == "" {
		return "", errors.New("empty git revision")
	}
	if strings.HasPrefix(rev, "-") {
		return "", fmt.Errorf("invalid git revision starting with '-': %q", rev)
	}
	out, err := runGit(repoRoot, "rev-parse", "--verify", "--end-of-options", rev+"^{commit}")
	if err != nil {
		return "", fmt.Errorf("resolve commit %q: %w", rev, err)
	}
	return strings.TrimSpace(string(out)), nil
}

// CommitParents returns the exact parent SHAs of commitSHA (0 for root commit,
// 1 for normal commit, >=2 for merge commit).
func CommitParents(repoRoot, commitSHA string) ([]string, error) {
	out, err := runGit(repoRoot, "rev-list", "--parents", "-n", "1", "--end-of-options", commitSHA)
	if err != nil {
		return nil, fmt.Errorf("read parents of %s: %w", commitSHA, err)
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return nil, fmt.Errorf("empty rev-list output for %s", commitSHA)
	}
	return fields[1:], nil
}

// IsShallow reports whether the Git repository is shallow.
func IsShallow(repoRoot string) (bool, error) {
	out, err := runGit(repoRoot, "rev-parse", "--is-shallow-repository")
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(string(out)) == "true", nil
}

// StagePath stages relPath in the Git index.
func StagePath(repoRoot, relPath string) error {
	_, err := runGit(repoRoot, "add", "--", relPath)
	return err
}

// GitDir returns the canonical per-worktree Git directory. Without a Git
// executable, only a tree with no .git entry at any level is treated as non-Git.
func GitDir(repoRoot string) (string, error) {
	out, err := newGitCmd(repoRoot, "rev-parse", "--git-dir").Output()
	if errors.Is(err, exec.ErrNotFound) {
		cur, resolveErr := filepath.EvalSymlinks(repoRoot)
		if resolveErr != nil {
			return "", resolveErr
		}
		cur, resolveErr = filepath.Abs(cur)
		if resolveErr != nil {
			return "", resolveErr
		}
		for {
			if _, statErr := os.Lstat(filepath.Join(cur, ".git")); !errors.Is(statErr, os.ErrNotExist) {
				return "", err
			}
			if cur == filepath.Dir(cur) {
				return "", ErrNotGitRepo
			}
			cur = filepath.Dir(cur)
		}
	}
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 128 {
			msg := string(exit.Stderr)
			if strings.HasPrefix(msg, "fatal: not a git repository (or any of the parent directories): .git") ||
				strings.HasPrefix(msg, "fatal: not a git repository (or any parent up to mount point ") {
				// An incomplete .git directory can trigger the same message.
				// Never treat damaged metadata as an unversioned checkout.
				if _, statErr := os.Lstat(filepath.Join(repoRoot, ".git")); errors.Is(statErr, os.ErrNotExist) {
					return "", ErrNotGitRepo
				}
			}
			return "", fmt.Errorf("git rev-parse --git-dir: %w (%s)", err, strings.TrimSpace(msg))
		}
		return "", err
	}
	p := strings.TrimSuffix(string(out), "\n")
	if p == "" {
		return "", errors.New("empty git directory")
	}
	if !filepath.IsAbs(p) {
		p = filepath.Join(repoRoot, p)
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}
