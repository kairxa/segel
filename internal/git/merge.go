package git

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/kairxa/segel/internal/fsutil"
)

// MergeMode identifies the active Git conflict operation.
type MergeMode string

const (
	ModeMerge      MergeMode = "merge"
	ModeRebase     MergeMode = "rebase"
	ModeCherryPick MergeMode = "cherry-pick"
	ModeRevert     MergeMode = "revert"
)

// MergeState maps index stages (:1:, :2:, :3:) to their exact commit revisions
// and human-readable labels.
type MergeState struct {
	Mode        MergeMode
	BaseRev     string // empty only if picking a root commit
	OursRev     string // always HEAD
	TheirsRev   string
	OursLabel   string
	TheirsLabel string
}

// ResolveMergeState detects the active Git conflict state. Fails closed if:
//   - more than one of MERGE_HEAD / REBASE_HEAD / CHERRY_PICK_HEAD / REVERT_HEAD exists;
//   - zero head files exist (e.g. stash pop, am -3, checkout -m);
//   - octopus merge (>1 line in MERGE_HEAD);
//   - criss-cross merge (len(merge-base --all) != 1);
//   - multi-parent merge commit in REBASE_HEAD / CHERRY_PICK_HEAD / REVERT_HEAD.
func ResolveMergeState(repoRoot string) (*MergeState, error) {
	headFiles := []struct {
		name string
		mode MergeMode
	}{
		{"MERGE_HEAD", ModeMerge},
		{"REBASE_HEAD", ModeRebase},
		{"CHERRY_PICK_HEAD", ModeCherryPick},
		{"REVERT_HEAD", ModeRevert},
	}

	type activeHead struct {
		name  string
		mode  MergeMode
		lines []string
	}
	var found []activeHead
	for _, hf := range headFiles {
		if hf.mode == ModeRebase {
			// Git >= 2.43 leaves a stale REBASE_HEAD file behind after `git rebase --continue`
			// completes! Only treat REBASE_HEAD as active when `rebase-merge` or `rebase-apply`
			// exists (matching Git's own `wt-status.c` detection).
			inProg, err := isRebaseInProgress(repoRoot)
			if err != nil {
				return nil, err
			}
			if !inProg {
				continue
			}
		}
		p, err := GitPath(repoRoot, hf.name)
		if err != nil {
			return nil, err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, fmt.Errorf("read %s: %w", hf.name, err)
		}
		var lines []string
		for _, ln := range strings.Split(string(raw), "\n") {
			ln = strings.TrimSpace(ln)
			if ln != "" {
				lines = append(lines, ln)
			}
		}
		if len(lines) > 0 {
			found = append(found, activeHead{name: hf.name, mode: hf.mode, lines: lines})
		}
	}

	if len(found) == 0 {
		return nil, errors.New("no active merge/rebase/cherry-pick/revert state found (stash pop, am -3, and checkout -m conflicts are unsupported — fail closed)")
	}
	if len(found) > 1 {
		names := make([]string, len(found))
		for i, f := range found {
			names[i] = f.name
		}
		return nil, fmt.Errorf("multiple simultaneous git conflict head files detected (%s) — resolve git state cleanly first", strings.Join(names, ", "))
	}

	headSHA, err := VerifyCommitRev(repoRoot, "HEAD")
	if err != nil {
		return nil, fmt.Errorf("resolve HEAD during %s: %w", found[0].mode, err)
	}
	active := found[0]
	if len(active.lines) != 1 {
		return nil, fmt.Errorf("octopus or multi-parent %s (%d heads in %s) is unsupported — fail closed", active.mode, len(active.lines), active.name)
	}
	otherSHA, err := VerifyCommitRev(repoRoot, active.lines[0])
	if err != nil {
		return nil, fmt.Errorf("verify %s: %w", active.name, err)
	}

	shortHead := shortSHA(headSHA)
	shortOther := shortSHA(otherSHA)

	switch active.mode {
	case ModeMerge:
		mbOut, err := runGit(repoRoot, "merge-base", "--all", "--end-of-options", headSHA, otherSHA)
		if err != nil {
			return nil, fmt.Errorf("compute merge-base(HEAD, MERGE_HEAD): %w", err)
		}
		bases := strings.Fields(string(mbOut))
		if len(bases) != 1 {
			return nil, fmt.Errorf("criss-cross or unrelated merge detected (%d merge bases) — fail closed", len(bases))
		}
		return &MergeState{
			Mode:        ModeMerge,
			BaseRev:     bases[0],
			OursRev:     headSHA,
			TheirsRev:   otherSHA,
			OursLabel:   fmt.Sprintf("HEAD (%s)", shortHead),
			TheirsLabel: fmt.Sprintf("MERGE_HEAD (%s)", shortOther),
		}, nil

	case ModeRebase, ModeCherryPick:
		parents, err := CommitParents(repoRoot, otherSHA)
		if err != nil {
			return nil, err
		}
		if len(parents) > 1 {
			return nil, fmt.Errorf("%s of multi-parent merge commit %s (%d parents) is unsupported — fail closed", active.mode, shortOther, len(parents))
		}
		baseSHA := ""
		if len(parents) == 1 {
			baseSHA = parents[0]
		}
		oursDesc := fmt.Sprintf("HEAD (%s)", shortHead)
		theirsDesc := fmt.Sprintf("%s (%s)", active.name, shortOther)
		if active.mode == ModeRebase {
			oursDesc = fmt.Sprintf("HEAD/upstream (%s)", shortHead)
			theirsDesc = fmt.Sprintf("REBASE_HEAD/replaying (%s)", shortOther)
		}
		return &MergeState{
			Mode:        active.mode,
			BaseRev:     baseSHA,
			OursRev:     headSHA,
			TheirsRev:   otherSHA,
			OursLabel:   oursDesc,
			TheirsLabel: theirsDesc,
		}, nil

	case ModeRevert:
		parents, err := CommitParents(repoRoot, otherSHA)
		if err != nil {
			return nil, err
		}
		if len(parents) == 0 {
			return nil, fmt.Errorf("revert of root commit %s has no parent commit", shortOther)
		}
		if len(parents) > 1 {
			return nil, fmt.Errorf("revert of multi-parent merge commit %s (%d parents) is unsupported — fail closed", shortOther, len(parents))
		}
		p1 := parents[0]
		return &MergeState{
			Mode:        ModeRevert,
			BaseRev:     otherSHA,
			OursRev:     headSHA,
			TheirsRev:   p1,
			OursLabel:   fmt.Sprintf("HEAD (%s)", shortHead),
			TheirsLabel: fmt.Sprintf("REVERT_HEAD^1 (%s)", shortSHA(p1)),
		}, nil
	}
	return nil, fmt.Errorf("unsupported merge mode %q", active.mode)
}

func isRebaseInProgress(repoRoot string) (bool, error) {
	// Match Git's wt-status.c: active rebase has `rebase-merge` directory OR
	// `rebase-apply/rebasing` file (distinguishing rebase --apply from `git am`).
	if p, err := GitPath(repoRoot, "rebase-merge"); err != nil {
		return false, err
	} else if info, serr := os.Stat(p); serr == nil && info.IsDir() {
		return true, nil
	}
	if p, err := GitPath(repoRoot, "rebase-apply/rebasing"); err != nil {
		return false, err
	} else if info, serr := os.Stat(p); serr == nil && !info.IsDir() {
		return true, nil
	}
	return false, nil
}

func shortSHA(sha string) string {
	if len(sha) > 10 {
		return sha[:10]
	}
	return sha
}

// MergeFileWithGit runs `git merge-file -p` using files inside a private 0700
// SecureTempDir (NEVER `--object-id`, so plaintext never enters .git/objects)
// and wipes/removes the temp dir before returning.
func MergeFileWithGit(base, ours, theirs []byte, oursLabel, theirsLabel string) ([]byte, bool, error) {
	dir, _, err := fsutil.SecureTempDir("segel-merge-")
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = fsutil.WipeAndRemoveDir(dir) }()

	basePath := filepath.Join(dir, "base")
	oursPath := filepath.Join(dir, "ours")
	theirsPath := filepath.Join(dir, "theirs")
	if err := os.WriteFile(basePath, base, 0600); err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(oursPath, ours, 0600); err != nil {
		return nil, false, err
	}
	if err := os.WriteFile(theirsPath, theirs, 0600); err != nil {
		return nil, false, err
	}

	cmd := newGitCmd("", "merge-file", "-p", "-L", oursLabel, "-L", "base", "-L", theirsLabel, "--", oursPath, basePath, theirsPath)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, false, fmt.Errorf("start git merge-file: %w", err)
	}

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	var caughtSig os.Signal
	select {
	case err = <-waitCh:
	case caughtSig = <-sigCh:
		if cmd.Process != nil {
			_ = cmd.Process.Signal(caughtSig)
		}
		select {
		case err = <-waitCh:
		case <-time.After(2 * time.Second):
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
			err = <-waitCh
		}
	}
	signal.Stop(sigCh)
	if caughtSig != nil {
		clear(stdout.Bytes())
		return nil, false, fmt.Errorf("git merge-file interrupted by signal %v", caughtSig)
	}

	if err == nil {
		out := append([]byte(nil), stdout.Bytes()...)
		clear(stdout.Bytes())
		return out, false, nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code := exitErr.ExitCode()
		if code > 0 && code <= 127 {
			out := append([]byte(nil), stdout.Bytes()...)
			clear(stdout.Bytes())
			return out, true, nil
		}
	}
	clear(stdout.Bytes())
	return nil, false, fmt.Errorf("git merge-file failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
}
