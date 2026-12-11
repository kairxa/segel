package git

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
)

// CommitInfo holds basic author/timestamp metadata for a Git commit.
type CommitInfo struct {
	SHA         string
	AuthorName  string
	AuthorEmail string
	AuthorDate  string
}

// RangeChange represents one file change within a commit returned by `git log --raw -z`.
type RangeChange struct {
	CommitSHA string
	OldMode   string
	NewMode   string
	OldOID    string
	NewOID    string
	Status    byte // 'A', 'M', 'D', 'T'
	Path      string
}

// ParseLogRawZ parses the NUL-delimited output of:
//
//	git log --raw -z --no-renames --diff-merges=separate --root --no-notes --no-show-signature --format=COMMIT:%H
func ParseLogRawZ(raw []byte) ([]string, []RangeChange, error) {
	if len(raw) == 0 {
		return nil, nil, nil
	}

	var commits []string
	seenCommit := make(map[string]struct{})
	var changes []RangeChange

	pos := 0
	n := len(raw)
	currentCommit := ""

	for pos < n {
		for pos < n && (raw[pos] == 0 || raw[pos] == '\n') {
			pos++
		}
		if pos >= n {
			break
		}

		if bytes.HasPrefix(raw[pos:], []byte("COMMIT:")) {
			pos += len("COMMIT:")
			end := pos
			for end < n && raw[end] != '\n' && raw[end] != 0 {
				end++
			}
			sha := string(raw[pos:end])
			if sha == "" {
				return nil, nil, errors.New("empty commit SHA in git log --raw -z")
			}
			currentCommit = sha
			if _, ok := seenCommit[sha]; !ok {
				seenCommit[sha] = struct{}{}
				commits = append(commits, sha)
			}
			pos = end
			if pos < n && (raw[pos] == '\n' || raw[pos] == 0) {
				pos++
			}
			continue
		}

		if raw[pos] == ':' {
			if currentCommit == "" {
				return nil, nil, errors.New("diff entry before commit header in git log --raw -z")
			}
			metaEnd := bytes.IndexByte(raw[pos:], 0)
			if metaEnd < 0 {
				return nil, nil, errors.New("unterminated diff metadata in git log --raw -z")
			}
			metaStr := string(raw[pos+1 : pos+metaEnd])
			pos = pos + metaEnd + 1

			pathEnd := bytes.IndexByte(raw[pos:], 0)
			if pathEnd < 0 {
				return nil, nil, errors.New("unterminated diff path in git log --raw -z")
			}
			filePath := string(raw[pos : pos+pathEnd])
			pos = pos + pathEnd + 1

			fields := strings.Fields(metaStr)
			if len(fields) != 5 || len(fields[4]) == 0 {
				return nil, nil, fmt.Errorf("malformed diff-raw metadata %q", metaStr)
			}
			changes = append(changes, RangeChange{
				CommitSHA: currentCommit,
				OldMode:   fields[0],
				NewMode:   fields[1],
				OldOID:    fields[2],
				NewOID:    fields[3],
				Status:    fields[4][0],
				Path:      filePath,
			})
			continue
		}

		return nil, nil, fmt.Errorf("unexpected token in git log --raw -z at offset %d: %q", pos, raw[pos:min(n, pos+32)])
	}

	return commits, changes, nil
}

// RangeCommits validates `<base>..<head>`, fails closed if the repository is
// shallow or if `<base>` is all-zeros, and walks all commits (including root
// commits, merge commits via `--diff-merges=separate` overriding any user
// `log.diffMerges=off` config, deletions `D`, and type changes `T`) in a
// single Git process.
func RangeCommits(repoRoot, revRange string) (baseSHA, headSHA string, commits []string, changes []RangeChange, err error) {
	if strings.Contains(revRange, "...") {
		return "", "", nil, nil, fmt.Errorf("three-dot symmetric range %q is not supported (use two-dot <base>..<head>)", revRange)
	}
	baseRef, headRef, ok := strings.Cut(revRange, "..")
	if !ok || strings.Contains(headRef, "..") || baseRef == "" || headRef == "" {
		return "", "", nil, nil, fmt.Errorf("invalid --range %q (expected <base>..<head>, e.g. origin/main..HEAD)", revRange)
	}
	if isAllZeroHex(baseRef) {
		return "", "", nil, nil, fmt.Errorf("invalid all-zero base SHA %q in --range (use --all or specify an explicit base commit)", baseRef)
	}
	if strings.HasPrefix(baseRef, "-") || strings.HasPrefix(headRef, "-") {
		return "", "", nil, nil, fmt.Errorf("invalid revision starting with '-' in --range %q", revRange)
	}

	shallow, err := IsShallow(repoRoot)
	if err != nil {
		return "", "", nil, nil, fmt.Errorf("check shallow repository: %w", err)
	}
	if shallow {
		return "", "", nil, nil, errors.New("refusing --range on shallow git repository (set GIT_DEPTH: 0 so full commit history is scanned)")
	}

	baseSHA, err = VerifyCommitRev(repoRoot, baseRef)
	if err != nil {
		return "", "", nil, nil, fmt.Errorf("verify range base %q: %w", baseRef, err)
	}
	headSHA, err = VerifyCommitRev(repoRoot, headRef)
	if err != nil {
		return "", "", nil, nil, fmt.Errorf("verify range head %q: %w", headRef, err)
	}

	raw, err := runGit(repoRoot, "log", "--raw", "--no-abbrev", "-z", "--no-renames", "--diff-merges=separate", "--root", "--no-notes", "--no-show-signature", "--format=COMMIT:%H", "--end-of-options", baseSHA+".."+headSHA)
	if err != nil {
		return "", "", nil, nil, err
	}
	commits, changes, err = ParseLogRawZ(raw)
	if err != nil {
		return "", "", nil, nil, err
	}
	return baseSHA, headSHA, commits, changes, nil
}

func isAllZeroHex(s string) bool {
	if len(s) < 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

// ReadFileAtRev returns raw blob bytes for `<rev>:<relPath>` (or index stage
// `:<stage>:<relPath>` when rev is ":1", ":2", or ":3").
func ReadFileAtRev(repoRoot, rev, relPath string) ([]byte, error) {
	if strings.HasPrefix(rev, "-") {
		return nil, fmt.Errorf("invalid git rev %q", rev)
	}
	spec := rev + ":" + relPath
	return runGit(repoRoot, "cat-file", "blob", "--end-of-options", spec)
}

// FirstParentConfigHistory returns commits along HEAD's --first-parent chain
// that touched .segel.toml (newest first).
func FirstParentConfigHistory(repoRoot string) ([]CommitInfo, error) {
	return fileHistory(repoRoot, ".segel.toml", true)
}

// FileCommitHistory returns all reachable commits from HEAD that touched relPath.
func FileCommitHistory(repoRoot, relPath string) ([]CommitInfo, error) {
	return fileHistory(repoRoot, relPath, false)
}

func fileHistory(repoRoot, relPath string, firstParent bool) ([]CommitInfo, error) {
	args := []string{"log", "--no-notes", "--no-show-signature", "--format=%H%x00%an%x00%ae%x00%aI%x00"}
	if firstParent {
		args = append(args, "--first-parent")
	}
	args = append(args, "--", relPath)
	raw, err := runGit(repoRoot, args...)
	if err != nil {
		return nil, err
	}
	return parseCommitInfoZ(raw)
}

func parseCommitInfoZ(raw []byte) ([]CommitInfo, error) {
	var out []CommitInfo
	parts := bytes.Split(raw, []byte{0})
	for i := 0; i+3 < len(parts); i += 4 {
		sha := strings.TrimSpace(string(parts[i]))
		if sha == "" {
			continue
		}
		out = append(out, CommitInfo{
			SHA:         sha,
			AuthorName:  string(parts[i+1]),
			AuthorEmail: string(parts[i+2]),
			AuthorDate:  string(parts[i+3]),
		})
	}
	return out, nil
}
