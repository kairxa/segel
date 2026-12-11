package git

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
)

const (
	ModeSymlink = "120000"
	ModeGitlink = "160000"
)

// TreeEntry represents one entry from the Git index or a tree object.
type TreeEntry struct {
	Mode  string
	OID   string
	Stage int // 0 for normal/tree, 1/2/3 for unmerged index conflict stages
	Path  string
}

func isValidHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ParseIndexStageZ parses `git ls-files --stage -z` output.
// Format per record: "<mode> <oid> <stage>\t<path>\x00"
func ParseIndexStageZ(raw []byte) ([]TreeEntry, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var out []TreeEntry
	for len(raw) > 0 {
		nul := bytes.IndexByte(raw, 0)
		if nul < 0 {
			return nil, errors.New("unterminated record in ls-files -z output")
		}
		rec := raw[:nul]
		raw = raw[nul+1:]

		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			return nil, fmt.Errorf("malformed ls-files record (missing tab): %q", rec)
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) != 3 {
			return nil, fmt.Errorf("malformed ls-files metadata: %q", rec[:tab])
		}
		stage, err := strconv.Atoi(meta[2])
		if err != nil || stage < 0 || stage > 3 {
			return nil, fmt.Errorf("invalid index stage %q", meta[2])
		}
		out = append(out, TreeEntry{
			Mode:  meta[0],
			OID:   meta[1],
			Stage: stage,
			Path:  string(rec[tab+1:]),
		})
	}
	return out, nil
}

// IndexEntries reads all entries currently in the Git index (honoring GIT_INDEX_FILE).
func IndexEntries(repoRoot string) ([]TreeEntry, error) {
	raw, err := runGit(repoRoot, "ls-files", "--stage", "-z")
	if err != nil {
		return nil, err
	}
	return ParseIndexStageZ(raw)
}

// HasUnmergedPath reports whether relPath has any unmerged conflict stage (>0)
// in the Git index.
func HasUnmergedPath(repoRoot, relPath string) (bool, error) {
	stages, err := ConflictStages(repoRoot, relPath)
	if err != nil {
		return false, err
	}
	return len(stages) > 0, nil
}

// ConflictStages returns any unmerged conflict stages (1, 2, 3) for relPath in
// the Git index.
func ConflictStages(repoRoot, relPath string) (map[int]TreeEntry, error) {
	raw, err := runGit(repoRoot, "ls-files", "--stage", "-z", "--", relPath)
	if err != nil {
		return nil, err
	}
	entries, err := ParseIndexStageZ(raw)
	if err != nil {
		return nil, err
	}
	out := make(map[int]TreeEntry)
	for _, e := range entries {
		if e.Path == relPath && e.Stage > 0 {
			out[e.Stage] = e
		}
	}
	return out, nil
}

// ParseLsTreeZ parses `git ls-tree -r -z <rev>` output.
// Format per record: "<mode> <type> <oid>\t<path>\x00"
func ParseLsTreeZ(raw []byte) ([]TreeEntry, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var out []TreeEntry
	for len(raw) > 0 {
		nul := bytes.IndexByte(raw, 0)
		if nul < 0 {
			return nil, errors.New("unterminated record in ls-tree -z output")
		}
		rec := raw[:nul]
		raw = raw[nul+1:]

		tab := bytes.IndexByte(rec, '\t')
		if tab < 0 {
			return nil, fmt.Errorf("malformed ls-tree record (missing tab): %q", rec)
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) != 3 {
			return nil, fmt.Errorf("malformed ls-tree metadata: %q", rec[:tab])
		}
		out = append(out, TreeEntry{
			Mode:  meta[0],
			OID:   meta[2],
			Stage: 0,
			Path:  string(rec[tab+1:]),
		})
	}
	return out, nil
}

// TreeEntries reads all tree entries at rev (e.g. "HEAD").
func TreeEntries(repoRoot, rev string) ([]TreeEntry, error) {
	if _, err := VerifyCommitRev(repoRoot, rev); err != nil {
		return nil, err
	}
	raw, err := runGit(repoRoot, "ls-tree", "-r", "-z", "--end-of-options", rev)
	if err != nil {
		return nil, err
	}
	return ParseLsTreeZ(raw)
}

// StreamBlobsBatch streams the requested Git blob OIDs (40-hex SHA-1 or 64-hex
// SHA-256) in a single `git cat-file --batch` process using a dedicated writer
// goroutine to prevent pipe deadlocks and bufio.Reader for bounded-memory reads.
// Any bytes left unread by fn are cleanly drained before the next blob.
func StreamBlobsBatch(repoRoot string, oids []string, fn func(oid string, size int64, r io.Reader) error) error {
	if len(oids) == 0 {
		return nil
	}
	for _, oid := range oids {
		if !isValidHexOID(oid) {
			return fmt.Errorf("invalid git blob OID %q", oid)
		}
	}

	cmd := newGitCmd(repoRoot, "cat-file", "--batch")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("cat-file stdin pipe: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("cat-file stdout pipe: %w", err)
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start git cat-file --batch: %w", err)
	}

	writeErrCh := make(chan error, 1)
	go func() {
		bw := bufio.NewWriter(stdin)
		var werr error
		for _, oid := range oids {
			if _, werr = bw.WriteString(oid + "\n"); werr != nil {
				break
			}
		}
		if werr == nil {
			werr = bw.Flush()
		}
		_ = stdin.Close()
		writeErrCh <- werr
	}()

	br := bufio.NewReaderSize(stdout, 64*1024)
	var callbackErr error

	for _, reqOID := range oids {
		headerLine, err := br.ReadString('\n')
		if err != nil {
			callbackErr = fmt.Errorf("cat-file read header for %s: %w", reqOID, err)
			break
		}
		headerLine = strings.TrimRight(headerLine, "\r\n")
		parts := strings.Split(headerLine, " ")
		if len(parts) == 2 && parts[1] == "missing" {
			callbackErr = fmt.Errorf("git object %s is missing", parts[0])
			break
		}
		if len(parts) != 3 {
			callbackErr = fmt.Errorf("unexpected cat-file header %q", headerLine)
			break
		}
		oid, objType, sizeStr := parts[0], parts[1], parts[2]
		if oid != reqOID {
			callbackErr = fmt.Errorf("cat-file OID desync: got %q, want %q", oid, reqOID)
			break
		}
		size, err := strconv.ParseInt(sizeStr, 10, 64)
		if err != nil || size < 0 {
			callbackErr = fmt.Errorf("invalid cat-file size %q for %s", sizeStr, oid)
			break
		}
		if objType != "blob" {
			_, _ = io.CopyN(io.Discard, br, size+1)
			callbackErr = fmt.Errorf("git object %s has type %q, expected blob", oid, objType)
			break
		}

		lr := &io.LimitedReader{R: br, N: size}
		if ferr := fn(oid, size, lr); ferr != nil {
			callbackErr = ferr
			break
		}
		if lr.N > 0 {
			if _, derr := io.CopyN(io.Discard, br, lr.N); derr != nil {
				callbackErr = fmt.Errorf("drain cat-file blob %s: %w", oid, derr)
				break
			}
		}
		nl, err := br.ReadByte()
		if err != nil || nl != '\n' {
			callbackErr = fmt.Errorf("expected newline after cat-file blob %s (got %q, err=%v)", oid, nl, err)
			break
		}
	}

	if callbackErr != nil {
		_ = cmd.Process.Kill()
	}
	_ = stdout.Close()
	waitErr := cmd.Wait()
	writeErr := <-writeErrCh

	if callbackErr != nil {
		return callbackErr
	}
	if writeErr != nil {
		return fmt.Errorf("cat-file write OIDs: %w", writeErr)
	}
	if waitErr != nil {
		return fmt.Errorf("git cat-file --batch: %w (%s)", waitErr, strings.TrimSpace(stderr.String()))
	}
	return nil
}
