package git

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// CheckSegelBinaryAttr verifies that `*.segel` AND every declared `.segel` file
// path have effective `-diff -merge -text` attributes (catching `* text=auto`,
// `*.segel text`, `*.segel -binary`, nested `.gitattributes` overrides, and
// isolating from user global `core.attributesFile`).
func CheckSegelBinaryAttr(repoRoot string, cached bool, rev string, declaredPaths []string) (bool, string, error) {
	probePaths := make([]string, 0, len(declaredPaths)+1)
	probePaths = append(probePaths, "__segel_probe__.segel")
	probePaths = append(probePaths, declaredPaths...)

	if cached {
		args := []string{"-c", "core.attributesFile=/dev/null", "check-attr", "-z", "--cached", "diff", "merge", "text", "--"}
		args = append(args, probePaths...)
		out, err := runGit(repoRoot, args...)
		if err != nil {
			return false, "", err
		}
		badPath := findNonBinaryAttrPath(out, probePaths)
		return badPath == "", badPath, nil
	}

	args := []string{"-c", "core.attributesFile=/dev/null", "check-attr", "-z", "--source=" + rev, "diff", "merge", "text", "--"}
	args = append(args, probePaths...)
	out, err := runGit(repoRoot, args...)
	if err == nil {
		badPath := findNonBinaryAttrPath(out, probePaths)
		return badPath == "", badPath, nil
	}
	// Fallback ONLY when Git < 2.40 rejects `--source`: populate an isolated
	// temporary index from `<rev>` via `git read-tree --index-output` and run
	// `git check-attr --cached` against it for 100% native Git attribute semantics
	// (including nested `.gitattributes`, `/`-anchored patterns, macros, etc.).
	if !strings.Contains(err.Error(), "unknown option") && !strings.Contains(err.Error(), "unrecognized") {
		return false, "", err
	}
	return checkAttrViaTempIndex(repoRoot, rev, probePaths)
}

func checkAttrViaTempIndex(repoRoot, rev string, probePaths []string) (bool, string, error) {
	tmpDir, err := os.MkdirTemp("", "segel-attr-*")
	if err != nil {
		return false, "", fmt.Errorf("create temp dir for gitattributes check: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	if err := os.Chmod(tmpDir, 0700); err != nil {
		return false, "", err
	}
	tmpIdx := filepath.Join(tmpDir, "index")

	if _, err := runGit(repoRoot, "read-tree", "--index-output="+tmpIdx, "--end-of-options", rev); err != nil {
		return false, "", fmt.Errorf("read-tree %s for gitattributes check: %w", rev, err)
	}
	args := []string{"-c", "core.attributesFile=/dev/null", "check-attr", "-z", "--cached", "diff", "merge", "text", "--"}
	args = append(args, probePaths...)
	cmd := newGitCmd(repoRoot, args...)
	cmd.Env = append(withoutEnvKey(cmd.Env, "GIT_INDEX_FILE"), "GIT_INDEX_FILE="+tmpIdx)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return false, "", fmt.Errorf("git check-attr --cached (fallback for %s): %w (%s)", rev, err, strings.TrimSpace(stderr.String()))
	}
	badPath := findNonBinaryAttrPath(stdout.Bytes(), probePaths)
	return badPath == "", badPath, nil
}

// findNonBinaryAttrPath parses `git check-attr -z diff merge text -- <paths...>`
// and returns the first path whose diff, merge, or text attribute is NOT "unset".
func findNonBinaryAttrPath(raw []byte, expectedPaths []string) string {
	type attrState struct {
		diff, merge, text string
	}
	states := make(map[string]*attrState, len(expectedPaths))
	parts := bytes.Split(raw, []byte{0})
	for i := 0; i+2 < len(parts); i += 3 {
		p := string(parts[i])
		a := string(parts[i+1])
		v := string(parts[i+2])
		st, ok := states[p]
		if !ok {
			st = &attrState{}
			states[p] = st
		}
		switch a {
		case "diff":
			st.diff = v
		case "merge":
			st.merge = v
		case "text":
			st.text = v
		}
	}
	for _, p := range expectedPaths {
		st, ok := states[p]
		if !ok || st.diff != "unset" || st.merge != "unset" || st.text != "unset" {
			return p
		}
	}
	return ""
}
