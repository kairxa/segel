package git

import (
	"bytes"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func mustGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"LC_ALL=C",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func runGitAllowFail(dir string, args ...string) {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"LC_ALL=C",
	)
	_ = cmd.Run()
}

func initTestRepo(t *testing.T, extraInitArgs ...string) string {
	t.Helper()
	dir := t.TempDir()
	args := append([]string{"init", "-b", "main"}, extraInitArgs...)
	mustGit(t, dir, args...)
	return dir
}

func TestIndexTreeBatchAndSHA256Repo(t *testing.T) {
	for _, tc := range []struct {
		name     string
		initArgs []string
		oidLen   int
	}{
		{"sha1", nil, 40},
		{"sha256", []string{"--object-format=sha256"}, 64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := initTestRepo(t, tc.initArgs...)
			// Unborn HEAD check.
			hasHead, err := HasHeadCommit(repo)
			if err != nil || hasHead {
				t.Fatalf("expected unborn HEAD, got hasHead=%v err=%v", hasHead, err)
			}

			// Create file with newline in name + regular file.
			_ = os.WriteFile(filepath.Join(repo, "a.txt"), []byte("hello-a"), 0644)
			nlName := "with\nnewline.txt"
			_ = os.WriteFile(filepath.Join(repo, nlName), []byte("hello-nl"), 0644)
			mustGit(t, repo, "add", ".")
			mustGit(t, repo, "commit", "-m", "initial")

			entries, err := IndexEntries(repo)
			if err != nil || len(entries) != 2 {
				t.Fatalf("IndexEntries: %+v, err=%v", entries, err)
			}
			for _, e := range entries {
				if len(e.OID) != tc.oidLen {
					t.Fatalf("expected OID len %d, got %d (%s)", tc.oidLen, len(e.OID), e.OID)
				}
			}

			treeEntries, err := TreeEntries(repo, "HEAD")
			if err != nil || len(treeEntries) != 2 {
				t.Fatalf("TreeEntries: %+v, err=%v", treeEntries, err)
			}

			// StreamBlobsBatch including partial-read draining.
			oids := []string{entries[0].OID, entries[1].OID}
			seen := map[string]string{}
			err = StreamBlobsBatch(repo, oids, func(oid string, size int64, r io.Reader) error {
				// Read only first 5 bytes to verify draining stays synchronized!
				buf := make([]byte, 5)
				n, _ := io.ReadFull(r, buf)
				seen[oid] = string(buf[:n])
				return nil
			})
			if err != nil {
				t.Fatalf("StreamBlobsBatch: %v", err)
			}
			if len(seen) != 2 {
				t.Fatalf("expected 2 blobs streamed, got %d", len(seen))
			}
		})
	}
}

func TestRangeCommitsRootEvilMergeTypeChangeDeleteShallowAndInjection(t *testing.T) {
	repo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(repo, "README.md"), []byte("hi\n"), 0644)
	_ = os.WriteFile(filepath.Join(repo, ".segel.toml"), []byte("v=1\n"), 0644)
	_ = os.Symlink("README.md", filepath.Join(repo, "link-to-file"))
	mustGit(t, repo, "add", ".")
	mustGit(t, repo, "commit", "-m", "base")
	baseSHA := mustGit(t, repo, "rev-parse", "HEAD")

	// Branch A: normal change.
	mustGit(t, repo, "checkout", "-b", "feat")
	_ = os.WriteFile(filepath.Join(repo, "feat.txt"), []byte("feat\n"), 0644)
	mustGit(t, repo, "add", "feat.txt")
	mustGit(t, repo, "commit", "-m", "feat")

	// Back to main: type-change symlink -> regular file, AND delete .segel.toml!
	mustGit(t, repo, "checkout", "main")
	_ = os.Remove(filepath.Join(repo, "link-to-file"))
	_ = os.WriteFile(filepath.Join(repo, "link-to-file"), []byte("SECRET=plaintext\n"), 0644)
	mustGit(t, repo, "rm", ".segel.toml")
	mustGit(t, repo, "add", "link-to-file")
	mustGit(t, repo, "commit", "-m", "typechange and delete config")

	// Evil merge: merge feat --no-commit, then plant .env.prod directly in the merge commit!
	mustGit(t, repo, "merge", "--no-commit", "--no-ff", "feat")
	_ = os.WriteFile(filepath.Join(repo, ".env.prod"), []byte("EVIL=1\n"), 0644)
	mustGit(t, repo, "add", ".env.prod")
	mustGit(t, repo, "commit", "-m", "evil merge")

	_, _, commits, changes, err := RangeCommits(repo, baseSHA+"..HEAD")
	if err != nil {
		t.Fatalf("RangeCommits: %v", err)
	}
	if len(commits) < 2 {
		t.Fatalf("expected >=2 commits, got %v", commits)
	}

	var sawTypeChange, sawConfigDelete, sawEvilMerge bool
	for _, ch := range changes {
		if ch.Path == "link-to-file" && ch.Status == 'T' {
			sawTypeChange = true
		}
		if ch.Path == ".segel.toml" && ch.Status == 'D' {
			sawConfigDelete = true
		}
		if ch.Path == ".env.prod" && ch.Status == 'A' {
			sawEvilMerge = true
		}
	}
	if !sawTypeChange || !sawConfigDelete || !sawEvilMerge {
		t.Fatalf("missing expected changes: typeChange=%v configDelete=%v evilMerge=%v\nchanges=%+v",
			sawTypeChange, sawConfigDelete, sawEvilMerge, changes)
	}

	// Option injection, three-dot range, & all-zero base rejected!
	if _, _, _, _, err := RangeCommits(repo, "--output=/tmp/x..HEAD"); err == nil {
		t.Fatal("expected option-injection --range to fail")
	}
	if _, _, _, _, err := RangeCommits(repo, baseSHA+"...HEAD"); err == nil {
		t.Fatal("expected three-dot base...HEAD range to fail")
	}
	if _, _, _, _, err := RangeCommits(repo, strings.Repeat("0", 40)+"..HEAD"); err == nil {
		t.Fatal("expected all-zero base SHA to fail")
	}

	// log.diffMerges=off AND log.showSignature=true in repo config MUST NOT bypass evil-merge scanning!
	mustGit(t, repo, "config", "log.diffMerges", "off")
	mustGit(t, repo, "config", "log.showSignature", "true")
	_, _, _, changesHardened, err := RangeCommits(repo, baseSHA+"..HEAD")
	if err != nil {
		t.Fatalf("RangeCommits under log.diffMerges=off + log.showSignature=true failed: %v", err)
	}
	sawEvilHardened := false
	for _, ch := range changesHardened {
		if ch.Path == ".env.prod" && ch.Status == 'A' {
			sawEvilHardened = true
		}
	}
	if !sawEvilHardened {
		t.Fatalf("log.diffMerges=off bypassed evil merge detection! changes=%+v", changesHardened)
	}
	mustGit(t, repo, "config", "--unset", "log.diffMerges")
	mustGit(t, repo, "config", "--unset", "log.showSignature")

	// Shallow clone MUST fail closed!
	shallowDir := t.TempDir()
	mustGit(t, shallowDir, "clone", "--depth=1", "file://"+repo, "clone")
	shallowRepo := filepath.Join(shallowDir, "clone")
	if _, _, _, _, err := RangeCommits(shallowRepo, "HEAD..HEAD"); err == nil || !strings.Contains(err.Error(), "shallow") {
		t.Fatalf("expected shallow repo error, got: %v", err)
	}
}

func TestResolveMergeStateModesAndMergeFile(t *testing.T) {
	// 1. Clean repo -> no head file -> fail closed.
	repo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(repo, "f.txt"), []byte("line1\n"), 0644)
	mustGit(t, repo, "add", "f.txt")
	mustGit(t, repo, "commit", "-m", "c0")
	c0 := mustGit(t, repo, "rev-parse", "HEAD")

	if _, err := ResolveMergeState(repo); err == nil {
		t.Fatal("expected ResolveMergeState on clean repo to fail closed")
	}

	// Create branch B with two commits (c1 -> c2) so c2^1 != merge-base(main, c2)!
	mustGit(t, repo, "checkout", "-b", "branchB")
	_ = os.WriteFile(filepath.Join(repo, "f.txt"), []byte("line1-c1\n"), 0644)
	mustGit(t, repo, "commit", "-am", "c1")
	c1 := mustGit(t, repo, "rev-parse", "HEAD")
	_ = os.WriteFile(filepath.Join(repo, "f.txt"), []byte("line1-c2\n"), 0644)
	mustGit(t, repo, "commit", "-am", "c2")
	c2 := mustGit(t, repo, "rev-parse", "HEAD")

	// Diverge on main.
	mustGit(t, repo, "checkout", "main")
	_ = os.WriteFile(filepath.Join(repo, "f.txt"), []byte("line1-main\n"), 0644)
	mustGit(t, repo, "commit", "-am", "main-diverge")

	// 2. MERGE_HEAD mode.
	runGitAllowFail(repo, "merge", "branchB") // expected conflict
	st, err := ResolveMergeState(repo)
	if err != nil {
		t.Fatalf("ResolveMergeState(MERGE_HEAD): %v", err)
	}
	if st.Mode != ModeMerge || st.BaseRev != c0 || st.TheirsRev != c2 {
		t.Fatalf("unexpected MERGE_HEAD state: %+v (want base=%s theirs=%s)", st, c0, c2)
	}

	// Simultaneous multiple head files (>1) MUST fail closed!
	cpHeadPath, _ := GitPath(repo, "CHERRY_PICK_HEAD")
	_ = os.WriteFile(cpHeadPath, []byte(c2+"\n"), 0644)
	if _, err := ResolveMergeState(repo); err == nil || !strings.Contains(err.Error(), "multiple simultaneous") {
		t.Fatalf("expected simultaneous head files to fail closed, got %v", err)
	}
	_ = os.Remove(cpHeadPath)
	mustGit(t, repo, "merge", "--abort")

	// 3. CHERRY_PICK_HEAD mode: BaseRev MUST be c2^1 == c1 (NOT c0)!
	runGitAllowFail(repo, "cherry-pick", c2)
	stCP, err := ResolveMergeState(repo)
	if err != nil {
		t.Fatalf("ResolveMergeState(CHERRY_PICK_HEAD): %v", err)
	}
	if stCP.Mode != ModeCherryPick || stCP.BaseRev != c1 || stCP.TheirsRev != c2 {
		t.Fatalf("unexpected CHERRY_PICK_HEAD state: %+v (want base=c1=%s, theirs=c2=%s)", stCP, c1, c2)
	}
	mustGit(t, repo, "cherry-pick", "--abort")

	// 4. REBASE_HEAD mode: rebase branchB onto main -> conflict on c1 (base c0), or rebase single commit c2 -> base c1!
	mustGit(t, repo, "checkout", "branchB")
	runGitAllowFail(repo, "rebase", "main")
	stRB, err := ResolveMergeState(repo)
	if err != nil {
		t.Fatalf("ResolveMergeState(REBASE_HEAD): %v", err)
	}
	if stRB.Mode != ModeRebase || stRB.BaseRev != c0 || stRB.TheirsRev != c1 || !strings.Contains(stRB.OursLabel, "upstream") {
		t.Fatalf("unexpected REBASE_HEAD state: %+v", stRB)
	}
	mustGit(t, repo, "rebase", "--abort")

	// 4b. REVERT_HEAD mode: revert c1 on branchB -> BaseRev == c1, TheirsRev == c1^1 == c0!
	runGitAllowFail(repo, "revert", c1)
	stRev, err := ResolveMergeState(repo)
	if err != nil {
		t.Fatalf("ResolveMergeState(REVERT_HEAD): %v", err)
	}
	if stRev.Mode != ModeRevert || stRev.BaseRev != c1 || stRev.TheirsRev != c0 {
		t.Fatalf("unexpected REVERT_HEAD state: %+v (want base=%s theirs=%s)", stRev, c1, c0)
	}
	mustGit(t, repo, "revert", "--abort")

	// 4c. Octopus MERGE_HEAD (two lines) MUST fail closed!
	mustGit(t, repo, "checkout", "main")
	mhPath, _ := GitPath(repo, "MERGE_HEAD")
	_ = os.WriteFile(mhPath, []byte(c1+"\n"+c2+"\n"), 0644)
	if _, err := ResolveMergeState(repo); err == nil || !strings.Contains(err.Error(), "octopus") {
		t.Fatalf("expected octopus MERGE_HEAD to fail closed, got %v", err)
	}
	_ = os.Remove(mhPath)

	// 4d. Multi-parent commit in CHERRY_PICK_HEAD MUST fail closed!
	mustGit(t, repo, "checkout", "-b", "merge-branch", c0)
	_ = os.WriteFile(filepath.Join(repo, "other.txt"), []byte("o\n"), 0644)
	mustGit(t, repo, "add", "other.txt")
	mustGit(t, repo, "commit", "-m", "other")
	mustGit(t, repo, "merge", "--no-ff", "branchB", "-m", "mergeB")
	mergeSHA := mustGit(t, repo, "rev-parse", "HEAD")
	mustGit(t, repo, "checkout", "main")
	_ = os.WriteFile(cpHeadPath, []byte(mergeSHA+"\n"), 0644)
	if _, err := ResolveMergeState(repo); err == nil || !strings.Contains(err.Error(), "merge commit") {
		t.Fatalf("expected multi-parent CHERRY_PICK_HEAD to fail closed, got %v", err)
	}
	_ = os.Remove(cpHeadPath)

	// 4e. Criss-cross merge (2 merge bases) MUST fail closed!
	ccRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(ccRepo, "x.txt"), []byte("0\n"), 0644)
	mustGit(t, ccRepo, "add", "x.txt")
	mustGit(t, ccRepo, "commit", "-m", "root")
	mustGit(t, ccRepo, "checkout", "-b", "b1")
	_ = os.WriteFile(filepath.Join(ccRepo, "a.txt"), []byte("a\n"), 0644)
	mustGit(t, ccRepo, "add", "a.txt")
	mustGit(t, ccRepo, "commit", "-m", "b1")
	b1 := mustGit(t, ccRepo, "rev-parse", "HEAD")
	mustGit(t, ccRepo, "checkout", "-b", "b2", "main")
	_ = os.WriteFile(filepath.Join(ccRepo, "b.txt"), []byte("b\n"), 0644)
	mustGit(t, ccRepo, "add", "b.txt")
	mustGit(t, ccRepo, "commit", "-m", "b2")
	b2 := mustGit(t, ccRepo, "rev-parse", "HEAD")
	mustGit(t, ccRepo, "checkout", "b1")
	mustGit(t, ccRepo, "merge", "--no-ff", b2, "-m", "b1-merges-b2")
	mustGit(t, ccRepo, "checkout", "b2")
	mustGit(t, ccRepo, "merge", "--no-ff", b1, "-m", "b2-merges-b1")
	b2Tip := mustGit(t, ccRepo, "rev-parse", "HEAD")
	mustGit(t, ccRepo, "checkout", "b1")
	ccMH, _ := GitPath(ccRepo, "MERGE_HEAD")
	_ = os.WriteFile(ccMH, []byte(b2Tip+"\n"), 0644)
	if _, err := ResolveMergeState(ccRepo); err == nil || !strings.Contains(err.Error(), "criss-cross") {
		t.Fatalf("expected criss-cross merge to fail closed, got %v", err)
	}
	_ = os.Remove(ccMH)

	// 5. MergeFileWithGit clean and conflict.
	merged, hasConf, err := MergeFileWithGit([]byte("a\nb\nc\n"), []byte("a1\nb\nc\n"), []byte("a\nb\nc2\n"), "ours", "theirs")
	if err != nil || hasConf || string(merged) != "a1\nb\nc2\n" {
		t.Fatalf("MergeFileWithGit clean failed: %q conf=%v err=%v", merged, hasConf, err)
	}
	mergedC, hasConfC, err := MergeFileWithGit([]byte("a\n"), []byte("ours-a\n"), []byte("theirs-a\n"), "HEAD", "feat")
	if err != nil || !hasConfC || !bytes.Contains(mergedC, []byte("<<<<<<< HEAD")) {
		t.Fatalf("MergeFileWithGit conflict failed: %q conf=%v err=%v", mergedC, hasConfC, err)
	}
}

func TestAttributesSafetyHooksAndToplevel(t *testing.T) {
	repo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.segel binary\n"), 0644)
	_ = os.WriteFile(filepath.Join(repo, ".gitignore"), []byte(".env.local\n"), 0644)
	_ = os.WriteFile(filepath.Join(repo, "tracked.txt"), []byte("hi\n"), 0644)
	mustGit(t, repo, "add", ".")
	mustGit(t, repo, "commit", "-m", "init")

	// CheckSegelBinaryAttr passes on `*.segel binary`, fails on `-binary`, `* text=auto`, `*.segel text`, nested .gitattributes override, and ignores global core.attributesFile!
	ok, bad, err := CheckSegelBinaryAttr(repo, true, "", []string{"deploy/.env.prod.segel"})
	if err != nil || !ok || bad != "" {
		t.Fatalf("expected binary attr set, got ok=%v bad=%q err=%v", ok, bad, err)
	}
	okHead, badHead, err := CheckSegelBinaryAttr(repo, false, "HEAD", []string{"deploy/.env.prod.segel"})
	if err != nil || !okHead || badHead != "" {
		t.Fatalf("expected HEAD binary attr set, got ok=%v bad=%q err=%v", okHead, badHead, err)
	}
	_ = os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.segel binary\n*.segel -binary\n"), 0644)
	mustGit(t, repo, "add", ".gitattributes")
	okOverridden, _, err := CheckSegelBinaryAttr(repo, true, "", nil)
	if err != nil || okOverridden {
		t.Fatalf("expected -binary override to return false, got ok=%v err=%v", okOverridden, err)
	}
	// `* text=auto` after `*.segel binary` MUST FAIL (diff/merge unset, text auto != unset)!
	_ = os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.segel binary\n* text=auto\n"), 0644)
	mustGit(t, repo, "add", ".gitattributes")
	if okAuto, _, err := CheckSegelBinaryAttr(repo, true, "", nil); err != nil || okAuto {
		t.Fatalf("expected `* text=auto` after `*.segel binary` to fail, got ok=%v err=%v", okAuto, err)
	}
	// `*.segel text` after `*.segel binary` MUST FAIL!
	_ = os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.segel binary\n*.segel text\n"), 0644)
	mustGit(t, repo, "add", ".gitattributes")
	if okText, _, err := CheckSegelBinaryAttr(repo, true, "", nil); err != nil || okText {
		t.Fatalf("expected `*.segel text` to fail, got ok=%v err=%v", okText, err)
	}
	// Nested `deploy/.gitattributes` overriding `*.segel -binary` MUST FAIL on declared path!
	_ = os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.segel binary\n"), 0644)
	_ = os.MkdirAll(filepath.Join(repo, "deploy"), 0755)
	_ = os.WriteFile(filepath.Join(repo, "deploy/.gitattributes"), []byte("*.segel -binary\n"), 0644)
	mustGit(t, repo, "add", ".gitattributes", "deploy/.gitattributes")
	if okNested, badNested, err := CheckSegelBinaryAttr(repo, true, "", []string{"deploy/.env.prod.segel"}); err != nil || okNested || badNested != "deploy/.env.prod.segel" {
		t.Fatalf("expected nested .gitattributes override to fail on deploy/.env.prod.segel, got ok=%v bad=%q err=%v", okNested, badNested, err)
	}
	mustGit(t, repo, "rm", "-f", "deploy/.gitattributes")
	// User global core.attributesFile setting `*.segel binary` MUST NOT mask missing repo .gitattributes!
	globalAttr := filepath.Join(t.TempDir(), "global.gitattributes")
	_ = os.WriteFile(globalAttr, []byte("*.segel binary\n"), 0644)
	mustGit(t, repo, "config", "core.attributesFile", globalAttr)
	_ = os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte(""), 0644)
	mustGit(t, repo, "add", ".gitattributes")
	if okGlobal, _, err := CheckSegelBinaryAttr(repo, true, "", nil); err != nil || okGlobal {
		t.Fatalf("expected global core.attributesFile to be ignored, got ok=%v err=%v", okGlobal, err)
	}
	mustGit(t, repo, "config", "--unset", "core.attributesFile")
	_ = os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.segel binary\n"), 0644)
	mustGit(t, repo, "add", ".gitattributes")
	// Verify temp-index fallback (used on Git < 2.40) catches nested overrides too!
	if okFB, _, err := checkAttrViaTempIndex(repo, "HEAD", []string{"__segel_probe__.segel"}); err != nil || !okFB {
		t.Fatalf("checkAttrViaTempIndex(HEAD) failed: ok=%v err=%v", okFB, err)
	}

	// IsTrackedOrUnignored checks.
	if unsafe, _, err := IsTrackedOrUnignored(repo, filepath.Join(repo, "tracked.txt")); err != nil || !unsafe {
		t.Fatalf("expected tracked.txt unsafe, got unsafe=%v err=%v", unsafe, err)
	}
	if unsafe, _, err := IsTrackedOrUnignored(repo, filepath.Join(repo, ".env.prod")); err != nil || !unsafe {
		t.Fatalf("expected untracked unignored .env.prod unsafe, got unsafe=%v err=%v", unsafe, err)
	}
	if unsafe, _, err := IsTrackedOrUnignored(repo, filepath.Join(repo, ".env.local")); err != nil || unsafe {
		t.Fatalf("expected gitignored .env.local safe, got unsafe=%v err=%v", unsafe, err)
	}
	// Symlink outside pointing into repo -> unsafe!
	extSym := filepath.Join(t.TempDir(), "into-repo")
	_ = os.Symlink(filepath.Join(repo, "tracked.txt"), extSym)
	if unsafe, _, err := IsTrackedOrUnignored(repo, extSym); err != nil || !unsafe {
		t.Fatalf("expected symlink pointing into repo unsafe, got unsafe=%v err=%v", unsafe, err)
	}
	// Dangling symlink outside pointing to a non-existent unignored path inside repo -> unsafe!
	danglingSym := filepath.Join(t.TempDir(), "dangling-into-repo")
	_ = os.Symlink(filepath.Join(repo, ".env.dangling"), danglingSym)
	if unsafe, _, err := IsTrackedOrUnignored(repo, danglingSym); err != nil || !unsafe {
		t.Fatalf("expected dangling symlink into repo unsafe, got unsafe=%v err=%v", unsafe, err)
	}
	// Path outside repo in a non-git dir (Docker-friendly) -> safe without calling git!
	nonGitRoot := t.TempDir()
	outsideFile := filepath.Join(t.TempDir(), "out.env")
	if unsafe, _, err := IsTrackedOrUnignored(nonGitRoot, outsideFile); err != nil || unsafe {
		t.Fatalf("expected outside path without .git safe, got unsafe=%v err=%v", unsafe, err)
	}

	// Toplevel mismatch in subdir fails!
	sub := filepath.Join(repo, "sub")
	_ = os.Mkdir(sub, 0755)
	if err := VerifyToplevelMatches(repo); err != nil {
		t.Fatalf("VerifyToplevelMatches(repo): %v", err)
	}
	if err := VerifyToplevelMatches(sub); err == nil {
		t.Fatal("expected VerifyToplevelMatches(sub) to fail")
	}

	// core.hooksPath respected.
	mustGit(t, repo, "config", "core.hooksPath", ".custom-hooks")
	hdir, err := HooksDir(repo)
	if err != nil || filepath.Base(hdir) != ".custom-hooks" {
		t.Fatalf("expected .custom-hooks, got %q err=%v", hdir, err)
	}
}

func FuzzParseIndexStageZ(f *testing.F) {
	f.Add([]byte("100644 e69de29bb2d1d6434b8b29ae775ad8c2e48c5391 0\ta.txt\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseIndexStageZ(data)
	})
}

func FuzzParseLsTreeZ(f *testing.F) {
	f.Add([]byte("100644 blob e69de29bb2d1d6434b8b29ae775ad8c2e48c5391\ta.txt\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseLsTreeZ(data)
	})
}

func FuzzParseLogRawZ(f *testing.F) {
	f.Add([]byte("COMMIT:0123456789abcdef0123456789abcdef01234567\n:000000 100644 0000000000000000000000000000000000000000 e69de29bb2d1d6434b8b29ae775ad8c2e48c5391 A\x00a.txt\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _, _ = ParseLogRawZ(data)
	})
}
