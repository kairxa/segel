//go:build unix

package cli_test

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/git"
	"golang.org/x/sys/unix"
)

func TestTemplateFastFail(t *testing.T) {
	root := t.TempDir() // Deliberately no repo or identity.
	for _, args := range [][]string{
		{"--stdout"}, {"missing"}, {"missing", "--out="}, {"missing", "--stdout", "--out="}, {"missing", "--stdout", "-o", "out"}, {"missing", "--stdout", "--mode", "0600"},
		{"missing", "--stdout", "--force"}, {"missing", "--stdout", "--force=false"}, {"missing", "-o", "out", "--mode", "0666"},
		{"missing", "--stdout", "--inject", "KEY=" + plaintextCanary}, {"missing", "--stdout", "--inject", "SEGEL_KEY"},
		{"missing", "--stdout", "--inject", "K", "--inject", "K"},
	} {
		r := runSegel(t, root, nil, append([]string{"template"}, args...)...)
		if r.code != 2 || r.stdout != "" || strings.Contains(r.stderr, plaintextCanary) {
			t.Errorf("flags %v: %+v", args, r)
		}
	}
	for _, src := range []string{"{{{! segel.K }}}", "{{ segel.K|" + plaintextCanary + " }}", "{{! segel.K", "{{- segel.K -}}", "{{ segel.K -}}"} {
		r := runSegelStdin(t, root, nil, []byte("é\n界"+src), "template", "-", "--stdout")
		if r.code != 2 || r.stdout != "" || !strings.Contains(r.stderr, "2:2") || strings.Contains(r.stderr, plaintextCanary) {
			t.Errorf("parse: %+v", r)
		}
	}
	splitWrite(t, filepath.Join(root, "input"), []byte("12345"))
	if err := os.Symlink("input", filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(filepath.Join(root, "pipe"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"link", "pipe", ".", "input", "-"} {
		r := runSegelStdin(t, root, nil, []byte("12345"), "template", path, "--stdout", "--max-size=4")
		if r.code == 0 || r.stdout != "" || strings.Contains(r.stderr, ".segel.toml") {
			t.Errorf("input %q: %+v", path, r)
		}
	}
}

func TestTemplateInputs(t *testing.T) {
	root, env, _ := setupV02Repo(t)
	const input = "{{segel.API_KEY}}:{{segel.EMPTY | json}}"
	r := mustSegelStdin(t, root, env, []byte(input), "template", "-", "--stdout", "-e", "dev", "--inject", "EMPTY", "--inject", "API_KEY")
	if r.stdout != `initial_api_key:""` {
		t.Fatal(r)
	}
	for _, args := range [][]string{{"--inject", "API_KEY"}, {"--inject", "API_KEY", "--inject", "MISSING"}} {
		r := runSegelStdin(t, root, env, []byte(input), append([]string{"template", "-", "--stdout", "-e", "dev"}, args...)...)
		if r.code == 0 || r.stdout != "" || strings.Contains(r.stderr, "initial_api_key") {
			t.Errorf("allowlist: %+v", r)
		}
	}
	missing := []byte("{{segel.API_KEY}}\n{{segel.MISSING}}")
	r = runSegelStdin(t, root, append(env, "MISSING=parent"), missing, "template", "-", "--stdout", "-e", "dev")
	if r.code == 0 || r.stdout != "" || !strings.Contains(r.stderr, "2:1") || !strings.Contains(r.stderr, "MISSING") || strings.Contains(r.stderr, "initial_api_key") {
		t.Fatalf("missing key: %+v", r)
	}
	out := filepath.Join(t.TempDir(), "out")
	splitWrite(t, out, []byte("prior"))
	r = runSegelStdin(t, root, env, missing, "template", "-", "-o", out, "-e", "dev")
	if r.code == 0 || string(splitRead(t, out)) != "prior" {
		t.Fatalf("partial file: %+v", r)
	}
	r = mustSegelStdin(t, root, env, []byte("{{! segel.API_KEY }}"), "template", "-", "--stdout", "--file", ".env.dev.segel")
	if r.stdout != "{{ segel.API_KEY }}" || !strings.Contains(r.stderr, "warning") {
		t.Fatal(r)
	}

	splitWrite(t, filepath.Join(root, ".env.more"), []byte("EXTRA=\"abc'$xyz\"\n"))
	mustSegel(t, root, env, "seal", ".env.more", "-e", "dev", "--rm")
	r = mustSegelStdin(t, root, env, []byte("{{segel.API_KEY}} {{segel.EXTRA|dotenv}}"), "template", "-", "--stdout", "--file", ".env.dev.segel", "--file", ".env.more.segel")
	if r.stdout != `initial_api_key "abc'$xyz"` || !strings.Contains(r.stderr, "Docker Compose") || strings.Contains(r.stderr, "xyz") {
		t.Fatal(r)
	}
	splitWrite(t, filepath.Join(root, ".env.unsafe"), []byte("NODE_OPTIONS="+plaintextCanary+"\n"))
	mustSegel(t, root, env, "seal", ".env.unsafe", "-e", "dev", "--rm")
	r = runSegelStdin(t, root, env, []byte("{{segel.API_KEY}}"), "template", "-", "--stdout", "-e", "dev", "--inject", "API_KEY")
	if r.code == 0 || r.stdout != "" || !strings.Contains(r.stderr, "all loaded keys") || strings.Contains(r.stderr, plaintextCanary) {
		t.Fatalf("unselected dangerous input: %+v", r)
	}
}

func TestTemplateAutoIdentity(t *testing.T) {
	r := newSplitRepo(t)
	r.bootstrap(t)
	r.approve(t)
	splitWrite(t, filepath.Join(r.root, "tpl"), []byte("{{segel.AUTO_TEST}}"))
	if got := mustSegel(t, r.root, r.env, "template", "tpl", "--stdout", "-e", "prod"); got.stdout != "chosen" {
		t.Fatal(got)
	}
	got := runSegel(t, r.root, append(r.env, "CI_ENVIRONMENT_NAME=prod"), "template", "tpl", "--stdout")
	if got.code != 3 || got.stdout != "" {
		t.Fatalf("unexpected CI auto-selection: %+v", got)
	}
}

func TestTemplateAggregateLimit(t *testing.T) {
	root, env, _ := setupV02Repo(t)
	first := "K=" + strings.Repeat("x", 60) + "\n"
	for file, data := range map[string]string{".env.first": first, ".env.next": "X=1\n", ".env.byte": "\n", ".env.empty": ""} {
		splitWrite(t, filepath.Join(root, file), []byte(data))
		mustSegel(t, root, env, "seal", file, "-e", "dev", "--rm")
	}
	for _, tc := range []struct {
		second      string
		extra, code int
	}{
		{".env.next", 4, 0}, {".env.next", 3, 3}, {".env.next", 0, 3}, {".env.byte", 0, 3}, {".env.byte", 1, 0}, {".env.empty", 0, 0},
	} {
		r := runSegelStdin(t, root, env, []byte("{{segel.K}}"), "template", "-", "--stdout", "--max-size", strconv.Itoa(len(first)+tc.extra), "--file", ".env.first.segel", "--file", tc.second+".segel")
		if r.code != tc.code || (r.code == 0 && r.stdout != strings.Repeat("x", 60)) || (r.code != 0 && (r.stdout != "" || !strings.Contains(r.stderr, "--max-size"))) {
			t.Errorf("%+v: %+v", tc, r)
		}
	}
	r := runSegelStdin(t, root, env, []byte("{{segel.K}}{{segel.K}}"), "template", "-", "--stdout", "--max-size=63", "--file", ".env.first.segel")
	if r.code != 3 || r.stdout != "" {
		t.Fatalf("output overflow: %+v", r)
	}
	// Export still applies the budget independently to each input.
	mustSegel(t, root, env, "export", "--max-size=63", "--file", ".env.first.segel", "--file", ".env.next.segel")
}

func refuseTemplateOutput(t *testing.T, root string, env []string, tpl, dest string) {
	t.Helper()
	checkTemplateRefusal(t, root, env, tpl, dest, "--force")
}

func checkTemplateRefusal(t *testing.T, root string, env []string, tpl, dest string, flags ...string) {
	t.Helper()
	path := dest
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	st, err := os.Lstat(path)
	var before []byte
	if err == nil && st.Mode().IsRegular() {
		before = splitRead(t, path)
	} else if err != nil && !errors.Is(err, os.ErrNotExist) && !errors.Is(err, unix.ENOTDIR) {
		t.Fatal(err)
	}
	args := append([]string{"template", tpl, "-e", "dev", "-o", dest}, flags...)
	r := runSegel(t, root, env, args...)
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "refusing") || strings.Contains(r.stderr, "initial_api_key") {
		t.Errorf("expected refusal of %q: %+v", dest, r)
	}
	if err == nil && st.Mode().IsRegular() && !bytes.Equal(before, splitRead(t, path)) {
		t.Errorf("modified protected file %q", dest)
	}
	if errors.Is(err, os.ErrNotExist) {
		assertTemplatePathAbsent(t, path)
	}
}

func assertTemplatePathAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected %q to remain absent, got %v", path, err)
	}
}

func TestTemplateProtectedOutput(t *testing.T) {
	root, env, _ := setupV02Repo(t)
	key := strings.TrimPrefix(env[0], "SEGEL_IDENTITY_FILE=")
	home := t.TempDir()
	env = append(env, "HOME="+home)
	cfgDir := filepath.Join(home, ".config", "segel")
	tpl := filepath.Join(root, "tpl")
	splitWrite(t, tpl, []byte("{{segel.API_KEY}}"))
	mustSegel(t, root, env, "template", tpl, "-e", "dev", "-o", filepath.Join(t.TempDir(), "out"))
	refuseTemplateOutput(t, root, env, tpl, filepath.Join(cfgDir, "newdir", "out"))
	folded := filepath.Join(home, ".config", "SEGEL")
	refuseTemplateOutput(t, root, env, tpl, filepath.Join(folded, "newdir", "out"))
	assertTemplatePathAbsent(t, folded)
	if _, err := os.Stat(cfgDir); !os.IsNotExist(err) {
		t.Fatalf("created config dir: %v", err)
	}
	if err := os.MkdirAll(cfgDir, 0700); err != nil {
		t.Fatal(err)
	}
	splitWrite(t, filepath.Join(cfgDir, "trusted-bindings.json"), []byte("existing"))
	for _, path := range []string{tpl, ".segel.toml", ".SEGEL.TOML", ".gitattributes", ".GITATTRIBUTES", ".env.dev.segel", ".ENV.PROD.SEGEL",
		".git", ".git/hooks/pre-commit", ".git/newdir/out", ".GiT/newdir/out", key, crypto.PubPathForKey(key), cfgDir,
		filepath.Join(cfgDir, "trusted-bindings.json"), filepath.Join(cfgDir, "prod.key"), filepath.Join(cfgDir, "newdir", "out")} {
		refuseTemplateOutput(t, root, env, tpl, path)
	}
	for _, path := range []string{".segel.toml/sub/out", ".gitattributes/sub/out", ".env.dev.segel/sub/out"} {
		refuseTemplateOutput(t, root, env, tpl, path)
	}
	// An absent protected file must not become a directory either.
	attrs := filepath.Join(root, ".gitattributes")
	if err := os.Rename(attrs, attrs+".saved"); err != nil {
		t.Fatal(err)
	}
	refuseTemplateOutput(t, root, env, tpl, ".gitattributes/sub/out")
	assertTemplatePathAbsent(t, attrs)
	if err := os.Rename(attrs+".saved", attrs); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{tpl, key, crypto.PubPathForKey(key), filepath.Join(root, ".segel.toml"), filepath.Join(root, ".gitattributes"), filepath.Join(root, ".env.prod.segel")} {
		alias := filepath.Join(t.TempDir(), "alias")
		if err := os.Link(path, alias); err != nil {
			t.Fatal(err)
		}
		refuseTemplateOutput(t, root, env, tpl, alias)
	}
	for _, path := range []string{filepath.Join(root, ".git", "newdir"), filepath.Join(cfgDir, "newdir")} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("unexpected creation at %q: %v", path, err)
		}
	}
	if string(splitRead(t, filepath.Join(cfgDir, "trusted-bindings.json"))) != "existing" {
		t.Fatal("trust data overwritten")
	}
	workspace := filepath.Join(t.TempDir(), "workspace")
	if err := os.Symlink(root, workspace); err != nil {
		t.Fatal(err)
	}
	for i, target := range []string{t.TempDir(), root, cfgDir, filepath.Join(root, ".git")} {
		link := filepath.Join(root, "link"+strconv.Itoa(i))
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		refuseTemplateOutput(t, root, env, tpl, filepath.Join(link, "out"))
		refuseTemplateOutput(t, root, env, tpl, filepath.Join(workspace, filepath.Base(link), "out"))
	}
	for _, target := range []string{cfgDir, filepath.Join(root, ".git")} {
		link := filepath.Join(t.TempDir(), "alias")
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		refuseTemplateOutput(t, root, env, tpl, filepath.Join(link, "nested", "out"))
		if _, err := os.Stat(filepath.Join(target, "nested")); !os.IsNotExist(err) {
			t.Errorf("created directory through protected alias: %v", err)
		}
	}
	leaf := filepath.Join(root, "leaf")
	if err := os.Symlink("missing", leaf); err != nil {
		t.Fatal(err)
	}
	refuseTemplateOutput(t, root, env, tpl, leaf)
	fifo := filepath.Join(root, "fifo")
	if err := unix.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	refuseTemplateOutput(t, root, env, tpl, fifo)
	refuseTemplateOutput(t, root, env, tpl, t.TempDir())
}

func TestTemplateWorktreeAndSeparateGitDir(t *testing.T) {
	root, env, _ := setupV02Repo(t)
	tpl := filepath.Join(t.TempDir(), "input")
	splitWrite(t, tpl, []byte("{{segel.API_KEY}}"))
	metadata := filepath.Join(t.TempDir(), "metadata")
	mustGit(t, root, nil, "init", "--separate-git-dir", metadata)
	work := filepath.Join(t.TempDir(), "linked")
	mustGit(t, root, nil, "worktree", "add", "--detach", work, "HEAD")
	private, err := git.GitDir(work)
	if err != nil {
		t.Fatal(err)
	}
	mustSegel(t, work, env, "template", tpl, "-e", "dev", "--force", "-o", "safe")
	alias := filepath.Join(t.TempDir(), "pointer")
	if err := os.Link(filepath.Join(work, ".git"), alias); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{".git", ".git/hooks/pre-commit", alias, filepath.Join(metadata, "hooks", "pre-commit"), filepath.Join(private, "newdir", "out")} {
		refuseTemplateOutput(t, work, env, tpl, path)
	}
	if _, err := os.Stat(filepath.Join(private, "newdir")); !os.IsNotExist(err) {
		t.Fatalf("created protected directory: %v", err)
	}
	refuseTemplateOutput(t, work, append(env, "GIT_DIR="+filepath.Join(t.TempDir(), "broken")), tpl, filepath.Join(t.TempDir(), "output"))
}

func TestTemplateFileOutput(t *testing.T) {
	root, env, _ := setupV02Repo(t)
	tpl := filepath.Join(root, "tpl")
	splitWrite(t, tpl, []byte("{{segel.API_KEY}}"))
	render := func(dest string, args ...string) {
		t.Helper()
		r := mustSegel(t, root, env, append([]string{"template", "tpl", "-e", "dev", "--out", dest}, args...)...)
		if r.stdout != "" || string(splitRead(t, dest)) != "initial_api_key" {
			t.Fatal(r)
		}
	}
	for _, dest := range []string{".gitignore", "new/out"} {
		r := runSegel(t, root, env, "template", "tpl", "-e", "dev", "-o", dest)
		if r.code != 1 || !strings.Contains(r.stderr, "--force") {
			t.Fatalf("git safety: %+v", r)
		}
	}
	assertTemplatePathAbsent(t, filepath.Join(root, "new"))
	forced := filepath.Join(root, "new", "out")
	render(forced, "--force", "--mode=0640")
	st, err := os.Stat(forced)
	if err != nil || st.Mode().Perm() != 0640 {
		t.Fatalf("mode %v %v", st, err)
	}
	ignore := filepath.Join(root, ".gitignore")
	splitWrite(t, ignore, append(splitRead(t, ignore), "\n/ignored/\n"...))
	ignored := filepath.Join(root, "ignored", "deep", "out")
	render(ignored)
	st, err = os.Stat(ignored)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("default mode %v %v", st, err)
	}
	real := t.TempDir()
	link := filepath.Join(t.TempDir(), "tmp")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	render(filepath.Join(link, "new", "out"))
	if err := os.Rename(filepath.Join(root, ".git"), filepath.Join(root, "saved-git")); err != nil {
		t.Fatal(err)
	}
	if _, err := git.GitDir(root); !errors.Is(err, git.ErrNotGitRepo) {
		t.Fatalf("outside git: %v", err)
	}
	render(filepath.Join(real, "docker"))
	refuseTemplateOutput(t, root, env, tpl, ".git/hooks/pre-commit")
	if err := os.Mkdir(filepath.Join(root, ".git"), 0700); err != nil {
		t.Fatal(err)
	}
	refuseTemplateOutput(t, root, env, tpl, filepath.Join(real, "damaged"))
}

func TestTemplateParentSwap(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{root, t.TempDir()} {
		parent := filepath.Join(dir, "original")
		pinned, base, _, err := fsutil.PinOutputDir(filepath.Join(parent, "out"), root, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer pinned.Close()
		moved := filepath.Join(dir, "moved")
		if err := os.Rename(parent, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Mkdir(parent, 0700); err != nil {
			t.Fatal(err)
		}
		decoy := filepath.Join(parent, "out")
		splitWrite(t, decoy, []byte("untouched"))
		data := []byte("rendered")
		if err := fsutil.WriteAtomicAt(pinned, base, data, 0600); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(splitRead(t, filepath.Join(moved, "out")), data) || string(splitRead(t, decoy)) != "untouched" {
			t.Fatal("output redirected after authorization")
		}
		if err := os.Symlink("out", filepath.Join(moved, "alias")); err != nil {
			t.Fatal(err)
		}
		for _, bad := range []string{"alias", "../out", "/tmp/out", "."} {
			if err := fsutil.WriteAtomicAt(pinned, bad, data, 0600); err == nil {
				t.Errorf("accepted %q", bad)
			}
		}
	}
}

func TestTemplateReservedKeyEvenWhenAllowlisted(t *testing.T) {
	root, env, _ := setupV02Repo(t)
	splitWrite(t, filepath.Join(root, ".env.reserved"), []byte("SEGEL_KEY="+plaintextCanary+"\n"))
	mustSegel(t, root, env, "seal", ".env.reserved", "-e", "dev", "--rm")
	cfg := filepath.Join(root, ".segel.toml")
	splitWrite(t, cfg, append(splitRead(t, cfg), "\n[run]\nallow_dangerous_env = [\"SEGEL_KEY\"]\n"...))
	r := runSegelStdin(t, root, env, []byte("{{segel.API_KEY}}"), "template", "-", "--stdout", "-e", "dev", "--inject", "API_KEY")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "reserved Segel identity variable") || strings.Contains(r.stderr, plaintextCanary) {
		t.Fatalf("allowlisted identity key: %+v", r)
	}
}

func TestTemplateMinimalEnvironment(t *testing.T) {
	root, env, _ := setupV02Repo(t)
	tpl := filepath.Join(root, "tpl")
	splitWrite(t, tpl, []byte("{{segel.API_KEY}}"))
	out := filepath.Join(t.TempDir(), "out")
	args := []string{"template", tpl, "-e", "dev", "-o", out}
	key := splitRead(t, strings.TrimPrefix(env[0], "SEGEL_IDENTITY_FILE="))
	noHome := []string{"SEGEL_KEY=" + strings.TrimSpace(string(key)), "HOME=", "XDG_CONFIG_HOME="}
	for _, invalid := range []string{"HOME=relative", "XDG_CONFIG_HOME=relative"} {
		checkTemplateRefusal(t, root, append(noHome, invalid), tpl, out)
	}
	mustSegel(t, root, noHome, args...)
	if string(splitRead(t, out)) != "initial_api_key" {
		t.Fatal("unexpected output with no home")
	}
	if err := os.Remove(out); err != nil {
		t.Fatal(err)
	}

	noGit := append(env, "PATH=")
	checkTemplateRefusal(t, root, noGit, tpl, out)
	if err := os.Rename(filepath.Join(root, ".git"), filepath.Join(root, "saved-git")); err != nil {
		t.Fatal(err)
	}
	mustSegel(t, root, noGit, args...)
	if string(splitRead(t, out)) != "initial_api_key" {
		t.Fatal("unexpected output without git")
	}
	// A .git pointer in a parent is enough to require the executable.
	nested := filepath.Join(t.TempDir(), "nested")
	if err := os.Rename(root, nested); err != nil {
		t.Fatal(err)
	}
	splitWrite(t, filepath.Join(filepath.Dir(nested), ".git"), []byte("gitdir: metadata\n"))
	checkTemplateRefusal(t, nested, noGit, "tpl", filepath.Join(t.TempDir(), "out"))
}

func TestTemplateIdentityThroughSymlinkDotDot(t *testing.T) {
	root, env, _ := setupV02Repo(t)
	splitWrite(t, filepath.Join(root, "tpl"), []byte("{{segel.API_KEY}}"))
	vault := t.TempDir()
	sub := filepath.Join(vault, "subdir")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(sub, link); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(vault, "prod.key")
	pub := crypto.PubPathForKey(key)
	source := strings.TrimPrefix(env[0], "SEGEL_IDENTITY_FILE=")
	splitWrite(t, key, splitRead(t, source))
	splitWrite(t, pub, splitRead(t, crypto.PubPathForKey(source)))
	identity := link + "/../prod.key" // filepath.Join would erase the symlink.
	mustSegel(t, root, nil, "template", "tpl", "-e", "dev", "-i", identity, "--stdout")
	for _, dest := range []string{key, pub} {
		checkTemplateRefusal(t, root, nil, "tpl", dest, "-i", identity)
	}
	if err := os.Remove(pub); err != nil {
		t.Fatal(err)
	}
	checkTemplateRefusal(t, root, nil, "tpl", pub, "-i", "link/../prod.key")
}

func TestTemplateRepoAliases(t *testing.T) {
	root, env, _ := setupV02Repo(t)
	splitWrite(t, filepath.Join(root, "tpl"), []byte("{{segel.API_KEY}}"))
	sub := filepath.Join(root, "sub")
	if err := os.Mkdir(sub, 0700); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(sub, "escape")); err != nil {
		t.Fatal(err)
	}
	ignore := filepath.Join(root, ".gitignore")
	splitWrite(t, ignore, append(splitRead(t, ignore), "\n/sub/ignored/\n"...))
	for i, target := range []string{root, sub} {
		alias := filepath.Join(t.TempDir(), "workspace")
		if err := os.Symlink(target, alias); err != nil {
			t.Fatal(err)
		}
		if target == root {
			alias = filepath.Join(alias, "sub")
		}
		checkTemplateRefusal(t, root, env, "tpl", filepath.Join(alias, "new", "out"))
		assertTemplatePathAbsent(t, filepath.Join(sub, "new"))
		refuseTemplateOutput(t, root, env, "tpl", filepath.Join(alias, "escape", "new", "out"))
		assertTemplatePathAbsent(t, filepath.Join(outside, "new"))
		dest := filepath.Join(alias, "ignored", strconv.Itoa(i))
		mustSegel(t, root, env, "template", "tpl", "-e", "dev", "-o", dest)
		if string(splitRead(t, filepath.Join(sub, "ignored", strconv.Itoa(i)))) != "initial_api_key" {
			t.Fatalf("incorrect output through %s", alias)
		}
	}
}

func TestTemplateCaseInsensitiveRepoAlias(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, "Repo")
	alias := filepath.Join(parent, "REPO")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(alias); errors.Is(err, os.ErrNotExist) {
		t.Skip("requires a case-insensitive filesystem")
	} else if err != nil {
		t.Fatal(err)
	}

	original, env, _ := setupV02Repo(t)
	if err := os.Remove(root); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(original, root); err != nil {
		t.Fatal(err)
	}
	splitWrite(t, filepath.Join(root, "tpl"), []byte("{{segel.API_KEY}}"))
	checkTemplateRefusal(t, root, env, "tpl", filepath.Join(alias, "new", "out"))
	assertTemplatePathAbsent(t, filepath.Join(root, "new"))
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "escape")); err != nil {
		t.Fatal(err)
	}
	refuseTemplateOutput(t, root, env, "tpl", filepath.Join(alias, "escape", "new", "out"))
	assertTemplatePathAbsent(t, filepath.Join(outside, "new"))
}

func TestTemplateSearchOnlyAncestor(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("O_PATH is Linux-specific")
	}
	root, env, _ := setupV02Repo(t)
	splitWrite(t, filepath.Join(root, "tpl"), []byte("{{segel.API_KEY}}"))
	parent := t.TempDir()
	child := filepath.Join(parent, "writable")
	if err := os.Mkdir(child, 0700); err != nil {
		t.Fatal(err)
	}
	// Give the owner the same search-only access as other users on 0711.
	if err := os.Chmod(parent, 0111); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(parent, 0700) })
	mustSegel(t, root, env, "template", "tpl", "-e", "dev", "-o", filepath.Join(child, "out"))
}

func TestTemplateDescriptorIdentityProtection(t *testing.T) {
	root, env, _ := setupV02Repo(t)
	var keyPath string
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "SEGEL_IDENTITY_FILE="); ok {
			keyPath = v
		}
	}
	if keyPath == "" {
		t.Fatal("missing SEGEL_IDENTITY_FILE in setupV02Repo env")
	}
	splitWrite(t, filepath.Join(root, "tpl"), []byte("{{segel.API_KEY}}"))
	beforeKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}

	// Regular-file-backed /dev/fd/3 identity must still protect the backing key inode.
	keyFile, err := os.Open(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	defer keyFile.Close()
	cmd := exec.Command(getSegelBin(t), "-i", "/dev/fd/3", "template", "tpl", "-e", "dev", "-o", keyPath)
	cmd.Dir = root
	cmd.ExtraFiles = []*os.File{keyFile}
	cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "XDG_CONFIG_HOME="}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &outBuf, &errBuf
	if err := cmd.Run(); err == nil {
		t.Fatal("expected refusal when overwriting regular-file-backed /dev/fd/3 identity")
	}
	if outBuf.Len() != 0 || !strings.Contains(errBuf.String(), "refusing") {
		t.Fatalf("unexpected refusal output stdout=%q stderr=%q", outBuf.String(), errBuf.String())
	}
	afterKey, err := os.ReadFile(keyPath)
	if err != nil || !bytes.Equal(beforeKey, afterKey) {
		t.Fatal("backing key file was modified after /dev/fd/3 refusal")
	}

	// Pipe-backed /dev/fd/3 identity must keep working cleanly without regular-file stat.
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = pw.Write(beforeKey)
		_ = pw.Close()
	}()
	defer pr.Close()
	outPath := filepath.Join(t.TempDir(), "out.txt")
	cmd2 := exec.Command(getSegelBin(t), "-i", "/dev/fd/3", "template", "tpl", "-e", "dev", "-o", outPath)
	cmd2.Dir = root
	cmd2.ExtraFiles = []*os.File{pr}
	cmd2.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "XDG_CONFIG_HOME="}
	if out, err := cmd2.CombinedOutput(); err != nil {
		t.Fatalf("pipe-backed /dev/fd/3 template failed: %v\n%s", err, out)
	}
	if got, err := os.ReadFile(outPath); err != nil || string(got) != "initial_api_key" {
		t.Fatalf("pipe-backed /dev/fd/3 output=%q err=%v", got, err)
	}
}
