package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/git"
	"github.com/kairxa/segel/internal/tmpl"
	"golang.org/x/sys/unix"
)

func (a *App) cmdTemplate(args []string) error {
	fs := a.newFlagSet("template")
	var envFlag, outPath, mode string
	var files, inject []string
	var stdout, force bool
	fs.StringVarP(&envFlag, "env", "e", "", "environment to render")
	fs.StringArrayVar(&files, "file", nil, "sealed .env file (repeatable)")
	fs.StringArrayVar(&inject, "inject", nil, "allow only this sealed KEY (repeatable)")
	fs.StringVarP(&outPath, "out", "o", "", "write rendered plaintext atomically to this path")
	fs.StringVar(&mode, "mode", "0600", "octal permissions for the output file")
	fs.BoolVar(&force, "force", false, "allow a tracked or unignored output file")
	fs.BoolVar(&stdout, "stdout", false, "write rendered plaintext to standard output")
	if help, err := parseFlags(fs, args); help || err != nil {
		return err
	}
	hasOut := fs.Changed("out")
	if fs.NArg() != 1 || hasOut == stdout || (hasOut && outPath == "") {
		return usageErr("usage: segel template <template-file|-> (-o <path> | --stdout)")
	}
	if stdout && (fs.Changed("mode") || fs.Changed("force")) {
		return usageErr("--mode and --force require -o")
	}
	perm, err := parseSafeFileMode(mode)
	if err != nil {
		return usageErr("%v", err)
	}
	requested, err := parseInjectKeys(inject)
	if err != nil {
		return err
	}

	limit := int64(a.Globals.MaxSize)
	src, tplStat, err := readTemplate(fs.Arg(0), a.Stdin, limit)
	if err != nil {
		return mapErr(err)
	}
	tokens, n, err := tmpl.Parse(src)
	if err != nil {
		return usageErr("%v", err)
	}

	root, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	targets, loaded, err := a.loadEnvTargets(root, cfg, envFlag, files)
	if err != nil {
		return err
	}
	entries, err := a.decryptEnvEntries(root, cfg, targets, loaded, true)
	if err != nil {
		return err
	}
	entries, err = selectEnvEntries(entries, requested, cfg.Run.AllowDangerousEnv)
	if err != nil {
		return err
	}
	lookup := make(map[string]string, len(entries))
	for _, e := range entries {
		lookup[e.Key] = e.Value
	}
	rendered, warnings, err := tmpl.Render(tokens, lookup, limit)
	if err != nil {
		return mapErr(err)
	}
	defer clear(rendered)
	if n == 0 {
		fmt.Fprintln(a.Stderr, "segel: warning: template contains no placeholders")
	}
	for _, warning := range warnings {
		fmt.Fprintf(a.Stderr, "segel: warning: %s\n", warning)
	}
	if stdout {
		if f, ok := a.Stdout.(*os.File); ok && isTerminalFD(int(f.Fd())) {
			fmt.Fprintln(a.Stderr, "segel: warning: writing rendered plaintext to a terminal")
		}
		_, err = a.Stdout.Write(rendered)
		return err
	}

	guard, err := templateGuard(root, cfg, loaded)
	if err != nil {
		return fmt.Errorf("refusing template output: %w", err)
	}
	if fsutil.HasGitPathSegment(outPath) {
		return errors.New("refusing template output in .git")
	}
	checkGit := func(dest string) error {
		if force {
			return nil
		}
		unsafe, reason, err := git.IsTrackedOrUnignored(root, dest)
		if err != nil {
			return err
		}
		if unsafe {
			return fmt.Errorf("refusing to write plaintext: %s (add to .gitignore or pass --force)", reason)
		}
		return nil
	}
	preCreateCheck := func(ancestor, candidateDest string) error {
		if err := guard.checkPath(candidateDest); err != nil {
			return err
		}
		fd, err := unix.Open(ancestor, ancestorOpenFlags, 0)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if err := checkOutputAncestors(fd, nil, guard.rootInodes); err != nil {
			return err
		}
		return checkGit(candidateDest)
	}
	dir, base, parent, err := fsutil.PinOutputDir(outPath, root, preCreateCheck)
	if err != nil {
		return err
	}
	defer dir.Close()
	dest := filepath.Join(parent, base)
	if err := guard.authorize(dir, dest, tplStat); err != nil {
		return err
	}
	if err := checkGit(dest); err != nil {
		return err
	}
	return fsutil.WriteAtomicAt(dir, base, rendered, perm)
}

// A nil stat denotes stdin. The template identity comes from the same file
// descriptor as its contents, so a later rename cannot hide a hardlink alias.
func readTemplate(path string, stdin io.Reader, limit int64) ([]byte, *unix.Stat_t, error) {
	var stat *unix.Stat_t
	r := stdin
	if path != "-" {
		fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, nil, fmt.Errorf("open template %q: %w", path, err)
		}
		f := os.NewFile(uintptr(fd), path)
		defer f.Close()
		stat = new(unix.Stat_t)
		if err := unix.Fstat(fd, stat); err != nil {
			return nil, nil, err
		}
		if stat.Mode&unix.S_IFMT != unix.S_IFREG {
			return nil, nil, errors.New("template must be a regular file")
		}
		r = f
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, nil, err
	}
	if int64(len(data)) > limit {
		return nil, nil, crypto.ErrPayloadTooLarge
	}
	return data, stat, nil
}

type outputInode struct {
	dev, ino uint64
}

func inodeOf(st *unix.Stat_t) outputInode {
	return outputInode{uint64(st.Dev), uint64(st.Ino)}
}

type templateOutputGuard struct {
	roots, files       []string
	configDir          string
	rootInodes, inodes map[outputInode]bool
}

func templateGuard(root string, cfg *config.Config, loaded *crypto.LoadedIdentity) (*templateOutputGuard, error) {
	g := &templateOutputGuard{rootInodes: make(map[outputInode]bool), inodes: make(map[outputInode]bool)}
	home := os.Getenv("HOME")
	if home != "" && !filepath.IsAbs(home) {
		return nil, errors.New("HOME must be absolute")
	}
	if os.Getenv("XDG_CONFIG_HOME") != "" || home != "" {
		configDir, err := crypto.ConfigDir()
		if err != nil {
			return nil, err
		}
		g.configDir, err = resolveExistingAncestor(configDir)
		if err != nil {
			return nil, err
		}
		g.roots = append(g.roots, g.configDir)
	}
	gitDir, err := git.GitDir(root)
	if err == nil {
		common, err := git.CommonDir(root)
		if err != nil {
			return nil, err
		}
		common, err = filepath.EvalSymlinks(common)
		if err != nil {
			return nil, err
		}
		g.roots = append(g.roots, gitDir, common)
	} else if !errors.Is(err, git.ErrNotGitRepo) {
		return nil, err
	}
	// Include the linked-worktree pointer itself for hardlink checks.
	for _, name := range []string{".git", config.ConfigFileName, ".gitattributes"} {
		g.files = append(g.files, filepath.Join(root, name))
	}
	for _, env := range cfg.Environments {
		for _, file := range env.Files {
			g.files = append(g.files, filepath.Join(root, file.Path))
		}
	}
	if loaded.HasStat {
		g.inodes[outputInode{loaded.Dev, loaded.Ino}] = true
	}
	if loaded.Path != "" && !loaded.IsDevFD {
		for _, path := range []string{loaded.Path, crypto.PubPathForKey(loaded.Path)} {
			if info, err := os.Lstat(path); err == nil {
				st := info.Sys().(*syscall.Stat_t)
				g.inodes[outputInode{uint64(st.Dev), uint64(st.Ino)}] = true
			} else if !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			// Split preserves link/.., unlike Dir or Abs. Resolve the parent
			// first so even an absent .pub gets the kernel's physical path.
			parent, name := filepath.Split(path)
			if !filepath.IsAbs(parent) {
				cwd, err := os.Getwd()
				if err != nil {
					return nil, err
				}
				parent = cwd + "/" + parent
			}
			parent, err := filepath.EvalSymlinks(parent)
			if err != nil {
				return nil, err
			}
			g.files = append(g.files, filepath.Join(parent, name))
		}
	}
	if err := g.recordRoots(); err != nil {
		return nil, err
	}
	return g, nil
}

// Retain both the initial roots and any replacements present after pinning.
func (g *templateOutputGuard) recordRoots() error {
	for _, root := range g.roots {
		var st unix.Stat_t
		if err := unix.Stat(root, &st); err != nil {
			if root == g.configDir && errors.Is(err, unix.ENOENT) {
				continue
			}
			return err
		}
		g.rootInodes[inodeOf(&st)] = true
	}
	return nil
}

// Compare complete path components so a case fold that changes the UTF-8
// byte length still matches, without treating sibling names as descendants.
func insideDirFold(root, path string) bool {
	if root == "/" {
		return filepath.IsAbs(path)
	}
	for {
		head, rest, more := strings.Cut(root, "/")
		part, tail, _ := strings.Cut(path, "/")
		if !strings.EqualFold(head, part) {
			return false
		}
		if !more {
			return true
		}
		root, path = rest, tail
	}
}

func (g *templateOutputGuard) checkPath(path string) error {
	if fsutil.HasGitPathSegment(path) {
		return errors.New("refusing template output in .git")
	}
	for _, root := range g.roots {
		if insideDirFold(root, path) {
			return errors.New("refusing template output in a protected directory")
		}
	}
	for _, file := range g.files {
		if insideDirFold(file, path) {
			return errors.New("refusing to overwrite a protected file")
		}
	}
	return nil
}

func sameInode(a, b *unix.Stat_t) bool {
	return a.Dev == b.Dev && a.Ino == b.Ino
}

func (g *templateOutputGuard) authorize(dir *os.File, dest string, tplStat *unix.Stat_t) error {
	if err := g.checkPath(dest); err != nil {
		return err
	}
	// The path used for managed-file and Git checks must still identify the
	// pinned directory, even if an intermediate component changed during open.
	parent, err := filepath.EvalSymlinks(filepath.Dir(dest))
	if err != nil {
		return err
	}
	var expected unix.Stat_t
	if parent != dir.Name() {
		return errors.New("output directory changed during authorization")
	}
	if err := unix.Stat(parent, &expected); err != nil {
		return err
	}
	if err := g.recordRoots(); err != nil {
		return err
	}
	conn, err := dir.SyscallConn()
	if err != nil {
		return err
	}
	var leaf unix.Stat_t
	var exists bool
	var checkErr error
	if err := conn.Control(func(fd uintptr) {
		checkErr = checkOutputAncestors(int(fd), &expected, g.rootInodes)
		if checkErr == nil {
			checkErr = unix.Fstatat(int(fd), filepath.Base(dest), &leaf, unix.AT_SYMLINK_NOFOLLOW)
			exists = checkErr == nil
			if errors.Is(checkErr, unix.ENOENT) {
				checkErr = nil
			}
		}
	}); err != nil {
		return err
	}
	if checkErr != nil {
		return checkErr
	}
	if !exists {
		return nil
	}
	if leaf.Mode&unix.S_IFMT != unix.S_IFREG {
		return errors.New("refusing symlink or non-regular template output")
	}
	if tplStat != nil && sameInode(tplStat, &leaf) {
		return errors.New("refusing to overwrite the template")
	}
	if g.inodes[inodeOf(&leaf)] {
		return errors.New("refusing to overwrite a protected file alias")
	}
	for _, path := range g.files {
		var st unix.Stat_t
		if err := unix.Stat(path, &st); err != nil {
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			return err
		}
		if sameInode(&st, &leaf) {
			return errors.New("refusing to overwrite a protected file alias")
		}
	}
	return nil
}

// Walk the actual parents of the pinned directory. A path component may have
// been redirected between EvalSymlinks and open, including outside the repo.
func checkOutputAncestors(fd int, expected *unix.Stat_t, roots map[outputInode]bool) error {
	var current unix.Stat_t
	if err := unix.Fstat(fd, &current); err != nil {
		return err
	}
	if expected != nil && !sameInode(&current, expected) {
		return errors.New("output directory changed during authorization")
	}
	original := fd
	defer func() {
		if fd != original {
			_ = unix.Close(fd)
		}
	}()
	for {
		if roots[inodeOf(&current)] {
			return errors.New("refusing template output inside a protected directory")
		}
		parent, err := unix.Openat(fd, "..", ancestorOpenFlags, 0)
		if err != nil {
			return err
		}
		if fd != original {
			_ = unix.Close(fd)
		}
		fd = parent
		var up unix.Stat_t
		if err := unix.Fstat(fd, &up); err != nil {
			return err
		}
		if sameInode(&current, &up) {
			return nil
		}
		current = up
	}
}
