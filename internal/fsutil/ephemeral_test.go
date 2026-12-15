//go:build unix

package fsutil

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func newRunDir(t *testing.T) *EphemeralDir {
	t.Helper()
	d, err := createEphemeralDirInBases([]tempCandidate{{path: t.TempDir()}}, t.TempDir(), false, false, isTmpfs)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.WipeAndClose() })
	return d
}

func TestEphemeralBases(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	inside := filepath.Join(root, "tmp")
	if err := os.Mkdir(inside, 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", inside)
	link := filepath.Join(base, "link")
	if err := os.Symlink(inside, link); err != nil {
		t.Fatal(err)
	}
	unsafe := t.TempDir()
	if err := os.Chmod(unsafe, 0777); err != nil {
		t.Fatal(err)
	}
	for _, c := range []tempCandidate{{path: root}, {path: os.TempDir()}, {path: link}, {path: unsafe}, {path: base, shm: true}} {
		d, err := createEphemeralDirInBases([]tempCandidate{c}, root, true, false, isTmpfs)
		if err == nil {
			d.WipeAndClose()
			t.Errorf("accepted %+v", c)
		}
	}
	if err := os.Chmod(unsafe, 0755); err != nil {
		t.Fatal(err)
	}
	if d, err := createEphemeralDirInBases([]tempCandidate{{path: unsafe, xdg: true}}, root, true, false, isTmpfs); err == nil {
		d.WipeAndClose()
		t.Fatal("accepted non-private XDG directory")
	}
	bases := []tempCandidate{{path: base}}
	disk := func(int) (bool, error) { return false, nil }
	if _, err := createEphemeralDirInBases(bases, root, false, true, disk); err == nil || !strings.Contains(err.Error(), "--allow-disk-temp") {
		t.Fatalf("CI: %v", err)
	}
	if _, err := createEphemeralDirInBases(bases, root, true, false, func(int) (bool, error) { return false, unix.EIO }); !errors.Is(err, unix.EIO) {
		t.Fatalf("fs check: %v", err)
	}
	if entries, err := os.ReadDir(base); err != nil || len(entries) != 1 {
		t.Fatalf("leaked temp dirs: %v, %v", entries, err)
	}
	d, err := createEphemeralDirInBases(bases, root, true, true, disk)
	if err != nil {
		t.Fatal(err)
	}
	defer d.WipeAndClose()
	if d.IsTmpfs {
		t.Error("disk marked tmpfs")
	}
	if runtime.GOOS == "linux" {
		shm, err := os.Open("/dev/shm")
		if err != nil {
			t.Skip(err)
		}
		defer shm.Close()
		if err := withFD(shm, func(fd int) error {
			ok, err := isTmpfs(fd)
			if !ok {
				t.Error("/dev/shm not recognized as memory-backed")
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestEphemeralSymlinkBases(t *testing.T) {
	root, external, links := t.TempDir(), t.TempDir(), t.TempDir()
	inside := filepath.Join(root, "tmp")
	if err := os.Mkdir(inside, 0700); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{external, inside} {
		link := filepath.Join(links, filepath.Base(target))
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
		t.Setenv("TMPDIR", link)
		d, err := createEphemeralDirInBases([]tempCandidate{{path: os.TempDir()}}, root, true, false, isTmpfs)
		if d != nil {
			defer d.WipeAndClose()
		}
		if target == inside {
			if err == nil || !strings.Contains(err.Error(), "temporary base inside repository") {
				t.Fatalf("repository symlink: %v", err)
			}
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if real, err := filepath.EvalSymlinks(external); err != nil || filepath.Dir(d.DirPath) != real {
			t.Fatalf("expected resolved base %q, got %q: %v", real, d.DirPath, err)
		}
		for _, c := range []tempCandidate{{path: link, shm: true}, {path: link, xdg: true}} {
			if dir, err := createEphemeralDirInBases([]tempCandidate{c}, root, true, false, isTmpfs); !errors.Is(err, unix.ENOTDIR) {
				dir.WipeAndClose()
				t.Errorf("expected symlink refusal for %+v, got %v", c, err)
			}
		}
	}
}

func TestEphemeralFallbackTrust(t *testing.T) {
	base := t.TempDir()
	if err := os.Chmod(base, 0770); err != nil {
		t.Fatal(err)
	}
	c := tempCandidate{path: base}
	d, err := createEphemeralDirInBases([]tempCandidate{c}, t.TempDir(), true, false, isTmpfs)
	if err == nil || !strings.Contains(err.Error(), "untrusted temporary base") {
		d.WipeAndClose()
		t.Fatalf("group-writable fallback: %v", err)
	}
	st := unix.Stat_t{Mode: unix.S_IFDIR | unix.S_ISVTX | 0777}
	if !c.trusted(st) {
		t.Fatal("rejected root-owned sticky fallback")
	}
	st.Uid = uint32(os.Geteuid()) + 1
	if c.trusted(st) {
		t.Fatal("accepted foreign-owned sticky fallback")
	}
}

func TestEphemeralNamesAndPermissions(t *testing.T) {
	for raw, want := range map[string]string{"a/..foo %+.pem.segel": "12-foo___.pem", "...segel": "12-secret", ".segel": "12-secret", "a/b.c.d": "12-b.c.d"} {
		if got := ephemeralName(12, raw); got != want {
			t.Errorf("%q -> %q", raw, got)
		}
	}
	if got := ephemeralName(123, strings.Repeat("x", 300)+".key.segel"); len(got) != 200 || !strings.HasSuffix(got, ".key") {
		t.Error(got)
	}
	d := newRunDir(t)
	path, err := d.WriteFile(0, "test.txt.segel", []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.WriteFile(0, "test.txt.segel", nil); !errors.Is(err, unix.EEXIST) {
		t.Fatal(err)
	}
	runtime.GC()
	for path, perm := range map[string]os.FileMode{d.DirPath: 0700, path: 0400} {
		if st, err := os.Stat(path); err != nil || st.Mode().Perm() != perm {
			t.Errorf("%s: %v %v", path, st, err)
		}
	}
	if a, err := d.WipeAndClose(); len(a) != 0 || err != nil {
		t.Fatal(a, err)
	}
	if a, err := d.WipeAndClose(); len(a) != 0 || err != nil {
		t.Fatal(a, err)
	}
	for _, f := range []*os.File{d.BaseFile, d.DirFile, d.Files[0].File} {
		if _, err := f.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("file left open %v", err)
		}
	}
	if _, err := os.Stat(d.DirPath); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestEphemeralPartialWrite(t *testing.T) {
	d := newRunDir(t)
	if _, err := d.WriteFile(0, "one", []byte("first")); err != nil {
		t.Fatal(err)
	}
	calls := 0
	d.WriteFunc = func(f *os.File, p []byte) (int, error) {
		calls++
		if len(d.Files) != 2 || d.Files[1].Written != int64(calls-1) {
			t.Fatal("incorrect manifest before write")
		}
		n, err := f.Write(p[:1])
		if err != nil {
			t.Fatal(err)
		}
		if calls == 1 {
			return n, unix.EINTR
		}
		return n, unix.ENOSPC
	}
	if _, err := d.WriteFile(1, "two", []byte("second")); !errors.Is(err, unix.ENOSPC) || d.Files[1].Written != 2 {
		t.Fatal(err)
	}
	var held []*os.File
	for _, ef := range d.Files {
		f, err := os.Open(ef.Path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		held = append(held, f)
	}
	if a, err := d.WipeAndClose(); len(a) != 0 || err != nil {
		t.Fatal(a, err)
	}
	for _, f := range held {
		if st, err := f.Stat(); err != nil || st.Size() != 0 {
			t.Fatal("not truncated", st, err)
		}
		if _, err := os.Stat(f.Name()); !os.IsNotExist(err) {
			t.Fatal("not removed", err)
		}
	}
	if _, err := os.Stat(d.DirPath); !os.IsNotExist(err) {
		t.Fatal(err)
	}
}

func TestEphemeralCleanupChanges(t *testing.T) {
	for _, mode := range []string{"hardlink", "file replacement", "directory replacement", "directory mode", "sparse", "unknown sibling", "unlinked"} {
		t.Run(mode, func(t *testing.T) {
			d := newRunDir(t)
			path, err := d.WriteFile(1, "cert", []byte("secret"))
			if err != nil {
				t.Fatal(err)
			}
			// A duplicate shares the offset, so it tells us exactly how far
			// the overwrite went even after truncation and close.
			var held *os.File
			err = withFD(d.Files[0].File, func(fd int) error {
				n, err := unix.Dup(fd)
				if err == nil {
					held = os.NewFile(uintptr(n), path)
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
			defer held.Close()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			var untouched, anomaly string
			switch mode {
			case "hardlink":
				must(os.Link(path, d.DirPath+".link"))
				anomaly = "hardlink"
			case "file replacement":
				must(os.Rename(path, d.DirPath+".old"))
				untouched, anomaly = path, "replaced"
			case "directory replacement":
				must(os.Rename(d.DirPath, d.DirPath+".old"))
				untouched, anomaly = d.DirPath, "replaced"
			case "directory mode":
				must(os.Chmod(d.DirPath, 0500))
				anomaly = "changed mode"
			case "sparse":
				must(held.Truncate(1 << 34))
				anomaly = "size"
			case "unknown sibling":
				untouched = filepath.Join(d.DirPath, "sibling")
			case "unlinked":
				must(os.Remove(path))
			}
			if untouched != "" {
				must(os.WriteFile(untouched, []byte("untouched"), 0600))
			}
			runtime.GC()
			_, err = held.Seek(0, io.SeekStart)
			must(err)
			a, err := d.WipeAndClose()
			wantErr := mode == "unknown sibling" || mode == "file replacement"
			if (err != nil) != wantErr || (len(a) > 0) != (anomaly != "") || !strings.Contains(strings.Join(a, ","), anomaly) {
				t.Fatalf("anomalies=%v err=%v", a, err)
			}
			if st, err := held.Stat(); err != nil || st.Size() != 0 {
				t.Fatal(st, err)
			}
			if offset, err := held.Seek(0, io.SeekCurrent); err != nil || offset != 6 {
				t.Fatalf("overwrite offset %d: %v", offset, err)
			}
			if untouched != "" {
				if got, err := os.ReadFile(untouched); err != nil || string(got) != "untouched" {
					t.Fatal("changed unrelated file", err)
				}
			}
		})
	}
}

func TestFindStaleRunDirs(t *testing.T) {
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", base)
	t.Setenv("XDG_RUNTIME_DIR", base)
	dead := "segel-run-2147483647-left"
	for _, name := range []string{dead, fmt.Sprintf("segel-run-%d-live", os.Getpid()), "segel-run-0-no", "segel-run-invalid-x", "segel-run-2147483647-"} {
		if err := os.Mkdir(filepath.Join(base, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(base, dead), filepath.Join(base, dead+"link")); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		got := slices.DeleteFunc(FindStaleRunDirs(), func(path string) bool { return filepath.Dir(path) != base })
		if !slices.Equal(got, []string{filepath.Join(base, dead)}) {
			t.Fatal(got)
		}
	}
}
