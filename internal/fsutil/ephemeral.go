//go:build unix

package fsutil

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

// EphemeralFile retains the original writable file even if a child renames it.
type EphemeralFile struct {
	Name, Path string
	File       *os.File
	Dev, Ino   uint64
	UID        uint32
	Written    int64
}

// EphemeralDir and its manifest have a single owner until WipeAndClose.
type EphemeralDir struct {
	BaseFile, DirFile *os.File
	DirName, DirPath  string
	DirDev, DirIno    uint64
	IsTmpfs           bool
	Files             []EphemeralFile
	closed            bool
	WriteFunc         func(*os.File, []byte) (int, error) // nil uses (*os.File).Write
}

type tempCandidate struct {
	path     string
	shm, xdg bool
}

func tempBases() []tempCandidate {
	var bases []tempCandidate
	if runtime.GOOS == "linux" {
		bases = append(bases, tempCandidate{path: "/dev/shm", shm: true})
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); filepath.IsAbs(xdg) {
		bases = append(bases, tempCandidate{path: xdg, xdg: true})
	}
	return append(bases, tempCandidate{path: os.TempDir()})
}

func withFD(f *os.File, op func(int) error) error {
	conn, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var opErr error
	if err := conn.Control(func(fd uintptr) { opErr = op(int(fd)) }); err != nil {
		return err
	}
	return opErr
}

func fileStat(f *os.File) (st unix.Stat_t, err error) {
	err = withFD(f, func(fd int) error { return unix.Fstat(fd, &st) })
	return st, err
}

func statTempBase(path string) (unix.Stat_t, error) {
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return st, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return st, unix.ENOTDIR
	}
	return st, nil
}

func (c tempCandidate) trusted(st unix.Stat_t) bool {
	switch {
	case c.shm:
		return st.Uid == 0 && st.Mode&unix.S_ISVTX != 0
	case c.xdg:
		return int(st.Uid) == os.Geteuid() && st.Mode&0777 == 0700
	default:
		return (st.Uid == 0 || int(st.Uid) == os.Geteuid()) &&
			(st.Mode&0022 == 0 || st.Mode&unix.S_ISVTX != 0)
	}
}

func (c tempCandidate) pin(realRepo string, rootInfo os.FileInfo) (*os.File, error) {
	abs, err := filepath.Abs(c.path)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	// Only the system temp fallback may itself be a symlink (macOS /tmp).
	if c.shm || c.xdg {
		st, err = statTempBase(abs)
		if err != nil {
			return nil, err
		}
	}
	base, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, err
	}
	if !c.shm && !c.xdg {
		st, err = statTempBase(base)
		if err != nil {
			return nil, err
		}
	}
	// Also reject aliases on case-insensitive filesystems.
	base, err = canonicalRepoAlias(realRepo, rootInfo, base)
	if err != nil {
		return nil, err
	}
	if insideDir(realRepo, base) {
		return nil, errors.New("temporary base inside repository")
	}
	fd, err := unix.Open(base, dirOpenFlags, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), base)
	pinned, err := fileStat(f)
	if err != nil || pinned.Dev != st.Dev || pinned.Ino != st.Ino || !c.trusted(pinned) {
		f.Close()
		return nil, errors.New("untrusted temporary base")
	}
	return f, nil
}

// CreateEphemeralDir chooses a trusted base outside the checkout. Once a
// directory is created we never retry on another filesystem.
func CreateEphemeralDir(repoRoot string, allowDiskInCI, isCI bool) (*EphemeralDir, error) {
	return createEphemeralDirInBases(tempBases(), repoRoot, allowDiskInCI, isCI, isTmpfs)
}

func createEphemeralDirInBases(bases []tempCandidate, repoRoot string, allowDiskInCI, isCI bool, fsCheck func(int) (bool, error)) (*EphemeralDir, error) {
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, err
	}
	realRepo, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, err
	}
	rootInfo, err := os.Stat(realRepo)
	if err != nil {
		return nil, err
	}
	name := fmt.Sprintf("segel-run-%d-%s", os.Getpid(), rand.Text())
	var lastErr error
	for _, candidate := range bases {
		base, err := candidate.pin(realRepo, rootInfo)
		if err != nil {
			lastErr = err
			continue
		}
		if err := withFD(base, func(fd int) error { return unix.Mkdirat(fd, name, 0700) }); err != nil {
			base.Close()
			lastErr = err
			continue
		}
		d := &EphemeralDir{BaseFile: base, DirName: name, DirPath: filepath.Join(base.Name(), name)}
		if err := d.openDir(); err != nil {
			removeErr := withFD(base, func(fd int) error { return unix.Unlinkat(fd, name, unix.AT_REMOVEDIR) })
			if d.DirFile != nil {
				d.DirFile.Close()
			}
			return nil, errors.Join(err, removeErr, base.Close())
		}
		err = withFD(d.DirFile, func(dir int) error {
			var checkErr error
			d.IsTmpfs, checkErr = fsCheck(dir)
			return checkErr
		})
		if err == nil && isCI && !d.IsTmpfs && !allowDiskInCI {
			err = errors.New("refusing disk-backed temporary files in CI without --allow-disk-temp")
		}
		if err != nil {
			anomalies, cleanupErr := d.WipeAndClose()
			if len(anomalies) != 0 {
				cleanupErr = errors.Join(cleanupErr, errors.New(strings.Join(anomalies, ", ")))
			}
			return nil, errors.Join(err, cleanupErr)
		}
		return d, nil
	}
	return nil, errors.Join(errors.New("no trusted temporary directory available outside repository"), lastErr)
}

func (d *EphemeralDir) openDir() error {
	return withFD(d.BaseFile, func(base int) error {
		fd, err := unix.Openat(base, d.DirName, dirOpenFlags, 0)
		if err != nil {
			return err
		}
		d.DirFile = os.NewFile(uintptr(fd), d.DirPath)
		st, err := fileStat(d.DirFile)
		if err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR || int(st.Uid) != os.Geteuid() || st.Mode&0077 != 0 {
			return errors.New("unsafe private temporary directory")
		}
		d.DirDev, d.DirIno = uint64(st.Dev), uint64(st.Ino)
		return nil
	})
}

func ephemeralName(idx int, path string) string {
	prefix := strconv.Itoa(idx) + "-"
	name := strings.TrimSuffix(filepath.Base(path), ".segel")
	name = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_' {
			return r
		}
		return '_'
	}, name)
	name = strings.TrimLeft(name, ".")
	if name == "" {
		name = "secret"
	}
	if limit := 200 - len(prefix); len(name) > limit {
		ext := filepath.Ext(name)
		if len(ext) >= limit {
			ext = ""
		}
		name = name[:limit-len(ext)] + ext
	}
	return prefix + name
}

// WriteFile registers the inode before writing so partial failures are wiped.
func (d *EphemeralDir) WriteFile(idx int, origRelPath string, payload []byte) (string, error) {
	if d.closed {
		return "", os.ErrClosed
	}
	name := ephemeralName(idx, origRelPath)
	path := filepath.Join(d.DirPath, name)
	slot := len(d.Files)
	err := withFD(d.DirFile, func(dir int) error {
		fd, err := unix.Openat(dir, name, unix.O_RDWR|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), path)
		st, err := fileStat(f)
		if err != nil {
			return errors.Join(err, unix.Unlinkat(dir, name, 0), f.Close())
		}
		d.Files = append(d.Files, EphemeralFile{Name: name, Path: path, File: f, Dev: uint64(st.Dev), Ino: uint64(st.Ino), UID: st.Uid})
		return nil
	})
	if err != nil {
		return "", err
	}
	f := d.Files[slot].File
	write := d.WriteFunc
	if write == nil {
		write = (*os.File).Write
	}
	for len(payload) > 0 {
		n, err := write(f, payload)
		d.Files[slot].Written += int64(n)
		payload = payload[n:]
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return "", err
		}
		if n == 0 {
			return "", io.ErrShortWrite
		}
	}
	if err := SyncFile(f); err != nil {
		return "", err
	}
	if err := f.Chmod(0400); err != nil {
		return "", err
	}
	return path, nil
}

func overwrite(f *os.File, size int64) error {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	zeros := make([]byte, min(size, 64*1024))
	for size > 0 {
		n, err := f.Write(zeros[:min(size, int64(len(zeros)))])
		if err != nil {
			return err
		}
		size -= int64(n)
	}
	return nil
}

// unlinkOriginal keeps the target descriptor open through the name check and
// unlink. A replacement is left in place for the caller to investigate.
func unlinkOriginal(parent *os.File, name string, dev, ino uint64, flags int, anomalies *[]string) error {
	return withFD(parent, func(fd int) error {
		var st unix.Stat_t
		err := unix.Fstatat(fd, name, &st, unix.AT_SYMLINK_NOFOLLOW)
		if errors.Is(err, unix.ENOENT) && flags == 0 {
			return nil
		}
		if err != nil {
			return err
		}
		if uint64(st.Dev) != dev || uint64(st.Ino) != ino || (flags == unix.AT_REMOVEDIR && st.Mode&unix.S_IFMT != unix.S_IFDIR) {
			*anomalies = append(*anomalies, name+" was replaced")
			return nil
		}
		return unix.Unlinkat(fd, name, flags)
	})
}

// WipeAndClose attempts every cleanup step, including truncation after a
// failed overwrite. Never trust a child-controlled size or walk unknown files.
func (d *EphemeralDir) WipeAndClose() (anomalies []string, err error) {
	if d == nil || d.closed {
		return nil, nil
	}
	d.closed = true
	var errs []error
	if st, statErr := fileStat(d.DirFile); statErr != nil {
		errs = append(errs, statErr)
	} else if st.Mode&07777 != 0700 {
		anomalies = append(anomalies, d.DirName+" changed mode")
		errs = append(errs, d.DirFile.Chmod(0700))
	}
	for _, ef := range d.Files {
		f := ef.File
		st, statErr := fileStat(f)
		if statErr == nil {
			if st.Nlink > 1 {
				anomalies = append(anomalies, ef.Name+" has hardlinks")
			}
			if st.Size != ef.Written {
				anomalies = append(anomalies, ef.Name+" changed size")
			}
		}
		errs = append(errs, statErr, f.Chmod(0600), overwrite(f, ef.Written))
		errs = append(errs, f.Truncate(0), SyncFile(f))
		errs = append(errs, unlinkOriginal(d.DirFile, ef.Name, ef.Dev, ef.Ino, 0, &anomalies), f.Close())
	}
	errs = append(errs, unlinkOriginal(d.BaseFile, d.DirName, d.DirDev, d.DirIno, unix.AT_REMOVEDIR, &anomalies))
	errs = append(errs, d.DirFile.Close(), d.BaseFile.Close())
	return anomalies, errors.Join(errs...)
}

// FindStaleRunDirs reports possible leftovers without touching their contents.
func FindStaleRunDirs() []string {
	var stale []string
	seen := make(map[string]bool)
	for _, c := range tempBases() {
		abs, err := filepath.Abs(c.path)
		if err != nil {
			continue
		}
		base, err := filepath.EvalSymlinks(abs)
		if err != nil || seen[base] {
			continue
		}
		seen[base] = true
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}
		for _, e := range entries {
			rest, ok := strings.CutPrefix(e.Name(), "segel-run-")
			if !ok || !e.IsDir() {
				continue
			}
			raw, suffix, ok := strings.Cut(rest, "-")
			pid, err := strconv.ParseUint(raw, 10, 31)
			if !ok || suffix == "" || err != nil || pid == 0 {
				continue
			}
			path := filepath.Join(base, e.Name())
			var st unix.Stat_t
			if unix.Lstat(path, &st) == nil && st.Mode&unix.S_IFMT == unix.S_IFDIR && int(st.Uid) == os.Geteuid() && errors.Is(unix.Kill(int(pid), 0), unix.ESRCH) {
				stale = append(stale, path)
			}
		}
	}
	return stale
}
