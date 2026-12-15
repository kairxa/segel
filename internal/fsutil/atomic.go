//go:build unix

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// WriteAtomicExternal atomically writes data to absPath (outside or inside a repo,
// e.g. identity files or `export -o` / `decrypt -o`), creating a sibling temp
// file with O_CREATE|O_EXCL|O_NOFOLLOW, chmodding before fsync, renaming, and
// fsyncing the parent directory.
func WriteAtomicExternal(absPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(absPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("mkdir %q: %w", dir, err)
	}
	// Refuse overwriting a symlink at the destination path.
	if info, err := os.Lstat(absPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink at %q", absPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat %q: %w", absPath, err)
	}

	randHex, err := RandomHex(8)
	if err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, ".segel-tmp-"+randHex)
	fd, err := unix.Open(tmpPath, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return fmt.Errorf("create temp %q: %w", tmpPath, err)
	}
	f := os.NewFile(uintptr(fd), tmpPath)
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("write %q: %w", tmpPath, err)
	}
	if err := f.Chmod(perm.Perm()); err != nil {
		cleanup()
		return fmt.Errorf("chmod %q: %w", tmpPath, err)
	}
	if err := SyncFile(f); err != nil {
		cleanup()
		return fmt.Errorf("sync %q: %w", tmpPath, err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close %q: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, absPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("rename %q -> %q: %w", tmpPath, absPath, err)
	}
	return SyncDirExternal(dir)
}

// SyncDirExternal fsyncs a directory path on disk.
func SyncDirExternal(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("open dir %q for sync: %w", dir, err)
	}
	defer d.Close()
	if err := SyncFile(d); err != nil {
		if errors.Is(err, syscall.EINVAL) {
			return nil
		}
		return fmt.Errorf("sync dir %q: %w", dir, err)
	}
	return nil
}

const dirOpenFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// PinOutputDir checks the existing ancestor before creating directories, then
// returns the directory handle to authorize and use for the entire write.
func PinOutputDir(destPath, repoRoot string, preCreateCheck func(ancestor, candidateDest string) error) (dirFile *os.File, base, canonicalParent string, err error) {
	if destPath == "" || filepath.Base(destPath) == "." || filepath.Base(destPath) == ".." || strings.HasSuffix(destPath, "/") {
		return nil, "", "", errors.New("expected an output file path")
	}
	dest, err := filepath.Abs(destPath)
	if err != nil {
		return nil, "", "", err
	}
	parent, base := filepath.Dir(dest), filepath.Base(dest)
	root, err := filepath.Abs(repoRoot)
	if err != nil {
		return nil, "", "", err
	}
	realRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return nil, "", "", err
	}
	ancestor, canonicalParent, err := outputParent(realRoot, parent)
	if err != nil {
		return nil, "", "", fmt.Errorf("refusing output directory %q: %w", parent, err)
	}
	if preCreateCheck != nil {
		if err := preCreateCheck(ancestor, filepath.Join(canonicalParent, base)); err != nil {
			return nil, "", "", err
		}
	}

	var fd int
	if insideDir(realRoot, canonicalParent) {
		fd, err = pinRepoParent(realRoot, strings.TrimPrefix(canonicalParent, realRoot))
	} else {
		if err := os.MkdirAll(canonicalParent, 0700); err != nil {
			return nil, "", "", err
		}
		fd, err = unix.Open(canonicalParent, dirOpenFlags, 0)
	}
	if err != nil {
		return nil, "", "", fmt.Errorf("refusing to pin output directory %q: %w", parent, err)
	}
	return os.NewFile(uintptr(fd), canonicalParent), base, canonicalParent, nil
}

// Find the first entry into the repository, not just where the final parent
// resolves. Once inside, even a symlink pointing back outside is forbidden.
// Return the deepest existing directory and the proposed canonical parent.
func outputParent(realRoot, parent string) (string, string, error) {
	rootInfo, err := os.Stat(realRoot)
	if err != nil {
		return "", "", err
	}
	cur := "/"
	for rest := strings.TrimPrefix(parent, "/"); rest != ""; {
		part, tail, _ := strings.Cut(rest, "/")
		next := filepath.Join(cur, part)
		info, err := os.Lstat(next)
		if errors.Is(err, os.ErrNotExist) {
			return cur, filepath.Join(cur, rest), nil
		}
		if err != nil {
			return "", "", err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			if insideDir(realRoot, cur) {
				return "", "", fmt.Errorf("symlink inside repository at %q", next)
			}
			next, err = filepath.EvalSymlinks(next)
			if err != nil {
				return "", "", err
			}
			next, err = canonicalRepoAlias(realRoot, rootInfo, next)
			if err != nil {
				return "", "", err
			}
		case !info.IsDir():
			return "", "", fmt.Errorf("non-directory component %q", next)
		case os.SameFile(rootInfo, info):
			// Also handles differently cased paths on case-insensitive volumes.
			next = realRoot
		}
		cur, rest = next, tail
	}
	return cur, cur, nil
}

// An external alias may enter at a subdirectory without ever spelling the
// repository root. Rebuild that suffix beneath the root used for Git checks.
func canonicalRepoAlias(realRoot string, rootInfo os.FileInfo, target string) (string, error) {
	for p := target; ; p = filepath.Dir(p) {
		info, err := os.Stat(p)
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", fmt.Errorf("non-directory component %q", p)
		}
		if os.SameFile(rootInfo, info) {
			return filepath.Join(realRoot, strings.TrimPrefix(target, p)), nil
		}
		if p == filepath.Dir(p) {
			return target, nil
		}
	}
}

func insideDir(root, path string) bool {
	return path == root || strings.HasPrefix(path, strings.TrimSuffix(root, "/")+"/")
}

func pinRepoParent(root, tail string) (int, error) {
	fd, err := unix.Open(root, dirOpenFlags, 0)
	if err != nil {
		return -1, err
	}
	for part := range strings.SplitSeq(tail, "/") {
		if part == "" {
			continue
		}
		next, err := unix.Openat(fd, part, dirOpenFlags, 0)
		if errors.Is(err, unix.ENOENT) {
			if err = unix.Mkdirat(fd, part, 0700); err == nil || errors.Is(err, unix.EEXIST) {
				next, err = unix.Openat(fd, part, dirOpenFlags, 0)
			}
		}
		_ = unix.Close(fd)
		if err != nil {
			return -1, fmt.Errorf("open directory component %q without following symlinks: %w", part, err)
		}
		fd = next
	}
	return fd, nil
}

// WriteAtomicAt replaces a regular leaf using only the authorized directory.
// The caller owns dirFile and must keep it open through the directory sync.
func WriteAtomicAt(dirFile *os.File, base string, data []byte, perm os.FileMode) error {
	if base == "" || base == "." || base == ".." || strings.Contains(base, "/") {
		return errors.New("expected a single output filename")
	}
	conn, err := dirFile.SyscallConn()
	if err != nil {
		return err
	}
	var writeErr error
	if err := conn.Control(func(fd uintptr) {
		writeErr = writeAt(int(fd), base, data, perm)
	}); err != nil {
		return err
	}
	if writeErr != nil {
		return fmt.Errorf("write output %q: %w", base, writeErr)
	}
	if err := SyncFile(dirFile); err != nil && !errors.Is(err, syscall.EINVAL) {
		return fmt.Errorf("sync output directory: %w", err)
	}
	return nil
}

func writeAt(dirFD int, base string, data []byte, perm os.FileMode) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dirFD, base, &st, unix.AT_SYMLINK_NOFOLLOW); err == nil {
		if st.Mode&unix.S_IFMT != unix.S_IFREG {
			return errors.New("refusing symlink or non-regular output")
		}
	} else if !errors.Is(err, unix.ENOENT) {
		return err
	}

	suffix, err := RandomHex(16)
	if err != nil {
		return err
	}
	tmp := ".segel-tmp-" + suffix
	fd, err := unix.Openat(dirFD, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	if _, err = f.Write(data); err == nil {
		err = f.Chmod(perm.Perm())
	}
	if err == nil {
		err = SyncFile(f)
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = unix.Renameat(dirFD, tmp, dirFD, base)
	}
	if err != nil {
		_ = unix.Unlinkat(dirFD, tmp, 0)
	}
	return err
}
