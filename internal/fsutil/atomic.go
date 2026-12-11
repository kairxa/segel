//go:build unix

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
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
