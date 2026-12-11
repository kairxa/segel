//go:build unix

package fsutil

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// SecureTempDir creates a private 0700 directory preferring tmpfs (/dev/shm on
// Linux when root-owned & sticky, then $XDG_RUNTIME_DIR if owned by euid with
// 0700 perms), falling back to os.TempDir().
func SecureTempDir(prefix string) (string, bool, error) {
	if prefix == "" {
		prefix = "segel-"
	}
	base, isTmpfs := pickTempBase()
	dir, err := os.MkdirTemp(base, prefix)
	if err != nil {
		if base != os.TempDir() {
			dir, err = os.MkdirTemp(os.TempDir(), prefix)
			isTmpfs = false
		}
		if err != nil {
			return "", false, fmt.Errorf("create secure temp dir: %w", err)
		}
	}
	if err := os.Chmod(dir, 0700); err != nil {
		_ = os.RemoveAll(dir)
		return "", false, fmt.Errorf("chmod 0700 temp dir: %w", err)
	}
	return dir, isTmpfs, nil
}

func pickTempBase() (string, bool) {
	if runtime.GOOS == "linux" {
		var st unix.Stat_t
		if err := unix.Lstat("/dev/shm", &st); err == nil {
			isDir := (st.Mode & unix.S_IFMT) == unix.S_IFDIR
			isSticky := (st.Mode & unix.S_ISVTX) != 0
			if isDir && st.Uid == 0 && isSticky && unix.Access("/dev/shm", unix.W_OK|unix.X_OK) == nil {
				return "/dev/shm", true
			}
		}
	}
	if xdg := os.Getenv("XDG_RUNTIME_DIR"); xdg != "" && filepath.IsAbs(xdg) {
		var st unix.Stat_t
		if err := unix.Lstat(xdg, &st); err == nil {
			isDir := (st.Mode & unix.S_IFMT) == unix.S_IFDIR
			if isDir && int(st.Uid) == os.Geteuid() && (st.Mode&0077) == 0 {
				if unix.Access(xdg, unix.W_OK|unix.X_OK) == nil {
					return xdg, runtime.GOOS == "linux"
				}
			}
		}
	}
	return os.TempDir(), false
}

// WipeAndRemoveFile best-effort overwrites a regular file with zeros (without
// following symlinks or blocking on FIFOs) and unlinks it. If the regular file
// is read-only (e.g. 0400), uses descriptor-based Fchmod(fd, 0600) and retries
// wiping before unlinking. Note: zero-overwrite is best-effort on CoW/APFS.
func WipeAndRemoveFile(path string) error {
	parentDir := filepath.Dir(path)
	base := filepath.Base(path)
	dirfd, err := unix.Open(parentDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		return err
	}
	defer unix.Close(dirfd)
	return wipeAndUnlinkAt(dirfd, base)
}

func wipeAndUnlinkAt(dirfd int, name string) error {
	fd, err := unix.Openat(dirfd, name, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, syscall.EACCES) {
		// Handle read-only regular file (e.g. 0400 SEGEL_IDENTITY_FILE) safely via fd Fchmod.
		rfd, rerr := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		if rerr == nil {
			var st unix.Stat_t
			if unix.Fstat(rfd, &st) == nil && (st.Mode&unix.S_IFMT) == unix.S_IFREG {
				_ = unix.Fchmod(rfd, 0600)
			}
			_ = unix.Close(rfd)
			fd, err = unix.Openat(dirfd, name, unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
		}
	}
	if err == nil {
		var st unix.Stat_t
		if unix.Fstat(fd, &st) == nil && (st.Mode&unix.S_IFMT) == unix.S_IFREG && st.Size > 0 {
			_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFL, unix.O_RDWR)
			f := os.NewFile(uintptr(fd), name)
			zeros := make([]byte, 64*1024)
			rem := st.Size
			for rem > 0 {
				n := int64(len(zeros))
				if rem < n {
					n = rem
				}
				if _, werr := f.Write(zeros[:n]); werr != nil {
					break
				}
				rem -= n
			}
			_ = SyncFile(f)
			_ = f.Close()
		} else {
			_ = unix.Close(fd)
		}
	}
	if uerr := unix.Unlinkat(dirfd, name, 0); uerr != nil && !errors.Is(uerr, syscall.ENOENT) {
		return uerr
	}
	return nil
}

// WipeAndRemoveDir best-effort zero-overwrites all regular files inside dir and
// removes the directory tree using fd-relative openat/unlinkat so neither the
// root dir nor any racing subdirectory symlink can redirect wipes outside dir.
func WipeAndRemoveDir(dir string) error {
	if dir == "" {
		return nil
	}
	info, err := os.Lstat(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		// Never traverse a root symlink; unlink the symlink itself and stop.
		return os.Remove(dir)
	}
	if !info.IsDir() {
		return WipeAndRemoveFile(dir)
	}

	dirfd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return os.Remove(dir)
		}
		return err
	}
	wipeErr := wipeDirFD(dirfd)
	_ = unix.Close(dirfd)
	rmErr := os.Remove(dir)
	if rmErr != nil && !os.IsNotExist(rmErr) {
		return rmErr
	}
	return wipeErr
}

func wipeDirFD(dirfd int) error {
	dupFD, err := unix.FcntlInt(uintptr(dirfd), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	dirFile := os.NewFile(uintptr(dupFD), ".")
	names, err := dirFile.Readdirnames(-1)
	_ = dirFile.Close()
	if err != nil {
		return err
	}

	var firstErr error
	for _, name := range names {
		var st unix.Stat_t
		if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
			if !errors.Is(err, syscall.ENOENT) && firstErr == nil {
				firstErr = err
			}
			continue
		}
		switch st.Mode & unix.S_IFMT {
		case unix.S_IFLNK:
			if err := unix.Unlinkat(dirfd, name, 0); err != nil && !errors.Is(err, syscall.ENOENT) && firstErr == nil {
				firstErr = err
			}
		case unix.S_IFDIR:
			subfd, oerr := unix.Openat(dirfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
			if oerr == nil {
				if serr := wipeDirFD(subfd); serr != nil && firstErr == nil {
					firstErr = serr
				}
				_ = unix.Close(subfd)
				if uerr := unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR); uerr != nil && !errors.Is(uerr, syscall.ENOENT) && firstErr == nil {
					firstErr = uerr
				}
			} else if errors.Is(oerr, syscall.ELOOP) || errors.Is(oerr, syscall.ENOTDIR) {
				// Replaced with a symlink/file during race: unlink without following!
				_ = unix.Unlinkat(dirfd, name, 0)
			} else if !errors.Is(oerr, syscall.ENOENT) && firstErr == nil {
				firstErr = oerr
			}
		case unix.S_IFREG:
			if werr := wipeAndUnlinkAt(dirfd, name); werr != nil && firstErr == nil {
				firstErr = werr
			}
		default:
			_ = unix.Unlinkat(dirfd, name, 0)
		}
	}
	return firstErr
}
