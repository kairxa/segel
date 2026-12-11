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

// RepoLock holds an exclusive advisory flock on a stable lock file.
type RepoLock struct {
	f *os.File
}

// AcquireRepoLock acquires an exclusive advisory flock on lockPath, retrying
// on EINTR, verifying S_IFREG, and verifying after locking that fstat(fd)
// dev+ino still matches lstat(lockPath) dev+ino (retrying if unlinked/renamed).
func AcquireRepoLock(lockPath string) (*RepoLock, error) {
	if err := os.MkdirAll(filepath.Dir(lockPath), 0700); err != nil {
		return nil, fmt.Errorf("mkdir lock dir: %w", err)
	}

	const maxAttempts = 16
	for range maxAttempts {
		fd, err := unix.Open(lockPath, unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
		if err != nil {
			return nil, fmt.Errorf("open lock file %q: %w", lockPath, err)
		}
		f := os.NewFile(uintptr(fd), lockPath)

		var fdStat unix.Stat_t
		if err := unix.Fstat(fd, &fdStat); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("fstat lock file %q: %w", lockPath, err)
		}
		if (fdStat.Mode & unix.S_IFMT) != unix.S_IFREG {
			_ = f.Close()
			return nil, fmt.Errorf("lock file %q is not a regular file", lockPath)
		}
		_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFL, unix.O_RDWR)

		for {
			err = unix.Flock(fd, unix.LOCK_EX)
			if err == nil || !errors.Is(err, syscall.EINTR) {
				break
			}
		}
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("flock %q: %w", lockPath, err)
		}

		// Verify the locked inode is still the one at lockPath.
		var pathStat unix.Stat_t
		if err := unix.Lstat(lockPath, &pathStat); err != nil {
			_ = unix.Flock(fd, unix.LOCK_UN)
			_ = f.Close()
			if errors.Is(err, syscall.ENOENT) {
				continue
			}
			return nil, fmt.Errorf("lstat lock file %q: %w", lockPath, err)
		}
		if fdStat.Dev == pathStat.Dev && fdStat.Ino == pathStat.Ino {
			return &RepoLock{f: f}, nil
		}
		// Lock file was replaced while waiting; release and retry.
		_ = unix.Flock(fd, unix.LOCK_UN)
		_ = f.Close()
	}
	return nil, fmt.Errorf("failed to acquire stable lock on %q after %d attempts", lockPath, maxAttempts)
}

// Release releases the advisory flock and closes the descriptor without
// unlinking the lock file (preserving inode stability for concurrent waiters).
func (l *RepoLock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	fd := int(l.f.Fd())
	unlockErr := unix.Flock(fd, unix.LOCK_UN)
	closeErr := l.f.Close()
	l.f = nil
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
