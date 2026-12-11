//go:build darwin

package fsutil

import (
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// SyncFile flushes file contents and metadata to stable storage using F_FULLFSYNC on macOS.
func SyncFile(f *os.File) error {
	_, err := unix.FcntlInt(f.Fd(), unix.F_FULLFSYNC, 0)
	runtime.KeepAlive(f)
	if err != nil {
		// Fall back to standard fsync on filesystems that don't support F_FULLFSYNC (e.g. tmpfs/NFS).
		return f.Sync()
	}
	return nil
}
