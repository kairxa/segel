//go:build linux

package fsutil

import "golang.org/x/sys/unix"

func isTmpfs(fd int) (bool, error) {
	var sfs unix.Statfs_t
	if err := unix.Fstatfs(fd, &sfs); err != nil {
		return false, err
	}
	return uint32(sfs.Type) == uint32(unix.TMPFS_MAGIC) || uint32(sfs.Type) == uint32(unix.RAMFS_MAGIC), nil
}
