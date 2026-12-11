//go:build !darwin

package fsutil

import "os"

// SyncFile flushes file contents and metadata to stable storage.
func SyncFile(f *os.File) error {
	return f.Sync()
}
