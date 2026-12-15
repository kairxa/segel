//go:build unix && !linux

package fsutil

func isTmpfs(int) (bool, error) { return false, nil }
