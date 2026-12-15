//go:build linux

package cli

import "golang.org/x/sys/unix"

// Checking ancestry needs search permission only, even under a 0711 parent.
const ancestorOpenFlags = unix.O_PATH | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
