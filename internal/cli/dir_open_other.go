//go:build unix && !linux

package cli

import "golang.org/x/sys/unix"

const ancestorOpenFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC
