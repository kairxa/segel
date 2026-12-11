//go:build darwin || freebsd || openbsd || netbsd

package cli

import "golang.org/x/sys/unix"

const ioctlTermiosProbe = unix.TIOCGETA
