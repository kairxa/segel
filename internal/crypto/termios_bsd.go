//go:build darwin || freebsd || openbsd || netbsd

package crypto

import "golang.org/x/sys/unix"

const (
	ioctlReadTermios  = unix.TIOCGETA
	ioctlWriteTermios = unix.TIOCSETA
	// BSD/macOS MAX_CANON is 1024 (1023 payload bytes + '\n' in ICANON mode).
	// A line of >=1023 bytes may have been silently truncated by the kernel.
	maxTTYLineLen = 1023
)

// flushTTYInput discards any unread bytes buffered in the terminal input queue.
// TIOCFLUSH takes a pointer to an int bitmask; FREAD (1) flushes the input queue.
func flushTTYInput(fd int) {
	_ = unix.IoctlSetPointerInt(fd, unix.TIOCFLUSH, 1)
}
