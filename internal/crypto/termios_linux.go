//go:build linux

package crypto

import "golang.org/x/sys/unix"

const (
	ioctlReadTermios  = unix.TCGETS
	ioctlWriteTermios = unix.TCSETS
	// Linux N_TTY_BUF_SIZE is 4096 (4095 payload bytes + '\n' in ICANON mode).
	// A line of >=4095 bytes may have been silently truncated by the kernel.
	maxTTYLineLen = 4095
)

// flushTTYInput discards any unread bytes buffered in the terminal input queue
// (used before restoring ECHO so multi-line pastes cannot leak to the shell).
func flushTTYInput(fd int) {
	_ = unix.IoctlSetInt(fd, unix.TCFLSH, unix.TCIFLUSH)
}
