//go:build linux

package crypto

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// openTestPTY allocates a real Linux POSIX master/slave PTY pair via /dev/ptmx
// so we can exercise real termios echo-off + TIOC/TCFLSH multi-line paste flushing.
func openTestPTY(t *testing.T) (master, slave *os.File) {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("cannot open /dev/ptmx in this environment: %v", err)
	}
	var unlock int32 = 0
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, m.Fd(), unix.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		_ = m.Close()
		t.Fatalf("TIOCSPTLCK: %v", errno)
	}
	var ptyNum uint32
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, m.Fd(), unix.TIOCGPTN, uintptr(unsafe.Pointer(&ptyNum))); errno != 0 {
		_ = m.Close()
		t.Fatalf("TIOCGPTN: %v", errno)
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", ptyNum), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		_ = m.Close()
		t.Fatalf("open slave /dev/pts/%d: %v", ptyNum, err)
	}
	return m, s
}

func TestReadSecretValueFromTTYFile_MultilinePasteFlushed(t *testing.T) {
	master, slave := openTestPTY(t)
	defer master.Close()
	defer slave.Close()

	// Verify single-line hidden entry works cleanly on a real PTY.
	done := make(chan struct{})
	var got []byte
	var err error
	go func() {
		got, err = ReadSecretValueFromTTYFile(slave, "Enter secret: ")
		close(done)
	}()
	// Wait briefly for termios echo-off to be applied, then write a single line.
	time.Sleep(30 * time.Millisecond)
	if _, werr := master.Write([]byte("single-line-secret\n")); werr != nil {
		t.Fatalf("write single line: %v", werr)
	}
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("single-line TTY read timed out")
	}
	if err != nil {
		t.Fatalf("single-line ReadSecretValueFromTTYFile: %v", err)
	}
	if string(got) != "single-line-secret" {
		t.Fatalf("got %q want %q", string(got), "single-line-secret")
	}

	// Verify master output NEVER contained the echoed secret (ECHO was truly off!).
	if err := master.SetReadDeadline(time.Now().Add(50 * time.Millisecond)); err == nil {
		var echoed [256]byte
		rn, _ := master.Read(echoed[:])
		_ = master.SetReadDeadline(time.Time{})
		if bytes.Contains(echoed[:rn], []byte("single-line-secret")) {
			t.Fatalf("PTY echoed secret back to master: %q", string(echoed[:rn]))
		}
	}

	// Verify 5000-byte single-line paste hits Linux ICANON N_TTY_BUF_SIZE truncation guard
	// instead of silently sealing a truncated 4095-byte value!
	doneBig := make(chan struct{})
	var errBig error
	go func() {
		_, errBig = ReadSecretValueFromTTYFile(slave, "Enter secret: ")
		close(doneBig)
	}()
	time.Sleep(30 * time.Millisecond)
	bigPayload := append(bytes.Repeat([]byte("S"), 5000), '\n')
	if _, werr := master.Write(bigPayload); werr != nil {
		t.Fatalf("write 5000-byte line: %v", werr)
	}
	select {
	case <-doneBig:
	case <-time.After(3 * time.Second):
		t.Fatal("5000-byte TTY truncation test timed out")
	}
	if errBig == nil || !strings.Contains(errBig.Error(), "truncated by the terminal canonical line buffer") {
		t.Fatalf("expected canonical truncation error for 5000-byte paste, got: %v", errBig)
	}
	if strings.Contains(errBig.Error(), "SSSSS") {
		t.Fatalf("truncation error echoed secret bytes: %v", errBig)
	}

	// Verify multi-line paste is DETECTED, REJECTED, and queued bytes are FLUSHED
	// BEFORE termios echo is restored (preventing secret lines from leaking to shell)!
	done2 := make(chan struct{})
	var err2 error
	go func() {
		_, err2 = ReadSecretValueFromTTYFile(slave, "Enter secret: ")
		close(done2)
	}()
	time.Sleep(30 * time.Millisecond)
	if _, werr := master.Write([]byte("line1-secret\nline2-must-be-flushed\nline3-must-be-flushed\n")); werr != nil {
		t.Fatalf("write multiline paste: %v", werr)
	}
	select {
	case <-done2:
	case <-time.After(3 * time.Second):
		t.Fatal("multiline paste TTY read timed out")
	}
	if err2 == nil || !strings.Contains(err2.Error(), "multi-line paste detected") {
		t.Fatalf("expected multi-line paste error, got: %v", err2)
	}
	if strings.Contains(err2.Error(), "line1-secret") || strings.Contains(err2.Error(), "line2-must-be-flushed") {
		t.Fatalf("error echoed pasted secret: %v", err2)
	}

	// Confirm the slave input queue was actually flushed (zero queued bytes remain!).
	pfds := []unix.PollFd{{Fd: int32(slave.Fd()), Events: unix.POLLIN}}
	n, perr := unix.Poll(pfds, 20)
	if perr != nil {
		t.Fatalf("poll slave after flush: %v", perr)
	}
	if n > 0 && (pfds[0].Revents&unix.POLLIN) != 0 {
		var leftover [64]byte
		rn, _ := slave.Read(leftover[:])
		t.Fatalf("queued paste bytes were NOT flushed from TTY input queue: %q", string(leftover[:rn]))
	}
}
