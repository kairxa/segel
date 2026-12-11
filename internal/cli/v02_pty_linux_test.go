//go:build linux

package cli_test

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestSetStdinRefusesTTY(t *testing.T) {
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("cannot open /dev/ptmx in this environment: %v", err)
	}
	defer master.Close()

	var unlock int32 = 0
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, master.Fd(), unix.TIOCSPTLCK, uintptr(unsafe.Pointer(&unlock))); errno != 0 {
		t.Fatalf("TIOCSPTLCK: %v", errno)
	}
	var ptyNum uint32
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, master.Fd(), unix.TIOCGPTN, uintptr(unsafe.Pointer(&ptyNum))); errno != 0 {
		t.Fatalf("TIOCGPTN: %v", errno)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", ptyNum), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open slave PTY: %v", err)
	}
	defer slave.Close()

	repoDir, aliceEnv, _ := setupV02Repo(t)
	bin := getSegelBin(t)
	cmd := exec.Command(bin, "set", "API_KEY", "-e", "dev", "--stdin")
	cmd.Dir = repoDir
	cmd.Stdin = slave
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	cmd.Env = cleanBaseEnv(bin, aliceEnv)

	err = cmd.Run()
	if err == nil {
		t.Fatalf("expected --stdin on a TTY to fail; stdout=%s stderr=%s", outBuf.String(), errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "refusing --stdin when stdin is a terminal") {
		t.Fatalf("expected TTY refusal message, got stderr:\n%s", errBuf.String())
	}
}

func cleanBaseEnv(bin string, extra []string) []string {
	var env []string
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "SEGEL_") || strings.HasPrefix(kv, "CI=") || strings.HasPrefix(kv, "CI_ENVIRONMENT_NAME=") {
			continue
		}
		if strings.HasPrefix(kv, "PATH=") {
			kv = "PATH=" + filepath.Dir(bin) + ":" + strings.TrimPrefix(kv, "PATH=")
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}
