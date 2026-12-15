//go:build linux

package proc

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestHardenProcessSetsNonDumpableLinux(t *testing.T) {
	if _, err := HardenProcess(); err != nil {
		t.Fatalf("HardenProcess: %v", err)
	}
	dumpable, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		t.Fatalf("prctl PR_GET_DUMPABLE: %v", err)
	}
	if dumpable != 0 {
		t.Fatalf("expected PR_GET_DUMPABLE=0, got %d", dumpable)
	}
}

func TestHardeningRequiresDumpable(t *testing.T) {
	state, err := hardenProcess(func() error { return unix.EPERM })
	defer RestoreCoreLimit(state)
	var limit unix.Rlimit
	if err == nil || !state.Saved || state.Hardened || unix.Getrlimit(unix.RLIMIT_CORE, &limit) != nil || limit.Cur != 0 {
		t.Fatalf("partial hardening: state=%+v limit=%+v err=%v", state, limit, err)
	}
}

func TestAmbiguousProbeWithForegroundStdin(t *testing.T) {
	if os.Getenv("SEGEL_TEST_FOREGROUND_STDIN") == "1" {
		if !isForeground(os.Stdin) {
			t.Fatal("not in foreground")
		}
		checkForward(t, unix.EACCES, syscall.SIGUSR1, os.Stdin)
		return
	}
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skip(err)
	}
	defer master.Close()
	if err := unix.IoctlSetPointerInt(int(master.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	num, err := unix.IoctlGetInt(int(master.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", num), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	cmd := exec.Command(os.Args[0], "-test.run=^TestAmbiguousProbeWithForegroundStdin$")
	cmd.Stdin = slave
	cmd.Env = append(os.Environ(), "SEGEL_TEST_FOREGROUND_STDIN=1")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
}
