//go:build unix

package proc

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

type failOutput struct{}

func (failOutput) Write([]byte) (int, error) { return 0, unix.EIO }

func TestSuperviseResults(t *testing.T) {
	for _, tc := range []struct {
		path, script string
		code         int
		startErr     error
	}{
		{"/bin/sh", "exit 0", 0, nil},
		{"/bin/sh", "exit 39", 39, nil},
		{"/bin/sh", "kill -TERM $$", 143, nil},
		{"/does/not/exist", "", 127, unix.ENOENT},
		{t.TempDir(), "", 126, unix.EACCES},
	} {
		env := []string{"STAGED=secret"}
		code, start, wait := Supervise(SuperviseOptions{ResolvedPath: tc.path, Argv: []string{"different-argv-zero", "-c", tc.script}, Env: env})
		if code != tc.code || !errors.Is(start, tc.startErr) || wait != nil || env[0] != "" {
			t.Errorf("%+v: %d %v %v", tc, code, start, wait)
		}
	}
	if code, start, wait := Supervise(SuperviseOptions{ResolvedPath: "/bin/sh", Argv: []string{"sh", "-c", "echo test"}, Stdout: failOutput{}}); code != 1 || start != nil || !errors.Is(wait, unix.EIO) {
		t.Fatal(code, start, wait)
	}
	ch := make(chan os.Signal, 8)
	ch <- syscall.SIGHUP
	ch <- syscall.SIGTERM
	env := []string{"STAGED=secret"}
	code, start, wait := Supervise(SuperviseOptions{ResolvedPath: "/should/never/start", Env: env, SigCh: ch, IgnoredSigs: map[os.Signal]bool{syscall.SIGHUP: true}})
	if code != 143 || start != nil || wait != nil || env[0] != "" {
		t.Fatal(code, start, wait)
	}
}

// The helper and its optional grandchild each acknowledge the same signal.
// A timeout makes failures bounded even if a process group isn't reached.
func TestSuperviseSignalHelper(t *testing.T) {
	role := os.Getenv("SEGEL_TEST_SUPERVISE_ROLE")
	if role == "" {
		return
	}
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGHUP)
	var child *exec.Cmd
	if role == "group" {
		child = exec.Command(os.Args[0], "-test.run=^TestSuperviseSignalHelper$")
		child.Env = append(os.Environ(), "SEGEL_TEST_SUPERVISE_ROLE=grandchild")
		child.Stdout = os.Stdout
		if err := child.Start(); err != nil {
			t.Fatal(err)
		}
	}
	fmt.Println("ready", role, os.Getpid(), unix.Getpgrp())
	select {
	case sig := <-ch:
		fmt.Println("got", role, int(sig.(syscall.Signal)))
	case <-time.After(8 * time.Second):
		os.Exit(99)
	}
	if child != nil && child.Wait() != nil {
		os.Exit(98)
	}
	os.Exit(0)
}

func TestSuperviseForwarding(t *testing.T) {
	for _, tc := range []struct {
		probe error
		sig   syscall.Signal
	}{
		{unix.ENXIO, syscall.SIGUSR1},
		{unix.EACCES, syscall.SIGINT},
		{unix.EMFILE, syscall.SIGQUIT},
		{unix.EACCES, syscall.SIGTERM},
		{unix.EACCES, syscall.SIGHUP},
		{unix.EACCES, syscall.SIGUSR2},
	} {
		t.Run(tc.sig.String(), func(t *testing.T) {
			checkForward(t, tc.probe, tc.sig, nil)
		})
	}
}

// With a controlling terminal on stdin an ambiguous /dev/tty error should
// suppress foreground interrupts, while still forwarding the final signal.
func checkForward(t *testing.T, probe error, sig syscall.Signal, tty *os.File) {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	ch := make(chan os.Signal, 8)
	role, count := "direct", 1
	if probe == unix.ENXIO {
		role, count = "group", 2
	}
	stdin := r
	if tty != nil {
		stdin = tty
	}
	opts := SuperviseOptions{ResolvedPath: os.Args[0], Argv: []string{os.Args[0], "-test.run=^TestSuperviseSignalHelper$"},
		Env: append(os.Environ(), "SEGEL_TEST_SUPERVISE_ROLE="+role), Stdin: stdin, Stdout: w, Stderr: os.Stderr, SigCh: ch, IgnoredSigs: map[os.Signal]bool{syscall.SIGPIPE: true}}
	type outcome struct {
		code        int
		start, wait error
	}
	result := make(chan outcome, 1)
	go func() {
		code, start, wait := supervise(opts, nil, probe)
		w.Close()
		result <- outcome{code, start, wait}
	}()
	scanner := bufio.NewScanner(r)
	for range count {
		if !scanner.Scan() {
			t.Fatalf("no ready line: %v", scanner.Err())
		}
		var who string
		var pid, pgid int
		if _, err := fmt.Sscanf(scanner.Text(), "ready %s %d %d", &who, &pid, &pgid); err != nil {
			t.Fatal(err)
		}
		if (who == "group" && pgid != pid) || (who == "direct" && pgid != unix.Getpgrp()) {
			t.Fatal(scanner.Text())
		}
	}
	if tty != nil {
		ch <- syscall.SIGINT
		ch <- syscall.SIGQUIT
	}
	ch <- syscall.SIGPIPE
	ch <- sig
	var got []string
	for scanner.Scan() {
		got = append(got, scanner.Text())
	}
	if res := <-result; res != (outcome{}) || len(got) != count {
		t.Fatal(res, got)
	}
	for _, line := range got {
		if !strings.HasSuffix(line, " "+strconv.Itoa(int(sig))) {
			t.Fatal(line)
		}
	}
}
