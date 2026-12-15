//go:build linux

package cli_test

import (
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kairxa/segel/internal/crypto"
	"golang.org/x/sys/unix"
)

// Run under a real job-control shell. Keep the child alive across multiple
// interrupts so a duplicate forwarded signal is observable.
func TestFileEnvPTYChild(t *testing.T) {
	if os.Getenv("TEST_RUN_PTY_CHILD") != "1" {
		return
	}
	ch := make(chan os.Signal, 8)
	signal.Notify(ch, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2)
	fmt.Println("child-ready", os.Getppid(), unix.Getpgrp(), os.Getenv("TEST_CERT"), "child-online")
	for {
		select {
		case sig := <-ch:
			if _, err := os.Stat(os.Getenv("TEST_CERT")); err != nil {
				t.Fatal(err)
			}
			fmt.Printf("received-%d!\n", sig)
			if sig == syscall.SIGUSR2 {
				os.Exit(0)
			}
		case <-time.After(12 * time.Second):
			os.Exit(97)
		}
	}
}

type runTerminal struct {
	master *os.File
	output string
	done   chan error
}

func startRunTerminal(t *testing.T, root string, env []string, script string, args ...string) *runTerminal {
	t.Helper()
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no PTY: %v", err)
	}
	t.Cleanup(func() { m.Close() })
	if err := unix.IoctlSetPointerInt(int(m.Fd()), unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	num, err := unix.IoctlGetInt(int(m.Fd()), unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	slave, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", num), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer slave.Close()
	bin := getSegelBin(t)
	params := []string{"--noprofile", "--norc", "-mc", script, "controller", bin, "run", certFlag, "--"}
	cmd := exec.Command("bash", append(params, args...)...)
	cmd.Dir = root
	cmd.Env = cleanBaseEnv(bin, env)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	term := &runTerminal{master: m, done: make(chan error, 1)}
	go func() { term.done <- cmd.Wait() }()
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	return term
}

func (term *runTerminal) send(t *testing.T, input string) {
	t.Helper()
	if _, err := term.master.WriteString(input); err != nil {
		t.Fatal(err)
	}
}

func (term *runTerminal) until(t *testing.T, marker string) {
	t.Helper()
	end := time.Now().Add(8 * time.Second)
	for !strings.Contains(term.output, marker) {
		poll := []unix.PollFd{{Fd: int32(term.master.Fd()), Events: unix.POLLIN}}
		n, err := unix.Poll(poll, 200)
		if err == unix.EINTR {
			continue
		}
		if err != nil || time.Now().After(end) {
			t.Fatalf("waiting for %q: %v, got %q", marker, err, term.output)
		}
		if n == 0 {
			continue
		}
		buf := make([]byte, 4096)
		n, err = term.master.Read(buf)
		term.output += string(buf[:n])
		if err != nil {
			t.Fatalf("PTY closed before %q: %v, got %q", marker, err, term.output)
		}
	}
}

func (term *runTerminal) wait(t *testing.T) {
	t.Helper()
	select {
	case err := <-term.done:
		if err != nil {
			t.Fatalf("job failed: %v, output %q", err, term.output)
		}
	case <-time.After(8 * time.Second):
		t.Fatalf("job hung: %q", term.output)
	}
}

func TestFileEnvPTYJobControl(t *testing.T) {
	root, env := fileEnvRepo(t)
	for _, background := range []bool{false, true} {
		t.Run(fmt.Sprintf("background=%t", background), func(t *testing.T) {
			script := `"$@"`
			if background {
				script = `
					"$@" &
					read -r start
					fg
					echo job-stopped
					read -r resume
					fg
				`
			}
			term := startRunTerminal(t, root, append(env, "TEST_RUN_PTY_CHILD=1"), script, os.Args[0], "-test.run=^TestFileEnvPTYChild$")
			term.until(t, "child-online")
			line := strings.SplitN(term.output, "child-ready ", 2)[1]
			var pid, group int
			var path string
			if _, err := fmt.Sscan(line, &pid, &group, &path); err != nil || pid != group {
				t.Fatalf("wrong group: %v %q", err, line)
			}
			checkFg := func() {
				t.Helper()
				end := time.Now().Add(5 * time.Second)
				for {
					fg, err := unix.IoctlGetInt(int(term.master.Fd()), unix.TIOCGPGRP)
					if err != nil || time.Now().After(end) {
						t.Fatalf("foreground group %d, want %d: %v %q", fg, group, err, term.output)
					}
					if fg == group {
						return
					}
					time.Sleep(10 * time.Millisecond)
				}
			}
			if background {
				fg, err := unix.IoctlGetInt(int(term.master.Fd()), unix.TIOCGPGRP)
				if err != nil || fg == group {
					t.Fatal("job already foreground", fg, err)
				}
				// Direct SIGINT in the background must reach the child.
				if err := unix.Kill(pid, unix.SIGINT); err != nil {
					t.Fatal(err)
				}
				term.until(t, "received-2!")
				term.output = ""
				term.send(t, "start\n")
				checkFg()
				term.send(t, "\x1a")
				term.until(t, "job-stopped")
				if got := splitRead(t, path); string(got) != "file-data" {
					t.Fatal("file changed during SIGTSTP")
				}
				term.send(t, "resume\n")
			}
			checkFg()
			term.send(t, "\x03")
			term.until(t, "received-2!")
			term.send(t, "\x1c")
			term.until(t, "received-3!")
			for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGUSR2} {
				if err := unix.Kill(pid, sig); err != nil {
					t.Fatal(err)
				}
				term.until(t, fmt.Sprintf("received-%d!", sig))
			}
			term.wait(t)
			if strings.Count(term.output, "received-2!") != 1 || strings.Count(term.output, "received-3!") != 1 || strings.Contains(term.output, "goroutine ") {
				t.Fatal(term.output)
			}
			if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
				t.Fatal("leftover after job exit", err)
			}
		})
	}
}

func TestFileEnvPTYPipeAndIgnoredSignals(t *testing.T) {
	root, env := fileEnvRepo(t)
	pipe := startRunTerminal(t, root, env, `echo pipe | "$@"`, "sh", "-ec", `
		read -r data
		test "$data" = pipe
		echo need-tty
		read -r reply </dev/tty
		test "$reply" = done
		echo pipe-ok
	`)
	pipe.until(t, "need-tty")
	pipe.send(t, "done\n")
	pipe.until(t, "pipe-ok")
	pipe.wait(t)

	key := strings.TrimPrefix(env[0], "SEGEL_IDENTITY_FILE=")
	id, err := crypto.LoadIdentityFromFile(key, crypto.SourceEnvFile, crypto.ResolveOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := crypto.SaveIdentity(key, id.Identity, "test-passphrase", 10, true); err != nil {
		t.Fatal(err)
	}
	// nohup ignores HUP. A shell background job may additionally ignore INT.
	// Keep nohup's stdio off the tty while the prompt opens /dev/tty itself.
	term := startRunTerminal(t, root, env, `
		trap '' INT
		nohup "$@" </dev/null >job.log 2>&1
		status=$?
		cat job.log
		exit "$status"
	`, "sh", "-ec", `
		kill -HUP "$PPID"
		kill -INT "$PPID"
		kill -HUP $$
		kill -INT $$
		test -f "$TEST_CERT"
		echo ignored-ok
	`)
	term.until(t, "Enter passphrase")
	term.send(t, "test-passphrase\n")
	term.until(t, "ignored-ok")
	term.wait(t)
}
