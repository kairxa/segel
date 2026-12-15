//go:build unix

package proc

import (
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"golang.org/x/sys/unix"
)

// SupervisedSignals are the signals handled during file materialization and supervision.
var SupervisedSignals = []os.Signal{
	syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGUSR1, syscall.SIGUSR2,
}

// CaptureIgnoredSignals snapshots dispositions before a prompt can temporarily
// subscribe to SIGINT and change signal.Ignored's view of the inherited state.
func CaptureIgnoredSignals() map[os.Signal]bool {
	ignored := make(map[os.Signal]bool)
	for _, sig := range SupervisedSignals {
		ignored[sig] = signal.Ignored(sig)
	}
	return ignored
}

type SuperviseOptions struct {
	ResolvedPath   string
	Argv, Env      []string
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	SigCh          <-chan os.Signal
	IgnoredSigs    map[os.Signal]bool
}

func isForeground(tty *os.File) bool {
	if tty == nil {
		return false
	}
	conn, err := tty.SyscallConn()
	if err != nil {
		return false
	}
	var foreground bool
	err = conn.Control(func(fd uintptr) {
		pgrp, err := unix.IoctlGetInt(int(fd), unix.TIOCGPGRP)
		foreground = err == nil && pgrp == unix.Getpgrp()
	})
	return err == nil && foreground
}

// Supervise starts the resolved command without restoring the core limit.
// The caller owns signal registration and must keep it active through cleanup.
func Supervise(opts SuperviseOptions) (exitCode int, startErr, waitErr error) {
	fd, err := unix.Open("/dev/tty", unix.O_RDONLY|unix.O_NOCTTY|unix.O_CLOEXEC, 0)
	var tty *os.File
	if err == nil {
		tty = os.NewFile(uintptr(fd), "/dev/tty")
		defer tty.Close()
	}
	return supervise(opts, tty, err)
}

func supervise(opts SuperviseOptions, tty *os.File, ttyErr error) (int, error, error) {
	confirmedNoTTY := errors.Is(ttyErr, syscall.ENXIO)
	if ttyErr != nil && !confirmedNoTTY {
		// Ambiguous probe: inherit the group and try stdin for foreground
		// detection. If that fails, forward directly to the child.
		tty, _ = opts.Stdin.(*os.File)
	}
	cmd := &exec.Cmd{
		Path: opts.ResolvedPath, Args: opts.Argv, Env: opts.Env,
		Stdin: opts.Stdin, Stdout: opts.Stdout, Stderr: opts.Stderr,
		SysProcAttr: &syscall.SysProcAttr{Setpgid: confirmedNoTTY},
	}
startup:
	for opts.SigCh != nil {
		select {
		case sig, ok := <-opts.SigCh:
			if !ok {
				opts.SigCh = nil
				continue
			}
			if opts.IgnoredSigs[sig] {
				continue
			}
			clear(opts.Env)
			return 128 + int(sig.(syscall.Signal)), nil, nil
		default:
			break startup
		}
	}
	err := cmd.Start()
	cmd.Env = nil
	clear(opts.Env)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return 127, err, nil
		}
		return 126, err, nil
	}

	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	for {
		select {
		case sig, ok := <-opts.SigCh:
			if !ok {
				opts.SigCh = nil
				continue
			}
			if opts.IgnoredSigs[sig] {
				continue
			}
			if confirmedNoTTY {
				_ = unix.Kill(-cmd.Process.Pid, sig.(syscall.Signal))
				continue
			}
			// A foreground terminal delivers these to the whole group. This
			// also absorbs a direct kill -INT aimed only at foreground segel.
			if (sig == syscall.SIGINT || sig == syscall.SIGQUIT) && isForeground(tty) {
				continue
			}
			_ = cmd.Process.Signal(sig)
		case err := <-waitCh:
			if err == nil {
				return 0, nil, nil
			}
			ee, ok := err.(*exec.ExitError)
			if !ok {
				return 1, nil, err
			}
			ws := ee.Sys().(syscall.WaitStatus)
			if ws.Signaled() {
				return 128 + int(ws.Signal()), nil, nil
			}
			return ee.ExitCode(), nil, nil
		}
	}
}
