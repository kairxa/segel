//go:build linux

package proc

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// CoreLimitState stores the process's original soft/hard RLIMIT_CORE values
// so segel run can restore the soft limit immediately before execve.
type CoreLimitState struct {
	OrigCur  uint64
	Max      uint64
	Saved    bool
	Hardened bool
}

// HardenProcess lowers only the soft RLIMIT_CORE to 0 (preserving Max so
// non-root processes can restore it before execve) and disables dumpability
// via PR_SET_DUMPABLE=0 on Linux.
func HardenProcess() (CoreLimitState, error) {
	return hardenProcess(func() error { return unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) })
}

func hardenProcess(disableDumping func() error) (CoreLimitState, error) {
	var state CoreLimitState
	var rlim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &rlim); err != nil {
		return state, fmt.Errorf("getrlimit RLIMIT_CORE: %w", err)
	}
	state = CoreLimitState{
		OrigCur: rlim.Cur,
		Max:     rlim.Max,
		Saved:   true,
	}
	if rlim.Cur != 0 {
		rlim.Cur = 0
		if err := unix.Setrlimit(unix.RLIMIT_CORE, &rlim); err != nil {
			return state, fmt.Errorf("setrlimit RLIMIT_CORE=0: %w", err)
		}
	}
	if err := disableDumping(); err != nil {
		return state, fmt.Errorf("prctl PR_SET_DUMPABLE=0: %w", err)
	}
	state.Hardened = true
	return state, nil
}

// RestoreCoreLimit restores the saved soft RLIMIT_CORE immediately before execve.
func RestoreCoreLimit(state CoreLimitState) error {
	if !state.Saved {
		return nil
	}
	rlim := unix.Rlimit{
		Cur: state.OrigCur,
		Max: state.Max,
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &rlim); err != nil {
		return fmt.Errorf("restore RLIMIT_CORE: %w", err)
	}
	return nil
}
