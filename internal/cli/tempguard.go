package cli

import (
	"os"
	"os/signal"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/kairxa/segel/internal/fsutil"
)

// tempDirGuard manages a private 0700 plaintext temp directory with race-free
// cleanup on normal exit AND on SIGINT, SIGTERM, SIGHUP, and SIGQUIT.
// While an interactive editor owns the TTY, call SuspendSignalExit() before
// launching editor.Runner.Run (which forwards TERM/HUP/QUIT to the editor and
// returns editor.SignalError so defer Cleanup() runs AFTER the editor exits)
// and ResumeSignalExit() immediately after Run returns.
type tempDirGuard struct {
	dir        string
	preserve   atomic.Bool
	inEditor   atomic.Bool
	cleanOnce  sync.Once
	sigCh      chan os.Signal
	stopCh     chan struct{}
	workerDone chan struct{}
}

func newTempDirGuard(prefix string) (*tempDirGuard, error) {
	dir, _, err := fsutil.SecureTempDir(prefix)
	if err != nil {
		return nil, err
	}
	g := &tempDirGuard{
		dir:        dir,
		sigCh:      make(chan os.Signal, 4),
		stopCh:     make(chan struct{}),
		workerDone: make(chan struct{}),
	}
	signal.Notify(g.sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT)
	go g.watchSignals()
	return g, nil
}

func (g *tempDirGuard) watchSignals() {
	defer close(g.workerDone)
	for {
		select {
		case s := <-g.sigCh:
			if g.inEditor.Load() {
				// Editor runner owns signal forwarding & child reaping right now.
				continue
			}
			g.wipeNow()
			code := ExitSIGINT
			if sysSig, ok := s.(syscall.Signal); ok {
				code = 128 + int(sysSig)
			}
			os.Exit(code)
		case <-g.stopCh:
			return
		}
	}
}

func (g *tempDirGuard) Dir() string { return g.dir }

func (g *tempDirGuard) Preserve() { g.preserve.Store(true) }

func (g *tempDirGuard) SuspendSignalExit() { g.inEditor.Store(true) }

func (g *tempDirGuard) ResumeSignalExit() { g.inEditor.Store(false) }

func (g *tempDirGuard) wipeNow() {
	if g.preserve.Load() {
		return
	}
	g.cleanOnce.Do(func() {
		_ = fsutil.WipeAndRemoveDir(g.dir)
	})
}

func (g *tempDirGuard) Close() {
	signal.Stop(g.sigCh)
	close(g.stopCh)
	<-g.workerDone
	g.wipeNow()
}
