//go:build linux

package proc

import (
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
