//go:build unix

package fsutil

import (
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestInRootSymlinksAndControlCharsRejected(t *testing.T) {
	repo := t.TempDir()
	root, err := os.OpenRoot(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if err := WriteAtomicRoot(root, repo, "real/.env.dev.segel", []byte("secret-data"), 0644); err != nil {
		t.Fatalf("WriteAtomicRoot: %v", err)
	}

	// 1. In-repo relative file symlink.
	if err := os.Symlink("real/.env.dev.segel", filepath.Join(repo, ".env.prod.segel")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFileNoFollow(repo, ".env.prod.segel", 1024); err == nil {
		t.Fatal("expected ReadFileNoFollow to reject in-repo file symlink")
	}
	if err := WriteAtomicRoot(root, repo, ".env.prod.segel", []byte("x"), 0644); err == nil {
		t.Fatal("expected WriteAtomicRoot to reject in-repo file symlink")
	}

	// 2. In-repo parent directory symlink.
	if err := os.Symlink("real", filepath.Join(repo, "linkdir")); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFileNoFollow(repo, "linkdir/.env.dev.segel", 1024); err == nil {
		t.Fatal("expected ReadFileNoFollow to reject in-repo parent-dir symlink")
	}
	if err := WriteAtomicRoot(root, repo, "linkdir/new.segel", []byte("x"), 0644); err == nil {
		t.Fatal("expected WriteAtomicRoot to reject in-repo parent-dir symlink")
	}

	// 3. Escape symlink pointing outside repo.
	outside := filepath.Join(t.TempDir(), "escape.txt")
	_ = os.WriteFile(outside, []byte("outside"), 0600)
	_ = os.Symlink(outside, filepath.Join(repo, "escape.segel"))
	if _, err := ReadFileNoFollow(repo, "escape.segel", 1024); err == nil {
		t.Fatal("expected ReadFileNoFollow to reject escape symlink")
	}

	// 4. Non-regular file (FIFO) rejected instantaneously without blocking.
	fifoPath := filepath.Join(repo, "pipe.segel")
	if err := unix.Mkfifo(fifoPath, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFileNoFollow(repo, "pipe.segel", 1024); err == nil {
		t.Fatal("expected ReadFileNoFollow to reject FIFO")
	}

	// 5. Control and bidi-override characters rejected by ValidateRelPath.
	for _, bad := range []string{"a\x07b.segel", "a\x0bb.segel", "a\x1b[31m.segel", "a\u202eb.segel", "a\x7fb.segel"} {
		if err := ValidateRelPath(bad); err == nil {
			t.Fatalf("expected ValidateRelPath to reject %q", bad)
		}
	}

	// 6. Real file reads cleanly.
	got, err := ReadFileNoFollow(repo, "real/.env.dev.segel", 1024)
	if err != nil || string(got) != "secret-data" {
		t.Fatalf("expected secret-data, got %q err %v", got, err)
	}
}

func TestMoveNoClobberRoot(t *testing.T) {
	repo := t.TempDir()
	root, err := os.OpenRoot(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()

	if err := WriteAtomicRoot(root, repo, "a.segel", []byte("A"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomicRoot(root, repo, "b.segel", []byte("B"), 0644); err != nil {
		t.Fatal(err)
	}

	if err := MoveNoClobberRoot(root, "a.segel", "b.segel"); err == nil {
		t.Fatal("expected MoveNoClobberRoot to refuse overwriting existing b.segel")
	}
	gotB, err := ReadFileNoFollow(repo, "b.segel", 1024)
	if err != nil || string(gotB) != "B" {
		t.Fatalf("b.segel was clobbered: %q, %v", gotB, err)
	}

	if err := MoveNoClobberRoot(root, "a.segel", "sub/c.segel"); err != nil {
		t.Fatalf("MoveNoClobberRoot to sub/c.segel: %v", err)
	}
	gotC, err := ReadFileNoFollow(repo, "sub/c.segel", 1024)
	if err != nil || string(gotC) != "A" {
		t.Fatalf("sub/c.segel mismatch: %q, %v", gotC, err)
	}
	if _, err := os.Lstat(filepath.Join(repo, "a.segel")); !os.IsNotExist(err) {
		t.Fatalf("expected a.segel removed, got err=%v", err)
	}
}

func TestAcquireRepoLockSerializesAndRetriesUnlink(t *testing.T) {
	dir := t.TempDir()
	lockPath := filepath.Join(dir, "segel.lock")
	cfgPath := filepath.Join(dir, ".segel.toml")
	_ = os.WriteFile(cfgPath, []byte("v=0\n"), 0644)

	var active atomic.Int32
	var maxConcurrent atomic.Int32
	var wg sync.WaitGroup

	for i := range 8 {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			lk, err := AcquireRepoLock(lockPath)
			if err != nil {
				t.Errorf("goroutine %d AcquireRepoLock: %v", id, err)
				return
			}
			cur := active.Add(1)
			for {
				prev := maxConcurrent.Load()
				if cur <= prev || maxConcurrent.CompareAndSwap(prev, cur) {
					break
				}
			}
			if err := WriteAtomicExternal(cfgPath, []byte("v=1\n"), 0644); err != nil {
				t.Errorf("goroutine %d write cfg: %v", id, err)
			}
			time.Sleep(5 * time.Millisecond)
			active.Add(-1)
			if err := lk.Release(); err != nil {
				t.Errorf("goroutine %d release: %v", id, err)
			}
		}(i)
	}
	wg.Wait()
	if maxConcurrent.Load() != 1 {
		t.Fatalf("expected strict mutual exclusion (maxConcurrent=1), got %d", maxConcurrent.Load())
	}

	// Verify dev/ino mismatch retry when lock file is unlinked while another waiter blocks!
	lk1, err := AcquireRepoLock(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		lk2, err := AcquireRepoLock(lockPath)
		if err != nil {
			done <- err
			return
		}
		done <- lk2.Release()
	}()
	time.Sleep(20 * time.Millisecond)
	// Unlink and recreate lockPath while lk1 holds old inode, then release lk1.
	_ = os.Remove(lockPath)
	_ = os.WriteFile(lockPath, nil, 0600)
	_ = lk1.Release()
	if err := <-done; err != nil {
		t.Fatalf("AcquireRepoLock retry after unlink failed: %v", err)
	}

	// Reject FIFO as lock file.
	fifoLock := filepath.Join(dir, "fifo.lock")
	_ = unix.Mkfifo(fifoLock, 0600)
	if _, err := AcquireRepoLock(fifoLock); err == nil {
		t.Fatal("expected AcquireRepoLock to reject FIFO lock file")
	}
}

func TestSecureTempDirAndWipeHardening(t *testing.T) {
	dir, _, err := SecureTempDir("segel-test-")
	if err != nil {
		t.Fatalf("SecureTempDir: %v", err)
	}
	info, err := os.Lstat(dir)
	if err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("expected 0700 temp dir, got %04o err=%v", info.Mode().Perm(), err)
	}

	// Create outside victim dir + file; create nested subdir, 0400 read-only file, file symlink, and dir symlink inside temp dir!
	outsideDir := t.TempDir()
	outsideFile := filepath.Join(outsideDir, "keep.txt")
	_ = os.WriteFile(outsideFile, []byte("DO-NOT-WIPE"), 0600)

	nested := filepath.Join(dir, "nested")
	_ = os.Mkdir(nested, 0700)
	roFile := filepath.Join(nested, "ro.env")
	_ = os.WriteFile(roFile, []byte("TOP_SECRET=12345"), 0400)
	_ = os.Symlink(outsideFile, filepath.Join(dir, "evil-file-link"))
	_ = os.Symlink(outsideDir, filepath.Join(dir, "evil-dir-link"))

	if err := WipeAndRemoveDir(dir); err != nil {
		t.Fatalf("WipeAndRemoveDir: %v", err)
	}
	if _, err := os.Lstat(dir); !os.IsNotExist(err) {
		t.Fatalf("expected temp dir removed, err=%v", err)
	}
	if keepData, err := os.ReadFile(outsideFile); err != nil || string(keepData) != "DO-NOT-WIPE" {
		t.Fatalf("outside symlink target was modified: %q, %v", keepData, err)
	}

	// Passing a root symlink to WipeAndRemoveDir MUST only unlink the symlink, never wipe target!
	rootLink := filepath.Join(t.TempDir(), "root-symlink")
	_ = os.Symlink(outsideDir, rootLink)
	if err := WipeAndRemoveDir(rootLink); err != nil {
		t.Fatalf("WipeAndRemoveDir(rootLink): %v", err)
	}
	if _, err := os.Lstat(rootLink); !os.IsNotExist(err) {
		t.Fatalf("expected root symlink removed")
	}
	if keepData, err := os.ReadFile(outsideFile); err != nil || string(keepData) != "DO-NOT-WIPE" {
		t.Fatalf("root symlink target was modified: %q, %v", keepData, err)
	}

	// WipeAndRemoveFile on a 0400 read-only regular file succeeds cleanly.
	roSingle := filepath.Join(t.TempDir(), "ro-single.key")
	_ = os.WriteFile(roSingle, []byte("SECRET-KEY-BYTES"), 0400)
	if err := WipeAndRemoveFile(roSingle); err != nil {
		t.Fatalf("WipeAndRemoveFile(0400): %v", err)
	}
	if _, err := os.Lstat(roSingle); !os.IsNotExist(err) {
		t.Fatalf("expected 0400 file removed")
	}
}
