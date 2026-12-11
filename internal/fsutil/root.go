//go:build unix

package fsutil

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf8"

	"golang.org/x/sys/unix"
)

// HasDisallowedControlOrBidi reports whether s contains ASCII C0/DEL control
// characters, Unicode C1 controls (U+0080..U+009F), or Unicode bidirectional
// override/isolate formatting characters (which can spoof terminal/MR output).
func HasDisallowedControlOrBidi(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
			return true
		}
		switch {
		case r >= 0x202A && r <= 0x202E: // LRE, RLE, PDF, LRO, RLO
			return true
		case r >= 0x2066 && r <= 0x2069: // LRI, RLI, FSI, PDI
			return true
		case r == 0x200E || r == 0x200F || r == 0x061C: // LRM, RLM, ALM
			return true
		}
	}
	return false
}

// ValidateRelPath ensures relPath is a clean, non-empty, valid UTF-8,
// repo-relative POSIX path with no "..", no leading "/", no backslashes, and no
// control or bidi-override characters.
func ValidateRelPath(relPath string) error {
	if relPath == "" {
		return errors.New("empty relative path")
	}
	if !utf8.ValidString(relPath) {
		return errors.New("path is not valid UTF-8")
	}
	if HasDisallowedControlOrBidi(relPath) {
		return fmt.Errorf("path contains disallowed control or bidi character: %q", relPath)
	}
	if strings.HasPrefix(relPath, "/") || strings.ContainsRune(relPath, '\\') {
		return fmt.Errorf("path must be relative POSIX: %q", relPath)
	}
	cleaned := path.Clean(relPath)
	if cleaned != relPath || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
		return fmt.Errorf("path must be canonical relative path: %q", relPath)
	}
	return nil
}

// HasGitPathSegment reports whether any path component equals ".git" (case-insensitively).
func HasGitPathSegment(relPath string) bool {
	for _, seg := range strings.Split(relPath, "/") {
		if strings.EqualFold(seg, ".git") {
			return true
		}
	}
	return false
}

// OpenFileNoFollow opens relPath relative to repoRootAbs without following ANY
// symlink at any intermediate directory component or at the leaf itself.
// On non-exclusive opens, prevents blocking on a hostile FIFO via O_NONBLOCK
// and verifies the opened descriptor is a regular file.
func OpenFileNoFollow(repoRootAbs, relPath string, flags int, perm os.FileMode) (*os.File, error) {
	if err := ValidateRelPath(relPath); err != nil {
		return nil, err
	}
	parts := strings.Split(relPath, "/")

	dirfd, err := unix.Open(repoRootAbs, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open repo root %q: %w", repoRootAbs, err)
	}
	defer func() {
		if dirfd >= 0 {
			_ = unix.Close(dirfd)
		}
	}()

	for i := 0; i < len(parts)-1; i++ {
		nextfd, err := unix.Openat(dirfd, parts[i], unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			if errors.Is(err, syscall.ELOOP) || errors.Is(err, syscall.ENOTDIR) {
				return nil, fmt.Errorf("symlink or non-directory component %q in path %q: %w", parts[i], relPath, err)
			}
			return nil, fmt.Errorf("open dir %q in %q: %w", parts[i], relPath, err)
		}
		_ = unix.Close(dirfd)
		dirfd = nextfd
	}

	leaf := parts[len(parts)-1]
	leafFlags := flags | unix.O_NOFOLLOW | unix.O_CLOEXEC
	isExclusiveCreate := (flags&unix.O_CREAT != 0) && (flags&unix.O_EXCL != 0)
	if !isExclusiveCreate {
		// Prevent blocking on a hostile FIFO before fstat verifies S_IFREG.
		leafFlags |= unix.O_NONBLOCK
	}
	fd, err := unix.Openat(dirfd, leaf, leafFlags, uint32(perm.Perm()))
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing to follow symlink at %q: %w", relPath, err)
		}
		return nil, fmt.Errorf("open %q: %w", relPath, err)
	}

	f := os.NewFile(uintptr(fd), filepath.Join(repoRootAbs, filepath.FromSlash(relPath)))
	if !isExclusiveCreate {
		info, err := f.Stat()
		if err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("stat %q: %w", relPath, err)
		}
		if !info.Mode().IsRegular() {
			_ = f.Close()
			return nil, fmt.Errorf("refusing non-regular file %q (mode %v)", relPath, info.Mode())
		}
		_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFL, flags&^unix.O_NONBLOCK)
	}
	return f, nil
}

// ReadFileNoFollow reads relPath relative to repoRootAbs without following any
// symlinks, failing closed if the file exceeds maxBytes (when maxBytes > 0).
func ReadFileNoFollow(repoRootAbs, relPath string, maxBytes int64) ([]byte, error) {
	f, err := OpenFileNoFollow(repoRootAbs, relPath, unix.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if maxBytes > 0 {
		limit := maxBytes
		if limit < math.MaxInt64 {
			limit = maxBytes + 1
		}
		data, err := io.ReadAll(io.LimitReader(f, limit))
		if err != nil {
			return nil, fmt.Errorf("read %q: %w", relPath, err)
		}
		if int64(len(data)) > maxBytes {
			return nil, fmt.Errorf("file %q exceeds maximum allowed size (%d bytes)", relPath, maxBytes)
		}
		return data, nil
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("read %q: %w", relPath, err)
	}
	return data, nil
}

// CheckNoSymlinkPath walks every prefix of relPath top-down using root.Lstat
// and rejects any symlink component. If allowMissingLeaf is true, missing
// components (leaf or not-yet-created ancestors) are permitted once verified
// that no existing ancestor is a symlink.
func CheckNoSymlinkPath(root *os.Root, relPath string, allowMissingLeaf bool) error {
	if err := ValidateRelPath(relPath); err != nil {
		return err
	}
	parts := strings.Split(relPath, "/")
	cur := ""
	for i, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		info, err := root.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) && allowMissingLeaf {
				return nil
			}
			return fmt.Errorf("lstat %q: %w", cur, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing symlink at %q in path %q", cur, relPath)
		}
		isLeaf := i == len(parts)-1
		if !isLeaf && !info.IsDir() {
			return fmt.Errorf("non-directory component %q in path %q", cur, relPath)
		}
	}
	return nil
}

// MkdirAllNoSymlink creates relDir and any missing parents inside root,
// refusing to traverse or create through any symlink component.
func MkdirAllNoSymlink(root *os.Root, relDir string, perm os.FileMode) error {
	if relDir == "" || relDir == "." {
		return nil
	}
	if err := ValidateRelPath(relDir); err != nil {
		return err
	}
	parts := strings.Split(relDir, "/")
	cur := ""
	for _, part := range parts {
		if cur == "" {
			cur = part
		} else {
			cur = cur + "/" + part
		}
		info, err := root.Lstat(cur)
		if err == nil {
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("refusing symlink directory %q", cur)
			}
			if !info.IsDir() {
				return fmt.Errorf("path %q exists and is not a directory", cur)
			}
			continue
		}
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("lstat %q: %w", cur, err)
		}
		if err := root.Mkdir(cur, perm); err != nil {
			if errors.Is(err, os.ErrExist) {
				info2, lerr := root.Lstat(cur)
				if lerr != nil || info2.Mode()&os.ModeSymlink != 0 || !info2.IsDir() {
					return fmt.Errorf("unsafe path %q after mkdir race", cur)
				}
				continue
			}
			return fmt.Errorf("mkdir %q: %w", cur, err)
		}
	}
	return nil
}

// SyncDirRoot opens relDir inside root ("." for repo root) and fsyncs it.
func SyncDirRoot(root *os.Root, relDir string) error {
	if relDir == "" {
		relDir = "."
	}
	d, err := root.Open(relDir)
	if err != nil {
		return fmt.Errorf("open dir %q for sync: %w", relDir, err)
	}
	defer d.Close()
	if err := SyncFile(d); err != nil {
		if errors.Is(err, syscall.EINVAL) {
			return nil
		}
		return fmt.Errorf("sync dir %q: %w", relDir, err)
	}
	return nil
}

// StageTempInRoot writes data to a newly created `.segel-tmp-<rand>` file in
// the same directory as targetRelPath without following symlinks, chmods it to
// perm BEFORE fsync, and returns the repo-relative temp path.
func StageTempInRoot(root *os.Root, repoRootAbs, targetRelPath string, data []byte, perm os.FileMode) (string, error) {
	if err := CheckNoSymlinkPath(root, targetRelPath, true); err != nil {
		return "", err
	}
	parent := path.Dir(targetRelPath)
	if parent != "." {
		if err := MkdirAllNoSymlink(root, parent, 0755); err != nil {
			return "", err
		}
	}
	randHex, err := RandomHex(8)
	if err != nil {
		return "", err
	}
	tmpName := ".segel-tmp-" + randHex
	tmpRel := tmpName
	if parent != "." {
		tmpRel = parent + "/" + tmpName
	}

	f, err := OpenFileNoFollow(repoRootAbs, tmpRel, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0600)
	if err != nil {
		return "", fmt.Errorf("create staged temp %q: %w", tmpRel, err)
	}
	cleanup := func() {
		_ = f.Close()
		_ = root.Remove(tmpRel)
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return "", fmt.Errorf("write staged temp %q: %w", tmpRel, err)
	}
	if err := f.Chmod(perm.Perm()); err != nil {
		cleanup()
		return "", fmt.Errorf("chmod staged temp %q: %w", tmpRel, err)
	}
	if err := SyncFile(f); err != nil {
		cleanup()
		return "", fmt.Errorf("sync staged temp %q: %w", tmpRel, err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpRel)
		return "", fmt.Errorf("close staged temp %q: %w", tmpRel, err)
	}
	return tmpRel, nil
}

// WriteAtomicRoot atomically writes data to relPath inside root with no-follow
// checks, chmod-before-fsync, atomic rename, and parent directory fsync.
func WriteAtomicRoot(root *os.Root, repoRootAbs, relPath string, data []byte, perm os.FileMode) error {
	tmpRel, err := StageTempInRoot(root, repoRootAbs, relPath, data, perm)
	if err != nil {
		return err
	}
	if err := root.Rename(tmpRel, relPath); err != nil {
		_ = root.Remove(tmpRel)
		return fmt.Errorf("rename %q -> %q: %w", tmpRel, relPath, err)
	}
	return SyncDirRoot(root, path.Dir(relPath))
}

// MoveNoClobberRoot moves oldRel to newRel inside root without overwriting an
// existing file at newRel (using Link + Remove).
func MoveNoClobberRoot(root *os.Root, oldRel, newRel string) error {
	if oldRel == newRel {
		return fmt.Errorf("source and destination paths are identical: %q", oldRel)
	}
	if err := CheckNoSymlinkPath(root, oldRel, false); err != nil {
		return err
	}
	if err := CheckNoSymlinkPath(root, newRel, true); err != nil {
		return err
	}
	newParent := path.Dir(newRel)
	if newParent != "." {
		if err := MkdirAllNoSymlink(root, newParent, 0755); err != nil {
			return err
		}
	}
	if err := root.Link(oldRel, newRel); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("destination %q already exists (refusing to overwrite)", newRel)
		}
		return fmt.Errorf("link %q -> %q: %w", oldRel, newRel, err)
	}
	if err := root.Remove(oldRel); err != nil {
		_ = root.Remove(newRel)
		return fmt.Errorf("remove %q after link: %w", oldRel, err)
	}
	if err := SyncDirRoot(root, newParent); err != nil {
		return err
	}
	oldParent := path.Dir(oldRel)
	if oldParent != newParent {
		if err := SyncDirRoot(root, oldParent); err != nil {
			return err
		}
	}
	return nil
}

// RandomHex returns nBytes of cryptographically secure randomness as 2*nBytes lowercase hex chars.
func RandomHex(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("crypto/rand: %w", err)
	}
	return hex.EncodeToString(b), nil
}
