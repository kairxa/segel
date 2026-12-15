//go:build unix

package crypto

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/kairxa/segel/internal/fsutil"
	"golang.org/x/sys/unix"
)

const (
	DefaultScryptWorkFactor = 18
	MaxScryptWorkFactor     = 22
	MaxIdentityFileBytes    = 64 * 1024
)

var reDevFD = regexp.MustCompile(`^(/dev/fd|/proc/self/fd)/[0-9]+$`)

// IsDescriptorPath identifies the special identity inputs that bypass file mode checks.
func IsDescriptorPath(path string) bool { return reDevFD.MatchString(path) }

// ErrInterrupted is returned when interactive passphrase entry is interrupted
// by SIGINT or SIGTERM, allowing callers to run deferred cleanup cleanly.
type ErrInterrupted struct {
	Signal syscall.Signal
}

func (e ErrInterrupted) Error() string {
	return fmt.Sprintf("interrupted by signal %v", e.Signal)
}

func (e ErrInterrupted) ExitCode() int {
	if e.Signal == syscall.SIGTERM {
		return 143
	}
	return 130
}

// IdentitySource tracks where a loaded identity came from.
type IdentitySource string

const (
	SourceFlag    IdentitySource = "flag"
	SourceEnvFile IdentitySource = "env_file"
	SourceEnvKey  IdentitySource = "env_key"
	SourceDefault IdentitySource = "default"
	SourceAuto    IdentitySource = "auto"
)

// LoadedIdentity holds a parsed hybrid PQ identity plus provenance metadata.
type LoadedIdentity struct {
	Identity  *age.HybridIdentity
	Source    IdentitySource
	Path      string // non-empty for file-backed identities
	IsDevFD   bool
	Encrypted bool
	// Device and inode of the opened regular file, even if Path is later replaced.
	HasStat  bool
	Dev, Ino uint64
}

// ResolveOptions controls identity discovery and passphrase prompting.
type ResolveOptions struct {
	FlagPath      string
	PromptContext string
	StrictPerms   bool
	WarnWriter    io.Writer
	// PassphraseFunc overrides interactive /dev/tty prompting (for tests).
	PassphraseFunc func(prompt string) ([]byte, error)
}

// IsCI returns true when CI is set to "true" or "1" (case-insensitive).
func IsCI() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("CI")))
	return v == "true" || v == "1"
}

// DefaultIdentityPath returns ${XDG_CONFIG_HOME:-~/.config}/segel/identity.key.
func DefaultIdentityPath() (string, error) {
	dir, err := ConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "identity.key"), nil
}

// ConfigDir returns the absolute directory for Segel identities and local trust.
func ConfigDir() (string, error) {
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		if !filepath.IsAbs(xdg) {
			return "", errors.New("XDG_CONFIG_HOME must be absolute")
		}
		return filepath.Join(xdg, "segel"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	if !filepath.IsAbs(home) {
		return "", errors.New("HOME must be absolute")
	}
	return filepath.Join(home, ".config", "segel"), nil
}

// PubPathForKey derives the companion public-key sidecar path from a key path.
// E.g. ".../identity.key" -> ".../identity.pub"; ".../foo" -> ".../foo.pub".
func PubPathForKey(keyPath string) string {
	if strings.HasSuffix(keyPath, ".key") {
		return strings.TrimSuffix(keyPath, ".key") + ".pub"
	}
	return keyPath + ".pub"
}

// GenerateIdentity creates a new hybrid ML-KEM-768 + X25519 identity.
func GenerateIdentity() (*age.HybridIdentity, error) {
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		return nil, fmt.Errorf("generate hybrid PQ identity: %w", err)
	}
	return id, nil
}

// SaveIdentity atomically saves id to keyPath (0600) and its public key to
// PubPathForKey(keyPath) (0644). When overwrite is false, refuses to overwrite
// an existing keyPath. If passphrase != "", keyPath is written as standard age
// scrypt ciphertext (workFactor defaults to 18; values > MaxScryptWorkFactor
// are rejected so Segel never writes an unloadable key). Never chmods
// pre-existing parent directories.
func SaveIdentity(keyPath string, id *age.HybridIdentity, passphrase string, workFactor int, overwrite bool) error {
	if id == nil {
		return errors.New("nil identity")
	}
	if !overwrite {
		if _, err := os.Lstat(keyPath); err == nil {
			return fmt.Errorf("identity file %q already exists (refusing to overwrite)", keyPath)
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("lstat %q: %w", keyPath, err)
		}
	}

	parentDir := filepath.Dir(keyPath)
	_, parentErr := os.Lstat(parentDir)
	parentExisted := parentErr == nil
	if err := os.MkdirAll(parentDir, 0700); err != nil {
		return fmt.Errorf("create identity dir: %w", err)
	}
	if !parentExisted {
		// Only tighten permissions on directories created by this call (never chmod $HOME or /tmp).
		_ = os.Chmod(parentDir, 0700)
	}

	plain := []byte(id.String() + "\n")
	defer clear(plain)

	var keyBytes []byte
	if passphrase != "" {
		if workFactor <= 0 {
			workFactor = DefaultScryptWorkFactor
		}
		if workFactor > MaxScryptWorkFactor {
			return fmt.Errorf("scrypt work factor %d exceeds maximum allowed (%d)", workFactor, MaxScryptWorkFactor)
		}
		r, err := age.NewScryptRecipient(passphrase)
		if err != nil {
			return fmt.Errorf("init scrypt recipient: %w", err)
		}
		r.SetWorkFactor(workFactor)
		var buf bytes.Buffer
		w, err := age.Encrypt(&buf, r)
		if err != nil {
			return fmt.Errorf("scrypt encrypt identity: %w", err)
		}
		if _, err := w.Write(plain); err != nil {
			return fmt.Errorf("write scrypt identity: %w", err)
		}
		if err := w.Close(); err != nil {
			return fmt.Errorf("close scrypt identity: %w", err)
		}
		keyBytes = buf.Bytes()
	} else {
		keyBytes = plain
	}

	if err := fsutil.WriteAtomicExternal(keyPath, keyBytes, 0600); err != nil {
		return fmt.Errorf("write identity key: %w", err)
	}
	pubPath := PubPathForKey(keyPath)
	pubBytes := []byte(id.Recipient().String() + "\n")
	if err := fsutil.WriteAtomicExternal(pubPath, pubBytes, 0644); err != nil {
		return fmt.Errorf("write public key sidecar: %w", err)
	}
	return nil
}

const identityReadFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_CLOEXEC | unix.O_NONBLOCK

func validLeaf(name string) bool {
	return name != "" && name != "." && name != ".." && filepath.Base(name) == name
}

func ownedByUser(st *unix.Stat_t) bool {
	return os.Geteuid() == 0 || int(st.Uid) == os.Geteuid()
}

// ReadSidecarPubAt reads only a regular, locally owned, non-writable-by-others
// sidecar inside the pinned directory. Only ENOENT means absent.
func ReadSidecarPubAt(dirfd int, name string) (*age.HybridRecipient, bool, error) {
	if !validLeaf(name) {
		return nil, false, errors.New("invalid sidecar filename")
	}
	return readSidecar(dirfd, name, true)
}

// Legacy public key files can be shared. Preserve their original permissions policy.
func readSidecarPub(path string) (*age.HybridRecipient, bool, error) {
	return readSidecar(unix.AT_FDCWD, path, false)
}

func readSidecar(dirfd int, pubPath string, privateDir bool) (*age.HybridRecipient, bool, error) {
	fd, err := unix.Openat(dirfd, pubPath, identityReadFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) {
			return nil, false, nil
		}
		if errors.Is(err, syscall.ELOOP) {
			return nil, false, fmt.Errorf("refusing symlink public key sidecar %q: %w", pubPath, err)
		}
		return nil, false, fmt.Errorf("open public key sidecar %q: %w", pubPath, err)
	}
	f := os.NewFile(uintptr(fd), pubPath)
	defer f.Close()

	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, false, fmt.Errorf("fstat public key sidecar %q: %w", pubPath, err)
	}
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return nil, false, fmt.Errorf("public key sidecar %q is not a regular file", pubPath)
	}
	if privateDir && (!ownedByUser(&st) || st.Mode&0022 != 0) {
		return nil, false, fmt.Errorf("unsafe owner or permissions on public key sidecar %q", pubPath)
	}

	raw, err := readBoundedIdentity(f)
	if err != nil {
		return nil, false, fmt.Errorf("read public key sidecar %q: %w", pubPath, err)
	}
	defer clear(raw)
	pub := strings.TrimSpace(string(raw))
	r, err := age.ParseHybridRecipient(pub)
	if err != nil {
		return nil, false, fmt.Errorf("invalid public key in sidecar %q", pubPath)
	}
	return r, true, nil
}

// ReadRecipientFile accepts only a standalone hybrid public key. Never
// include parser errors here, since a user might supply a private key file.
func ReadRecipientFile(path string) (string, error) {
	pub, found, err := readSidecarPub(path)
	if err != nil || !found {
		return "", errors.New("expected a readable regular file containing one age1pq1 public key (use the .pub file)")
	}
	return pub.String(), nil
}

// ReadPublicKey returns the public key for keyPath. If keyPath is unencrypted,
// loads and cross-checks it against the companion .pub sidecar (if present) so
// a stale .pub is never silently trusted. If keyPath is passphrase-protected,
// returns the safely verified companion .pub without prompting.
func ReadPublicKey(keyPath string) (string, error) {
	if !IsDescriptorPath(keyPath) {
		pubStr, hasSidecar, err := readSidecarPub(PubPathForKey(keyPath))
		if err != nil {
			return "", err
		}
		// Inspect keyPath without prompting: if unencrypted, cross-check; if encrypted, use sidecar.
		var prompted bool
		loaded, lerr := LoadIdentityFromFile(keyPath, SourceFlag, ResolveOptions{
			PassphraseFunc: func(string) ([]byte, error) {
				prompted = true
				return nil, errors.New("passphrase required")
			},
		})
		if lerr == nil {
			return loaded.Identity.Recipient().String(), nil
		}
		if prompted && hasSidecar {
			return pubStr.String(), nil
		}
		if errors.Is(lerr, syscall.ENOENT) && hasSidecar {
			return pubStr.String(), nil
		}
		if prompted && !hasSidecar {
			return "", fmt.Errorf("identity %q is passphrase-protected and companion %q is missing", keyPath, PubPathForKey(keyPath))
		}
		return "", lerr
	}
	loaded, err := LoadIdentityFromFile(keyPath, SourceFlag, ResolveOptions{
		PassphraseFunc: func(string) ([]byte, error) {
			return nil, fmt.Errorf("identity %q is passphrase-protected", keyPath)
		},
	})
	if err != nil {
		return "", err
	}
	return loaded.Identity.Recipient().String(), nil
}

// ResolveIdentity locates and loads the active hybrid PQ identity according to
// precedence: --identity > SEGEL_IDENTITY_FILE > SEGEL_KEY > default keyfile.
func ResolveIdentity(opts ResolveOptions) (*LoadedIdentity, error) {
	if opts.FlagPath != "" {
		return LoadIdentityFromFile(opts.FlagPath, SourceFlag, opts)
	}
	if envFile := os.Getenv("SEGEL_IDENTITY_FILE"); envFile != "" {
		return LoadIdentityFromFile(envFile, SourceEnvFile, opts)
	}
	if envKey := os.Getenv("SEGEL_KEY"); envKey != "" {
		id, err := ParseHybridIdentityText([]byte(strings.TrimSpace(envKey)))
		if err != nil {
			return nil, fmt.Errorf("invalid SEGEL_KEY: %w", err)
		}
		return &LoadedIdentity{
			Identity: id,
			Source:   SourceEnvKey,
		}, nil
	}
	defPath, err := DefaultIdentityPath()
	if err != nil {
		return nil, err
	}
	return LoadIdentityFromFile(defPath, SourceDefault, opts)
}

// ValidateIdentityFileMetaAt checks a candidate without reading private key bytes.
func ValidateIdentityFileMetaAt(dirfd int, name string, strictPerms bool) error {
	if !validLeaf(name) {
		return errors.New("invalid identity filename")
	}
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return fmt.Errorf("stat identity file %q: %w", name, err)
	}
	return checkIdentityMeta(&st, name, ResolveOptions{StrictPerms: strictPerms})
}

func checkIdentityMeta(st *unix.Stat_t, path string, opts ResolveOptions) error {
	if (st.Mode & unix.S_IFMT) != unix.S_IFREG {
		return fmt.Errorf("identity file %q is not a regular file", path)
	}

	euid := os.Geteuid()
	if !ownedByUser(st) {
		return fmt.Errorf("identity file %q is owned by uid %d, expected %d", path, st.Uid, euid)
	}
	perm := st.Mode & 0777
	if perm&0022 != 0 {
		return fmt.Errorf("refusing group/world-writable identity file %q (mode %04o; run chmod 0600)", path, perm)
	}
	if perm&0044 != 0 {
		if IsCI() && !opts.StrictPerms {
			if opts.WarnWriter != nil {
				fmt.Fprintf(opts.WarnWriter, "segel: warning: identity file %q has permissive mode %04o in CI\n", path, perm)
			}
		} else {
			return fmt.Errorf("refusing group/world-readable identity file %q (mode %04o; run chmod 0600)", path, perm)
		}
	}

	return nil
}

// LoadIdentityFromFile loads a legacy identity and checks its companion if present.
func LoadIdentityFromFile(path string, src IdentitySource, opts ResolveOptions) (*LoadedIdentity, error) {
	if IsDescriptorPath(path) {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("open fd identity %q: %w", path, err)
		}
		defer f.Close()
		var st unix.Stat_t
		hasRegStat := unix.Fstat(int(f.Fd()), &st) == nil && (st.Mode&unix.S_IFMT) == unix.S_IFREG
		loaded, err := decodeIdentity(f, path, src, true, opts)
		if err != nil {
			return nil, err
		}
		if hasRegStat {
			loaded.HasStat = true
			loaded.Dev = uint64(st.Dev)
			loaded.Ino = st.Ino
		}
		return loaded, nil
	}
	loaded, err := loadRegularIdentity(unix.AT_FDCWD, path, path, src, opts)
	if err != nil {
		return nil, err
	}
	pubPath := PubPathForKey(path)
	pub, found, err := readSidecarPub(pubPath)
	if err != nil {
		return nil, err
	}
	if found && pub.String() != loaded.Identity.Recipient().String() {
		return nil, fmt.Errorf("identity %q public key does not match companion sidecar %q", path, pubPath)
	}
	return loaded, nil
}

// LoadIdentityAt uses displayPath only for diagnostics, never for opening the key or its sidecar.
func LoadIdentityAt(dirfd int, name, displayPath string, source IdentitySource, expected *age.HybridRecipient, opts ResolveOptions) (*LoadedIdentity, error) {
	if !validLeaf(name) || expected == nil {
		return nil, errors.New("invalid identity filename or missing expected recipient")
	}
	loaded, err := loadRegularIdentity(dirfd, name, displayPath, source, opts)
	if err != nil {
		return nil, err
	}
	if loaded.Identity.Recipient().String() != expected.String() {
		return nil, fmt.Errorf("identity %q public key does not match approved sidecar", displayPath)
	}
	return loaded, nil
}

func loadRegularIdentity(dirfd int, name, path string, src IdentitySource, opts ResolveOptions) (*LoadedIdentity, error) {
	fd, err := unix.Openat(dirfd, name, identityReadFlags, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("refusing symlink identity file %q: %w", path, err)
		}
		return nil, fmt.Errorf("open identity file %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("fstat identity file %q: %w", path, err)
	}
	if err := checkIdentityMeta(&st, path, opts); err != nil {
		return nil, err
	}
	loaded, err := decodeIdentity(f, path, src, false, opts)
	if err != nil {
		return nil, err
	}
	loaded.HasStat = true
	loaded.Dev, loaded.Ino = uint64(st.Dev), uint64(st.Ino)
	return loaded, nil
}

func decodeIdentity(f *os.File, path string, src IdentitySource, isFD bool, opts ResolveOptions) (*LoadedIdentity, error) {
	raw, err := readBoundedIdentity(f)
	if err != nil {
		return nil, fmt.Errorf("read identity file %q: %w", path, err)
	}
	defer clear(raw)

	var plain []byte
	encrypted := false
	trimmed := bytes.TrimSpace(raw)
	switch {
	case bytes.HasPrefix(raw, []byte("age-encryption.org/v1\n")):
		encrypted = true
		var err error
		plain, err = decryptScryptIdentity(bytes.NewReader(raw), path, opts)
		if err != nil {
			return nil, err
		}
	case bytes.HasPrefix(trimmed, []byte(armor.Header)):
		encrypted = true
		var err error
		plain, err = decryptScryptIdentity(armor.NewReader(bytes.NewReader(trimmed)), path, opts)
		if err != nil {
			return nil, err
		}
	default:
		plain = raw
	}
	if encrypted {
		defer clear(plain)
	}

	id, err := ParseHybridIdentityText(plain)
	if err != nil {
		return nil, fmt.Errorf("parse identity %q: %w", path, err)
	}

	return &LoadedIdentity{
		Identity:  id,
		Source:    src,
		Path:      path,
		IsDevFD:   isFD,
		Encrypted: encrypted,
	}, nil
}

func readBoundedIdentity(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxIdentityFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxIdentityFileBytes {
		clear(b)
		return nil, fmt.Errorf("identity file exceeds %d bytes", MaxIdentityFileBytes)
	}
	return b, nil
}

func decryptScryptIdentity(r io.Reader, path string, opts ResolveOptions) ([]byte, error) {
	promptFn := opts.PassphraseFunc
	if promptFn == nil {
		promptFn = ReadPassphraseTTY
	}
	label := SanitizeDisplay(path)
	if opts.PromptContext != "" {
		label += fmt.Sprintf(" (%s)", opts.PromptContext)
	}
	passBytes, err := promptFn(fmt.Sprintf("Enter passphrase for %s: ", label))
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	defer clear(passBytes)

	scryptID, err := age.NewScryptIdentity(string(passBytes))
	if err != nil {
		return nil, fmt.Errorf("init scrypt identity: %w", err)
	}
	scryptID.SetMaxWorkFactor(MaxScryptWorkFactor)

	dec, err := age.Decrypt(r, scryptID)
	if err != nil {
		return nil, fmt.Errorf("unlock passphrase-protected identity %q: %w", path, err)
	}
	plain, err := io.ReadAll(io.LimitReader(dec, MaxIdentityFileBytes+1))
	if err != nil {
		clear(plain)
		return nil, fmt.Errorf("decrypt passphrase-protected identity %q: %w", path, err)
	}
	if len(plain) > MaxIdentityFileBytes {
		clear(plain)
		return nil, fmt.Errorf("decrypted identity exceeds %d bytes", MaxIdentityFileBytes)
	}
	return plain, nil
}

// ParseHybridIdentityText parses an unencrypted identity text (supporting blank
// lines and '#' comment lines from age-keygen -pq) and enforces strictly ONE
// hybrid PQ AGE-SECRET-KEY-PQ-1... identity (rejecting classical X25519 keys).
func ParseHybridIdentityText(raw []byte) (*age.HybridIdentity, error) {
	var found *age.HybridIdentity
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "AGE-SECRET-KEY-1") {
			return nil, errors.New("classical X25519 identity is forbidden (hybrid PQ AGE-SECRET-KEY-PQ-1... required)")
		}
		id, err := age.ParseHybridIdentity(line)
		if err != nil {
			return nil, fmt.Errorf("invalid hybrid PQ identity line: %w", err)
		}
		if found != nil {
			return nil, errors.New("identity file must contain strictly one AGE-SECRET-KEY-PQ-1... key")
		}
		found = id
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if found == nil {
		return nil, errors.New("no AGE-SECRET-KEY-PQ-1... identity found")
	}
	return found, nil
}

// ReadPassphraseTTY prompts securely on /dev/tty with ECHO disabled (keeping
// ICANON and ISIG enabled so Backspace and Ctrl-C work natively). Uses
// unix.Poll with a wakeup self-pipe so SIGINT/SIGTERM immediately interrupts
// the read without closing tty from another goroutine, restores termios on the
// main goroutine before closing tty, and returns ErrInterrupted cleanly.
func ReadPassphraseTTY(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open /dev/tty for passphrase prompt: %w", err)
	}
	defer tty.Close()

	fd := int(tty.Fd())
	oldTermios, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return nil, fmt.Errorf("get terminal attributes: %w", err)
	}
	noEcho := *oldTermios
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &noEcho); err != nil {
		return nil, fmt.Errorf("disable terminal echo: %w", err)
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, oldTermios)
	}()

	_, _ = fmt.Fprint(tty, prompt)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	pw, err := readLineInterruptible(fd, sigCh, false)
	_, _ = fmt.Fprintln(tty)
	return pw, err
}

// ReadSecretValueTTY prompts securely on /dev/tty for a single-line secret
// value (hidden echo, ~1000-byte practical limit due to macOS MAX_CANON).
// If extra bytes remain queued after the newline (multi-line paste), it flushes
// the terminal input queue (preventing pasted lines 2..N from executing in the
// user's shell / landing in shell history!) and returns an actionable error.
func ReadSecretValueTTY(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot open /dev/tty for secret prompt (use --stdin for non-interactive input): %w", err)
	}
	defer tty.Close()
	return ReadSecretValueFromTTYFile(tty, prompt)
}

// ReadSecretValueFromTTYFile implements ReadSecretValueTTY on an already-opened
// TTY *os.File (exported for deterministic PTY testing).
func ReadSecretValueFromTTYFile(tty *os.File, prompt string) ([]byte, error) {
	fd := int(tty.Fd())
	oldTermios, err := unix.IoctlGetTermios(fd, ioctlReadTermios)
	if err != nil {
		return nil, fmt.Errorf("get terminal attributes: %w", err)
	}
	noEcho := *oldTermios
	noEcho.Lflag &^= unix.ECHO
	noEcho.Lflag |= unix.ICANON | unix.ISIG
	if err := unix.IoctlSetTermios(fd, ioctlWriteTermios, &noEcho); err != nil {
		return nil, fmt.Errorf("disable terminal echo: %w", err)
	}
	defer func() {
		_ = unix.IoctlSetTermios(fd, ioctlWriteTermios, oldTermios)
	}()

	_, _ = fmt.Fprint(tty, prompt)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	val, err := readLineInterruptible(fd, sigCh, true)
	// Always flush any remaining unread TTY input (including an unterminated
	// trailing line from a paste or error/signal exit) BEFORE deferred termios
	// restores ECHO so stray secret bytes never echo into the shell prompt.
	flushTTYInput(fd)
	_, _ = fmt.Fprintln(tty)
	return val, err
}

// readLineInterruptible reads a single line (capped at 4096 bytes) from fd
// using unix.Poll + a wakeup self-pipe so signals on sigCh abort immediately
// without touching fd from another goroutine. When rejectMultiline is true,
// checks for queued bytes immediately after '\n' and flushes the TTY input
// queue on multi-line paste.
func readLineInterruptible(fd int, sigCh <-chan os.Signal, rejectMultiline bool) ([]byte, error) {
	wakeR, wakeW, err := os.Pipe()
	if err != nil {
		return nil, fmt.Errorf("create wakeup pipe: %w", err)
	}
	defer wakeR.Close()
	defer wakeW.Close()

	doneCh := make(chan struct{})
	goroutineDone := make(chan struct{})
	var caughtSig syscall.Signal

	go func() {
		defer close(goroutineDone)
		select {
		case sig := <-sigCh:
			if s, ok := sig.(syscall.Signal); ok {
				caughtSig = s
			} else {
				caughtSig = syscall.SIGINT
			}
			_, _ = wakeW.Write([]byte{1})
		case <-doneCh:
		}
	}()
	defer func() {
		if doneCh != nil {
			close(doneCh)
			<-goroutineDone
		}
	}()

	const maxPassLen = 4096
	out := make([]byte, 0, maxPassLen)
	var one [1]byte
	pollFds := []unix.PollFd{
		{Fd: int32(fd), Events: unix.POLLIN},
		{Fd: int32(wakeR.Fd()), Events: unix.POLLIN},
	}

	for {
		pollFds[0].Revents = 0
		pollFds[1].Revents = 0
		n, perr := unix.Poll(pollFds, -1)
		if perr != nil {
			if errors.Is(perr, syscall.EINTR) {
				continue
			}
			clear(out)
			return nil, fmt.Errorf("poll tty: %w", perr)
		}
		if n == 0 {
			continue
		}
		if pollFds[1].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) != 0 {
			clear(out)
			// Synchronize goroutine before reading caughtSig.
			close(doneCh)
			<-goroutineDone
			doneCh = nil
			return nil, ErrInterrupted{Signal: caughtSig}
		}
		if pollFds[0].Revents&(unix.POLLIN|unix.POLLHUP|unix.POLLERR) != 0 {
			rn, rerr := unix.Read(fd, one[:])
			if rerr != nil {
				if errors.Is(rerr, syscall.EINTR) {
					continue
				}
				clear(out)
				return nil, fmt.Errorf("read tty: %w", rerr)
			}
			if rn == 0 || one[0] == '\n' {
				if rejectMultiline && one[0] == '\n' {
					// Short grace poll (30 ms) catches multi-line pastes delivered across
					// terminal/SSH chunk boundaries and flushes lines 2..N before echo returns.
					checkFd := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
					if cn, cerr := unix.Poll(checkFd, 30); cerr == nil && cn > 0 && checkFd[0].Revents&unix.POLLIN != 0 {
						flushTTYInput(fd)
						clear(out)
						return nil, errors.New("multi-line paste detected on TTY; input flushed for safety — use --stdin for multiline or large secrets")
					}
				}
				if rejectMultiline && len(out) >= maxTTYLineLen {
					flushTTYInput(fd)
					clear(out)
					return nil, fmt.Errorf("secret value may have been truncated by the terminal canonical line buffer (>= %d bytes); use --stdin for large secrets", maxTTYLineLen)
				}
				break
			}
			if one[0] == '\r' {
				continue
			}
			if rejectMultiline && len(out) >= maxTTYLineLen {
				flushTTYInput(fd)
				clear(out)
				return nil, fmt.Errorf("secret value may have been truncated by the terminal canonical line buffer (>= %d bytes); use --stdin for large secrets", maxTTYLineLen)
			}
			if len(out) >= maxPassLen {
				if rejectMultiline {
					flushTTYInput(fd)
				}
				clear(out)
				if rejectMultiline {
					return nil, fmt.Errorf("secret value exceeds TTY input limit (%d bytes); use --stdin for large secrets", maxPassLen)
				}
				return nil, fmt.Errorf("passphrase exceeds maximum length (%d bytes)", maxPassLen)
			}
			out = append(out, one[0])
		}
	}
	return out, nil
}
