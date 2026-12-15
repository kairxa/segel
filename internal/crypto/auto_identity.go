//go:build unix

package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/fsutil"
	"golang.org/x/sys/unix"
)

// TrustBinding scopes approval to one repository, environment and local key.
type TrustBinding struct {
	RepoRoot    string `json:"repo_root"`
	RepoID      string `json:"repo_id"`
	Env         string `json:"env"`
	Fingerprint string `json:"fingerprint"`
	KeyName     string `json:"key_name"`
}

// AutoIdentityRequest describes a single target. EnvFingerprints includes all
// roles for legacy selection. Only HumanFingerprints can authorize a split key.
type AutoIdentityRequest struct {
	FlagPath          string
	RepoRoot          string
	RepoID            string
	Env               string
	EnvFingerprints   []string
	HumanFingerprints []string
	StrictPerms       bool
	WarnWriter        io.Writer
	ConfirmFunc       func(binding TrustBinding, keyPath string) (bool, error)
	PassphraseFunc    func(prompt string) ([]byte, error)
}

const (
	trustFile  = "trusted-bindings.json"
	trustLimit = 1 << 20
)

var splitEnv = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)

// SanitizeDisplay escapes terminal controls, bidi formatting and invalid UTF-8.
func SanitizeDisplay(s string) string {
	quoted := strconv.Quote(s)
	return quoted[1 : len(quoted)-1]
}

func openTrustedConfigDir(w io.Writer) (int, bool, error) {
	dir, err := ConfigDir()
	if err != nil {
		return -1, false, err
	}
	var before, after unix.Stat_t
	if err := unix.Lstat(dir, &before); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return -1, true, nil
		}
		return -1, false, fmt.Errorf("inspect config directory %q: %w", dir, err)
	}
	skip := func(reason string) (int, bool, error) {
		if w != nil {
			fmt.Fprintf(w, "segel: warning: skipping automatic identity selection for %s config directory %q\n", reason, dir)
		}
		return -1, true, nil
	}
	// Linux symlinks normally report 0777. Classify the file type first.
	if before.Mode&unix.S_IFMT == unix.S_IFLNK {
		return skip("symlink")
	}
	if before.Mode&unix.S_IFMT != unix.S_IFDIR || !ownedByUser(&before) || before.Mode&0002 != 0 {
		return -1, false, fmt.Errorf("unsafe config directory %q (check type, owner and world-writable permissions)", dir)
	}
	if before.Mode&0020 != 0 {
		return skip("group-writable")
	}
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, false, fmt.Errorf("open config directory %q: %w", dir, err)
	}
	if err := unix.Fstat(fd, &after); err != nil || after.Dev != before.Dev || after.Ino != before.Ino || !ownedByUser(&after) || after.Mode&0022 != 0 {
		unix.Close(fd)
		return -1, false, fmt.Errorf("config directory %q changed during selection", dir)
	}
	return fd, false, nil
}

// An existing default key retains precedence unless its valid sidecar
// positively identifies it as a non-recipient.
func preferDefaultIdentity(path string, fingerprints []string) bool {
	if _, err := os.Lstat(path); err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	pub, found, err := readSidecarPub(PubPathForKey(path))
	return err != nil || !found || slices.Contains(fingerprints, RecipientFingerprint(pub))
}

// ProbeSplitIdentity reports a matching candidate using only the public sidecar
// and private file metadata. It never prompts, unlocks, or records approval.
func ProbeSplitIdentity(req AutoIdentityRequest) (*TrustBinding, error) {
	if req.Env == "" || req.Env == "identity" {
		return nil, nil
	}
	def, err := DefaultIdentityPath()
	if err != nil || preferDefaultIdentity(def, req.EnvFingerprints) {
		return nil, err
	}
	fd, skip, err := openTrustedConfigDir(req.WarnWriter)
	if err != nil || skip {
		return nil, err
	}
	defer unix.Close(fd)
	binding, _, err := splitCandidate(fd, req)
	return binding, err
}

func splitCandidate(fd int, req AutoIdentityRequest) (*TrustBinding, *age.HybridRecipient, error) {
	if !splitEnv.MatchString(req.Env) || req.Env == "identity" {
		return nil, nil, errors.New("invalid split identity environment")
	}
	pub, found, err := ReadSidecarPubAt(fd, req.Env+".pub")
	if err != nil || !found {
		return nil, nil, err
	}
	fp := RecipientFingerprint(pub)
	if !slices.Contains(req.HumanFingerprints, fp) {
		return nil, nil, nil
	}
	name := req.Env + ".key"
	if err := ValidateIdentityFileMetaAt(fd, name, req.StrictPerms); err != nil {
		return nil, nil, err
	}
	abs, err := filepath.Abs(req.RepoRoot)
	if err != nil {
		return nil, nil, err
	}
	real, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot canonicalize repository %q", req.RepoRoot)
	}
	if !utf8.ValidString(real) || req.RepoID == "" {
		return nil, nil, errors.New("invalid repository path or repo_id for trust binding")
	}
	return &TrustBinding{RepoRoot: real, RepoID: req.RepoID, Env: req.Env, Fingerprint: fp, KeyName: name}, pub, nil
}

// ResolveIdentityForEnv preserves legacy precedence, then considers only the
// named environment's key. After approval no other identity is attempted.
func ResolveIdentityForEnv(req AutoIdentityRequest) (*LoadedIdentity, *TrustBinding, error) {
	opts := ResolveOptions{FlagPath: req.FlagPath, StrictPerms: req.StrictPerms, WarnWriter: req.WarnWriter, PassphraseFunc: req.PassphraseFunc}
	fallback := func() (*LoadedIdentity, *TrustBinding, error) {
		loaded, err := ResolveIdentity(opts)
		return loaded, nil, err
	}
	if req.FlagPath != "" || os.Getenv("SEGEL_IDENTITY_FILE") != "" || os.Getenv("SEGEL_KEY") != "" || IsCI() || req.Env == "" || req.Env == "identity" {
		return fallback()
	}
	def, err := DefaultIdentityPath()
	if err != nil {
		return nil, nil, err
	}
	if preferDefaultIdentity(def, req.EnvFingerprints) {
		return fallback()
	}

	fd, skip, err := openTrustedConfigDir(req.WarnWriter)
	if err != nil {
		return nil, nil, err
	}
	if skip {
		return fallback()
	}
	defer unix.Close(fd)
	binding, pub, err := splitCandidate(fd, req)
	if err != nil {
		return nil, nil, err
	}
	if binding == nil {
		loaded, _, err := fallback()
		if errors.Is(err, os.ErrNotExist) {
			err = fmt.Errorf("%w (no matching %s.key identity)", err, req.Env)
		}
		return loaded, nil, err
	}

	keyPath := filepath.Join(filepath.Dir(def), binding.KeyName)
	bindings, err := readBindings(fd)
	if err != nil {
		return nil, nil, err
	}
	if !slices.Contains(bindings, *binding) {
		if req.ConfirmFunc == nil {
			return nil, nil, errors.New("automatic identity requires interactive approval; use -i <path>")
		}
		ok, err := req.ConfirmFunc(*binding, keyPath)
		if err != nil {
			return nil, nil, fmt.Errorf("automatic identity requires interactive approval (use -i <path>): %w", err)
		}
		if !ok {
			return nil, nil, errors.New("automatic identity approval declined")
		}
		if err := saveBinding(fd, *binding); err != nil {
			return nil, nil, fmt.Errorf("save %s: %w", trustFile, err)
		}
	}
	if req.WarnWriter != nil {
		fmt.Fprintf(req.WarnWriter, "segel: using %s for env %q\n", SanitizeDisplay(keyPath), SanitizeDisplay(req.Env))
	}
	opts.PromptContext = fmt.Sprintf("env %q in %s", SanitizeDisplay(req.Env), SanitizeDisplay(filepath.Base(binding.RepoRoot)))
	loaded, err := LoadIdentityAt(fd, binding.KeyName, keyPath, SourceAuto, pub, opts)
	if err != nil {
		return nil, nil, err
	}
	fp := RecipientFingerprint(loaded.Identity.Recipient())
	if fp != binding.Fingerprint || !slices.Contains(req.HumanFingerprints, fp) {
		return nil, nil, errors.New("unlocked identity is not the approved human recipient")
	}
	return loaded, binding, nil
}

// VerifyTrustBinding reopens the registry under the repository lock. Never
// prompt or recreate a binding that disappeared during an operation.
func VerifyTrustBinding(binding TrustBinding) error {
	fd, skip, err := openTrustedConfigDir(nil)
	if err != nil {
		return err
	}
	if !skip {
		defer unix.Close(fd)
		bindings, err := readBindings(fd)
		if err != nil {
			return err
		}
		if slices.Contains(bindings, binding) {
			return nil
		}
	}
	return errors.New("automatic identity trust binding is missing or revoked")
}

func openRegistryFile(fd int, name string, flags int) (*os.File, error) {
	n, err := unix.Openat(fd, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0600)
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", name, err)
	}
	f := os.NewFile(uintptr(n), name)
	var st unix.Stat_t
	if err := unix.Fstat(n, &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || !ownedByUser(&st) || st.Mode&0022 != 0 {
		f.Close()
		return nil, fmt.Errorf("unsafe type, owner or permissions for %s", name)
	}
	return f, nil
}

func readBindings(fd int) ([]TrustBinding, error) {
	f, err := openRegistryFile(fd, trustFile, unix.O_RDONLY)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, trustLimit+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", trustFile, err)
	}
	if len(raw) > trustLimit {
		return nil, fmt.Errorf("%s exceeds 1 MiB", trustFile)
	}
	var bindings []TrustBinding
	// Unmarshal requires exactly one complete JSON value, including EOF.
	if !utf8.Valid(raw) || json.Unmarshal(raw, &bindings) != nil || bindings == nil {
		return nil, fmt.Errorf("invalid JSON in %s", trustFile)
	}
	return bindings, nil
}

// UnmarshalJSON rejects missing, duplicate and case-variant fields. The default
// struct decoder accepts duplicate keys and matches names case-insensitively.
func (b *TrustBinding) UnmarshalJSON(raw []byte) error {
	invalid := errors.New("invalid trust binding")
	dec := json.NewDecoder(bytes.NewReader(raw))
	if token, err := dec.Token(); err != nil || token != json.Delim('{') {
		return invalid
	}
	var entry TrustBinding
	fields := map[string]*string{
		"repo_root": &entry.RepoRoot, "repo_id": &entry.RepoID, "env": &entry.Env,
		"fingerprint": &entry.Fingerprint, "key_name": &entry.KeyName,
	}
	for dec.More() {
		token, err := dec.Token()
		name, ok := token.(string)
		dst := fields[name]
		if err != nil || !ok || dst == nil || dec.Decode(dst) != nil || *dst == "" {
			return invalid
		}
		delete(fields, name)
	}
	if token, err := dec.Token(); err != nil || token != json.Delim('}') || len(fields) != 0 {
		return invalid
	}
	if !filepath.IsAbs(entry.RepoRoot) || !splitEnv.MatchString(entry.Env) || !validLeaf(entry.KeyName) {
		return invalid
	}
	*b = entry
	return nil
}

// A waiter may have opened a lock that was unlinked or replaced while
// blocked in flock. Only proceed while holding the named inode.
func lockRegistry(dirfd int) (*os.File, error) {
	const name = "trusted-bindings.lock"
	for range 16 {
		lock, err := openRegistryFile(dirfd, name, unix.O_CREAT|unix.O_RDWR)
		if err != nil {
			return nil, err
		}
		fd := int(lock.Fd())
		var held, current unix.Stat_t
		if err := unix.Fstat(fd, &held); err != nil {
			lock.Close()
			return nil, err
		}
		for {
			err = unix.Flock(fd, unix.LOCK_EX)
			if !errors.Is(err, unix.EINTR) {
				break
			}
		}
		if err != nil {
			lock.Close()
			return nil, err
		}
		err = unix.Fstatat(dirfd, name, &current, unix.AT_SYMLINK_NOFOLLOW)
		if err == nil && held.Dev == current.Dev && held.Ino == current.Ino {
			return lock, nil
		}
		lock.Close()
		if err != nil && !errors.Is(err, unix.ENOENT) {
			return nil, err
		}
	}
	return nil, fmt.Errorf("failed to acquire stable lock on %s", name)
}

func saveBinding(fd int, binding TrustBinding) error {
	lock, err := lockRegistry(fd)
	if err != nil {
		return err
	}
	defer lock.Close()
	// Another process may have approved a different key during the prompt.
	bindings, err := readBindings(fd)
	if err != nil || slices.Contains(bindings, binding) {
		return err
	}
	data, err := json.Marshal(append(bindings, binding))
	if err != nil {
		return err
	}
	if len(data) > trustLimit {
		return errors.New("trust registry would exceed 1 MiB")
	}
	tmp := ".trusted-bindings-" + rand.Text()
	f, err := openRegistryFile(fd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
	if err != nil {
		return err
	}
	defer unix.Unlinkat(fd, tmp, 0)
	_, err = f.Write(data)
	if err == nil {
		err = fsutil.SyncFile(f)
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err := unix.Renameat(fd, tmp, fd, trustFile); err != nil {
		return err
	}
	if err := unix.Fsync(fd); err != nil && !errors.Is(err, unix.EINVAL) {
		return err
	}
	return nil
}
