package crypto

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/fsutil"
	"golang.org/x/sys/unix"
)

const (
	HeaderPrefix           = "SEGEL-V1 "
	MaxHeaderBytes         = 64 * 1024        // 64 KiB max inner header line
	DefaultMaxPayloadBytes = 16 * 1024 * 1024 // 16 MiB default hard payload cap
	MaxEnvRecipients       = 256              // keeps age header well under 512 KiB inspection cap
	envTokenDomainSep      = "segel-env-token:"
)

// Kind identifies the semantic type of a sealed file.
type Kind string

const (
	KindEnv  Kind = "env"
	KindFile Kind = "file"
)

var (
	ErrPayloadTooLarge   = errors.New("decrypted payload exceeds --max-size limit")
	ErrContextMismatch   = errors.New("sealed file context verification failed")
	ErrTokenMismatch     = errors.New("environment capability token mismatch")
	ErrInvalidPQEnvelope = errors.New("invalid or non-PQ age envelope")

	reHex32   = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reHex64   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	reSHA256  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reEnvName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
)

// Header is the authenticated inner SEGEL-V1 JSON metadata stored inside the
// age STREAM ciphertext immediately preceding the raw file payload.
type Header struct {
	RepoID   string   `json:"repo_id"`
	Env      string   `json:"env"`
	Path     string   `json:"path"`
	Kind     Kind     `json:"kind"`
	EnvToken string   `json:"env_token"`
	Rcpt     []string `json:"rcpt"`
}

// SealedFile holds the verified inner header and exact raw plaintext payload.
type SealedFile struct {
	Header  Header
	Payload []byte
}

// ExpectedContext specifies the mandatory metadata verified against the inner
// header. All fields (RepoID, Env, Path, Kind, Rcpt, and TokenID unless
// SkipTokenCheck is true) are required; empty values fail closed.
type ExpectedContext struct {
	RepoID          string
	Env             string
	Path            string
	Kind            Kind
	TokenID         string
	Rcpt            []string // non-empty sorted canonical sha256:... fingerprints
	SkipTokenCheck  bool     // ONLY true during history-verified --recover-token-mismatch
	RejectRcptDrift bool     // When true (e.g. CI=true), fail closed BEFORE writing any plaintext if header.rcpt != Rcpt
}

// RcptDiff records recipient fingerprint additions/removals between a sealed
// file's inner header and the target .segel.toml recipient set.
type RcptDiff struct {
	Added   []string // present in expected (.segel.toml), absent in sealed file
	Removed []string // present in sealed file, absent in expected (.segel.toml)
}

func (d RcptDiff) Changed() bool {
	return len(d.Added) > 0 || len(d.Removed) > 0
}

// GenerateEnvToken generates 32 random bytes (returned as 64 lowercase hex chars).
func GenerateEnvToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate env_token: %w", err)
	}
	defer clear(b)
	return hex.EncodeToString(b), nil
}

// EnvTokenCommitmentHex computes "sha256:<hex>" over "segel-env-token:" || raw32Bytes.
func EnvTokenCommitmentHex(envTokenHex string) (string, error) {
	if !reHex64.MatchString(envTokenHex) {
		return "", errors.New("invalid env_token: expected 64 lowercase hex characters")
	}
	raw, err := hex.DecodeString(envTokenHex)
	if err != nil {
		return "", fmt.Errorf("decode env_token: %w", err)
	}
	defer clear(raw)
	return EnvTokenCommitment(raw)
}

// EnvTokenCommitment computes "sha256:<hex>" over "segel-env-token:" || raw32Bytes.
func EnvTokenCommitment(rawToken []byte) (string, error) {
	if len(rawToken) != 32 {
		return "", fmt.Errorf("invalid env_token length: got %d bytes, want 32", len(rawToken))
	}
	h := sha256.New()
	h.Write([]byte(envTokenDomainSep))
	h.Write(rawToken)
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

// RecipientFingerprint returns "sha256:<hex>" of the canonical lowercase age1pq1... string.
func RecipientFingerprint(r *age.HybridRecipient) string {
	sum := sha256.Sum256([]byte(r.String()))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// RecipientFingerprints returns the sorted, deduplicated fingerprint slice for recipients.
func RecipientFingerprints(recipients []*age.HybridRecipient) ([]string, error) {
	if len(recipients) == 0 {
		return nil, errors.New("at least one recipient is required")
	}
	if len(recipients) > MaxEnvRecipients {
		return nil, fmt.Errorf("too many recipients (%d, maximum %d)", len(recipients), MaxEnvRecipients)
	}
	seen := make(map[string]struct{}, len(recipients))
	fps := make([]string, 0, len(recipients))
	for _, r := range recipients {
		if r == nil {
			return nil, errors.New("nil recipient")
		}
		fp := RecipientFingerprint(r)
		if _, dup := seen[fp]; dup {
			return nil, fmt.Errorf("duplicate recipient fingerprint %s", fp)
		}
		seen[fp] = struct{}{}
		fps = append(fps, fp)
	}
	slices.Sort(fps)
	return fps, nil
}

// ValidateSealedPath checks all structural invariants for a repo-relative .segel path.
func ValidateSealedPath(p string) error {
	if err := fsutil.ValidateRelPath(p); err != nil {
		return err
	}
	if fsutil.HasGitPathSegment(p) {
		return fmt.Errorf("path %q cannot contain a .git segment", p)
	}
	if !strings.HasSuffix(p, ".segel") {
		return fmt.Errorf("path must end with .segel: %q", p)
	}
	if path.Base(p) == ".segel" {
		return fmt.Errorf("invalid bare .segel filename: %q", p)
	}
	if strings.HasSuffix(p, ".segel.segel") {
		return fmt.Errorf("double-sealed .segel.segel path is forbidden: %q", p)
	}
	if strings.TrimSuffix(p, ".segel") == ".segel.toml" {
		return fmt.Errorf("cannot seal .segel.toml itself: %q", p)
	}
	return nil
}

// ValidateHeader checks all structural invariants on a SEGEL-V1 inner header.
func ValidateHeader(h Header) error {
	if !reHex32.MatchString(h.RepoID) {
		return fmt.Errorf("invalid header repo_id %q", h.RepoID)
	}
	if !reEnvName.MatchString(h.Env) {
		return fmt.Errorf("invalid header env %q", h.Env)
	}
	if err := ValidateSealedPath(h.Path); err != nil {
		return fmt.Errorf("invalid header path: %w", err)
	}
	if h.Kind != KindEnv && h.Kind != KindFile {
		return fmt.Errorf("invalid header kind %q", h.Kind)
	}
	if !reHex64.MatchString(h.EnvToken) {
		return errors.New("invalid header env_token (expected 64 lowercase hex chars)")
	}
	if len(h.Rcpt) == 0 {
		return errors.New("header rcpt must not be empty")
	}
	if len(h.Rcpt) > MaxEnvRecipients {
		return fmt.Errorf("header rcpt exceeds maximum (%d)", MaxEnvRecipients)
	}
	for i, fp := range h.Rcpt {
		if !reSHA256.MatchString(fp) {
			return fmt.Errorf("invalid header rcpt fingerprint %q", fp)
		}
		if i > 0 && h.Rcpt[i-1] >= fp {
			return errors.New("header rcpt must be strictly sorted and deduplicated")
		}
	}
	return nil
}

// MarshalCanonicalHeader serializes h to its exact canonical compact UTF-8 JSON bytes.
func MarshalCanonicalHeader(h Header) ([]byte, error) {
	if err := ValidateHeader(h); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(h); err != nil {
		return nil, fmt.Errorf("marshal header: %w", err)
	}
	raw := bytes.TrimSuffix(buf.Bytes(), []byte("\n"))
	if bytes.ContainsAny(raw, "\r\n") {
		return nil, errors.New("canonical header JSON contains raw newline")
	}
	if len(HeaderPrefix)+len(raw)+1 > MaxHeaderBytes {
		return nil, fmt.Errorf("header exceeds maximum length (%d bytes)", MaxHeaderBytes)
	}
	return raw, nil
}

// ParseHeaderLine parses and strictly validates a single SEGEL-V1 header line
// (without its terminating '\n'), enforcing canonical JSON round-trip equality.
func ParseHeaderLine(line []byte) (Header, error) {
	var zero Header
	if len(line)+1 > MaxHeaderBytes {
		return zero, fmt.Errorf("header line exceeds maximum length (%d bytes)", MaxHeaderBytes)
	}
	if !bytes.HasPrefix(line, []byte(HeaderPrefix)) {
		return zero, errors.New("missing SEGEL-V1 header prefix")
	}
	rawJSON := line[len(HeaderPrefix):]
	if !utf8.Valid(rawJSON) {
		return zero, errors.New("header JSON is not valid UTF-8")
	}

	var hdr Header
	dec := json.NewDecoder(bytes.NewReader(rawJSON))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&hdr); err != nil {
		return zero, fmt.Errorf("decode header JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return zero, errors.New("trailing data after header JSON object")
	}

	canonical, err := MarshalCanonicalHeader(hdr)
	if err != nil {
		return zero, err
	}
	if !bytes.Equal(canonical, rawJSON) {
		return zero, errors.New("non-canonical SEGEL-V1 header JSON (rejected)")
	}
	return hdr, nil
}

// Seal encrypts payload inside a SEGEL-V1 inner envelope using standard binary
// age hybrid PQ encryption to the provided recipients. hdr.Rcpt is populated
// deterministically from recipients.
func Seal(hdr Header, payload []byte, recipients []*age.HybridRecipient) ([]byte, error) {
	fps, err := RecipientFingerprints(recipients)
	if err != nil {
		return nil, err
	}
	hdr.Rcpt = fps

	rawJSON, err := MarshalCanonicalHeader(hdr)
	if err != nil {
		return nil, err
	}

	ageRecipients := make([]age.Recipient, len(recipients))
	for i, r := range recipients {
		ageRecipients[i] = r
	}

	var out bytes.Buffer
	w, err := age.Encrypt(&out, ageRecipients...)
	if err != nil {
		return nil, fmt.Errorf("age encrypt init: %w", err)
	}
	if _, err := w.Write([]byte(HeaderPrefix)); err != nil {
		return nil, fmt.Errorf("write header prefix: %w", err)
	}
	if _, err := w.Write(rawJSON); err != nil {
		return nil, fmt.Errorf("write header json: %w", err)
	}
	if _, err := w.Write([]byte("\n")); err != nil {
		return nil, fmt.Errorf("write header newline: %w", err)
	}
	if len(payload) > 0 {
		if _, err := w.Write(payload); err != nil {
			return nil, fmt.Errorf("write payload: %w", err)
		}
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("age encrypt close: %w", err)
	}
	return out.Bytes(), nil
}

// readBoundedHeaderLine reads a single '\n'-terminated header line strictly
// capped at MaxHeaderBytes (including the '\n').
func readBoundedHeaderLine(br *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		frag, err := br.ReadSlice('\n')
		line = append(line, frag...)
		if len(line) > MaxHeaderBytes {
			return nil, fmt.Errorf("SEGEL-V1 header exceeds %d bytes", MaxHeaderBytes)
		}
		if err == nil {
			return line[:len(line)-1], nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return nil, errors.New("unexpected EOF before SEGEL-V1 header newline")
		}
		return nil, fmt.Errorf("read header line: %w", err)
	}
}

// openVerifiedHeader validates binary PQ-only age header framing before
// decrypting with id, parses the authenticated SEGEL-V1 inner header, and
// enforces outer stanza-count parity with inner hdr.Rcpt. It reads r in a
// single sequential pass so non-seekable streams and io.TeeReader hashing work.
func openVerifiedHeader(r io.Reader, id *age.HybridIdentity) (Header, *bufio.Reader, error) {
	if id == nil {
		return Header{}, nil, errors.New("nil identity")
	}

	prefix, err := io.ReadAll(io.LimitReader(r, MaxAgeHeaderBytes+1))
	if err != nil {
		return Header{}, nil, fmt.Errorf("read ciphertext header prefix: %w", err)
	}
	rep, err := inspectAgeHeaderPrefix(prefix)
	if err != nil {
		return Header{}, nil, fmt.Errorf("%w: %v (restore from a known-good commit with 'git checkout <rev> -- <path>')", ErrInvalidPQEnvelope, err)
	}

	stream := io.MultiReader(bytes.NewReader(prefix), r)
	dec, err := age.Decrypt(stream, id)
	if err != nil {
		return Header{}, nil, fmt.Errorf("age decrypt: %w", err)
	}
	br := bufio.NewReaderSize(dec, 64*1024)

	line, err := readBoundedHeaderLine(br)
	if err != nil {
		return Header{}, nil, err
	}
	hdr, err := ParseHeaderLine(line)
	if err != nil {
		return Header{}, nil, err
	}
	if rep.StanzaCount != len(hdr.Rcpt) {
		return Header{}, nil, fmt.Errorf("%w: outer PQ stanza count (%d) does not match inner header rcpt count (%d); restore from a known-good commit with 'git checkout <rev> -- <path>'",
			ErrContextMismatch, rep.StanzaCount, len(hdr.Rcpt))
	}
	return hdr, br, nil
}

// Open decrypts r using id, strictly enforcing PQ-only stanza framing, outer/inner
// stanza-count parity, and reading the entire age STREAM to io.EOF before returning
// any bytes. Header line is bounded to MaxHeaderBytes and post-'\n' payload is
// bounded to maxPayloadBytes (default 16 MiB if <= 0).
func Open(r io.Reader, id *age.HybridIdentity, maxPayloadBytes int64) (*SealedFile, error) {
	if maxPayloadBytes <= 0 {
		maxPayloadBytes = DefaultMaxPayloadBytes
	}

	hdr, br, err := openVerifiedHeader(r, id)
	if err != nil {
		return nil, err
	}

	limit := maxPayloadBytes + 1
	if limit <= maxPayloadBytes { // overflow guard
		limit = maxPayloadBytes
	}
	payload, err := io.ReadAll(io.LimitReader(br, limit))
	if err != nil {
		clear(payload)
		return nil, fmt.Errorf("age decrypt payload: %w", err)
	}
	if int64(len(payload)) > maxPayloadBytes {
		clear(payload)
		return nil, fmt.Errorf("%w (limit %d bytes)", ErrPayloadTooLarge, maxPayloadBytes)
	}

	var probe [1]byte
	n, err := br.Read(probe[:])
	if n != 0 || err != io.EOF {
		clear(payload)
		if err != nil {
			return nil, fmt.Errorf("age stream EOF verification failed: %w", err)
		}
		return nil, fmt.Errorf("%w (limit %d bytes)", ErrPayloadTooLarge, maxPayloadBytes)
	}

	return &SealedFile{
		Header:  hdr,
		Payload: payload,
	}, nil
}

// OpenToFile decrypts r using id, strictly verifies expected context, and
// writes the verified payload atomically to destPath with permissions perm.
// For maxPayloadBytes <= DefaultMaxPayloadBytes (16 MiB), buffers to EOF in
// memory first. For larger --max-size caps, authenticates header & context
// BEFORE creating any destination directory or temp file, then streams post-'\n'
// payload into a 0600 sibling temp file, verifying EOF and size cap before
// chmod + fsync + rename (unlinking the temp file on ANY error).
func OpenToFile(r io.Reader, id *age.HybridIdentity, expected ExpectedContext, destPath string, perm os.FileMode, maxPayloadBytes int64) (*Header, RcptDiff, error) {
	if maxPayloadBytes <= 0 {
		maxPayloadBytes = DefaultMaxPayloadBytes
	}
	if maxPayloadBytes <= DefaultMaxPayloadBytes {
		sf, err := Open(r, id, maxPayloadBytes)
		if err != nil {
			return nil, RcptDiff{}, err
		}
		defer clear(sf.Payload)
		diff, err := VerifyContext(&sf.Header, expected)
		if err != nil {
			return nil, RcptDiff{}, err
		}
		if err := fsutil.WriteAtomicExternal(destPath, sf.Payload, perm); err != nil {
			return nil, RcptDiff{}, err
		}
		return &sf.Header, diff, nil
	}

	// Streaming path for --max-size > 16 MiB: authenticate PQ framing, header,
	// stanza-count parity, and context BEFORE any filesystem mutation.
	hdr, br, err := openVerifiedHeader(r, id)
	if err != nil {
		return nil, RcptDiff{}, err
	}
	diff, err := VerifyContext(&hdr, expected)
	if err != nil {
		return nil, RcptDiff{}, err
	}

	dir := filepath.Dir(destPath)
	if info, err := os.Lstat(destPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return nil, RcptDiff{}, fmt.Errorf("refusing to overwrite symlink at %q", destPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, RcptDiff{}, fmt.Errorf("lstat %q: %w", destPath, err)
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, RcptDiff{}, fmt.Errorf("mkdir %q: %w", dir, err)
	}

	randHex, err := fsutil.RandomHex(8)
	if err != nil {
		return nil, RcptDiff{}, err
	}
	tmpPath := filepath.Join(dir, ".segel-tmp-"+randHex)
	fd, err := unix.Open(tmpPath, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, RcptDiff{}, fmt.Errorf("create temp %q: %w", tmpPath, err)
	}
	f := os.NewFile(uintptr(fd), tmpPath)
	cleanup := func() {
		_ = f.Close()
		_ = os.Remove(tmpPath)
	}

	limit := maxPayloadBytes + 1
	if limit <= maxPayloadBytes {
		limit = maxPayloadBytes
	}
	written, err := io.Copy(f, io.LimitReader(br, limit))
	if err != nil {
		cleanup()
		return nil, RcptDiff{}, fmt.Errorf("stream decrypt payload: %w", err)
	}
	if written > maxPayloadBytes {
		cleanup()
		return nil, RcptDiff{}, fmt.Errorf("%w (limit %d bytes)", ErrPayloadTooLarge, maxPayloadBytes)
	}
	var probe [1]byte
	n, err := br.Read(probe[:])
	if n != 0 || err != io.EOF {
		cleanup()
		if err != nil {
			return nil, RcptDiff{}, fmt.Errorf("stream EOF verification failed: %w", err)
		}
		return nil, RcptDiff{}, fmt.Errorf("%w (limit %d bytes)", ErrPayloadTooLarge, maxPayloadBytes)
	}

	if err := f.Chmod(perm.Perm()); err != nil {
		cleanup()
		return nil, RcptDiff{}, fmt.Errorf("chmod temp: %w", err)
	}
	if err := fsutil.SyncFile(f); err != nil {
		cleanup()
		return nil, RcptDiff{}, fmt.Errorf("sync temp: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return nil, RcptDiff{}, fmt.Errorf("close temp: %w", err)
	}
	if err := os.Rename(tmpPath, destPath); err != nil {
		_ = os.Remove(tmpPath)
		return nil, RcptDiff{}, fmt.Errorf("rename temp -> %q: %w", destPath, err)
	}
	if err := fsutil.SyncDirExternal(dir); err != nil {
		return nil, RcptDiff{}, err
	}
	return &hdr, diff, nil
}

// VerifyContext strictly verifies that hdr matches expected repo_id, env, path,
// kind, and env_token commitment. Fails closed if ANY required expected field
// (RepoID, Env, Path, Kind, Rcpt, or TokenID when !SkipTokenCheck) is empty.
func VerifyContext(hdr *Header, expected ExpectedContext) (RcptDiff, error) {
	if hdr == nil {
		return RcptDiff{}, errors.New("nil header")
	}
	if expected.RepoID == "" {
		return RcptDiff{}, fmt.Errorf("%w: missing expected repo_id", ErrContextMismatch)
	}
	if expected.Env == "" {
		return RcptDiff{}, fmt.Errorf("%w: missing expected env", ErrContextMismatch)
	}
	if expected.Path == "" {
		return RcptDiff{}, fmt.Errorf("%w: missing expected path", ErrContextMismatch)
	}
	if expected.Kind == "" {
		return RcptDiff{}, fmt.Errorf("%w: missing expected kind", ErrContextMismatch)
	}
	if len(expected.Rcpt) == 0 {
		return RcptDiff{}, fmt.Errorf("%w: missing expected recipient fingerprints", ErrContextMismatch)
	}
	if !expected.SkipTokenCheck && expected.TokenID == "" {
		return RcptDiff{}, fmt.Errorf("%w: missing expected token_id", ErrTokenMismatch)
	}

	if hdr.RepoID != expected.RepoID {
		return RcptDiff{}, fmt.Errorf("%w: repo_id mismatch (sealed for %s, opened in %s)", ErrContextMismatch, hdr.RepoID, expected.RepoID)
	}
	if hdr.Env != expected.Env {
		return RcptDiff{}, fmt.Errorf("%w: env mismatch (sealed for env=%q, opened as env=%q)", ErrContextMismatch, hdr.Env, expected.Env)
	}
	if hdr.Path != expected.Path {
		return RcptDiff{}, fmt.Errorf("%w: path mismatch (sealed for %q, opened as %q; use 'segel mv' to move sealed files)", ErrContextMismatch, hdr.Path, expected.Path)
	}
	if hdr.Kind != expected.Kind {
		return RcptDiff{}, fmt.Errorf("%w: kind mismatch (sealed as kind=%q, expected kind=%q)", ErrContextMismatch, hdr.Kind, expected.Kind)
	}
	if !expected.SkipTokenCheck {
		gotCommit, err := EnvTokenCommitmentHex(hdr.EnvToken)
		if err != nil {
			return RcptDiff{}, fmt.Errorf("%w: %v", ErrTokenMismatch, err)
		}
		if subtle.ConstantTimeCompare([]byte(gotCommit), []byte(expected.TokenID)) != 1 {
			return RcptDiff{}, fmt.Errorf("%w: file env_token commitment %s does not match .segel.toml token_id %s", ErrTokenMismatch, gotCommit, expected.TokenID)
		}
	}

	diff := DiffFingerprints(hdr.Rcpt, expected.Rcpt)
	if expected.RejectRcptDrift && diff.Changed() {
		return diff, fmt.Errorf("%w: recipient set mismatch on %s (sealed recipients differ from .segel.toml; run 'segel rekey -e %s')", ErrContextMismatch, expected.Path, expected.Env)
	}
	return diff, nil
}

// DiffFingerprints computes full-fingerprint additions and removals from oldRcpt -> newRcpt.
func DiffFingerprints(oldRcpt, newRcpt []string) RcptDiff {
	oldSet := make(map[string]struct{}, len(oldRcpt))
	for _, fp := range oldRcpt {
		oldSet[fp] = struct{}{}
	}
	newSet := make(map[string]struct{}, len(newRcpt))
	for _, fp := range newRcpt {
		newSet[fp] = struct{}{}
	}
	var diff RcptDiff
	for _, fp := range newRcpt {
		if _, ok := oldSet[fp]; !ok {
			diff.Added = append(diff.Added, fp)
		}
	}
	for _, fp := range oldRcpt {
		if _, ok := newSet[fp]; !ok {
			diff.Removed = append(diff.Removed, fp)
		}
	}
	slices.Sort(diff.Added)
	slices.Sort(diff.Removed)
	return diff
}

// ShortFingerprint formats a "sha256:<64-hex>" fingerprint showing at least 16 hex chars.
func ShortFingerprint(fp string) string {
	if strings.HasPrefix(fp, "sha256:") && len(fp) >= len("sha256:")+16 {
		return fp[:len("sha256:")+16]
	}
	return fp
}
