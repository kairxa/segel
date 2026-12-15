//go:build unix

package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/kairxa/segel/internal/proc"
	"golang.org/x/sys/unix"
)

func testHeaderAndKey(t *testing.T) (*age.HybridIdentity, Header, string) {
	t.Helper()
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := GenerateEnvToken()
	if err != nil {
		t.Fatal(err)
	}
	commit, err := EnvTokenCommitmentHex(tok)
	if err != nil {
		t.Fatal(err)
	}
	hdr := Header{
		RepoID:   "0123456789abcdef0123456789abcdef",
		Env:      "prod",
		Path:     ".env.prod.segel",
		Kind:     KindEnv,
		EnvToken: tok,
	}
	return id, hdr, commit
}

func TestEnvelopeRoundTripBoundariesAndAdversarial(t *testing.T) {
	id, hdr, commit := testHeaderAndKey(t)

	// 1. Boundary payload sizes: 0, 1, 65536±16, 65535, 65536, 65537, 130KiB+17 (multi-chunk binary with NUL & \n)
	sizes := []int{0, 1, 65536 - 16, 65535, 65536, 65537, 65536 + 16, 131072 + 17}
	for _, sz := range sizes {
		payload := make([]byte, sz)
		if sz > 0 {
			_, _ = rand.Read(payload)
			payload[0] = 0x00
			if sz > 1 {
				payload[sz-1] = '\n'
			}
		}
		ct, err := Seal(hdr, payload, []*age.HybridRecipient{id.Recipient()})
		if err != nil {
			t.Fatalf("Seal(%d): %v", sz, err)
		}
		sf, err := Open(bytes.NewReader(ct), id, DefaultMaxPayloadBytes)
		if err != nil {
			t.Fatalf("Open(%d): %v", sz, err)
		}
		if !bytes.Equal(sf.Payload, payload) {
			t.Fatalf("payload mismatch for size %d", sz)
		}
		diff, err := VerifyContext(&sf.Header, ExpectedContext{
			RepoID:  hdr.RepoID,
			Env:     hdr.Env,
			Path:    hdr.Path,
			Kind:    hdr.Kind,
			TokenID: commit,
			Rcpt:    []string{RecipientFingerprint(id.Recipient())},
		})
		if err != nil || diff.Changed() {
			t.Fatalf("VerifyContext(%d): err=%v diff=%+v", sz, err, diff)
		}
	}

	// 2. Truncation at -1, -16, -32, and header-only must fail closed with zero bytes returned.
	big := make([]byte, 130*1024)
	_, _ = rand.Read(big)
	ct, err := Seal(hdr, big, []*age.HybridRecipient{id.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	extracted, err := age.ExtractHeader(bytes.NewReader(ct))
	if err != nil {
		t.Fatal(err)
	}
	truncPoints := []int{len(ct) - 1, len(ct) - 16, len(ct) - 32, len(extracted), len(extracted) + 16}
	for _, cut := range truncPoints {
		sf, err := Open(bytes.NewReader(ct[:cut]), id, DefaultMaxPayloadBytes)
		if err == nil || sf != nil {
			t.Fatalf("expected truncated ciphertext (cut=%d) to fail closed, got sf=%v err=%v", cut, sf, err)
		}
	}

	// 3. Trailing bytes after final chunk & two concatenated age files must fail closed.
	trailing := append(bytes.Clone(ct), []byte("extra-garbage")...)
	if _, err := Open(bytes.NewReader(trailing), id, DefaultMaxPayloadBytes); err == nil {
		t.Fatal("expected trailing bytes after final chunk to fail")
	}
	concat := append(bytes.Clone(ct), ct...)
	if _, err := Open(bytes.NewReader(concat), id, DefaultMaxPayloadBytes); err == nil {
		t.Fatal("expected two concatenated age files to fail")
	}

	// 4. 1-bit flip in header, middle of body, and final MAC tag must fail.
	for _, pos := range []int{len(extracted) - 5, len(extracted) + 40, len(ct) - 1} {
		corrupt := bytes.Clone(ct)
		corrupt[pos] ^= 0x01
		if _, err := Open(bytes.NewReader(corrupt), id, DefaultMaxPayloadBytes); err == nil {
			t.Fatalf("expected 1-bit flip at %d to fail", pos)
		}
	}

	// 5. Payload size boundary: exact maxPayloadBytes passes, maxPayloadBytes+1 fails ErrPayloadTooLarge.
	exact := bytes.Repeat([]byte("A"), 1024)
	ctExact, err := Seal(hdr, exact, []*age.HybridRecipient{id.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(bytes.NewReader(ctExact), id, 1024); err != nil {
		t.Fatalf("expected exact maxPayloadBytes=1024 to pass, got %v", err)
	}
	if _, err := Open(bytes.NewReader(ctExact), id, 1023); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge for maxPayloadBytes=1023, got %v", err)
	}

	// 6. 64 KiB header boundary driven directly through Open / readBoundedHeaderLine.
	var overHdr bytes.Buffer
	ow, err := age.Encrypt(&overHdr, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = ow.Write([]byte(HeaderPrefix))
	_, _ = ow.Write(bytes.Repeat([]byte("x"), MaxHeaderBytes))
	_, _ = ow.Write([]byte("\npayload"))
	_ = ow.Close()
	if _, err := Open(bytes.NewReader(overHdr.Bytes()), id, DefaultMaxPayloadBytes); err == nil {
		t.Fatal("expected >64 KiB header line in Open to fail closed")
	}
}

func TestOpenToFileStreamingAdversarial(t *testing.T) {
	id, hdr, commit := testHeaderAndKey(t)
	size := DefaultMaxPayloadBytes + 128*1024
	payload := make([]byte, size)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	ct, err := Seal(hdr, payload, []*age.HybridRecipient{id.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	exp := ExpectedContext{
		RepoID:  hdr.RepoID,
		Env:     hdr.Env,
		Path:    hdr.Path,
		Kind:    hdr.Kind,
		TokenID: commit,
		Rcpt:    []string{RecipientFingerprint(id.Recipient())},
	}

	// 1. Valid streaming decrypt writes exact bytes and 0600 mode.
	destDir := t.TempDir()
	destPath := filepath.Join(destDir, "big.bin")
	if _, _, err := OpenToFile(bytes.NewReader(ct), id, exp, destPath, 0600, int64(size)); err != nil {
		t.Fatalf("OpenToFile streaming valid: %v", err)
	}
	got, err := os.ReadFile(destPath)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("streaming payload mismatch (len %d vs %d, err %v)", len(got), len(payload), err)
	}
	info, err := os.Lstat(destPath)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("expected 0600 mode, got %v (err %v)", info.Mode().Perm(), err)
	}

	// 2. Truncated at final chunk (-1 byte): existing destination preserved & zero temp files left!
	if err := os.WriteFile(destPath, []byte("PRE-EXISTING"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := OpenToFile(bytes.NewReader(ct[:len(ct)-1]), id, exp, destPath, 0600, int64(size)); err == nil {
		t.Fatal("expected truncated streaming OpenToFile to fail")
	}
	if data, _ := os.ReadFile(destPath); string(data) != "PRE-EXISTING" {
		t.Fatalf("pre-existing destination was modified on failure: %q", data)
	}
	if entries, _ := os.ReadDir(destDir); len(entries) != 1 {
		t.Fatalf("expected only pre-existing dest file, found %d entries", len(entries))
	}

	// 3. Trailing garbage & concatenated age files in streaming path must fail & leave zero temp files.
	trailDir := t.TempDir()
	if _, _, err := OpenToFile(bytes.NewReader(append(bytes.Clone(ct), []byte("garbage")...)), id, exp, filepath.Join(trailDir, "t.bin"), 0600, int64(size)); err == nil {
		t.Fatal("expected trailing garbage in streaming OpenToFile to fail")
	}
	if entries, _ := os.ReadDir(trailDir); len(entries) != 0 {
		t.Fatalf("expected empty dir after trailing-garbage failure, got %d", len(entries))
	}
	if _, _, err := OpenToFile(bytes.NewReader(append(bytes.Clone(ct), ct...)), id, exp, filepath.Join(trailDir, "c.bin"), 0600, int64(size)*2); err == nil {
		t.Fatal("expected concatenated age files in streaming OpenToFile to fail")
	}
	if entries, _ := os.ReadDir(trailDir); len(entries) != 0 {
		t.Fatalf("expected empty dir after concat failure, got %d", len(entries))
	}

	// 4. Header-only truncation in streaming path.
	extracted, _ := age.ExtractHeader(bytes.NewReader(ct))
	if _, _, err := OpenToFile(bytes.NewReader(ct[:len(extracted)]), id, exp, filepath.Join(trailDir, "h.bin"), 0600, int64(size)); err == nil {
		t.Fatal("expected header-only truncation to fail")
	}

	// 5. Context mismatch in streaming path MUST NOT even create non-existent destination directory!
	badExp := exp
	badExp.Env = "dev"
	nonExistentDir := filepath.Join(t.TempDir(), "should-not-be-created")
	if _, _, err := OpenToFile(bytes.NewReader(ct), id, badExp, filepath.Join(nonExistentDir, "out.bin"), 0600, int64(size)); err == nil {
		t.Fatal("expected context mismatch in streaming OpenToFile to fail")
	}
	if _, err := os.Lstat(nonExistentDir); !os.IsNotExist(err) {
		t.Fatalf("streaming OpenToFile created destination dir before verifying context: err=%v", err)
	}

	// 6. Symlink destination refused in streaming path.
	symDir := t.TempDir()
	target := filepath.Join(t.TempDir(), "victim")
	_ = os.WriteFile(target, []byte("SAFE"), 0600)
	symDest := filepath.Join(symDir, "link.bin")
	_ = os.Symlink(target, symDest)
	if _, _, err := OpenToFile(bytes.NewReader(ct), id, exp, symDest, 0600, int64(size)); err == nil {
		t.Fatal("expected symlink destination in streaming OpenToFile to be refused")
	}
	if data, _ := os.ReadFile(target); string(data) != "SAFE" {
		t.Fatalf("symlink victim was clobbered: %q", data)
	}

	// 7. Overflow by 1 byte above cap: fails ErrPayloadTooLarge, zero files left!
	overDir := t.TempDir()
	if _, _, err := OpenToFile(bytes.NewReader(ct), id, exp, filepath.Join(overDir, "over.bin"), 0600, int64(size)-1); !errors.Is(err, ErrPayloadTooLarge) {
		t.Fatalf("expected ErrPayloadTooLarge, got %v", err)
	}
	if entries, _ := os.ReadDir(overDir); len(entries) != 0 {
		t.Fatalf("expected empty dir after overflow streaming decrypt, found %d entries", len(entries))
	}
}

func TestStrictCanonicalHeaderAndContextChecks(t *testing.T) {
	id, hdr, commit := testHeaderAndKey(t)
	id2, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	fp := RecipientFingerprint(id.Recipient())
	fp2 := RecipientFingerprint(id2.Recipient())
	hdr.Rcpt = []string{fp}

	validJSON, err := MarshalCanonicalHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseHeaderLine(append([]byte(HeaderPrefix), validJSON...)); err != nil {
		t.Fatalf("valid canonical header failed: %v", err)
	}

	// Non-canonical JSON cases MUST all be rejected.
	badLines := []string{
		"SEGEL-V2 " + string(validJSON),
		HeaderPrefix + " " + string(validJSON),
		HeaderPrefix + strings.Replace(string(validJSON), `"env"`, `"Env"`, 1),
		HeaderPrefix + strings.Replace(string(validJSON), `"kind":"env"`, `"kind":"env","kind":"env"`, 1),
		HeaderPrefix + strings.Replace(string(validJSON), `"kind":"env"`, `"kind":"env","extra":1`, 1),
		HeaderPrefix + string(validJSON) + "{}",
		HeaderPrefix + strings.Replace(string(validJSON), hdr.EnvToken, strings.ToUpper(hdr.EnvToken), 1),
		HeaderPrefix + strings.Replace(string(validJSON), `"`+fp+`"`, `"`+fp+`","`+fp+`"`, 1),
		HeaderPrefix + strings.Replace(string(validJSON), `"`+fp+`"`, `"sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff","sha256:0000000000000000000000000000000000000000000000000000000000000000"`, 1),
	}
	for i, bad := range badLines {
		if _, err := ParseHeaderLine([]byte(bad)); err == nil {
			t.Fatalf("case %d: expected non-canonical header to fail: %s", i, bad)
		}
	}

	// Missing '\n' in decrypted stream must fail.
	var noNL bytes.Buffer
	w, err := age.Encrypt(&noNL, id.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(append([]byte(HeaderPrefix), validJSON...))
	_ = w.Close()
	if _, err := Open(bytes.NewReader(noNL.Bytes()), id, DefaultMaxPayloadBytes); err == nil {
		t.Fatal("expected missing newline after header to fail")
	}

	// Context mismatch AND empty-field fail-closed checks (B1).
	exp := ExpectedContext{
		RepoID:  hdr.RepoID,
		Env:     hdr.Env,
		Path:    hdr.Path,
		Kind:    hdr.Kind,
		TokenID: commit,
		Rcpt:    []string{fp},
	}
	badContexts := []struct {
		name string
		ctx  ExpectedContext
	}{
		{"wrong repo_id", func() ExpectedContext { e := exp; e.RepoID = "ffffffffffffffffffffffffffffffff"; return e }()},
		{"wrong env", func() ExpectedContext { e := exp; e.Env = "dev"; return e }()},
		{"wrong path", func() ExpectedContext { e := exp; e.Path = ".env.dev.segel"; return e }()},
		{"wrong kind", func() ExpectedContext { e := exp; e.Kind = KindFile; return e }()},
		{"wrong token_id", func() ExpectedContext { e := exp; e.TokenID = "sha256:0000000000000000000000000000000000000000000000000000000000000000"; return e }()},
		{"empty repo_id", func() ExpectedContext { e := exp; e.RepoID = ""; return e }()},
		{"empty env", func() ExpectedContext { e := exp; e.Env = ""; return e }()},
		{"empty path", func() ExpectedContext { e := exp; e.Path = ""; return e }()},
		{"empty kind", func() ExpectedContext { e := exp; e.Kind = ""; return e }()},
		{"empty token_id without SkipTokenCheck", func() ExpectedContext { e := exp; e.TokenID = ""; return e }()},
		{"empty rcpt", func() ExpectedContext { e := exp; e.Rcpt = nil; return e }()},
	}
	for _, bc := range badContexts {
		if _, err := VerifyContext(&hdr, bc.ctx); err == nil {
			t.Fatalf("context check %q should have failed closed", bc.name)
		}
	}

	// Non-empty Added/Removed recipient diff check.
	diffCtx := exp
	diffCtx.Rcpt = []string{fp2}
	diff, err := VerifyContext(&hdr, diffCtx)
	if err != nil {
		t.Fatalf("VerifyContext with rcpt diff errored unexpectedly: %v", err)
	}
	if !diff.Changed() || len(diff.Added) != 1 || diff.Added[0] != fp2 || len(diff.Removed) != 1 || diff.Removed[0] != fp {
		t.Fatalf("unexpected rcpt diff: %+v", diff)
	}
	// DiffFingerprints with empty newRcpt still reports removals accurately.
	remDiff := DiffFingerprints([]string{fp}, nil)
	if len(remDiff.Removed) != 1 || remDiff.Removed[0] != fp {
		t.Fatalf("expected removal in DiffFingerprints(old, nil), got %+v", remDiff)
	}
}

func TestInspectCiphertextAdversarial(t *testing.T) {
	id1, hdr, _ := testHeaderAndKey(t)
	id2, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}

	ct, err := Seal(hdr, []byte("SECRET=1\n"), []*age.HybridRecipient{id1.Recipient(), id2.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := InspectCiphertext(bytes.NewReader(ct), int64(len(ct)))
	if err != nil {
		t.Fatalf("InspectCiphertext valid: %v", err)
	}
	if rep.StanzaCount != 2 || rep.PostHeaderBytes < MinPostHeaderBytes {
		t.Fatalf("unexpected report: %+v", rep)
	}

	// 1. Classical X25519 ciphertext MUST be rejected.
	xid, _ := age.GenerateX25519Identity()
	var xct bytes.Buffer
	xw, _ := age.Encrypt(&xct, xid.Recipient())
	_, _ = xw.Write(bytes.Repeat([]byte("A"), 300))
	_ = xw.Close()
	if _, err := InspectCiphertext(bytes.NewReader(xct.Bytes()), int64(xct.Len())); err == nil {
		t.Fatal("expected InspectCiphertext to reject classical X25519")
	}

	// 2. Scrypt ciphertext MUST be rejected.
	sr, _ := age.NewScryptRecipient("pw")
	sr.SetWorkFactor(10)
	var sct bytes.Buffer
	sw, _ := age.Encrypt(&sct, sr)
	_, _ = sw.Write(bytes.Repeat([]byte("A"), 300))
	_ = sw.Close()
	if _, err := InspectCiphertext(bytes.NewReader(sct.Bytes()), int64(sct.Len())); err == nil {
		t.Fatal("expected InspectCiphertext to reject scrypt")
	}

	// 3. Armored PQ ciphertext MUST be rejected.
	var armored bytes.Buffer
	aw := armor.NewWriter(&armored)
	_, _ = aw.Write(ct)
	_ = aw.Close()
	if _, err := InspectCiphertext(bytes.NewReader(armored.Bytes()), int64(armored.Len())); err == nil {
		t.Fatal("expected InspectCiphertext to reject armored age file")
	}

	// 4. Truncated post-header payload (< 100 bytes) & inflated totalSize MUST be rejected.
	short := ct[:rep.HeaderBytes+50]
	if _, err := InspectCiphertext(bytes.NewReader(short), int64(len(short))); err == nil {
		t.Fatal("expected InspectCiphertext to reject <100-byte post-header payload")
	}
	if _, err := InspectCiphertext(bytes.NewReader(short), int64(len(short)+500)); err == nil {
		t.Fatal("expected InspectCiphertext to reject inflated totalSize on short stream")
	}

	// 5. Non-strict base64 padding bits in stanza enc argument MUST be rejected.
	prefix := "-> mlkem768x25519 "
	idx := bytes.Index(ct, []byte(prefix))
	argStart := idx + len(prefix)
	argEnd := argStart + bytes.IndexByte(ct[argStart:], '\n')
	nonStrict := bytes.Clone(ct)
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	posInAlpha := strings.IndexByte(alphabet, nonStrict[argEnd-1])
	nonStrict[argEnd-1] = alphabet[posInAlpha^1]
	if _, err := InspectCiphertext(bytes.NewReader(nonStrict), int64(len(nonStrict))); err == nil {
		t.Fatal("expected InspectCiphertext to reject non-strict base64 padding bits")
	}

	// 6. Synthetic malformed stanzas: wrong enc length (!=1120), wrong body length (!=32), wrong arg count (!=1), malformed MAC.
	validEnc := base64.RawStdEncoding.EncodeToString(make([]byte, 1120))
	shortEnc := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	validBody := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	shortBody := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	fakeMac := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	fakePayload := bytes.Repeat([]byte("P"), 200)

	syntheticBad := []struct {
		name string
		raw  []byte
	}{
		{"wrong enc len", append([]byte("age-encryption.org/v1\n-> mlkem768x25519 "+shortEnc+"\n"+validBody+"\n--- "+fakeMac+"\n"), fakePayload...)},
		{"wrong body len", append([]byte("age-encryption.org/v1\n-> mlkem768x25519 "+validEnc+"\n"+shortBody+"\n--- "+fakeMac+"\n"), fakePayload...)},
		{"extra arg count", append([]byte("age-encryption.org/v1\n-> mlkem768x25519 "+validEnc+" extra\n"+validBody+"\n--- "+fakeMac+"\n"), fakePayload...)},
		{"malformed MAC", append([]byte("age-encryption.org/v1\n-> mlkem768x25519 "+validEnc+"\n"+validBody+"\n--- not-valid-mac!\n"), fakePayload...)},
	}
	for _, tc := range syntheticBad {
		if _, err := InspectCiphertext(bytes.NewReader(tc.raw), int64(len(tc.raw))); err == nil {
			t.Fatalf("InspectCiphertext should have rejected %s", tc.name)
		}
	}

	// 7. Header exceeding 512 KiB MUST be rejected.
	var hugeHeader bytes.Buffer
	hugeHeader.WriteString("age-encryption.org/v1\n")
	for hugeHeader.Len() < MaxAgeHeaderBytes+4096 {
		hugeHeader.WriteString("-> mlkem768x25519 " + validEnc + "\n" + validBody + "\n")
	}
	hugeHeader.WriteString("--- " + fakeMac + "\n")
	hugeHeader.Write(fakePayload)
	if _, err := InspectCiphertext(bytes.NewReader(hugeHeader.Bytes()), int64(hugeHeader.Len())); err == nil {
		t.Fatal("expected InspectCiphertext to reject >512 KiB header")
	}

	// 8. Synthetic 257-stanza mlkem768x25519 header (~400 KiB, under 512 KiB) MUST be rejected
	//    by BOTH InspectCiphertext and Open due to MaxEnvRecipients = 256 cap.
	var overRcpt bytes.Buffer
	overRcpt.WriteString("age-encryption.org/v1\n")
	for i := 0; i < MaxEnvRecipients+1; i++ {
		overRcpt.WriteString("-> mlkem768x25519 " + validEnc + "\n" + validBody + "\n")
	}
	overRcpt.WriteString("--- " + fakeMac + "\n")
	overRcpt.Write(fakePayload)
	if overRcpt.Len() > MaxAgeHeaderBytes {
		t.Fatalf("expected 257-stanza synthetic blob to stay under 512 KiB, got %d bytes", overRcpt.Len())
	}
	if _, err := InspectCiphertext(bytes.NewReader(overRcpt.Bytes()), int64(overRcpt.Len())); err == nil {
		t.Fatal("expected InspectCiphertext to reject 257-stanza PQ header")
	}
	if _, err := Open(bytes.NewReader(overRcpt.Bytes()), id1, DefaultMaxPayloadBytes); !errors.Is(err, ErrInvalidPQEnvelope) {
		t.Fatalf("expected Open to reject 257-stanza PQ header with ErrInvalidPQEnvelope, got: %v", err)
	}

	// 9. InspectCiphertext(r, -1) MUST succeed on a valid >512 KiB stream (1 stanza + 600 KiB payload).
	bigPayload := bytes.Repeat([]byte("A"), 600*1024)
	bigCT, err := Seal(hdr, bigPayload, []*age.HybridRecipient{id1.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	if len(bigCT) <= MaxAgeHeaderBytes {
		t.Fatalf("expected bigCT > 512 KiB, got %d", len(bigCT))
	}
	bigRep, err := InspectCiphertext(bytes.NewReader(bigCT), -1)
	if err != nil {
		t.Fatalf("InspectCiphertext(bigCT, -1) failed: %v", err)
	}
	if bigRep.StanzaCount != 1 {
		t.Fatalf("expected 1 stanza, got %d", bigRep.StanzaCount)
	}
}

// unlabeledHybridRecipient wraps *age.HybridRecipient exposing only age.Recipient
// (omitting RecipientWithLabels) so tests can craft a mixed PQ + classical X25519
// ciphertext that raw age.Decrypt accepts (per filippo.io/age pq.go:69-70).
type unlabeledHybridRecipient struct {
	r *age.HybridRecipient
}

func (u unlabeledHybridRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	return u.r.Wrap(fileKey)
}

func TestOpenEnforcesPQStanzasAndParity(t *testing.T) {
	id, hdr, commit := testHeaderAndKey(t)
	hdr.Rcpt = []string{RecipientFingerprint(id.Recipient())}
	rawHdrJSON, err := MarshalCanonicalHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	plainEnv := []byte("SECRET=super-secret-value\n")
	innerBytes := append(append([]byte(HeaderPrefix), rawHdrJSON...), '\n')
	innerBytes = append(innerBytes, plainEnv...)

	expected := ExpectedContext{
		RepoID:  hdr.RepoID,
		Env:     hdr.Env,
		Path:    hdr.Path,
		Kind:    hdr.Kind,
		TokenID: commit,
		Rcpt:    hdr.Rcpt,
	}

	// 1. Mixed Hybrid PQ + classical X25519 file: raw age.Decrypt SUCCEEDS,
	//    while Open, buffered OpenToFile, and streaming OpenToFile all REJECT with ErrInvalidPQEnvelope.
	xid, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	var mixedBuf bytes.Buffer
	mw, err := age.Encrypt(&mixedBuf, unlabeledHybridRecipient{r: id.Recipient()}, xid.Recipient())
	if err != nil {
		t.Fatalf("craft mixed PQ+X25519 ciphertext: %v", err)
	}
	_, _ = mw.Write(innerBytes)
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	mixedCT := mixedBuf.Bytes()

	// Prove raw age.Decrypt WOULD have accepted this downgraded file!
	rawDec, err := age.Decrypt(bytes.NewReader(mixedCT), id)
	if err != nil {
		t.Fatalf("expected raw age.Decrypt to succeed on mixed fixture: %v", err)
	}
	if _, err := io.ReadAll(rawDec); err != nil {
		t.Fatalf("read raw age.Decrypt: %v", err)
	}

	if _, err := Open(bytes.NewReader(mixedCT), id, DefaultMaxPayloadBytes); !errors.Is(err, ErrInvalidPQEnvelope) {
		t.Fatalf("expected Open to reject mixed PQ+X25519 with ErrInvalidPQEnvelope, got: %v", err)
	}
	for _, tc := range []struct {
		name    string
		maxSize int64
	}{
		{"buffered", DefaultMaxPayloadBytes},
		{"streaming", DefaultMaxPayloadBytes + 1},
	} {
		destDir := filepath.Join(t.TempDir(), "never-created-"+tc.name)
		dest := filepath.Join(destDir, "out.env")
		if _, _, err := OpenToFile(bytes.NewReader(mixedCT), id, expected, dest, 0600, tc.maxSize); !errors.Is(err, ErrInvalidPQEnvelope) {
			t.Fatalf("expected %s OpenToFile to reject mixed PQ+X25519 with ErrInvalidPQEnvelope, got: %v", tc.name, err)
		}
		if _, statErr := os.Stat(destDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("%s OpenToFile must not create destination dir on PQ framing rejection", tc.name)
		}
	}

	// 2. Stealth extra PQ stanza (2 mlkem768x25519 stanzas, 1 fingerprint in hdr.Rcpt):
	//    Open, buffered OpenToFile, and streaming OpenToFile MUST reject with ErrContextMismatch.
	id2, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	var stealthBuf bytes.Buffer
	sw, err := age.Encrypt(&stealthBuf, id.Recipient(), id2.Recipient())
	if err != nil {
		t.Fatal(err)
	}
	_, _ = sw.Write(innerBytes)
	if err := sw.Close(); err != nil {
		t.Fatal(err)
	}
	stealthCT := stealthBuf.Bytes()

	if _, err := Open(bytes.NewReader(stealthCT), id, DefaultMaxPayloadBytes); !errors.Is(err, ErrContextMismatch) {
		t.Fatalf("expected Open to reject stealth extra PQ stanza with ErrContextMismatch, got: %v", err)
	}
	for _, tc := range []struct {
		name    string
		maxSize int64
	}{
		{"buffered", DefaultMaxPayloadBytes},
		{"streaming", DefaultMaxPayloadBytes + 1},
	} {
		destDir := filepath.Join(t.TempDir(), "stealth-"+tc.name)
		dest := filepath.Join(destDir, "out.env")
		if _, _, err := OpenToFile(bytes.NewReader(stealthCT), id, expected, dest, 0600, tc.maxSize); !errors.Is(err, ErrContextMismatch) {
			t.Fatalf("expected %s OpenToFile to reject stealth extra PQ stanza with ErrContextMismatch, got: %v", tc.name, err)
		}
		if _, statErr := os.Stat(destDir); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("%s OpenToFile must not create destination dir on stanza-count mismatch", tc.name)
		}
	}

	// 3. io.TeeReader hash integrity over >512 KiB + 1 file (exercises io.MultiReader hand-off).
	largePayload := bytes.Repeat([]byte("K=0123456789abcdef\n"), 35000) // ~665 KiB > MaxAgeHeaderBytes
	largeCT, err := Seal(hdr, largePayload, []*age.HybridRecipient{id.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	if len(largeCT) <= MaxAgeHeaderBytes+1 {
		t.Fatalf("expected largeCT > 512 KiB + 1, got %d bytes", len(largeCT))
	}
	wantSum := sha256.Sum256(largeCT)
	h := sha256.New()
	sf, err := Open(io.TeeReader(bytes.NewReader(largeCT), h), id, DefaultMaxPayloadBytes)
	if err != nil {
		t.Fatalf("Open(TeeReader largeCT): %v", err)
	}
	if !bytes.Equal(sf.Payload, largePayload) {
		t.Fatal("largeCT payload mismatch after MultiReader hand-off")
	}
	if !bytes.Equal(h.Sum(nil), wantSum[:]) {
		t.Fatalf("TeeReader SHA-256 mismatch: got %x, want %x", h.Sum(nil), wantSum)
	}
}

func TestEmergencyEscapeHatchBinaryAndScrypt(t *testing.T) {
	id, hdr, _ := testHeaderAndKey(t)
	binaryPayload := []byte{0x00, 0x01, '\n', 'h', 'e', 'l', 'l', 'o', '\n', 0xff, 0x00, 'e', 'n', 'd'}
	ct, err := Seal(hdr, binaryPayload, []*age.HybridRecipient{id.Recipient()})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	keyPath := filepath.Join(dir, "identity.key")
	if err := SaveIdentity(keyPath, id, "my-secret-passphrase", 12, false); err != nil {
		t.Fatal(err)
	}

	rawKey, err := os.ReadFile(keyPath)
	if err != nil {
		t.Fatal(err)
	}
	si, _ := age.NewScryptIdentity("my-secret-passphrase")
	kr, err := age.Decrypt(bytes.NewReader(rawKey), si)
	if err != nil {
		t.Fatal(err)
	}
	unwrappedKey, _ := io.ReadAll(kr)
	recoveredID, err := age.ParseHybridIdentity(strings.TrimSpace(string(unwrappedKey)))
	if err != nil {
		t.Fatal(err)
	}
	pr, err := age.Decrypt(bytes.NewReader(ct), recoveredID)
	if err != nil {
		t.Fatal(err)
	}
	allDecrypted, err := io.ReadAll(pr)
	if err != nil {
		t.Fatal(err)
	}
	nl := bytes.IndexByte(allDecrypted, '\n')
	if nl < 0 || !bytes.Equal(allDecrypted[nl+1:], binaryPayload) {
		t.Fatalf("escape hatch output mismatch")
	}
}

func TestLoadedIdentityRecordsOpenedFile(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	for _, source := range []IdentitySource{SourceFlag, SourceAuto} {
		t.Run(string(source), func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "prod.key")
			if err := SaveIdentity(path, id, "pass", 12, false); err != nil {
				t.Fatal(err)
			}
			var original unix.Stat_t
			if err := unix.Stat(path, &original); err != nil {
				t.Fatal(err)
			}
			opts := ResolveOptions{PassphraseFunc: func(string) ([]byte, error) {
				// Change the pathname while the loader holds the original file open.
				if err := os.Rename(path, path+".old"); err != nil {
					return nil, err
				}
				return []byte("pass"), os.WriteFile(path, nil, 0600)
			}}
			var loaded *LoadedIdentity
			var err error
			if source == SourceFlag {
				loaded, err = LoadIdentityFromFile(path, source, opts)
			} else {
				d, openErr := os.Open(dir)
				if openErr != nil {
					t.Fatal(openErr)
				}
				defer d.Close()
				loaded, err = LoadIdentityAt(int(d.Fd()), "prod.key", path, source, id.Recipient(), opts)
			}
			if err != nil {
				t.Fatal(err)
			}
			if !loaded.HasStat || loaded.Dev != uint64(original.Dev) || loaded.Ino != uint64(original.Ino) {
				t.Fatal("identity did not retain the opened file's device and inode")
			}
		})
	}
}

func TestIdentityHardeningAndDevFD(t *testing.T) {
	id, err := GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// Pre-existing parent dir mode must NOT be clobbered by SaveIdentity!
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}

	// 1. Plain save + no-clobber check + parent dir mode preserved.
	plainPath := filepath.Join(dir, "identity.key")
	if err := SaveIdentity(plainPath, id, "", 0, false); err != nil {
		t.Fatal(err)
	}
	if info, _ := os.Stat(dir); info.Mode().Perm() != 0755 {
		t.Fatalf("SaveIdentity clobbered pre-existing parent dir mode: got %04o, want 0755", info.Mode().Perm())
	}
	if err := SaveIdentity(plainPath, id, "", 0, false); err == nil {
		t.Fatal("expected SaveIdentity(overwrite=false) to refuse overwriting existing key")
	}
	if err := SaveIdentity(filepath.Join(dir, "badwf.key"), id, "pw", 23, false); err == nil {
		t.Fatal("expected SaveIdentity with workFactor > 22 to fail")
	}

	pub, err := ReadPublicKey(plainPath)
	if err != nil || pub != id.Recipient().String() {
		t.Fatalf("ReadPublicKey: got %q err %v", pub, err)
	}

	// 2. Scrypt save (binary & armored) + ReadPublicKey without passphrase + wrong passphrase + wf>22 rejection.
	encPath := filepath.Join(dir, "enc.key")
	if err := SaveIdentity(encPath, id, "pass123", 12, false); err != nil {
		t.Fatal(err)
	}
	pub2, err := ReadPublicKey(encPath)
	if err != nil || pub2 != id.Recipient().String() {
		t.Fatalf("ReadPublicKey on scrypt key should use sidecar without prompting: err=%v", err)
	}
	loaded, err := LoadIdentityFromFile(encPath, SourceFlag, ResolveOptions{
		PassphraseFunc: func(string) ([]byte, error) { return []byte("pass123"), nil },
	})
	if err != nil || !loaded.Encrypted || loaded.Identity.String() != id.String() {
		t.Fatalf("LoadIdentityFromFile scrypt failed: %+v, err=%v", loaded, err)
	}
	if _, err := LoadIdentityFromFile(encPath, SourceFlag, ResolveOptions{
		PassphraseFunc: func(string) ([]byte, error) { return []byte("wrong"), nil },
	}); err == nil {
		t.Fatal("expected wrong passphrase to fail")
	}

	// Synthetic scrypt work factor 23 (> MaxScryptWorkFactor=22) MUST fail instantaneously!
	saltB64 := base64.RawStdEncoding.EncodeToString(make([]byte, 16))
	bodyB64 := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	macB64 := base64.RawStdEncoding.EncodeToString(make([]byte, 32))
	wf23 := "age-encryption.org/v1\n-> scrypt " + saltB64 + " 23\n" + bodyB64 + "\n--- " + macB64 + "\n" + strings.Repeat("x", 64)
	wf23Path := filepath.Join(dir, "wf23.key")
	_ = os.WriteFile(wf23Path, []byte(wf23), 0600)
	if _, err := LoadIdentityFromFile(wf23Path, SourceFlag, ResolveOptions{
		PassphraseFunc: func(string) ([]byte, error) { return []byte("any"), nil },
	}); err == nil || !strings.Contains(err.Error(), "work factor") {
		t.Fatalf("expected scrypt work factor >22 error, got: %v", err)
	}

	// Armored scrypt identity.
	rawEnc, _ := os.ReadFile(encPath)
	var armBuf bytes.Buffer
	aw := armor.NewWriter(&armBuf)
	_, _ = aw.Write(rawEnc)
	_ = aw.Close()
	armPath := filepath.Join(dir, "arm.key")
	_ = os.WriteFile(armPath, armBuf.Bytes(), 0600)
	loadedArm, err := LoadIdentityFromFile(armPath, SourceFlag, ResolveOptions{
		PassphraseFunc: func(string) ([]byte, error) { return []byte("pass123"), nil },
	})
	if err != nil || !loadedArm.Encrypted || loadedArm.Identity.String() != id.String() {
		t.Fatalf("armored scrypt identity failed: err=%v", err)
	}

	// 3. Classical X25519 key hidden inside scrypt wrapper MUST be rejected!
	xid, _ := age.GenerateX25519Identity()
	sr, _ := age.NewScryptRecipient("pw")
	sr.SetWorkFactor(12)
	var xwrap bytes.Buffer
	xw, _ := age.Encrypt(&xwrap, sr)
	_, _ = xw.Write([]byte(xid.String() + "\n"))
	_ = xw.Close()
	xwrapPath := filepath.Join(dir, "xwrap.key")
	_ = os.WriteFile(xwrapPath, xwrap.Bytes(), 0600)
	if _, err := LoadIdentityFromFile(xwrapPath, SourceFlag, ResolveOptions{
		PassphraseFunc: func(string) ([]byte, error) { return []byte("pw"), nil },
	}); err == nil {
		t.Fatal("expected classical X25519 key inside scrypt wrapper to be rejected")
	}

	// 4. age-keygen -pq comment lines accepted; multiple keys rejected.
	commentPath := filepath.Join(dir, "comment.key")
	commentContent := "# created: 2026-12-11T00:00:00Z\n# public key: " + id.Recipient().String() + "\n\n" + id.String() + "\n"
	_ = os.WriteFile(commentPath, []byte(commentContent), 0600)
	if _, err := LoadIdentityFromFile(commentPath, SourceFlag, ResolveOptions{}); err != nil {
		t.Fatalf("expected age-keygen comment lines to succeed: %v", err)
	}
	dupPath := filepath.Join(dir, "dup.key")
	_ = os.WriteFile(dupPath, []byte(id.String()+"\n"+id.String()+"\n"), 0600)
	if _, err := LoadIdentityFromFile(dupPath, SourceFlag, ResolveOptions{}); err == nil {
		t.Fatal("expected multiple keys in identity file to be rejected")
	}

	// 5. Mismatched .pub sidecar & symlinked .pub sidecar rejected (including by ReadPublicKey on unencrypted key!).
	otherID, _ := GenerateIdentity()
	_ = os.WriteFile(PubPathForKey(plainPath), []byte(otherID.Recipient().String()+"\n"), 0644)
	if _, err := LoadIdentityFromFile(plainPath, SourceFlag, ResolveOptions{}); err == nil {
		t.Fatal("expected mismatched .pub sidecar to be rejected")
	}
	if _, err := ReadPublicKey(plainPath); err == nil {
		t.Fatal("expected ReadPublicKey to reject mismatched .pub sidecar for unencrypted key")
	}
	_ = os.Remove(PubPathForKey(plainPath))
	_ = os.Symlink(filepath.Join(dir, "enc.pub"), PubPathForKey(plainPath))
	if _, err := LoadIdentityFromFile(plainPath, SourceFlag, ResolveOptions{}); err == nil {
		t.Fatal("expected symlinked .pub sidecar to fail closed")
	}
	_ = os.Remove(PubPathForKey(plainPath))
	_ = os.WriteFile(PubPathForKey(plainPath), []byte(id.Recipient().String()+"\n"), 0644)

	// 6. FIFO at identity path rejected instantaneously (no blocking!).
	fifoKey := filepath.Join(dir, "fifo.key")
	if err := unix.Mkfifo(fifoKey, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentityFromFile(fifoKey, SourceFlag, ResolveOptions{}); err == nil {
		t.Fatal("expected FIFO at identity path to be rejected")
	}

	// 7. Permissions: 0644 refused locally, warned under CI=true, refused under CI=true + StrictPerms; 0620 always refused.
	_ = os.Chmod(plainPath, 0644)
	t.Setenv("CI", "")
	if _, err := LoadIdentityFromFile(plainPath, SourceFlag, ResolveOptions{}); err == nil {
		t.Fatal("expected 0644 identity file to fail locally")
	}
	t.Setenv("CI", "true")
	var warnBuf bytes.Buffer
	if _, err := LoadIdentityFromFile(plainPath, SourceFlag, ResolveOptions{WarnWriter: &warnBuf}); err != nil {
		t.Fatalf("expected 0644 in CI to warn not fail: %v", err)
	}
	if !strings.Contains(warnBuf.String(), "permissive mode") {
		t.Fatalf("expected permissive mode warning, got %q", warnBuf.String())
	}
	if _, err := LoadIdentityFromFile(plainPath, SourceFlag, ResolveOptions{StrictPerms: true}); err == nil {
		t.Fatal("expected 0644 with StrictPerms in CI to fail")
	}
	_ = os.Chmod(plainPath, 0620)
	if _, err := LoadIdentityFromFile(plainPath, SourceFlag, ResolveOptions{}); err == nil {
		t.Fatal("expected group-writable 0620 identity to fail even in CI")
	}
	_ = os.Chmod(plainPath, 0600)

	// 8. Symlink identity & /dev/fd/../../<existing-symlink> traversal rejected!
	symPath := filepath.Join(dir, "sym.key")
	_ = os.Symlink(plainPath, symPath)
	if _, err := LoadIdentityFromFile(symPath, SourceFlag, ResolveOptions{}); err == nil {
		t.Fatal("expected symlink identity to be rejected")
	}
	travPath := "/dev/fd/../.." + symPath
	if _, err := LoadIdentityFromFile(travPath, SourceFlag, ResolveOptions{}); err == nil {
		t.Fatalf("expected /dev/fd/../../ traversal to real symlink %q to be rejected", travPath)
	}

	// 9. Real /dev/fd/N pipe under HardenProcess() (RLIMIT_CORE=0 + PR_SET_DUMPABLE=0) succeeds!
	coreState, err := proc.HardenProcess()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proc.RestoreCoreLimit(coreState) }()
	pr, pw, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = pw.Write([]byte(id.String() + "\n"))
		_ = pw.Close()
	}()
	fdPath := fmt.Sprintf("/dev/fd/%d", pr.Fd())
	loadedFD, err := LoadIdentityFromFile(fdPath, SourceFlag, ResolveOptions{})
	_ = pr.Close()
	if err != nil || !loadedFD.IsDevFD || loadedFD.HasStat || loadedFD.Identity.String() != id.String() {
		t.Fatalf("expected /dev/fd/N pipe load under HardenProcess to succeed: %+v, err=%v", loadedFD, err)
	}

	// 10. Trailing newline in SEGEL_KEY succeeds.
	t.Setenv("SEGEL_IDENTITY_FILE", "")
	t.Setenv("SEGEL_KEY", "  "+id.String()+"\n")
	res, err := ResolveIdentity(ResolveOptions{})
	if err != nil || res.Source != SourceEnvKey || res.Identity.String() != id.String() {
		t.Fatalf("SEGEL_KEY resolve failed: %+v, err=%v", res, err)
	}
}

func TestLeakScan(t *testing.T) {
	pqID, _ := GenerateIdentity()
	xID, _ := age.GenerateX25519Identity()

	if !ContainsValidAgeSecretKey("leaked=" + pqID.String()) {
		t.Fatal("failed to detect valid PQ secret key")
	}
	if !ContainsValidAgeSecretKey("leaked=" + strings.ToLower(pqID.String())) {
		t.Fatal("failed to detect lowercased PQ secret key")
	}
	if !ContainsValidAgeSecretKey("prefix" + pqID.String() + "trailingalphanumeric123") {
		t.Fatal("failed to detect PQ secret key with greedy alphanumeric suffix")
	}
	if !ContainsValidAgeSecretKey("leaked=" + strings.ToLower(xID.String()) + "xyz") {
		t.Fatal("failed to detect lowercased X25519 key with greedy suffix")
	}
	if ContainsValidAgeSecretKey("Generate an AGE-SECRET-KEY-PQ-1... or AGE-SECRET-KEY-1... key") {
		t.Fatal("false positive on doc prefix example")
	}
	if ContainsValidAgeSecretKey("AGE-SECRET-KEY-PQ-1" + strings.Repeat("A", 58)) {
		t.Fatal("false positive on invalid Bech32 checksum")
	}

	pemCases := []struct {
		in   string
		want bool
	}{
		{"-----BEGIN PRIVATE KEY-----", true},
		{"-----BEGIN RSA PRIVATE KEY-----", true},
		{"-----BEGIN EC PRIVATE KEY-----", true},
		{"-----BEGIN OPENSSH PRIVATE KEY-----", true},
		{"-----BEGIN PGP PRIVATE KEY BLOCK-----", true},
		{"-----BEGIN CERTIFICATE-----", false},
		{"-----BEGIN PUBLIC KEY-----", false},
	}
	for _, tc := range pemCases {
		if got := ContainsPrivateKeyPEM(tc.in); got != tc.want {
			t.Fatalf("ContainsPrivateKeyPEM(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

func TestReadLineInterruptibleAndRecipientCap(t *testing.T) {
	// 1. Normal passphrase line read.
	r1, w1, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r1.Close()
	go func() {
		_, _ = w1.Write([]byte("my-secret\n"))
		_ = w1.Close()
	}()
	sigCh1 := make(chan os.Signal, 1)
	got, err := readLineInterruptible(int(r1.Fd()), sigCh1, false)
	if err != nil || string(got) != "my-secret" {
		t.Fatalf("readLineInterruptible normal: got %q err=%v", got, err)
	}

	// 2. SIGINT interrupts immediately (<500ms) with exit code 130.
	r2, w2, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r2.Close()
	defer w2.Close()
	sigCh2 := make(chan os.Signal, 1)
	go func() {
		time.Sleep(25 * time.Millisecond)
		sigCh2 <- syscall.SIGINT
	}()
	start := time.Now()
	_, err = readLineInterruptible(int(r2.Fd()), sigCh2, false)
	var intr ErrInterrupted
	if !errors.As(err, &intr) || intr.ExitCode() != 130 {
		t.Fatalf("expected ErrInterrupted(130), got %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("SIGINT took too long to interrupt: %v", time.Since(start))
	}

	// 3. SIGTERM interrupts immediately with exit code 143.
	r3, w3, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r3.Close()
	defer w3.Close()
	sigCh3 := make(chan os.Signal, 1)
	go func() {
		time.Sleep(25 * time.Millisecond)
		sigCh3 <- syscall.SIGTERM
	}()
	_, err = readLineInterruptible(int(r3.Fd()), sigCh3, false)
	if !errors.As(err, &intr) || intr.ExitCode() != 143 {
		t.Fatalf("expected ErrInterrupted(143), got %v", err)
	}

	// 4. MaxEnvRecipients (>256) rejected by RecipientFingerprints.
	tooMany := make([]*age.HybridRecipient, MaxEnvRecipients+1)
	if _, err := RecipientFingerprints(tooMany); err == nil {
		t.Fatal("expected RecipientFingerprints to reject >256 recipients")
	}
}

func FuzzInspectCiphertext(f *testing.F) {
	id, err := GenerateIdentity()
	if err == nil {
		tok, _ := GenerateEnvToken()
		hdr := Header{
			RepoID:   "0123456789abcdef0123456789abcdef",
			Env:      "prod",
			Path:     ".env.prod.segel",
			Kind:     KindEnv,
			EnvToken: tok,
		}
		if ct, serr := Seal(hdr, []byte("hello"), []*age.HybridRecipient{id.Recipient()}); serr == nil {
			f.Add(ct)
		}
	}
	f.Add([]byte("age-encryption.org/v1\n-> mlkem768x25519 bad\n---\n"))
	f.Add([]byte("plaintext .env"))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = InspectCiphertext(bytes.NewReader(data), int64(len(data)))
	})
}

func FuzzEnvelopeHeaderParse(f *testing.F) {
	f.Add([]byte(`SEGEL-V1 {"repo_id":"0123456789abcdef0123456789abcdef","env":"prod","path":".env.prod.segel","kind":"env","env_token":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","rcpt":["sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"]}`))
	f.Add([]byte("SEGEL-V1 {}"))
	f.Fuzz(func(t *testing.T, line []byte) {
		hdr, err := ParseHeaderLine(line)
		if err == nil {
			if len(line)+1 > MaxHeaderBytes {
				t.Fatalf("accepted header exceeding MaxHeaderBytes: %d", len(line))
			}
			if err := ValidateHeader(hdr); err != nil {
				t.Fatalf("accepted invalid header: %v", err)
			}
		}
	})
}

func TestReadLineInterruptibleMultilineAndIsCI(t *testing.T) {
	// Pipe with extra queued bytes after first '\n' triggers multi-line rejection when rejectMultiline=true.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err := w.Write([]byte("line1\nline2\n")); err != nil {
		t.Fatal(err)
	}
	sigCh := make(chan os.Signal, 1)
	_, err = readLineInterruptible(int(r.Fd()), sigCh, true)
	if err == nil || !strings.Contains(err.Error(), "multi-line paste detected") {
		t.Fatalf("expected multi-line paste rejection, got %v", err)
	}

	// IsCI accepts case-insensitive true/1 and rejects empty/false/0/other.
	for _, tc := range []struct {
		val  string
		want bool
	}{
		{"true", true},
		{"TRUE", true},
		{"True", true},
		{"1", true},
		{"", false},
		{"false", false},
		{"0", false},
		{"yes", false},
	} {
		t.Setenv("CI", tc.val)
		if got := IsCI(); got != tc.want {
			t.Fatalf("IsCI() with CI=%q: got %v want %v", tc.val, got, tc.want)
		}
	}
}
