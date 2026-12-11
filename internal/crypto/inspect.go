package crypto

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"

	"filippo.io/age"
)

const (
	// MaxAgeHeaderBytes bounds how much of a .segel blob is buffered for keyless
	// inspection (512 KiB holds >300 hybrid PQ stanzas while preventing huge blobs
	// from exhausting memory in CI).
	MaxAgeHeaderBytes = 512 * 1024

	// MinPostHeaderBytes is the minimum valid age STREAM payload size for a
	// SEGEL-V1 file (32B STREAM overhead + ~250B minimum SEGEL-V1 header; 100B
	// floor catches truncated/header-only ciphertexts cleanly).
	MinPostHeaderBytes = 100

	pqStanzaType    = "mlkem768x25519"
	pqEncDecodedLen = 1120 // 1088-byte ML-KEM-768 ct + 32-byte X25519 ephemeral key
	pqBodyLen       = 32   // 16-byte file key + 16-byte HPKE tag
)

// StanzaReport summarizes a keyless structural PQ inspection of a .segel file.
type StanzaReport struct {
	StanzaCount     int
	HeaderBytes     int
	PostHeaderBytes int64
}

type probeIdentity struct {
	stanzas []*age.Stanza
}

func (p *probeIdentity) Unwrap(stanzas []*age.Stanza) ([]byte, error) {
	p.stanzas = stanzas
	return nil, age.ErrIncorrectIdentity
}

// inspectAgeHeaderPrefix validates a bounded ciphertext prefix containing the
// binary age v1 header: rejects armor/plaintext, enforces canonical header
// framing within MaxAgeHeaderBytes, caps stanza count to [1, MaxEnvRecipients],
// and verifies every stanza is a strict mlkem768x25519 hybrid PQ stanza.
func inspectAgeHeaderPrefix(prefix []byte) (*StanzaReport, error) {
	if len(prefix) == 0 {
		return nil, errors.New("empty ciphertext")
	}
	if !bytes.HasPrefix(prefix, []byte("age-encryption.org/v1\n")) {
		return nil, errors.New("not a binary age v1 file (armored or plaintext files are rejected)")
	}

	extracted, err := age.ExtractHeader(bytes.NewReader(prefix))
	if err != nil {
		if len(prefix) > MaxAgeHeaderBytes {
			return nil, fmt.Errorf("age header exceeds maximum allowed size (%d bytes): %w", MaxAgeHeaderBytes, err)
		}
		return nil, fmt.Errorf("invalid age header: %w", err)
	}
	if len(extracted) > MaxAgeHeaderBytes {
		return nil, fmt.Errorf("age header exceeds maximum allowed size (%d bytes)", MaxAgeHeaderBytes)
	}
	if !bytes.HasPrefix(prefix, extracted) {
		return nil, errors.New("non-canonical age header framing")
	}

	probe := &probeIdentity{}
	_, decErr := age.DecryptHeader(extracted, probe)
	var noMatch *age.NoIdentityMatchError
	if !errors.As(decErr, &noMatch) {
		return nil, fmt.Errorf("age header inspection failed: %w", decErr)
	}
	if len(probe.stanzas) == 0 {
		return nil, errors.New("age header contains zero recipient stanzas")
	}
	if len(probe.stanzas) > MaxEnvRecipients {
		return nil, fmt.Errorf("age header contains %d recipient stanzas (maximum %d)", len(probe.stanzas), MaxEnvRecipients)
	}

	strictB64 := base64.RawStdEncoding.Strict()
	for i, s := range probe.stanzas {
		if s.Type != pqStanzaType {
			return nil, fmt.Errorf("stanza %d has disallowed type %q (only %q hybrid PQ stanzas are permitted)", i, s.Type, pqStanzaType)
		}
		if len(s.Args) != 1 {
			return nil, fmt.Errorf("stanza %d has %d arguments, want 1", i, len(s.Args))
		}
		encBytes, b64Err := strictB64.DecodeString(s.Args[0])
		if b64Err != nil {
			return nil, fmt.Errorf("stanza %d has invalid strict base64 enc argument: %w", i, b64Err)
		}
		if len(encBytes) != pqEncDecodedLen {
			return nil, fmt.Errorf("stanza %d enc argument decoded to %d bytes, want %d", i, len(encBytes), pqEncDecodedLen)
		}
		if len(s.Body) != pqBodyLen {
			return nil, fmt.Errorf("stanza %d body length is %d bytes, want %d", i, len(s.Body), pqBodyLen)
		}
	}

	return &StanzaReport{
		StanzaCount: len(probe.stanzas),
		HeaderBytes: len(extracted),
	}, nil
}

// InspectCiphertext performs a keyless, bounded-memory structural PQC check on
// an age ciphertext stream. If totalSize < 0, r is read up to MaxAgeHeaderBytes+1
// and totalSize is set from the bytes read (when len(prefix) > MaxAgeHeaderBytes,
// StanzaReport.PostHeaderBytes is a lower bound). When totalSize >= 0, enforces
// that totalSize is consistent with the bytes actually read from r.
func InspectCiphertext(r io.Reader, totalSize int64) (*StanzaReport, error) {
	prefix, err := io.ReadAll(io.LimitReader(r, MaxAgeHeaderBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read ciphertext header prefix: %w", err)
	}
	if totalSize < 0 {
		totalSize = int64(len(prefix))
	} else {
		if totalSize < int64(len(prefix)) {
			return nil, fmt.Errorf("declared size (%d) is smaller than bytes read (%d)", totalSize, len(prefix))
		}
		if len(prefix) <= MaxAgeHeaderBytes && totalSize != int64(len(prefix)) {
			return nil, fmt.Errorf("declared size (%d) does not match actual stream length (%d)", totalSize, len(prefix))
		}
	}

	rep, err := inspectAgeHeaderPrefix(prefix)
	if err != nil {
		return nil, err
	}

	postHeader := totalSize - int64(rep.HeaderBytes)
	if postHeader < MinPostHeaderBytes {
		return nil, fmt.Errorf("age payload too small (%d bytes after header, minimum %d)", postHeader, MinPostHeaderBytes)
	}
	if len(prefix) <= MaxAgeHeaderBytes && int64(len(prefix))-int64(rep.HeaderBytes) < MinPostHeaderBytes {
		return nil, fmt.Errorf("age payload too small (%d bytes after header, minimum %d)", int64(len(prefix))-int64(rep.HeaderBytes), MinPostHeaderBytes)
	}
	rep.PostHeaderBytes = postHeader
	return rep, nil
}
