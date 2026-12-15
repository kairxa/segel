package cli

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
)

type unlabeledChecklistRecipient struct {
	r *age.HybridRecipient
}

func (u unlabeledChecklistRecipient) Wrap(fileKey []byte) ([]*age.Stanza, error) {
	return u.r.Wrap(fileKey)
}

func TestCollectUpstreamRotationChecklistFlagsTamperedOnDiskBlob(t *testing.T) {
	repoDir := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = repoDir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	runGit("init")
	runGit("config", "user.email", "alice@example.com")
	runGit("config", "user.name", "Alice")

	alice, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	bob, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	tok, err := crypto.GenerateEnvToken()
	if err != nil {
		t.Fatal(err)
	}
	tokID, err := crypto.EnvTokenCommitmentHex(tok)
	if err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		Version: 1,
		RepoID:  "0123456789abcdef0123456789abcdef",
		Recipients: map[string]config.RecipientEntry{
			"alice": {Key: alice.Recipient().String(), Role: config.RoleHuman},
			"bob":   {Key: bob.Recipient().String(), Role: config.RoleHuman},
		},
		Environments: map[string]config.EnvConfig{
			"dev": {
				TokenID:    tokID,
				Recipients: []string{"alice", "bob"},
				Files:      []config.FileConfig{{Path: ".env.dev.segel", Kind: crypto.KindEnv}},
			},
		},
	}
	rawCfg, err := config.MarshalCanonical(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(repoDir, config.ConfigFileName), rawCfg, 0644)

	fps, err := cfg.EnvFingerprints("dev")
	if err != nil {
		t.Fatal(err)
	}
	hdr := crypto.Header{
		RepoID:   cfg.RepoID,
		Env:      "dev",
		Path:     ".env.dev.segel",
		Kind:     crypto.KindEnv,
		EnvToken: tok,
		Rcpt:     fps,
	}
	rawHdr, err := crypto.MarshalCanonicalHeader(hdr)
	if err != nil {
		t.Fatal(err)
	}
	inner := append(append([]byte(crypto.HeaderPrefix), rawHdr...), '\n')
	inner = append(inner, []byte("DB_PASS=secret\n")...)

	// Craft a tampered on-disk blob mixing PQ + classical X25519 stanzas.
	xid, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w, err := age.Encrypt(
		&buf,
		unlabeledChecklistRecipient{r: alice.Recipient()},
		unlabeledChecklistRecipient{r: bob.Recipient()},
		xid.Recipient(),
	)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(inner)
	_ = w.Close()
	_ = os.WriteFile(filepath.Join(repoDir, ".env.dev.segel"), buf.Bytes(), 0644)
	runGit("add", ".")
	runGit("commit", "-m", "initial")

	_, files := collectUpstreamRotationChecklist(
		repoDir,
		cfg,
		[]string{"dev"},
		crypto.RecipientFingerprint(bob.Recipient()),
		&crypto.LoadedIdentity{Identity: alice, Source: crypto.SourceFlag}, nil,
		crypto.DefaultMaxPayloadBytes,
	)
	want := ".env.dev.segel (unverifiable envelope — rotate all keys in this file)"
	if !slices.Contains(files, want) {
		t.Fatalf("expected tampered on-disk file in checklist (%q), got %v", want, files)
	}
}
