package check

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
)

func mustGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Tester",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Tester",
		"GIT_COMMITTER_EMAIL=test@example.com",
		"LC_ALL=C",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func makeSelfSignedCertPEM(t *testing.T) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

type fixtureRepo struct {
	dir    string
	alice  *age.HybridIdentity
	bob    *age.HybridIdentity
	ciProd *age.HybridIdentity
	cfg    *config.Config
	tok    string
}

func setupValidRepo(t *testing.T) *fixtureRepo {
	t.Helper()
	dir := t.TempDir()
	mustGit(t, dir, "init", "-b", "main")

	alice, _ := crypto.GenerateIdentity()
	bob, _ := crypto.GenerateIdentity()
	ciProd, _ := crypto.GenerateIdentity()
	tok, _ := crypto.GenerateEnvToken()
	tokID, _ := crypto.EnvTokenCommitmentHex(tok)

	cfg := &config.Config{
		Version: 1,
		RepoID:  "0123456789abcdef0123456789abcdef",
		Recipients: map[string]config.RecipientEntry{
			"alice":   {Key: alice.Recipient().String(), Role: config.RoleHuman},
			"bob":     {Key: bob.Recipient().String(), Role: config.RoleHuman},
			"ci-prod": {Key: ciProd.Recipient().String(), Role: config.RoleCI},
		},
		Environments: map[string]config.EnvConfig{
			"prod": {
				TokenID:    tokID,
				Recipients: []string{"alice", "bob", "ci-prod"},
				Files:      []config.FileConfig{{Path: ".env.prod.segel", Kind: crypto.KindEnv}},
			},
		},
		Check: config.CheckConfig{
			AllowPlaintext: []string{".env.example"},
		},
	}

	rawCfg, err := config.MarshalCanonical(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := crypto.Seal(crypto.Header{
		RepoID:   cfg.RepoID,
		Env:      "prod",
		Path:     ".env.prod.segel",
		Kind:     crypto.KindEnv,
		EnvToken: tok,
	}, []byte("DB_PASS=supersecret\n"), []*age.HybridRecipient{alice.Recipient(), bob.Recipient(), ciProd.Recipient()})
	if err != nil {
		t.Fatal(err)
	}

	_ = os.WriteFile(filepath.Join(dir, ".segel.toml"), rawCfg, 0644)
	_ = os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.segel binary\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, ".env.example"), []byte("DB_PASS=changeme\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, ".env.prod.segel"), ct, 0644)
	_ = os.WriteFile(filepath.Join(dir, "ca-bundle.pem"), makeSelfSignedCertPEM(t), 0644)
	mustGit(t, dir, "add", ".")
	mustGit(t, dir, "commit", "-m", "initial")

	return &fixtureRepo{dir: dir, alice: alice, bob: bob, ciProd: ciProd, cfg: cfg, tok: tok}
}

func TestCheckHappyPathAndDecryptAndTOCTOU(t *testing.T) {
	fx := setupValidRepo(t)

	// 1. --staged, --all, and --decrypt -e prod all pass!
	for _, mode := range []Mode{ModeStaged, ModeAll} {
		res, err := Run(Options{RepoRoot: fx.dir, Mode: mode, DecryptEnv: "prod", Identity: fx.alice})
		if err != nil || !res.OK() {
			t.Fatalf("mode %s failed: err=%v errors=%v", mode, err, res.Errors)
		}
	}

	// 2. Index vs. Worktree TOCTOU: stage plaintext .env.prod, then delete it from working tree!
	_ = os.WriteFile(filepath.Join(fx.dir, ".env.prod"), []byte("LEAK=1\n"), 0644)
	mustGit(t, fx.dir, "add", ".env.prod")
	_ = os.Remove(filepath.Join(fx.dir, ".env.prod")) // working tree looks clean!
	res, err := Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK() {
		t.Fatal("expected --staged to catch staged plaintext .env.prod even after worktree removal (TOCTOU)")
	}
	mustGit(t, fx.dir, "reset", "HEAD", "--", ".env.prod")

	// 3. Case-insensitive .ENV.staging blocked!
	_ = os.WriteFile(filepath.Join(fx.dir, ".ENV.staging"), []byte("X=1\n"), 0644)
	mustGit(t, fx.dir, "add", ".ENV.staging")
	res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if res.OK() {
		t.Fatal("expected case-insensitive .ENV.staging to be blocked")
	}
	mustGit(t, fx.dir, "reset", "HEAD", "--", ".ENV.staging")
	_ = os.Remove(filepath.Join(fx.dir, ".ENV.staging"))

	// 4. Non-exemptible PKCS#8 private key and lowercased AGE-SECRET-KEY inside allow_plaintext .env.example MUST FAIL!
	_ = os.WriteFile(filepath.Join(fx.dir, ".env.example"), []byte("KEY=\"-----BEGIN PRIVATE KEY-----\"\n"), 0644)
	mustGit(t, fx.dir, "add", ".env.example")
	res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if res.OK() {
		t.Fatal("expected PKCS#8 private key inside allow_plaintext to fail closed")
	}
	_ = os.WriteFile(filepath.Join(fx.dir, ".env.example"), []byte("KEY="+strings.ToLower(fx.alice.String())+"\n"), 0644)
	mustGit(t, fx.dir, "add", ".env.example")
	res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if res.OK() {
		t.Fatal("expected lowercased AGE-SECRET-KEY inside allow_plaintext to fail closed")
	}
	mustGit(t, fx.dir, "checkout", "HEAD", "--", ".env.example")

	// 5. PEM smuggling attacks MUST ALL fail IsPublicOnlyPEM!
	// 5a. Trailing plaintext after valid cert.
	badPEM := append(makeSelfSignedCertPEM(t), []byte("\nSECRET=hidden\n")...)
	_ = os.WriteFile(filepath.Join(fx.dir, "ca-bundle.pem"), badPEM, 0644)
	mustGit(t, fx.dir, "add", "ca-bundle.pem")
	res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if res.OK() {
		t.Fatal("expected PEM with trailing plaintext to fail")
	}
	// 5b. Preamble-skip smuggle via fake -----BEGIN NOTE before real CERTIFICATE!
	preambleSmuggle := append([]byte("-----BEGIN NOTE\nDB_PASS=smuggled_secret\n"), makeSelfSignedCertPEM(t)...)
	_ = os.WriteFile(filepath.Join(fx.dir, "ca-bundle.pem"), preambleSmuggle, 0644)
	mustGit(t, fx.dir, "add", "ca-bundle.pem")
	res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if res.OK() {
		t.Fatal("expected PEM preamble-skip smuggle to fail")
	}
	// 5c. RFC 1421 block.Headers smuggling!
	validCert := makeSelfSignedCertPEM(t)
	headerSmuggle := bytes.Replace(validCert, []byte("-----BEGIN CERTIFICATE-----\n"), []byte("-----BEGIN CERTIFICATE-----\nX-Secret: leaked_api_key\n\n"), 1)
	_ = os.WriteFile(filepath.Join(fx.dir, "ca-bundle.pem"), headerSmuggle, 0644)
	mustGit(t, fx.dir, "add", "ca-bundle.pem")
	res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if res.OK() {
		t.Fatal("expected PEM RFC 1421 header smuggling to fail")
	}
	// 5d. Fake base64 secret wrapped in CERTIFICATE markers (not valid ASN.1 X.509)!
	fakeCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("DB_PASS=totally-not-a-cert")})
	_ = os.WriteFile(filepath.Join(fx.dir, "ca-bundle.pem"), fakeCert, 0644)
	mustGit(t, fx.dir, "add", "ca-bundle.pem")
	res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if res.OK() {
		t.Fatal("expected fake DER wrapped in CERTIFICATE markers to fail")
	}
	mustGit(t, fx.dir, "checkout", "HEAD", "--", "ca-bundle.pem")

	// 6. Orphan .segel AND uppercase .SEGEL file rejected!
	_ = os.WriteFile(filepath.Join(fx.dir, "orphan.segel"), []byte("not-declared"), 0644)
	mustGit(t, fx.dir, "add", "orphan.segel")
	res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if res.OK() {
		t.Fatal("expected orphan .segel file to fail")
	}
	mustGit(t, fx.dir, "reset", "HEAD", "--", "orphan.segel")
	_ = os.Remove(filepath.Join(fx.dir, "orphan.segel"))

	// Use a distinct name from `.env.prod.segel` so case-insensitive APFS does not collide with the existing tracked entry.
	_ = os.WriteFile(filepath.Join(fx.dir, "extra.SEGEL"), []byte("RAW_SECRET=1\n"), 0644)
	mustGit(t, fx.dir, "add", "extra.SEGEL")
	res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if res.OK() {
		t.Fatal("expected uppercase .SEGEL file to fail")
	}
	mustGit(t, fx.dir, "reset", "HEAD", "--", "extra.SEGEL")
	_ = os.Remove(filepath.Join(fx.dir, "extra.SEGEL"))

	// 6b. Case-insensitive counterpart to managed file blocked!
	_ = os.WriteFile(filepath.Join(fx.dir, ".ENV.PROD"), []byte("LEAK=1\n"), 0644)
	mustGit(t, fx.dir, "add", ".ENV.PROD")
	res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if res.OK() {
		t.Fatal("expected uppercase counterpart .ENV.PROD to fail")
	}
	mustGit(t, fx.dir, "reset", "HEAD", "--", ".ENV.PROD")
	_ = os.Remove(filepath.Join(fx.dir, ".ENV.PROD"))

	// 6c. Symlink inside repo masquerading as a .segel path or symlinked ancestor directory fails closed!
	_ = os.Symlink(".env.prod.segel", filepath.Join(fx.dir, "sym.segel"))
	mustGit(t, fx.dir, "add", "sym.segel")
	res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
	if res.OK() {
		t.Fatal("expected symlinked .segel file to fail")
	}
	mustGit(t, fx.dir, "reset", "HEAD", "--", "sym.segel")
	_ = os.Remove(filepath.Join(fx.dir, "sym.segel"))

	// 6d. Chunk-boundary straddling private-key leak at 8192 and 65536 bytes MUST be caught!
	for _, boundary := range []int{8192, 65536} {
		buf := bytes.Repeat([]byte("A"), boundary-10)
		buf = append(buf, []byte("-----BEGIN PRIVATE KEY-----\n")...)
		_ = os.WriteFile(filepath.Join(fx.dir, "straddle.txt"), buf, 0644)
		mustGit(t, fx.dir, "add", "straddle.txt")
		res, _ = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
		if res.OK() {
			t.Fatalf("expected leak straddling boundary %d to be caught", boundary)
		}
		mustGit(t, fx.dir, "reset", "HEAD", "--", "straddle.txt")
		_ = os.Remove(filepath.Join(fx.dir, "straddle.txt"))
	}

	// 7. 1-for-1 recipient pubkey swap passes keyless stanza count, FAILS --decrypt -e prod!
	mallory, _ := crypto.GenerateIdentity()
	swappedCfg := *fx.cfg
	swappedCfg.Recipients = map[string]config.RecipientEntry{
		"alice":   fx.cfg.Recipients["alice"],
		"bob":     {Key: mallory.Recipient().String(), Role: config.RoleHuman}, // swapped pubkey!
		"ci-prod": fx.cfg.Recipients["ci-prod"],
	}
	swappedRaw, _ := config.MarshalCanonical(&swappedCfg)
	_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), swappedRaw, 0644)
	mustGit(t, fx.dir, "add", ".segel.toml")
	res, err = Run(Options{RepoRoot: fx.dir, Mode: ModeStaged, DecryptEnv: "prod", Identity: fx.alice})
	if err != nil {
		t.Fatal(err)
	}
	if res.OK() {
		t.Fatal("expected 1-for-1 recipient pubkey swap to fail closed under --decrypt -e prod")
	}
	mustGit(t, fx.dir, "checkout", "HEAD", "--", ".segel.toml")
}

func TestCheckRangeAdversarialAndMultiCommitRemoveRekey(t *testing.T) {
	// 1. Commit-then-delete plaintext leak in history MUST FAIL --range.
	t.Run("commit-then-delete", func(t *testing.T) {
		fx := setupValidRepo(t)
		base := mustGit(t, fx.dir, "rev-parse", "HEAD")
		_ = os.WriteFile(filepath.Join(fx.dir, ".env.prod"), []byte("LEAK=1\n"), 0644)
		mustGit(t, fx.dir, "add", ".env.prod")
		mustGit(t, fx.dir, "commit", "-m", "c1 leak")
		mustGit(t, fx.dir, "rm", ".env.prod")
		mustGit(t, fx.dir, "commit", "-m", "c2 delete")

		res, err := Run(Options{RepoRoot: fx.dir, Mode: ModeRange, Range: base + "..HEAD"})
		if err != nil {
			t.Fatal(err)
		}
		if res.OK() {
			t.Fatal("expected --range to catch commit-then-delete .env.prod")
		}
	})

	// 2. C1-allowlist sneak attack: add .env.staging to allow_plaintext + commit .env.staging in C1, delete both in C2 -> MUST FAIL!
	t.Run("c1-allowlist-sneak", func(t *testing.T) {
		fx := setupValidRepo(t)
		base := mustGit(t, fx.dir, "rev-parse", "HEAD")
		sneakCfg := *fx.cfg
		sneakCfg.Check.AllowPlaintext = []string{".env.example", ".env.staging"}
		raw, _ := config.MarshalCanonical(&sneakCfg)
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), raw, 0644)
		_ = os.WriteFile(filepath.Join(fx.dir, ".env.staging"), []byte("STAGING_SECRET=1\n"), 0644)
		mustGit(t, fx.dir, "add", ".")
		mustGit(t, fx.dir, "commit", "-m", "c1 sneak allowlist")

		origRaw, _ := config.MarshalCanonical(fx.cfg)
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), origRaw, 0644)
		mustGit(t, fx.dir, "rm", ".env.staging")
		mustGit(t, fx.dir, "add", ".segel.toml")
		mustGit(t, fx.dir, "commit", "-m", "c2 cover tracks")

		res, err := Run(Options{RepoRoot: fx.dir, Mode: ModeRange, Range: base + "..HEAD"})
		if err != nil {
			t.Fatal(err)
		}
		if res.OK() {
			t.Fatal("expected --range to block C1-allowlist-sneak (HEAD-only allow_plaintext rule)")
		}
	})

	// 3. Transient C1-plant / C2-revert token_id MUST FAIL --range!
	t.Run("transient-token-id-launder", func(t *testing.T) {
		fx := setupValidRepo(t)
		base := mustGit(t, fx.dir, "rev-parse", "HEAD")

		fakeTok, _ := crypto.GenerateEnvToken()
		fakeTokID, _ := crypto.EnvTokenCommitmentHex(fakeTok)
		c1Cfg := *fx.cfg
		prodCopy := c1Cfg.Environments["prod"]
		prodCopy.TokenID = fakeTokID
		c1Cfg.Environments = map[string]config.EnvConfig{"prod": prodCopy}
		rawC1, _ := config.MarshalCanonical(&c1Cfg)
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), rawC1, 0644)
		mustGit(t, fx.dir, "add", ".segel.toml")
		mustGit(t, fx.dir, "commit", "-m", "c1 plant fake token_id")

		origRaw, _ := config.MarshalCanonical(fx.cfg)
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), origRaw, 0644)
		mustGit(t, fx.dir, "add", ".segel.toml")
		mustGit(t, fx.dir, "commit", "-m", "c2 revert .segel.toml")

		res, err := Run(Options{RepoRoot: fx.dir, Mode: ModeRange, Range: base + "..HEAD"})
		if err != nil {
			t.Fatal(err)
		}
		if res.OK() || !strings.Contains(strings.Join(res.Errors, "\n"), "transient intermediate token_id") {
			t.Fatalf("expected transient intermediate token_id failure, got ok=%v errors=%v", res.OK(), res.Errors)
		}
	})

	// 4. Legitimate multi-commit partial-access remove -> rekey MR MUST PASS --range!
	t.Run("legitimate-remove-then-rekey-passes", func(t *testing.T) {
		fx := setupValidRepo(t)
		base := mustGit(t, fx.dir, "rev-parse", "HEAD")

		// C1: remove bob from .segel.toml (stanza count temporarily 3 vs 2).
		c1Cfg := *fx.cfg
		c1Cfg.Recipients = map[string]config.RecipientEntry{
			"alice":   fx.cfg.Recipients["alice"],
			"ci-prod": fx.cfg.Recipients["ci-prod"],
		}
		prod1 := fx.cfg.Environments["prod"]
		prod1.Recipients = []string{"alice", "ci-prod"}
		c1Cfg.Environments = map[string]config.EnvConfig{"prod": prod1}
		rawC1, _ := config.MarshalCanonical(&c1Cfg)
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), rawC1, 0644)
		mustGit(t, fx.dir, "add", ".segel.toml")
		mustGit(t, fx.dir, "commit", "-m", "c1 remove bob pending rekey")

		// C2: alice rekeys prod with fresh env_token and 2 recipients.
		newTok, _ := crypto.GenerateEnvToken()
		newTokID, _ := crypto.EnvTokenCommitmentHex(newTok)
		prod2 := prod1
		prod2.TokenID = newTokID
		c1Cfg.Environments["prod"] = prod2
		rawC2, _ := config.MarshalCanonical(&c1Cfg)
		ct2, _ := crypto.Seal(crypto.Header{
			RepoID:   c1Cfg.RepoID,
			Env:      "prod",
			Path:     ".env.prod.segel",
			Kind:     crypto.KindEnv,
			EnvToken: newTok,
		}, []byte("DB_PASS=rotated\n"), []*age.HybridRecipient{fx.alice.Recipient(), fx.ciProd.Recipient()})
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), rawC2, 0644)
		_ = os.WriteFile(filepath.Join(fx.dir, ".env.prod.segel"), ct2, 0644)
		mustGit(t, fx.dir, "add", ".")
		mustGit(t, fx.dir, "commit", "-m", "c2 rekey prod")

		res, err := Run(Options{RepoRoot: fx.dir, Mode: ModeRange, Range: base + "..HEAD", BaseRev: base, DecryptEnv: "prod", Identity: fx.alice})
		if err != nil {
			t.Fatal(err)
		}
		if !res.OK() {
			t.Fatalf("expected legitimate remove->rekey MR to pass --range, got errors: %v", res.Errors)
		}
		// Should also warn about bus factor (< 2 non-CI recipients: only alice left!).
		if len(res.Warnings) == 0 || !strings.Contains(res.Warnings[0], "fewer than 2 non-CI") {
			t.Fatalf("expected bus-factor warning, got %v", res.Warnings)
		}
		if len(res.SecurityDiff) == 0 {
			t.Fatal("expected non-empty --base SecurityDiff")
		}
	})

	// 5. Large binary blob (>256 KiB with NUL bytes) scanned boundedly without false positives.
	t.Run("large-binary-blob", func(t *testing.T) {
		fx := setupValidRepo(t)
		bin := bytes.Repeat([]byte{0x00, 0x01, 0x02, 0xff}, 100*1024) // 400 KiB
		_ = os.WriteFile(filepath.Join(fx.dir, "asset.bin"), bin, 0644)
		mustGit(t, fx.dir, "add", "asset.bin")
		res, err := Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
		if err != nil || !res.OK() {
			t.Fatalf("large binary blob failed check: err=%v errors=%v", err, res.Errors)
		}
	})

	// 6. Deleting .segel.toml in an intermediate commit and restoring it in HEAD MUST FAIL --range!
	t.Run("delete-config-in-range-blocked", func(t *testing.T) {
		fx := setupValidRepo(t)
		base := mustGit(t, fx.dir, "rev-parse", "HEAD")
		origCfg, _ := os.ReadFile(filepath.Join(fx.dir, ".segel.toml"))
		mustGit(t, fx.dir, "rm", ".segel.toml")
		mustGit(t, fx.dir, "commit", "-m", "c1 delete config")
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), origCfg, 0644)
		mustGit(t, fx.dir, "add", ".segel.toml")
		mustGit(t, fx.dir, "commit", "-m", "c2 restore config")

		res, err := Run(Options{RepoRoot: fx.dir, Mode: ModeRange, Range: base + "..HEAD"})
		if err != nil {
			t.Fatal(err)
		}
		if res.OK() || !strings.Contains(strings.Join(res.Errors, "\n"), "deletes .segel.toml") {
			t.Fatalf("expected .segel.toml deletion in range to fail, got ok=%v errors=%v", res.OK(), res.Errors)
		}
	})

	// 7. Unborn HEAD on --all fails cleanly; unmerged index (stage != 0) fails cleanly!
	t.Run("unborn-head-and-unmerged-index", func(t *testing.T) {
		empty := t.TempDir()
		mustGit(t, empty, "init", "-b", "main")
		res, err := Run(Options{RepoRoot: empty, Mode: ModeAll})
		if err == nil && res.OK() {
			t.Fatalf("expected --all on unborn HEAD to fail cleanly, got res=%+v err=%v", res, err)
		}

		// Unmerged index test.
		fx := setupValidRepo(t)
		mustGit(t, fx.dir, "checkout", "-b", "b")
		_ = os.WriteFile(filepath.Join(fx.dir, "conflict.txt"), []byte("b\n"), 0644)
		mustGit(t, fx.dir, "add", "conflict.txt")
		mustGit(t, fx.dir, "commit", "-m", "b")
		mustGit(t, fx.dir, "checkout", "main")
		_ = os.WriteFile(filepath.Join(fx.dir, "conflict.txt"), []byte("main\n"), 0644)
		mustGit(t, fx.dir, "add", "conflict.txt")
		mustGit(t, fx.dir, "commit", "-m", "main")
		mergeCmd := exec.Command("git", "-C", fx.dir, "merge", "b")
		mergeCmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Tester",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=Tester",
			"GIT_COMMITTER_EMAIL=test@example.com",
			"LC_ALL=C",
		)
		_ = mergeCmd.Run()

		resConf, err := Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
		if err != nil {
			t.Fatal(err)
		}
		if resConf.OK() || !strings.Contains(strings.Join(resConf.Errors, "\n"), "unmerged conflict") {
			t.Fatalf("expected unmerged index to fail check --staged, got ok=%v errors=%v", resConf.OK(), resConf.Errors)
		}
		mustGit(t, fx.dir, "merge", "--abort")
	})

	// 8. Non-dotenv managed counterpart case-variant check (`secrets.yaml.segel` vs `SECRETS.YAML`).
	t.Run("case-variant-non-dotenv-counterpart", func(t *testing.T) {
		fx := setupValidRepo(t)
		ctYml, _ := crypto.Seal(crypto.Header{
			RepoID: fx.cfg.RepoID, Env: "prod", Path: "secrets.yaml.segel", Kind: crypto.KindFile, EnvToken: fx.tok,
		}, []byte("api_key: secret\n"), []*age.HybridRecipient{fx.alice.Recipient(), fx.bob.Recipient(), fx.ciProd.Recipient()})
		cfg2 := *fx.cfg
		p := cfg2.Environments["prod"]
		p.Files = append(p.Files, config.FileConfig{Path: "secrets.yaml.segel", Kind: crypto.KindFile})
		cfg2.Environments = map[string]config.EnvConfig{"prod": p}
		raw2, _ := config.MarshalCanonical(&cfg2)
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), raw2, 0644)
		_ = os.WriteFile(filepath.Join(fx.dir, "secrets.yaml.segel"), ctYml, 0644)
		_ = os.WriteFile(filepath.Join(fx.dir, "SECRETS.YAML"), []byte("api_key: leak\n"), 0644)
		mustGit(t, fx.dir, "add", ".")
		res, err := Run(Options{RepoRoot: fx.dir, Mode: ModeStaged})
		if err != nil {
			t.Fatal(err)
		}
		if res.OK() || !strings.Contains(strings.Join(res.Errors, "\n"), "plaintext counterpart") {
			t.Fatalf("expected case-variant SECRETS.YAML counterpart to fail, got ok=%v errors=%v", res.OK(), res.Errors)
		}
	})
}
