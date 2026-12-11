package tx

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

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

type txFixture struct {
	dir     string
	alice   *age.HybridIdentity // dev + prod
	bob     *age.HybridIdentity // dev only
	charlie *age.HybridIdentity // dev + prod
	devTok  string
	prodTok string
	cfg     *config.Config
}

func setupTxRepo(t *testing.T) *txFixture {
	t.Helper()
	dir := t.TempDir()
	mustGit(t, dir, "init", "-b", "main")

	alice, _ := crypto.GenerateIdentity()
	bob, _ := crypto.GenerateIdentity()
	charlie, _ := crypto.GenerateIdentity()
	devTok, _ := crypto.GenerateEnvToken()
	prodTok, _ := crypto.GenerateEnvToken()
	devTokID, _ := crypto.EnvTokenCommitmentHex(devTok)
	prodTokID, _ := crypto.EnvTokenCommitmentHex(prodTok)

	cfg := &config.Config{
		Version: 1,
		RepoID:  "0123456789abcdef0123456789abcdef",
		Recipients: map[string]config.RecipientEntry{
			"alice":   {Key: alice.Recipient().String(), Role: config.RoleHuman},
			"bob":     {Key: bob.Recipient().String(), Role: config.RoleHuman},
			"charlie": {Key: charlie.Recipient().String(), Role: config.RoleHuman},
		},
		Environments: map[string]config.EnvConfig{
			"dev": {
				TokenID:    devTokID,
				Recipients: []string{"alice", "bob", "charlie"},
				Files:      []config.FileConfig{{Path: ".env.dev.segel", Kind: crypto.KindEnv}},
			},
			"prod": {
				TokenID:    prodTokID,
				Recipients: []string{"alice", "charlie"},
				Files:      []config.FileConfig{{Path: ".env.prod.segel", Kind: crypto.KindEnv}},
			},
		},
	}

	rawCfg, err := config.MarshalCanonical(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ctDev, err := crypto.Seal(crypto.Header{
		RepoID: cfg.RepoID, Env: "dev", Path: ".env.dev.segel", Kind: crypto.KindEnv, EnvToken: devTok,
	}, []byte("DEV=1\n"), []*age.HybridRecipient{alice.Recipient(), bob.Recipient(), charlie.Recipient()})
	if err != nil {
		t.Fatal(err)
	}
	ctProd, err := crypto.Seal(crypto.Header{
		RepoID: cfg.RepoID, Env: "prod", Path: ".env.prod.segel", Kind: crypto.KindEnv, EnvToken: prodTok,
	}, []byte("PROD=secret\n"), []*age.HybridRecipient{alice.Recipient(), charlie.Recipient()})
	if err != nil {
		t.Fatal(err)
	}

	_ = os.WriteFile(filepath.Join(dir, ".segel.toml"), rawCfg, 0644)
	_ = os.WriteFile(filepath.Join(dir, ".gitattributes"), []byte("*.segel binary\n"), 0644)
	_ = os.WriteFile(filepath.Join(dir, ".env.dev.segel"), ctDev, 0644)
	_ = os.WriteFile(filepath.Join(dir, ".env.prod.segel"), ctProd, 0644)
	mustGit(t, dir, "add", ".")
	mustGit(t, dir, "commit", "-m", "initial")

	return &txFixture{dir: dir, alice: alice, bob: bob, charlie: charlie, devTok: devTok, prodTok: prodTok, cfg: cfg}
}

func TestPartialAccessRemoveThenAutoTokenRotateOnRekey(t *testing.T) {
	fx := setupTxRepo(t)
	oldProdTokID := fx.cfg.Environments["prod"].TokenID

	// Bob (dev-only) removes charlie across BOTH dev and prod (AllowPartialAccess: true).
	newCfgRaw, _ := config.MarshalCanonical(fx.cfg)
	newCfg, _ := config.Decode(newCfgRaw)
	delete(newCfg.Recipients, "charlie")
	dev := newCfg.Environments["dev"]
	dev.Recipients = []string{"alice", "bob"}
	newCfg.Environments["dev"] = dev
	prod := newCfg.Environments["prod"]
	prod.Recipients = []string{"alice"}
	newCfg.Environments["prod"] = prod

	res, err := Execute(ResealOptions{
		RepoRoot:           fx.dir,
		OldConfig:          fx.cfg,
		NewConfig:          newCfg,
		TargetEnvs:         []string{"dev", "prod"},
		Identity:           fx.bob,
		RotateToken:        true,
		AllowPartialAccess: true,
		Yes:                true,
	})
	if err != nil {
		t.Fatalf("partial-access remove failed: %v", err)
	}
	if len(res.PendingRekeyEnvs) != 1 || res.PendingRekeyEnvs[0] != "prod" {
		t.Fatalf("expected prod in PendingRekeyEnvs, got %+v", res)
	}
	if len(res.RotatedTokenEnvs) != 1 || res.RotatedTokenEnvs[0] != "dev" {
		t.Fatalf("expected dev token rotated, got %+v", res)
	}

	// Verify prod kept its OLD token_id untouched while dev rotated!
	afterBob, err := config.LoadFromRoot(fx.dir)
	if err != nil {
		t.Fatal(err)
	}
	if afterBob.Environments["prod"].TokenID != oldProdTokID {
		t.Fatalf("prod token_id should have stayed untouched until rekey")
	}
	if afterBob.Environments["dev"].TokenID == fx.cfg.Environments["dev"].TokenID {
		t.Fatalf("dev token_id should have rotated")
	}
	mustGit(t, fx.dir, "add", ".")
	mustGit(t, fx.dir, "commit", "-m", "bob removes charlie (prod pending)")

	// Now Alice (prod keyholder) runs plain `segel rekey -e prod` (WITHOUT RotateToken: true!)
	// -> MUST automatically detect removed charlie fingerprint and rotate env_token!
	res2, err := Execute(ResealOptions{
		RepoRoot:   fx.dir,
		OldConfig:  afterBob,
		NewConfig:  afterBob,
		TargetEnvs: []string{"prod"},
		Identity:   fx.alice,
		Yes:        true,
	})
	if err != nil {
		t.Fatalf("alice rekey prod failed: %v", err)
	}
	if len(res2.RotatedTokenEnvs) != 1 || res2.RotatedTokenEnvs[0] != "prod" {
		t.Fatalf("expected rekey to auto-rotate prod env_token, got %+v", res2)
	}
	afterAlice, _ := config.LoadFromRoot(fx.dir)
	if afterAlice.Environments["prod"].TokenID == oldProdTokID {
		t.Fatal("prod token_id was NOT auto-rotated on rekey after removal")
	}
	// Charlie can no longer decrypt .env.prod.segel!
	ctProd, _ := os.ReadFile(filepath.Join(fx.dir, ".env.prod.segel"))
	if _, err := crypto.Open(bytes.NewReader(ctProd), fx.charlie, crypto.DefaultMaxPayloadBytes); err == nil {
		t.Fatal("removed charlie should no longer decrypt .env.prod.segel")
	}

	// Re-running rekey with no changes is a no-op (zero spurious diffs!).
	mustGit(t, fx.dir, "add", ".")
	mustGit(t, fx.dir, "commit", "-m", "alice rekeyed prod")
	beforeBytes, _ := os.ReadFile(filepath.Join(fx.dir, ".env.prod.segel"))
	resNoop, err := Execute(ResealOptions{
		RepoRoot:   fx.dir,
		OldConfig:  afterAlice,
		NewConfig:  afterAlice,
		TargetEnvs: []string{"prod"},
		Identity:   fx.alice,
		Yes:        true,
	})
	if err != nil || len(resNoop.ResealedFiles) != 0 {
		t.Fatalf("expected no-op rekey, got res=%+v err=%v", resNoop, err)
	}
	afterBytes, _ := os.ReadFile(filepath.Join(fx.dir, ".env.prod.segel"))
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatal("no-op rekey modified ciphertext bytes")
	}
}

func TestTokenMismatchRecoveryBlocksForgeryAndRecoversLegitimateSkew(t *testing.T) {
	// Case A: Fabricated never-committed token MUST be unconditionally refused!
	t.Run("fabricated-token-refused", func(t *testing.T) {
		fx := setupTxRepo(t)
		forgedTok, _ := crypto.GenerateEnvToken()
		forgedCT, _ := crypto.Seal(crypto.Header{
			RepoID: fx.cfg.RepoID, Env: "prod", Path: ".env.prod.segel", Kind: crypto.KindEnv, EnvToken: forgedTok,
		}, []byte("PROD=forged\n"), []*age.HybridRecipient{fx.alice.Recipient(), fx.charlie.Recipient()})
		_ = os.WriteFile(filepath.Join(fx.dir, ".env.prod.segel"), forgedCT, 0644)
		mustGit(t, fx.dir, "commit", "-am", "plant forged prod")

		// CheckPostMergeTokenSkew MUST report NOT historically committed (triggers forgery alert).
		skew, err := CheckPostMergeTokenSkew(fx.dir, fx.cfg, "prod", fx.alice, crypto.DefaultMaxPayloadBytes)
		if err != nil {
			t.Fatal(err)
		}
		if len(skew.Skewed) != 1 || skew.AllHistoricallyCommitted() {
			t.Fatalf("expected forgery skew with AllHistoricallyCommitted=false, got %+v", skew)
		}

		// Even with ConfirmTokenRecovery: true, MUST UNCONDITIONALLY REFUSE!
		_, err = Execute(ResealOptions{
			RepoRoot:             fx.dir,
			OldConfig:            fx.cfg,
			NewConfig:            fx.cfg,
			TargetEnvs:           []string{"prod"},
			Identity:             fx.alice,
			RotateToken:          true,
			RecoverTokenMismatch: true,
			ConfirmTokenRecovery: true,
		})
		if err == nil || !strings.Contains(err.Error(), "FORGERY ALERT") {
			t.Fatalf("expected FORGERY ALERT refusing fabricated token, got: %v", err)
		}
	})

	// Case B: Side-branch C1-plant / C2-revert merged non-squash (NOT on HEAD --first-parent) MUST ALSO be refused!
	t.Run("side-branch-planted-token-refused-by-first-parent", func(t *testing.T) {
		fx := setupTxRepo(t)
		mustGit(t, fx.dir, "checkout", "-b", "attacker")
		sideTok, _ := crypto.GenerateEnvToken()
		sideTokID, _ := crypto.EnvTokenCommitmentHex(sideTok)
		c1CfgRaw, _ := config.MarshalCanonical(fx.cfg)
		c1Cfg, _ := config.Decode(c1CfgRaw)
		p := c1Cfg.Environments["prod"]
		p.TokenID = sideTokID
		c1Cfg.Environments["prod"] = p
		raw1, _ := config.MarshalCanonical(c1Cfg)
		forgedCT, _ := crypto.Seal(crypto.Header{
			RepoID: fx.cfg.RepoID, Env: "prod", Path: ".env.prod.segel", Kind: crypto.KindEnv, EnvToken: sideTok,
		}, []byte("PROD=side-forged\n"), []*age.HybridRecipient{fx.alice.Recipient(), fx.charlie.Recipient()})
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), raw1, 0644)
		_ = os.WriteFile(filepath.Join(fx.dir, ".env.prod.segel"), forgedCT, 0644)
		mustGit(t, fx.dir, "commit", "-am", "c1 plant side token")

		// Revert .segel.toml on side branch before non-squash merge into main.
		origRaw, _ := config.MarshalCanonical(fx.cfg)
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), origRaw, 0644)
		mustGit(t, fx.dir, "commit", "-am", "c2 revert config")

		mustGit(t, fx.dir, "checkout", "main")
		mustGit(t, fx.dir, "merge", "--no-ff", "attacker", "-m", "merge attacker")

		_, err := Execute(ResealOptions{
			RepoRoot:             fx.dir,
			OldConfig:            fx.cfg,
			NewConfig:            fx.cfg,
			TargetEnvs:           []string{"prod"},
			Identity:             fx.alice,
			RotateToken:          true,
			RecoverTokenMismatch: true,
			ConfirmTokenRecovery: true,
		})
		if err == nil || !strings.Contains(err.Error(), "FORGERY ALERT") {
			t.Fatalf("expected --first-parent check to refuse side-branch planted token, got: %v", err)
		}
	})

	// Case C: Legitimate B6 auto-merge (main rotated token removing charlie, while another file still carries T0 from HEAD --first-parent)!
	t.Run("legitimate-first-parent-recovery", func(t *testing.T) {
		fx := setupTxRepo(t)

		// Rotate prod on main removing charlie (T0 -> T1).
		newCfgRaw, _ := config.MarshalCanonical(fx.cfg)
		newCfg, _ := config.Decode(newCfgRaw)
		p := newCfg.Environments["prod"]
		p.Recipients = []string{"alice"}
		newCfg.Environments["prod"] = p
		if _, err := Execute(ResealOptions{
			RepoRoot:    fx.dir,
			OldConfig:   fx.cfg,
			NewConfig:   newCfg,
			TargetEnvs:  []string{"prod"},
			Identity:    fx.alice,
			RotateToken: true,
			Yes:         true,
		}); err != nil {
			t.Fatal(err)
		}
		mustGit(t, fx.dir, "commit", "-am", "rotate prod removing charlie")

		// Now simulate an auto-merged file `extra.segel` sealed under the legitimate old T0!
		curCfg, _ := config.LoadFromRoot(fx.dir)
		extraCT, _ := crypto.Seal(crypto.Header{
			RepoID: curCfg.RepoID, Env: "prod", Path: "extra.segel", Kind: crypto.KindEnv, EnvToken: fx.prodTok,
		}, []byte("EXTRA=1\n"), []*age.HybridRecipient{fx.alice.Recipient()})
		_ = os.WriteFile(filepath.Join(fx.dir, "extra.segel"), extraCT, 0644)
		p2 := curCfg.Environments["prod"]
		p2.Files = append(p2.Files, config.FileConfig{Path: "extra.segel", Kind: crypto.KindEnv})
		curCfg.Environments["prod"] = p2
		raw2, _ := config.MarshalCanonical(curCfg)
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), raw2, 0644)
		mustGit(t, fx.dir, "add", ".")
		mustGit(t, fx.dir, "commit", "-m", "auto-merged extra.segel under T0")

		// CheckPostMergeTokenSkew sees AllHistoricallyCommitted() == true AND PredatesRemoval == true!
		skew, err := CheckPostMergeTokenSkew(fx.dir, curCfg, "prod", fx.alice, crypto.DefaultMaxPayloadBytes)
		if err != nil {
			t.Fatal(err)
		}
		if len(skew.Skewed) != 1 || !skew.AllHistoricallyCommitted() || !skew.Skewed[0].HistoricalMatch.PredatesRemoval {
			t.Fatalf("unexpected legitimate skew report: %+v", skew)
		}

		// Plain Yes: true MUST NOT bypass recovery confirmation!
		if _, err := Execute(ResealOptions{
			RepoRoot:             fx.dir,
			OldConfig:            curCfg,
			NewConfig:            curCfg,
			TargetEnvs:           []string{"prod"},
			Identity:             fx.alice,
			RotateToken:          true,
			RecoverTokenMismatch: true,
			Yes:                  true,
		}); err == nil {
			t.Fatal("expected plain Yes:true to be rejected for --recover-token-mismatch")
		}

		// With ConfirmTokenRecovery: true, recovers cleanly and rotates to fresh T2!
		res, err := Execute(ResealOptions{
			RepoRoot:             fx.dir,
			OldConfig:            curCfg,
			NewConfig:            curCfg,
			TargetEnvs:           []string{"prod"},
			Identity:             fx.alice,
			RotateToken:          true,
			RecoverTokenMismatch: true,
			ConfirmTokenRecovery: true,
		})
		if err != nil || len(res.ResealedFiles) != 2 {
			t.Fatalf("legitimate recovery failed: res=%+v err=%v", res, err)
		}
		recoveredCfg, _ := config.LoadFromRoot(fx.dir)
		skewAfter, err := CheckPostMergeTokenSkew(fx.dir, recoveredCfg, "prod", fx.alice, crypto.DefaultMaxPayloadBytes)
		if err != nil || len(skewAfter.Skewed) != 0 {
			t.Fatalf("expected 0 skewed files after recovery, got %+v err=%v", skewAfter, err)
		}
	})
}

func TestCleanTreePhase3RollbackAndRm(t *testing.T) {
	fx := setupTxRepo(t)

	// 1. Dirty tree blocked unless AllowDirty (which warns).
	_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), append([]byte("# dirty\n"), mustRead(t, filepath.Join(fx.dir, ".segel.toml"))...), 0644)
	if _, err := Execute(ResealOptions{
		RepoRoot:   fx.dir,
		OldConfig:  fx.cfg,
		NewConfig:  fx.cfg,
		TargetEnvs: []string{"prod"},
		Identity:   fx.alice,
		Force:      true,
		Yes:        true,
	}); err == nil {
		t.Fatal("expected dirty working tree to be blocked")
	}
	mustGit(t, fx.dir, "checkout", "--", ".segel.toml")

	// 2. Simulated mid-Phase-3 failure cleans up leftover temp files and prints `git restore`.
	var warnBuf bytes.Buffer
	_, err := Execute(ResealOptions{
		RepoRoot:                 fx.dir,
		OldConfig:                fx.cfg,
		NewConfig:                fx.cfg,
		TargetEnvs:               []string{"prod"},
		Identity:                 fx.alice,
		Force:                    true,
		Yes:                      true,
		ErrWriter:                &warnBuf,
		testFailAfterFirstRename: true,
	})
	if err == nil || !strings.Contains(err.Error(), "git restore") {
		t.Fatalf("expected Phase 3 error with git restore instructions, got: %v", err)
	}
	entries, _ := os.ReadDir(fx.dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".segel-tmp-") {
			t.Fatalf("leftover temp file %q after Phase 3 failure", e.Name())
		}
	}
	mustGit(t, fx.dir, "checkout", "--", ".")

	// 3. `segel rm` last file in env clears token_id and removes file cleanly.
	rmCfgRaw, _ := config.MarshalCanonical(fx.cfg)
	rmCfg, _ := config.Decode(rmCfgRaw)
	p := rmCfg.Environments["prod"]
	p.Files = nil
	p.TokenID = ""
	rmCfg.Environments["prod"] = p
	if _, err := Execute(ResealOptions{
		RepoRoot:   fx.dir,
		OldConfig:  fx.cfg,
		NewConfig:  rmCfg,
		TargetEnvs: []string{"prod"},
		RemovePath: ".env.prod.segel",
	}); err != nil {
		t.Fatalf("executeRemove failed: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(fx.dir, ".env.prod.segel")); !os.IsNotExist(err) {
		t.Fatal("expected .env.prod.segel to be removed")
	}
	loaded, err := config.LoadFromRoot(fx.dir)
	if err != nil || loaded.Environments["prod"].TokenID != "" || len(loaded.Environments["prod"].Files) != 0 {
		t.Fatalf("expected empty prod env with cleared token_id, got %+v err=%v", loaded, err)
	}
}

func TestSimultaneousRecoveryAndRecipientChangePlusMvAndEnvRename(t *testing.T) {
	// 1. Simultaneous --recover-token-mismatch AND recipient change MUST NOT bypass recipient confirmation!
	t.Run("recovery-does-not-bypass-recipient-confirm", func(t *testing.T) {
		fx := setupTxRepo(t)
		// Rotate prod once so fx.prodTok is a valid historical first-parent token.
		if _, err := Execute(ResealOptions{
			RepoRoot:    fx.dir,
			OldConfig:   fx.cfg,
			NewConfig:   fx.cfg,
			TargetEnvs:  []string{"prod"},
			Identity:    fx.alice,
			RotateToken: true,
			Yes:         true,
		}); err != nil {
			t.Fatal(err)
		}
		mustGit(t, fx.dir, "commit", "-am", "rotate prod")
		curCfg, _ := config.LoadFromRoot(fx.dir)

		// Plant a skewed file with old fx.prodTok.
		extraCT, _ := crypto.Seal(crypto.Header{
			RepoID: curCfg.RepoID, Env: "prod", Path: "extra.segel", Kind: crypto.KindEnv, EnvToken: fx.prodTok,
		}, []byte("EXTRA=1\n"), []*age.HybridRecipient{fx.alice.Recipient(), fx.charlie.Recipient()})
		_ = os.WriteFile(filepath.Join(fx.dir, "extra.segel"), extraCT, 0644)
		p := curCfg.Environments["prod"]
		p.Files = append(p.Files, config.FileConfig{Path: "extra.segel", Kind: crypto.KindEnv})
		curCfg.Environments["prod"] = p
		raw2, _ := config.MarshalCanonical(curCfg)
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), raw2, 0644)
		mustGit(t, fx.dir, "add", ".")
		mustGit(t, fx.dir, "commit", "-m", "skewed extra")

		// Now simultaneously add bob to prod while running --recover-token-mismatch --confirm-token-recovery (WITHOUT Yes:true or Confirm)!
		mutRaw, _ := config.MarshalCanonical(curCfg)
		mutCfg, _ := config.Decode(mutRaw)
		pm := mutCfg.Environments["prod"]
		pm.Recipients = []string{"alice", "bob", "charlie"}
		mutCfg.Environments["prod"] = pm
		mutRaw2, _ := config.MarshalCanonical(mutCfg)
		_ = os.WriteFile(filepath.Join(fx.dir, ".segel.toml"), mutRaw2, 0644)
		mustGit(t, fx.dir, "commit", "-am", "sneak bob into prod")

		_, err := Execute(ResealOptions{
			RepoRoot:             fx.dir,
			OldConfig:            mutCfg,
			NewConfig:            mutCfg,
			TargetEnvs:           []string{"prod"},
			Identity:             fx.alice,
			RotateToken:          true,
			RecoverTokenMismatch: true,
			ConfirmTokenRecovery: true,
			// Yes is FALSE and Confirm is nil -> MUST refuse because recipient set ALSO changed!
		})
		if err == nil || !strings.Contains(err.Error(), "recipient set") {
			t.Fatalf("expected recipient-change gate to trigger even when ConfirmTokenRecovery=true, got: %v", err)
		}
	})

	// 2. AllowPartialAccess MUST be refused for mv / env rename.
	t.Run("partial-access-refused-on-mv-and-rename", func(t *testing.T) {
		fx := setupTxRepo(t)
		if _, err := Execute(ResealOptions{
			RepoRoot: fx.dir, OldConfig: fx.cfg, NewConfig: fx.cfg, TargetEnvs: []string{"prod"},
			Identity: fx.alice, AllowPartialAccess: true, MoveOldPath: ".env.prod.segel", MoveNewPath: "sub/.env.prod.segel",
		}); err == nil {
			t.Fatal("expected AllowPartialAccess + MoveNewPath to be refused")
		}
		if _, err := Execute(ResealOptions{
			RepoRoot: fx.dir, OldConfig: fx.cfg, NewConfig: fx.cfg, TargetEnvs: []string{"prod"},
			Identity: fx.alice, AllowPartialAccess: true, EnvRenameOld: "prod", EnvRenameNew: "production",
		}); err == nil {
			t.Fatal("expected AllowPartialAccess + EnvRenameNew to be refused")
		}
	})

	// 3. `segel mv` to nested directory re-seals header.path, removes old, and refuses clobbering existing target!
	t.Run("mv-nested-and-no-clobber", func(t *testing.T) {
		fx := setupTxRepo(t)
		newRaw, _ := config.MarshalCanonical(fx.cfg)
		newCfg, _ := config.Decode(newRaw)
		p := newCfg.Environments["prod"]
		p.Files = []config.FileConfig{{Path: "deploy/prod.env.segel", Kind: crypto.KindEnv}}
		newCfg.Environments["prod"] = p

		// Pre-create collision file -> MUST fail no-clobber!
		_ = os.MkdirAll(filepath.Join(fx.dir, "deploy"), 0755)
		_ = os.WriteFile(filepath.Join(fx.dir, "deploy/prod.env.segel"), []byte("existing"), 0644)
		if _, err := Execute(ResealOptions{
			RepoRoot: fx.dir, OldConfig: fx.cfg, NewConfig: newCfg, TargetEnvs: []string{"prod"},
			Identity: fx.alice, MoveOldPath: ".env.prod.segel", MoveNewPath: "deploy/prod.env.segel", AllowDirty: true, Yes: true,
		}); err == nil {
			t.Fatal("expected mv to refuse clobbering existing target")
		}
		_ = os.RemoveAll(filepath.Join(fx.dir, "deploy"))

		// Clean mv succeeds and updates header.Path!
		if _, err := Execute(ResealOptions{
			RepoRoot: fx.dir, OldConfig: fx.cfg, NewConfig: newCfg, TargetEnvs: []string{"prod"},
			Identity: fx.alice, MoveOldPath: ".env.prod.segel", MoveNewPath: "deploy/prod.env.segel", Yes: true,
		}); err != nil {
			t.Fatalf("mv failed: %v", err)
		}
		if _, err := os.Lstat(filepath.Join(fx.dir, ".env.prod.segel")); !os.IsNotExist(err) {
			t.Fatal("expected old path removed after mv")
		}
		ctNew, err := os.ReadFile(filepath.Join(fx.dir, "deploy/prod.env.segel"))
		if err != nil {
			t.Fatal(err)
		}
		opened, err := crypto.Open(bytes.NewReader(ctNew), fx.alice, crypto.DefaultMaxPayloadBytes)
		if err != nil || opened.Header.Path != "deploy/prod.env.segel" {
			t.Fatalf("expected updated header.Path, got %+v err=%v", opened, err)
		}
	})

	// 4. `segel env rename` updates header.Env and .segel.toml!
	t.Run("env-rename", func(t *testing.T) {
		fx := setupTxRepo(t)
		newRaw, _ := config.MarshalCanonical(fx.cfg)
		newCfg, _ := config.Decode(newRaw)
		newCfg.Environments["production"] = newCfg.Environments["prod"]
		delete(newCfg.Environments, "prod")

		if _, err := Execute(ResealOptions{
			RepoRoot: fx.dir, OldConfig: fx.cfg, NewConfig: newCfg, TargetEnvs: []string{"production"},
			Identity: fx.alice, EnvRenameOld: "prod", EnvRenameNew: "production", Yes: true,
		}); err != nil {
			t.Fatalf("env rename failed: %v", err)
		}
		ct, _ := os.ReadFile(filepath.Join(fx.dir, ".env.prod.segel"))
		opened, err := crypto.Open(bytes.NewReader(ct), fx.alice, crypto.DefaultMaxPayloadBytes)
		if err != nil || opened.Header.Env != "production" {
			t.Fatalf("expected header.Env=production, got %+v err=%v", opened, err)
		}
	})

	// 5. Stale OldConfig detected under repo lock!
	t.Run("stale-config-rejected-under-lock", func(t *testing.T) {
		fx := setupTxRepo(t)
		staleRaw, _ := config.MarshalCanonical(fx.cfg)
		staleCfg, _ := config.Decode(staleRaw)
		staleCfg.Check.AllowPlaintext = []string{".env.example"} // differs from on-disk .segel.toml!
		if _, err := Execute(ResealOptions{
			RepoRoot: fx.dir, OldConfig: staleCfg, NewConfig: staleCfg, TargetEnvs: []string{"prod"},
			Identity: fx.alice, Force: true, Yes: true,
		}); err == nil || !strings.Contains(err.Error(), "changed concurrently") {
			t.Fatalf("expected stale config error under lock, got: %v", err)
		}
	})
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
