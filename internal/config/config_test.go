package config

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kairxa/segel/internal/crypto"
)

func mustPub(t *testing.T) (string, string) {
	t.Helper()
	id, err := crypto.GenerateIdentity()
	if err != nil {
		t.Fatal(err)
	}
	return id.Recipient().String(), id.String()
}

func validSampleConfig(t *testing.T) *Config {
	t.Helper()
	alice, _ := mustPub(t)
	ciProd, _ := mustPub(t)
	rec, _ := mustPub(t)
	tok, _ := crypto.GenerateEnvToken()
	tokID, _ := crypto.EnvTokenCommitmentHex(tok)
	return &Config{
		Version: 1,
		RepoID:  "0123456789abcdef0123456789abcdef",
		Recipients: map[string]RecipientEntry{
			"alice":    {Key: alice, Role: RoleHuman},
			"ci-prod":  {Key: ciProd, Role: RoleCI},
			"recovery": {Key: rec, Role: RoleRecovery},
		},
		Environments: map[string]EnvConfig{
			"dev": {
				Recipients: []string{"alice", "recovery"},
				Files:      nil,
			},
			"prod": {
				TokenID:    tokID,
				Recipients: []string{"alice", "ci-prod", "recovery"},
				Files: []FileConfig{
					{Path: ".env.prod.segel", Kind: crypto.KindEnv},
				},
			},
		},
		Run: RunConfig{
			AllowDangerousEnv: []string{"PATH"},
		},
		Check: CheckConfig{
			AllowPlaintext: []string{".env.example"},
		},
	}
}

func TestConfigCanonicalRoundTripAndRoles(t *testing.T) {
	cfg := validSampleConfig(t)
	raw1, err := MarshalCanonical(cfg)
	if err != nil {
		t.Fatalf("MarshalCanonical: %v", err)
	}
	decoded, err := Decode(raw1)
	if err != nil {
		t.Fatalf("Decode: %v", err)
	}
	raw2, err := MarshalCanonical(decoded)
	if err != nil {
		t.Fatalf("MarshalCanonical(2): %v", err)
	}
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("canonical serialization is not idempotent:\n---1---\n%s\n---2---\n%s", raw1, raw2)
	}
	if decoded.Recipients["alice"].Role != RoleHuman ||
		decoded.Recipients["ci-prod"].Role != RoleCI ||
		decoded.Recipients["recovery"].Role != RoleRecovery {
		t.Fatalf("unexpected roles: %+v", decoded.Recipients)
	}
	if got := decoded.NonCIRecipientCount("prod"); got != 2 {
		t.Fatalf("expected NonCIRecipientCount(prod)=2, got %d", got)
	}
}

func TestConfigValidationRejectsInvariants(t *testing.T) {
	alice, alicePriv := mustPub(t)
	tok, _ := crypto.GenerateEnvToken()
	tokID, _ := crypto.EnvTokenCommitmentHex(tok)

	cases := []struct {
		name string
		toml string
	}{
		{
			name: "unknown top-level key",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\npqc_only = false\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\nrecipients = [\"alice\"]\nfiles = []\n",
		},
		{
			name: "case-variant duplicate TOML key TOKEN_ID",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\ntoken_id = \"" + tokID + "\"\nTOKEN_ID = \"" + tokID + "\"\nrecipients = [\"alice\"]\nfiles = [{ path = \".env.dev.segel\", kind = \"env\" }]\n",
		},
		{
			name: "unknown field in recipient table",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = { key = \"" + alice + "\", role = \"human\", extra = \"x\" }\n[environments.dev]\nrecipients = [\"alice\"]\nfiles = []\n",
		},
		{
			name: "duplicate canonical pubkey under two aliases",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\nalice2 = \"" + alice + "\"\n[environments.dev]\nrecipients = [\"alice\"]\nfiles = []\n",
		},
		{
			name: "uppercase Bech32 pubkey rejected",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + strings.ToUpper(alice) + "\"\n[environments.dev]\nrecipients = [\"alice\"]\nfiles = []\n",
		},
		{
			name: "private key pasted into recipients",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alicePriv + "\"\n[environments.dev]\nrecipients = [\"alice\"]\nfiles = []\n",
		},
		{
			name: "token_id set on empty environment",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\ntoken_id = \"" + tokID + "\"\nrecipients = [\"alice\"]\nfiles = []\n",
		},
		{
			name: "token_id missing on non-empty environment",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\nrecipients = [\"alice\"]\nfiles = [{ path = \".env.dev.segel\", kind = \"env\" }]\n",
		},
		{
			name: "glob in allow_plaintext",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\nrecipients = [\"alice\"]\nfiles = []\n[check]\nallow_plaintext = [\".env.*\"]\n",
		},
		{
			name: "wildcard in allow_dangerous_env",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\nrecipients = [\"alice\"]\nfiles = []\n[run]\nallow_dangerous_env = [\"LD_*\"]\n",
		},
		{
			name: "path traversal in files",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\ntoken_id = \"" + tokID + "\"\nrecipients = [\"alice\"]\nfiles = [{ path = \"../evil.segel\", kind = \"env\" }]\n",
		},
		{
			name: "nested or case-variant .git path in files",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\ntoken_id = \"" + tokID + "\"\nrecipients = [\"alice\"]\nfiles = [{ path = \"sub/.GIT/hooks/x.segel\", kind = \"file\" }]\n",
		},
		{
			name: "bare .segel filename",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\ntoken_id = \"" + tokID + "\"\nrecipients = [\"alice\"]\nfiles = [{ path = \"sub/.segel\", kind = \"file\" }]\n",
		},
		{
			name: "double-sealed .segel.segel filename",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\ntoken_id = \"" + tokID + "\"\nrecipients = [\"alice\"]\nfiles = [{ path = \".env.dev.segel.segel\", kind = \"env\" }]\n",
		},
		{
			name: "sealing .segel.toml itself",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\ntoken_id = \"" + tokID + "\"\nrecipients = [\"alice\"]\nfiles = [{ path = \".segel.toml.segel\", kind = \"file\" }]\n",
		},
		{
			name: "control character in path",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\ntoken_id = \"" + tokID + "\"\nrecipients = [\"alice\"]\nfiles = [{ path = \"bad\\u0007.segel\", kind = \"file\" }]\n",
		},
		{
			name: "duplicate file across two environments",
			toml: "version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + alice + "\"\n[environments.dev]\ntoken_id = \"" + tokID + "\"\nrecipients = [\"alice\"]\nfiles = [{ path = \"shared.segel\", kind = \"env\" }]\n[environments.prod]\ntoken_id = \"" + tokID + "\"\nrecipients = [\"alice\"]\nfiles = [{ path = \"shared.segel\", kind = \"env\" }]\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := Decode([]byte(tc.toml)); err == nil {
				t.Fatalf("expected validation error for %s", tc.name)
			}
		})
	}
}

func TestSecurityDiffAndTrustedFindRepoRoot(t *testing.T) {
	oldCfg := validSampleConfig(t)
	raw, _ := MarshalCanonical(oldCfg)
	newCfg, _ := Decode(raw)
	bob, _ := mustPub(t)
	newAlice, _ := mustPub(t)
	newTok, _ := crypto.GenerateEnvToken()
	newTokID, _ := crypto.EnvTokenCommitmentHex(newTok)

	newCfg.Recipients["bob"] = RecipientEntry{Key: bob, Role: RoleHuman}
	newCfg.Recipients["alice"] = RecipientEntry{Key: newAlice, Role: RoleRecovery}
	prod := newCfg.Environments["prod"]
	prod.TokenID = newTokID
	prod.Recipients = append(prod.Recipients, "bob")
	prod.Files[0].Kind = crypto.KindFile
	newCfg.Environments["prod"] = prod
	newCfg.Environments["staging"] = EnvConfig{
		TokenID:    newTokID,
		Recipients: []string{"alice", "bob"},
		Files:      []FileConfig{{Path: ".env.staging.segel", Kind: crypto.KindEnv}},
	}
	newCfg.Check.AllowPlaintext = append(newCfg.Check.AllowPlaintext, "fixtures/dummy.env")
	newCfg.Run.AllowDangerousEnv = append(newCfg.Run.AllowDangerousEnv, "NODE_OPTIONS")

	diffs := SecurityDiff(oldCfg, newCfg)
	joined := strings.Join(diffs, "\n")
	for _, want := range []string{
		"[recipients] added bob",
		"[recipients] rotated key for alice",
		"[recipients] role changed for alice: human -> recovery",
		"[environments.prod] token_id changed",
		"[environments.prod] added recipient bob",
		"[environments.prod] file .env.prod.segel kind changed: env -> file",
		"[environments.staging] added environment",
		"[environments.staging] added file .env.staging.segel",
		"[check.allow_plaintext] added fixtures/dummy.env",
		"[run.allow_dangerous_env] added NODE_OPTIONS",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("expected SecurityDiff to contain %q, got:\n%s", want, joined)
		}
	}

	// FindRepoRoot walks up and loads trusted repo root.
	dir := t.TempDir()
	sub := filepath.Join(dir, "apps", "api")
	_ = os.MkdirAll(sub, 0755)
	_ = os.WriteFile(filepath.Join(dir, ConfigFileName), raw, 0644)
	found, err := FindRepoRoot(sub)
	if err != nil || found != dir {
		t.Fatalf("FindRepoRoot: got %q err %v, want %q", found, err, dir)
	}
	if _, err := LoadFromRoot(dir); err != nil {
		t.Fatalf("LoadFromRoot: %v", err)
	}

	// Reject world-writable directory unless SEGEL_ALLOW_UNTRUSTED_OWNER=1!
	wwDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(wwDir, ConfigFileName), raw, 0644)
	if err := os.Chmod(wwDir, 0777); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvAllowUntrustedOwner, "")
	if _, err := FindRepoRoot(wwDir); err == nil {
		t.Fatal("expected FindRepoRoot to reject world-writable directory")
	}
	if _, err := LoadFromRoot(wwDir); err == nil {
		t.Fatal("expected LoadFromRoot to reject world-writable directory")
	}
	t.Setenv(EnvAllowUntrustedOwner, "1")
	if _, err := FindRepoRoot(wwDir); err != nil {
		t.Fatalf("expected SEGEL_ALLOW_UNTRUSTED_OWNER=1 to override: %v", err)
	}
	t.Setenv(EnvAllowUntrustedOwner, "")

	// Reject symlink .segel.toml.
	symDir := t.TempDir()
	_ = os.Symlink(filepath.Join(dir, ConfigFileName), filepath.Join(symDir, ConfigFileName))
	if _, err := FindRepoRoot(symDir); err == nil {
		t.Fatal("expected FindRepoRoot to reject symlink .segel.toml")
	}
}

func FuzzConfigDecode(f *testing.F) {
	if id, err := crypto.GenerateIdentity(); err == nil {
		pub := id.Recipient().String()
		f.Add([]byte("version = 1\nrepo_id = \"0123456789abcdef0123456789abcdef\"\n[recipients]\nalice = \"" + pub + "\"\n[environments.dev]\nrecipients = [\"alice\"]\nfiles = []\n"))
	}
	f.Add([]byte("[recipients]\na = { key = \"x\", role = \"human\" }\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		cfg, err := Decode(data)
		if err == nil {
			out, merr := MarshalCanonical(cfg)
			if merr != nil {
				t.Fatalf("valid decoded config failed MarshalCanonical: %v", merr)
			}
			// Round-trip re-decode MUST succeed and produce identical canonical bytes!
			cfg2, derr := Decode(out)
			if derr != nil {
				t.Fatalf("MarshalCanonical produced unparseable TOML: %v\n%s", derr, out)
			}
			out2, merr2 := MarshalCanonical(cfg2)
			if merr2 != nil || !bytes.Equal(out, out2) {
				t.Fatalf("canonical round-trip mismatch: err=%v", merr2)
			}
		}
	})
}
