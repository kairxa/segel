//go:build unix

package cli_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/tx"
)

type splitRepo struct {
	root, dir, key string
	env            []string
}

func splitRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func splitWrite(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func newSplitRepo(t *testing.T) splitRepo {
	t.Helper()
	xdg := t.TempDir()
	for _, key := range []string{"SEGEL_IDENTITY_FILE", "SEGEL_KEY", "CI", "SEGEL_ENV", "CI_ENVIRONMENT_NAME"} {
		t.Setenv(key, "")
	}
	t.Setenv("XDG_CONFIG_HOME", xdg)
	root := t.TempDir()
	dir := filepath.Join(xdg, "segel")
	key := filepath.Join(dir, "prod.key")
	env := []string{"XDG_CONFIG_HOME=" + xdg}
	mustGit(t, root, nil, "init", "-b", "main")
	mustGit(t, root, nil, "config", "core.hooksPath", ".git/hooks")
	mustSegel(t, root, env, "keygen", "-o", key)
	mustSegel(t, root, env, "-i", key, "--yes", "init", "--name", "owner", "--envs", "prod")
	_, backup := genTestIdentityFile(t, "backup")
	mustSegel(t, root, env, "--yes", "recipient", "add", "backup", backup, "--role", "recovery", "-e", "prod")
	mustGit(t, root, nil, "add", ".")
	mustGit(t, root, nil, "commit", "-m", "configure")
	return splitRepo{root, dir, key, env}
}

func (r splitRepo) bootstrap(t *testing.T) {
	t.Helper()
	splitWrite(t, filepath.Join(r.root, ".env"), []byte("AUTO_TEST=chosen\n"))
	// No trust or identity is needed for the first file without --rm.
	mustSegel(t, r.root, r.env, "seal", ".env", "-e", "prod")
	if err := os.Remove(filepath.Join(r.root, ".env")); err != nil {
		t.Fatal(err)
	}
	mustGit(t, r.root, nil, "add", ".")
	mustGit(t, r.root, nil, "commit", "-m", "bootstrap")
}

func (r splitRepo) approve(t *testing.T) {
	t.Helper()
	cfg, err := config.LoadFromRoot(r.root)
	if err != nil {
		t.Fatal(err)
	}
	fps, err := cfg.EnvFingerprints("prod")
	if err != nil {
		t.Fatal(err)
	}
	human, err := cfg.EnvHumanFingerprints("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(human) != 1 || len(fps) != 2 {
		t.Fatal("expected one human and one recovery recipient")
	}
	loaded, b, err := crypto.ResolveIdentityForEnv(crypto.AutoIdentityRequest{
		RepoRoot: r.root, RepoID: cfg.RepoID, Env: "prod", EnvFingerprints: fps, HumanFingerprints: human,
		ConfirmFunc: func(crypto.TrustBinding, string) (bool, error) { return true, nil },
	})
	if err != nil || b == nil || loaded.Source != crypto.SourceAuto {
		t.Fatalf("approval failed: %v", err)
	}
}

func TestAutoIdentityCLITrustAndSources(t *testing.T) {
	r := newSplitRepo(t)
	r.bootstrap(t)
	get := []string{"--yes", "get", "AUTO_TEST", "-e", "prod"}
	requirePrompt := func(root string) {
		t.Helper()
		result := runSegel(t, root, r.env, get...)
		if result.code != 3 || !strings.Contains(result.stderr, "-i <path>") || result.stdout != "" {
			t.Fatalf("expected interactive approval: %+v", result)
		}
	}
	got := runSegel(t, r.root, r.env, "run", "--consume-identity", "-e", "prod", "--", "true")
	if got.code != 3 || !strings.Contains(got.stderr, "SEGEL_IDENTITY_FILE") ||
		strings.Contains(got.stderr, "approval") || strings.Contains(got.stderr, "prod.key") {
		t.Fatalf("invalid consume reached automatic selection: %+v", got)
	}
	if _, err := os.Stat(filepath.Join(r.dir, "trusted-bindings.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("invalid consume wrote a trust binding")
	}
	requirePrompt(r.root)
	if _, err := os.Stat(filepath.Join(r.dir, "trusted-bindings.json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("non-interactive approval wrote trust")
	}
	status := mustSegel(t, r.root, r.env, "status")
	if !strings.Contains(status.stdout, "configured recipient match (prod.key, untrusted)") {
		t.Fatal(status.stdout)
	}
	r.approve(t)
	status = mustSegel(t, r.root, r.env, "status")
	if !strings.Contains(status.stdout, "configured recipient match (prod.key, trusted)") {
		t.Fatal(status.stdout)
	}
	clone := t.TempDir()
	mustGit(t, clone, nil, "clone", "-q", r.root, ".")
	requirePrompt(clone)

	for _, args := range [][]string{get, {"get", "AUTO_TEST", "--file", ".env.segel"}, {"run", "-e", "prod", "--", "printenv", "AUTO_TEST"}, {"export", "-e", "prod"}, {"decrypt", ".env.segel"}} {
		got := mustSegel(t, r.root, r.env, args...)
		if !strings.Contains(got.stdout, "chosen") || !strings.Contains(got.stderr, "prod.key") {
			t.Fatalf("no split key selected for %v", args)
		}
	}
	mustSegel(t, r.root, r.env, "env", "sync-example", "-e", "prod")
	mustSegel(t, r.root, r.env, "env", "check-keys", "-e", "prod")
	splitWrite(t, filepath.Join(r.root, "second.txt"), []byte("other"))
	for _, args := range [][]string{{"get", "AUTO_TEST"}, {"run", "--", "true"}, {"export"}, {"rekey"}, {"seal", "second.txt"}, {"env", "sync-example"}, {"env", "check-keys"}} {
		got := runSegel(t, r.root, append(r.env, "CI_ENVIRONMENT_NAME=prod"), args...)
		if got.code != 3 || !strings.Contains(got.stderr, "identity.key") || strings.Contains(got.stderr, "using ") {
			t.Fatalf("CI source allowed auto for %v: %+v", args, got)
		}
	}
	if got := runSegel(t, r.root, append(r.env, "CI=true"), get...); got.code != 3 {
		t.Fatal("CI selected split key")
	}
	mustSegel(t, r.root, append(r.env, "CI_ENVIRONMENT_NAME=prod"), get...)
	if got := runSegel(t, r.root, r.env, "run", "--consume-identity", "-e", "prod", "--", "true"); got.code != 3 || !strings.Contains(got.stderr, "SEGEL_IDENTITY_FILE") {
		t.Fatal("consume accepted split identity")
	}
	raw := splitRead(t, r.key)
	for _, source := range []struct{ args, env []string }{
		{[]string{"-i", r.key, "status"}, r.env},
		{[]string{"status"}, append(r.env, "SEGEL_IDENTITY_FILE="+r.key)},
		{[]string{"status"}, append(r.env, "SEGEL_KEY="+strings.TrimSpace(string(raw)))},
	} {
		if got := mustSegel(t, r.root, source.env, source.args...); !strings.Contains(got.stdout, "decryptable") {
			t.Fatal("legacy status changed")
		}
	}
	splitWrite(t, filepath.Join(r.dir, "identity.key"), raw)
	splitWrite(t, filepath.Join(r.dir, "identity.pub"), splitRead(t, filepath.Join(r.dir, "prod.pub")))
	if got := mustSegel(t, r.root, r.env, "status"); !strings.Contains(got.stdout, "decryptable") {
		t.Fatal(got.stdout)
	}
	if got := mustSegel(t, r.root, r.env, get...); strings.Contains(got.stderr, "using ") {
		t.Fatal("default key lost precedence")
	}
}

func TestAutoIdentityCLISidecarsAndRoles(t *testing.T) {
	r := newSplitRepo(t)
	r.bootstrap(t)
	r.approve(t)
	get := []string{"get", "AUTO_TEST", "-e", "prod"}
	cfg, err := config.LoadFromRoot(r.root)
	if err != nil {
		t.Fatal(err)
	}
	cfgPath := filepath.Join(r.root, config.ConfigFileName)
	initial := splitRead(t, cfgPath)
	for _, role := range []config.Role{config.RoleCI, config.RoleRecovery} {
		e := cfg.Recipients["owner"]
		e.Role = role
		cfg.Recipients["owner"] = e
		data, err := config.MarshalCanonical(cfg)
		if err != nil {
			t.Fatal(err)
		}
		splitWrite(t, cfgPath, data)
		if got := runSegel(t, r.root, r.env, get...); got.code != 3 || strings.Contains(got.stderr, "using ") {
			t.Fatalf("selected %s key", role)
		}
	}
	splitWrite(t, cfgPath, initial)
	private := splitRead(t, r.key)
	pub := splitRead(t, filepath.Join(r.dir, "prod.pub"))
	for _, name := range []string{"prod.pub", "identity.pub"} {
		if name == "identity.pub" {
			splitWrite(t, filepath.Join(r.dir, "identity.key"), private)
		}
		path := filepath.Join(r.dir, name)
		splitWrite(t, path, private)
		got := runSegel(t, r.root, r.env, get...)
		if got.code != 3 || strings.Contains(got.stderr+got.stdout, "AGE-SECRET-KEY-") || got.stdout != "" {
			t.Fatalf("sidecar %s did not fail safely", name)
		}
		splitWrite(t, path, pub)
	}
}

func TestAutoIdentityCLISnapshots(t *testing.T) {
	r := newSplitRepo(t)
	r.bootstrap(t)
	r.approve(t)
	if got := runSegel(t, r.root, r.env, "check", "--recovery", "-e", "prod"); got.code != 2 {
		t.Fatal("recovery accepted implicit key")
	}
	cfgPath := filepath.Join(r.root, config.ConfigFileName)
	splitWrite(t, cfgPath, []byte("invalid worktree config"))
	check := func(args ...string) {
		t.Helper()
		got := mustSegel(t, r.root, r.env, append([]string{"check", "--decrypt", "-e", "prod"}, args...)...)
		if !strings.Contains(got.stderr, "prod.key") {
			t.Fatal("snapshot did not select split key")
		}
	}
	check("--staged")
	mustGit(t, r.root, nil, "add", config.ConfigFileName)
	if got := runSegel(t, r.root, r.env, "check", "--staged", "--decrypt", "-e", "prod"); got.code != 1 || strings.Contains(got.stderr, "using ") {
		t.Fatal("invalid snapshot triggered unlock")
	}
	check("--all")
	check("--range", "HEAD~1..HEAD")
}

func TestAutoIdentityCLITransactions(t *testing.T) {
	r := newSplitRepo(t)
	// Empty environments still need a self-removal confirmation, without an unlock.
	if got := runSegel(t, r.root, r.env, "--yes", "recipient", "remove", "owner", "-e", "prod"); got.code == 0 || !strings.Contains(got.stderr, "--confirm-self-removal") {
		t.Fatalf("unguarded self-removal: %+v", got)
	}
	r.bootstrap(t)
	r.approve(t)
	mustSegel(t, r.root, r.env, "diff", ".env.segel", "HEAD", "HEAD")
	mustSegel(t, r.root, r.env, "set", "EXTRA", "--generate", "hex:16", "-e", "prod")
	mustSegel(t, r.root, r.env, "unset", "EXTRA", "-e", "prod")
	mustSegel(t, r.root, r.env, "--yes", "rekey", "--force", "--allow-dirty", "-e", "prod")
	_, pub := genTestIdentityFile(t, "friend")
	mustSegel(t, r.root, r.env, "--yes", "recipient", "add", "friend", pub, "-e", "prod", "--allow-dirty")
	mustSegel(t, r.root, r.env, "--yes", "recipient", "remove", "friend", "-e", "prod", "--allow-dirty")
	splitWrite(t, filepath.Join(r.root, "other.txt"), []byte("test"))
	mustSegel(t, r.root, r.env, "seal", "other.txt", "--rm", "-e", "prod")
	mustSegel(t, r.root, r.env, "--yes", "mv", "other.txt.segel", "new.txt.segel", "--allow-dirty")
	mustSegel(t, r.root, r.env, "--yes", "env", "rename", "prod", "live", "--allow-dirty")
	if got := mustSegel(t, r.root, r.env, "-i", r.key, "get", "AUTO_TEST", "-e", "live"); got.stdout != "chosen\n" {
		t.Fatal("renamed environment not decryptable")
	}
}

func TestAutoIdentityCLIRevokedBeforeLock(t *testing.T) {
	for _, change := range []string{"binding", "role", "sync-example", "output-policy"} {
		t.Run(change, func(t *testing.T) {
			r := newSplitRepo(t)
			r.bootstrap(t)
			r.approve(t)
			cfgPath := filepath.Join(r.root, config.ConfigFileName)
			sealed := filepath.Join(r.root, ".env.segel")
			cfgBefore, ctBefore := splitRead(t, cfgPath), splitRead(t, sealed)
			lock, err := tx.LockRepo(r.root)
			if err != nil {
				t.Fatal(err)
			}
			defer lock.Release()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			args := []string{"--yes", "rekey", "--force", "-e", "prod"}
			want := "trust binding"
			wantCode := 3
			example := filepath.Join(r.root, ".env.example")
			switch change {
			case "role":
				args = []string{"unset", "AUTO_TEST", "-e", "prod"}
				want = "human recipient"
			case "sync-example", "output-policy":
				args = []string{"env", "sync-example", "-e", "prod"}
				splitWrite(t, example, []byte("ORIGINAL=\n"))
				if change == "output-policy" {
					wantCode, want = 1, "allow_plaintext"
				}
			}
			cmd := exec.CommandContext(ctx, getSegelBin(t), args...)
			cmd.Dir = r.root
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
			cmd.Env = append(os.Environ(), r.env...)
			pipe, err := cmd.StderrPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			scanner := bufio.NewScanner(pipe)
			if !scanner.Scan() || !strings.Contains(scanner.Text(), "prod.key") {
				t.Fatalf("missing approval notice: %s", scanner.Text())
			}
			if change == "binding" || change == "sync-example" {
				if err := os.Remove(filepath.Join(r.dir, "trusted-bindings.json")); err != nil {
					t.Fatal(err)
				}
			} else {
				cfg, err := config.Decode(cfgBefore)
				if err != nil {
					t.Fatal(err)
				}
				if change == "role" {
					entry := cfg.Recipients["owner"]
					entry.Role = config.RoleCI
					cfg.Recipients["owner"] = entry
				} else {
					cfg.Check.AllowPlaintext = []string{"other.example"}
				}
				cfgBefore, err = config.MarshalCanonical(cfg)
				if err != nil {
					t.Fatal(err)
				}
				splitWrite(t, cfgPath, cfgBefore)
			}
			if err := lock.Release(); err != nil {
				t.Fatal(err)
			}
			var diagnostic string
			for scanner.Scan() {
				diagnostic += scanner.Text()
			}
			if err := cmd.Wait(); err == nil || cmd.ProcessState.ExitCode() != wantCode || !strings.Contains(diagnostic, want) {
				t.Fatalf("expected revoked trust refusal: %v %s", err, diagnostic)
			}
			if (change == "sync-example" || change == "output-policy") && string(splitRead(t, example)) != "ORIGINAL=\n" {
				t.Fatal("sync-example overwrote the existing schema")
			}
			if !bytes.Equal(cfgBefore, splitRead(t, cfgPath)) || !bytes.Equal(ctBefore, splitRead(t, sealed)) {
				t.Fatal("revoked identity wrote repository files")
			}
		})
	}
}

func TestAutoIdentityCLIDoctor(t *testing.T) {
	r := newSplitRepo(t)
	// Deliberately unparseable private bytes and a valid human sidecar.
	splitWrite(t, r.key, []byte("invalid private key"))
	splitWrite(t, filepath.Join(r.dir, "unconfigured.key"), nil)
	if err := os.Chmod(filepath.Join(r.dir, "unconfigured.key"), 0666); err != nil {
		t.Fatal(err)
	}
	got := mustSegel(t, r.root, r.env, "doctor", "--strict")
	if !strings.Contains(got.stdout, "prod.key") || strings.Contains(got.stdout, "unconfigured") {
		t.Fatal(got.stdout)
	}
	requireWarning := func(want string) {
		t.Helper()
		got := runSegel(t, r.root, r.env, "doctor", "--strict")
		if got.code != 1 || !strings.Contains(got.stdout, "WARN") || !strings.Contains(got.stdout, want) ||
			strings.Contains(got.stdout, "Using separate") {
			t.Fatalf("expected warning for %s: %+v", want, got)
		}
	}
	pub := crypto.PubPathForKey(r.key)
	good := splitRead(t, pub)
	if err := os.Remove(pub); err != nil {
		t.Fatal(err)
	}
	requireWarning("prod.pub")
	splitWrite(t, pub, []byte("invalid public key"))
	requireWarning("prod.pub")
	cfg, err := config.LoadFromRoot(r.root)
	if err != nil {
		t.Fatal(err)
	}
	splitWrite(t, pub, []byte(cfg.Recipients["backup"].Key))
	requireWarning("not a human recipient")
	splitWrite(t, pub, good)
	if err := os.Chmod(r.dir, 0777); err != nil {
		t.Fatal(err)
	}
	requireWarning("config directory")
	if err := os.Chmod(r.dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(r.key, 0644); err != nil {
		t.Fatal(err)
	}
	if got := runSegel(t, r.root, r.env, "doctor", "--strict"); got.code != 1 || !strings.Contains(got.stdout, "chmod 0600") {
		t.Fatal("unsafe key not reported")
	}
	if err := os.Chmod(r.key, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(r.dir, r.dir+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(r.dir+".real", r.dir); err != nil {
		t.Fatal(err)
	}
	requireWarning("config directory")
	key, _ := genTestIdentityFile(t, "explicit")
	mustSegel(t, r.root, r.env, "-i", key, "doctor", "--strict")
}

func TestAutoIdentityCLIPartialRemoval(t *testing.T) {
	root, owner, _ := setupV02Repo(t)
	xdg := t.TempDir()
	env := []string{"XDG_CONFIG_HOME=" + xdg}
	key := filepath.Join(xdg, "segel", "identity.key")
	pub := strings.TrimSpace(mustSegel(t, root, env, "keygen", "-o", key).stdout)
	_, departing := genTestIdentityFile(t, "departing")
	mustSegel(t, root, owner, "--yes", "recipient", "add", "operator", pub, "-e", "dev")
	mustSegel(t, root, owner, "--yes", "recipient", "add", "departing", departing, "--all", "--allow-dirty")
	got := mustSegel(t, root, env, "--yes", "recipient", "remove", "departing", "--all", "--allow-dirty")
	if !strings.Contains(got.stderr, "PENDING REKEY") || !strings.Contains(got.stderr, "prod") {
		t.Fatal(got.stderr)
	}
	mustSegel(t, root, env, "get", "API_KEY", "-e", "dev")
}

// Commit a valid ciphertext that can be opened with the same private key,
// but whose snapshot is outside the current split identity's approval.
func (r splitRepo) commitOtherSnapshot(t *testing.T, change string) string {
	t.Helper()
	cfg, err := config.LoadFromRoot(r.root)
	if err != nil {
		t.Fatal(err)
	}
	env := "prod"
	switch change {
	case "env":
		env = "dev"
		cfg.Environments[env] = cfg.Environments["prod"]
		delete(cfg.Environments, "prod")
	case "role":
		owner := cfg.Recipients["owner"]
		owner.Role = config.RoleCI
		cfg.Recipients["owner"] = owner
	case "repo_id":
		cfg.RepoID = strings.Repeat("a", 32)
	default:
		t.Fatal(change)
	}
	token, err := crypto.GenerateEnvToken()
	if err != nil {
		t.Fatal(err)
	}
	ec := cfg.Environments[env]
	ec.TokenID, err = crypto.EnvTokenCommitmentHex(token)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Environments[env] = ec
	recipients, err := cfg.EnvRecipients(env)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := crypto.Seal(crypto.Header{
		RepoID: cfg.RepoID, Env: env, Path: ".env.segel", Kind: crypto.KindEnv, EnvToken: token,
	}, []byte("OTHER_SNAPSHOT=hidden\n"), recipients)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := config.MarshalCanonical(cfg)
	if err != nil {
		t.Fatal(err)
	}
	splitWrite(t, filepath.Join(r.root, ".env.segel"), ct)
	splitWrite(t, filepath.Join(r.root, config.ConfigFileName), raw)
	mustGit(t, r.root, nil, "commit", "--no-verify", "-am", change)
	return ec.TokenID
}

func TestAutoIdentityCLIMergeStageScope(t *testing.T) {
	for _, change := range []string{"env", "role", "repo_id"} {
		t.Run(change, func(t *testing.T) {
			r := newSplitRepo(t)
			r.bootstrap(t)
			r.approve(t)
			mustGit(t, r.root, nil, "checkout", "-b", "other")
			otherToken := r.commitOtherSnapshot(t, change)
			mustGit(t, r.root, nil, "checkout", "main")
			mustSegel(t, r.root, r.env, "set", "OURS", "--generate", "hex:16", "-e", "prod")
			mustGit(t, r.root, nil, "commit", "-am", "ours")
			cfg, err := config.LoadFromRoot(r.root)
			if err != nil {
				t.Fatal(err)
			}
			if got := runGit(t, r.root, nil, "merge", "other"); got.code == 0 {
				t.Fatal("expected a conflict")
			}
			// Resolve the config to prod but retain the token from stage 3.
			// --ours must therefore also check stage 3 during token recovery.
			prod := cfg.Environments["prod"]
			prod.TokenID = otherToken
			cfg.Environments["prod"] = prod
			data, err := config.MarshalCanonical(cfg)
			if err != nil {
				t.Fatal(err)
			}
			splitWrite(t, filepath.Join(r.root, config.ConfigFileName), data)
			mustGit(t, r.root, nil, "add", config.ConfigFileName)
			for _, pick := range []string{"--theirs", "--ours"} {
				got := runSegel(t, r.root, r.env, "merge", ".env.segel", pick)
				if got.code != 3 || !strings.Contains(got.stderr, ":3:") || !strings.Contains(got.stderr, "-i <path>") {
					t.Fatalf("%s did not reject out-of-scope stage: %+v", pick, got)
				}
			}
			mustSegel(t, r.root, r.env, "-i", r.key, "merge", ".env.segel", "--theirs")
			if got := mustSegel(t, r.root, r.env, "get", "OTHER_SNAPSHOT", "-e", "prod"); got.stdout != "hidden\n" {
				t.Fatal("explicit merge lost the selected stage")
			}
		})
	}
}

func TestAutoIdentityCLIRotationHistoryScope(t *testing.T) {
	r := newSplitRepo(t)
	r.bootstrap(t)
	r.approve(t)
	r.commitOtherSnapshot(t, "role")
	sha := strings.TrimSpace(mustGit(t, r.root, nil, "rev-parse", "HEAD"))
	mustGit(t, r.root, nil, "checkout", "HEAD^", "--", config.ConfigFileName, ".env.segel")
	mustGit(t, r.root, nil, "commit", "-m", "restore prod")
	got := mustSegel(t, r.root, r.env, "--yes", "recipient", "remove", "backup")
	if !strings.Contains(got.stderr, "prod.key") || !strings.Contains(got.stdout, "AUTO_TEST") ||
		!strings.Contains(got.stdout, ".env.segel at "+sha+" (unverifiable") || strings.Contains(got.stdout, "OTHER_SNAPSHOT") {
		t.Fatalf("unexpected checklist: %+v", got)
	}
	mustGit(t, r.root, nil, "restore", "--", config.ConfigFileName, ".env.segel")
	got = mustSegel(t, r.root, r.env, "-i", r.key, "--yes", "recipient", "remove", "backup")
	if !strings.Contains(got.stdout, "OTHER_SNAPSHOT") || strings.Contains(got.stdout, "hidden") {
		t.Fatalf("unexpected explicit checklist: %+v", got)
	}
}

func TestAutoIdentityCLIStatusPrecedence(t *testing.T) {
	r := newSplitRepo(t)
	other, _ := genTestIdentityFile(t, "other")
	check := func(env []string, args ...string) {
		t.Helper()
		got := mustSegel(t, r.root, env, args...)
		if !strings.Contains(got.stdout, "no-access") || strings.Contains(got.stdout, "prod.key") {
			t.Fatalf("status advertised an unavailable split identity: %s", got.stdout)
		}
	}
	check(r.env, "-i", other, "status")
	check(append(r.env, "CI=true"), "status")
	def := filepath.Join(r.dir, "identity.key")
	splitWrite(t, def, splitRead(t, other))
	check(r.env, "status")
	splitWrite(t, crypto.PubPathForKey(def), []byte("invalid"))
	check(r.env, "status")
	splitWrite(t, crypto.PubPathForKey(def), splitRead(t, crypto.PubPathForKey(other)))
	if got := mustSegel(t, r.root, r.env, "status"); !strings.Contains(got.stdout, "prod.key") {
		t.Fatal(got.stdout)
	}
}

func TestAutoIdentityCLIEmptyRemoval(t *testing.T) {
	for _, mode := range []string{"implicit", "default", "all", "broken"} {
		t.Run(mode, func(t *testing.T) {
			r := newSplitRepo(t)
			args := []string{"--yes", "recipient", "remove", "owner"}
			switch mode {
			case "implicit":
				if got := runSegel(t, r.root, r.env, args...); got.code == 0 || !strings.Contains(got.stderr, "--confirm-self-removal") {
					t.Fatalf("missing self-removal guard: %+v", got)
				}
				return
			case "default":
				other, _ := genTestIdentityFile(t, "other")
				splitWrite(t, filepath.Join(r.dir, "identity.key"), splitRead(t, other))
			case "all":
				args = append(args, "--all")
			case "broken":
				splitWrite(t, crypto.PubPathForKey(r.key), []byte("invalid"))
				args[3] = "backup"
			}
			got := mustSegel(t, r.root, r.env, args...)
			if mode == "broken" && !strings.Contains(got.stderr, "warning: could not check split identity") {
				t.Fatalf("missing broken sidecar warning: %+v", got)
			}
		})
	}
}

func TestAutoIdentityCLIEditRevalidation(t *testing.T) {
	for _, change := range []string{"revoke", "redirect"} {
		t.Run(change, func(t *testing.T) {
			r := newSplitRepo(t)
			r.bootstrap(t)
			r.approve(t)
			dir := t.TempDir()
			script := filepath.Join(dir, "editor")
			record := filepath.Join(dir, "buffer-path")
			original := splitRead(t, filepath.Join(r.root, ".env.segel"))
			env := append(r.env, "VISUAL="+script, "RECORD="+record, "ROOT="+r.root, "DIR="+dir)
			action := "rm \"$XDG_CONFIG_HOME/segel/trusted-bindings.json\""
			want := "trust binding"
			if change == "redirect" {
				// A clone has the same repo_id, recipients and ciphertext. Only
				// the canonical root distinguishes it from the approved workspace.
				mustGit(t, r.root, nil, "clone", "-q", r.root, filepath.Join(dir, "clone"))
				action = "mv \"$ROOT\" \"$DIR/original\" && ln -s \"$DIR/clone\" \"$ROOT\""
				want = "repository root"
			}
			body := "#!/bin/sh\nset -eu\nprintf '%s' \"$1\" > \"$RECORD\"\necho 'CHANGE=updated' >> \"$1\"\n" + action + "\n"
			if err := os.WriteFile(script, []byte(body), 0700); err != nil {
				t.Fatal(err)
			}
			got := runSegel(t, r.root, env, "edit", ".env.segel")
			editPath := string(splitRead(t, record))
			if !filepath.IsAbs(editPath) || !strings.HasPrefix(filepath.Base(filepath.Dir(editPath)), "segel-edit-") {
				t.Fatalf("invalid edit path %q", editPath)
			}
			defer os.RemoveAll(filepath.Dir(editPath))
			if got.code != 3 || !strings.Contains(got.stderr, want) || !strings.Contains(got.stderr, "preserved at "+editPath) {
				t.Fatalf("missing recovery instructions: %+v", got)
			}
			if !bytes.Contains(splitRead(t, editPath), []byte("CHANGE=updated")) ||
				!bytes.Equal(original, splitRead(t, filepath.Join(r.root, ".env.segel"))) {
				t.Fatal("lost edited buffer or overwrote ciphertext")
			}
			if change == "redirect" && !bytes.Equal(original, splitRead(t, filepath.Join(dir, "original", ".env.segel"))) {
				t.Fatal("overwrote original ciphertext after redirection")
			}
		})
	}
}

func TestAutoIdentityCLISealContext(t *testing.T) {
	r := newSplitRepo(t)
	r.bootstrap(t)
	splitWrite(t, filepath.Join(r.root, "second.txt"), []byte("second"))
	for _, rm := range []bool{false, true} {
		args := []string{"seal", "second.txt", "-e", "prod"}
		want := "recover env_token"
		if rm {
			args = append(args, "--rm")
			want = "--rm requires loading"
		}
		if got := runSegel(t, r.root, r.env, args...); got.code != 3 || !strings.Contains(got.stderr, want) {
			t.Fatalf("missing seal context: %+v", got)
		}
	}
}
