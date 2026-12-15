//go:build unix

package crypto

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"golang.org/x/sys/unix"
)

func autoMust(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func autoKey(t *testing.T, dir, name string) *age.HybridIdentity {
	t.Helper()
	id, err := GenerateIdentity()
	autoMust(t, err)
	autoMust(t, SaveIdentity(filepath.Join(dir, name+".key"), id, "", 0, false))
	return id
}

func autoFixture(t *testing.T) (AutoIdentityRequest, string, *age.HybridIdentity) {
	t.Helper()
	for _, v := range []string{"CI", "SEGEL_KEY", "SEGEL_IDENTITY_FILE"} {
		t.Setenv(v, "")
	}
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	dir, err := ConfigDir()
	autoMust(t, err)
	id := autoKey(t, dir, "prod")
	fp := RecipientFingerprint(id.Recipient())
	return AutoIdentityRequest{
		RepoRoot: t.TempDir(), RepoID: "test-repo", Env: "prod",
		EnvFingerprints: []string{fp}, HumanFingerprints: []string{fp},
		ConfirmFunc: func(TrustBinding, string) (bool, error) { return true, nil },
	}, dir, id
}

func TestAutoIdentityLegacyPrecedence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		source IdentitySource
	}{
		{"flag", SourceFlag},
		{"env-file", SourceEnvFile},
		{"env-key", SourceEnvKey},
		{"missing-sidecar", SourceDefault},
		{"recovery-default", SourceDefault},
		{"human-default", SourceDefault},
		{"CI", SourceDefault},
		{"reserved", SourceDefault},
		{"no-env", SourceDefault},
		{"non-human-split", SourceDefault},
		{"other-env", SourceDefault},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, dir, _ := autoFixture(t)
			def := autoKey(t, dir, "identity")
			key := filepath.Join(dir, "identity.key")
			req.ConfirmFunc = func(TrustBinding, string) (bool, error) { t.Fatal("unexpected approval"); return false, nil }
			switch tc.name {
			case "flag":
				req.FlagPath = key
				t.Setenv("SEGEL_IDENTITY_FILE", "missing")
				t.Setenv("SEGEL_KEY", "invalid")
			case "env-file":
				t.Setenv("SEGEL_IDENTITY_FILE", key)
				t.Setenv("SEGEL_KEY", "invalid")
			case "env-key":
				t.Setenv("SEGEL_KEY", def.String())
			case "missing-sidecar":
				autoMust(t, os.Remove(PubPathForKey(key)))
			case "recovery-default", "human-default":
				fp := RecipientFingerprint(def.Recipient())
				req.EnvFingerprints = append(req.EnvFingerprints, fp)
				if tc.name == "human-default" {
					req.HumanFingerprints = append(req.HumanFingerprints, fp)
				}
			case "CI":
				t.Setenv("CI", "true")
			case "reserved":
				req.Env = "identity"
			case "no-env":
				req.Env = ""
			case "non-human-split":
				req.HumanFingerprints = nil
			case "other-env":
				req.Env = "dev"
			}
			loaded, b, err := ResolveIdentityForEnv(req)
			autoMust(t, err)
			if b != nil || loaded.Source != tc.source || loaded.Identity.String() != def.String() {
				t.Fatal("incorrect legacy selection")
			}
		})
	}
}

func TestAutoIdentityDirectoryPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		mode os.FileMode
		fail bool
	}{
		{"symlink", 0, false},
		{"group-writable", 0775, false},
		{"world-writable", 0777, true},
		{"not-directory", 0, true},
		{"relative", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, dir, _ := autoFixture(t)
			autoKey(t, dir, "identity")
			var warnings bytes.Buffer
			req.WarnWriter = &warnings
			switch tc.name {
			case "symlink":
				autoMust(t, os.Rename(dir, dir+".real"))
				autoMust(t, os.Symlink(dir+".real", dir))
			case "not-directory":
				autoMust(t, os.Rename(dir, dir+".real"))
				autoMust(t, os.WriteFile(dir, nil, 0600))
			case "relative":
				t.Setenv("XDG_CONFIG_HOME", "relative")
			default:
				autoMust(t, os.Chmod(dir, tc.mode))
			}
			loaded, b, err := ResolveIdentityForEnv(req)
			if tc.fail {
				if err == nil || loaded != nil {
					t.Fatal("unsafe directory accepted")
				}
			} else if err != nil || b != nil || loaded.Source != SourceDefault || !strings.Contains(warnings.String(), "warning") {
				t.Fatalf("expected warning and fallback, got %v %s", err, warnings.String())
			}
		})
	}
}

func TestAutoIdentityRejectUnsafeInputsBeforeApproval(t *testing.T) {
	for _, name := range []string{"prod.pub", "prod.key", trustFile} {
		for _, kind := range []string{"symlink", "fifo", "writable", "directory"} {
			t.Run(name+"/"+kind, func(t *testing.T) {
				req, dir, _ := autoFixture(t)
				path := filepath.Join(dir, name)
				if name == trustFile {
					autoMust(t, os.WriteFile(path, []byte("[]"), 0600))
				}
				switch kind {
				case "symlink":
					autoMust(t, os.Rename(path, path+".orig"))
					autoMust(t, os.Symlink(path+".orig", path))
				case "fifo":
					autoMust(t, os.Remove(path))
					autoMust(t, unix.Mkfifo(path, 0600))
				case "writable":
					autoMust(t, os.Chmod(path, 0660))
				case "directory":
					autoMust(t, os.Remove(path))
					autoMust(t, os.Mkdir(path, 0700))
				}
				req.ConfirmFunc = func(TrustBinding, string) (bool, error) { t.Fatal("unsafe input reached approval"); return false, nil }
				if _, _, err := ResolveIdentityForEnv(req); err == nil {
					t.Fatal("unsafe input accepted")
				}
			})
		}
	}
}

func TestAutoIdentityExactKeyAndRedaction(t *testing.T) {
	for _, name := range []string{"prod.pub", "identity.pub", "dev.pub", "mismatch", "traversal"} {
		t.Run(name, func(t *testing.T) {
			req, dir, id := autoFixture(t)
			def := autoKey(t, dir, "identity")
			switch name {
			case "dev.pub":
				req.Env = "dev"
				autoMust(t, os.Rename(filepath.Join(dir, "prod.pub"), filepath.Join(dir, "dev.pub")))
			case "mismatch":
				autoMust(t, os.WriteFile(filepath.Join(dir, "prod.key"), []byte(def.String()), 0600))
			case "traversal":
				req.Env = "../segel/prod"
			default:
				autoMust(t, os.WriteFile(filepath.Join(dir, name), []byte(id.String()), 0600))
			}
			var out bytes.Buffer
			req.WarnWriter = &out
			loaded, _, err := ResolveIdentityForEnv(req)
			if err == nil || loaded != nil || strings.Contains(out.String()+err.Error(), "AGE-SECRET-KEY-") {
				t.Fatal("unsafe selection or secret disclosed")
			}
		})
	}
}

func TestAutoIdentityPinnedDirectoryAndPrompt(t *testing.T) {
	req, dir, id := autoFixture(t)
	req.RepoRoot = filepath.Join(req.RepoRoot, "project\n\u202e")
	autoMust(t, os.Mkdir(req.RepoRoot, 0700))
	autoMust(t, SaveIdentity(filepath.Join(dir, "prod.key"), id, "pass", 10, true))
	req.ConfirmFunc = func(b TrustBinding, path string) (bool, error) {
		autoMust(t, os.Rename(dir, dir+".pinned"))
		autoKey(t, dir, "prod")
		return true, nil
	}
	var prompt string
	req.PassphraseFunc = func(p string) ([]byte, error) { prompt = p; return []byte("pass"), nil }
	loaded, b, err := ResolveIdentityForEnv(req)
	autoMust(t, err)
	if loaded.Source != SourceAuto || loaded.Identity.String() != id.String() || !loaded.Encrypted || b == nil {
		t.Fatal("directory replacement redirected unlock")
	}
	if !strings.Contains(prompt, `(env "prod" in project\n\u202e): `) || strings.ContainsAny(prompt, "\n\u202e") {
		t.Fatalf("unsafe prompt %q", prompt)
	}
	if _, err := os.Stat(filepath.Join(dir+".pinned", trustFile)); err != nil {
		t.Fatal(err)
	}
	if err := VerifyTrustBinding(*b); err == nil {
		t.Fatal("replacement directory inherited trust")
	}
}

func TestAutoIdentityPersistentTrust(t *testing.T) {
	req, dir, _ := autoFixture(t)
	_, b, err := ResolveIdentityForEnv(req)
	autoMust(t, err)
	autoMust(t, VerifyTrustBinding(*b))
	for _, name := range []string{trustFile, "trusted-bindings.lock"} {
		info, err := os.Stat(filepath.Join(dir, name))
		autoMust(t, err)
		if info.Mode().Perm() != 0600 {
			t.Fatalf("unexpected mode on %s", name)
		}
	}
	req.ConfirmFunc = nil
	_, again, err := ResolveIdentityForEnv(req)
	autoMust(t, err)
	if *again != *b {
		t.Fatal("approval was not reused")
	}
	for i := range 5 {
		changed := *b
		field := []*string{&changed.RepoRoot, &changed.RepoID, &changed.Env, &changed.Fingerprint, &changed.KeyName}[i]
		*field += "x"
		if err := VerifyTrustBinding(changed); err == nil {
			t.Fatalf("binding field %d ignored", i)
		}
	}
	req.RepoRoot = t.TempDir()
	if _, _, err := ResolveIdentityForEnv(req); err == nil {
		t.Fatal("clone inherited trust")
	}
	autoMust(t, os.Remove(filepath.Join(dir, trustFile)))
	if err := VerifyTrustBinding(*b); err == nil {
		t.Fatal("revoked approval accepted")
	}
}

func TestAutoIdentityRegistryLockReplacement(t *testing.T) {
	_, dir, _ := autoFixture(t)
	fd, skip, err := openTrustedConfigDir(nil)
	autoMust(t, err)
	if skip {
		t.Fatal("expected trusted directory")
	}
	defer unix.Close(fd)
	first, err := lockRegistry(fd)
	autoMust(t, err)
	defer first.Close()

	// Give the waiter a chance to open the original inode and block on it.
	type result struct {
		lock *os.File
		err  error
	}
	done := make(chan result, 1)
	go func() {
		lock, err := lockRegistry(fd)
		done <- result{lock, err}
	}()
	select {
	case got := <-done:
		if got.lock != nil {
			got.lock.Close()
		}
		t.Fatalf("waiter returned while lock was held: %v", got.err)
	case <-time.After(20 * time.Millisecond):
	}
	path := filepath.Join(dir, "trusted-bindings.lock")
	autoMust(t, os.Remove(path))
	autoMust(t, os.WriteFile(path, nil, 0600))
	autoMust(t, first.Close())
	got := <-done
	autoMust(t, got.err)
	defer got.lock.Close()
	held, err := got.lock.Stat()
	autoMust(t, err)
	current, err := os.Stat(path)
	autoMust(t, err)
	if !os.SameFile(held, current) {
		t.Fatal("waiter acquired the replaced registry lock")
	}
}

func TestAutoIdentityConcurrentApproval(t *testing.T) {
	req, dir, _ := autoFixture(t)
	const n = 12
	var group sync.WaitGroup
	start := make(chan struct{})
	for i := range n {
		group.Go(func() {
			r := req
			r.RepoID = fmt.Sprint(i)
			<-start
			if _, _, err := ResolveIdentityForEnv(r); err != nil {
				t.Error(err)
			}
		})
	}
	close(start)
	group.Wait()
	raw, err := os.ReadFile(filepath.Join(dir, trustFile))
	autoMust(t, err)
	var entries []TrustBinding
	autoMust(t, json.Unmarshal(raw, &entries))
	seen := map[string]bool{}
	for _, b := range entries {
		seen[b.RepoID] = true
	}
	if len(entries) != n || len(seen) != n {
		t.Fatalf("lost concurrent approvals: %d unique", len(seen))
	}
}

func TestAutoIdentityStrictRegistry(t *testing.T) {
	req, dir, _ := autoFixture(t)
	path := filepath.Join(dir, trustFile)
	for i, data := range []string{"", "null", "{}", "[{}]", "[", "[] []", "[] garbage", "[{\"unknown\":1}]", strings.Repeat(" ", trustLimit) + "[]",
		`[{"repo_root":"/r","repo_id":"id","env":"dev","env":"prod","fingerprint":"fp","key_name":"prod.key"}]`,
		`[{"repo_root":"/r","repo_id":"id","Env":"prod","fingerprint":"fp","key_name":"prod.key"}]`,
	} {
		autoMust(t, os.WriteFile(path, []byte(data), 0600))
		req.ConfirmFunc = func(TrustBinding, string) (bool, error) {
			t.Fatalf("malformed registry %d reached prompt", i)
			return false, nil
		}
		if _, _, err := ResolveIdentityForEnv(req); err == nil {
			t.Fatalf("malformed registry %d accepted", i)
		}
	}
	// Leave room for the existing entry only. A failed merge must preserve it.
	entry := TrustBinding{RepoRoot: "/repo", RepoID: "old", Env: "prod", Fingerprint: "fp", KeyName: "prod.key"}
	data, err := json.Marshal([]TrustBinding{entry})
	autoMust(t, err)
	entry.RepoID += strings.Repeat("a", trustLimit-len(data))
	data, err = json.Marshal([]TrustBinding{entry})
	autoMust(t, err)
	autoMust(t, os.WriteFile(path, data, 0600))
	req.ConfirmFunc = func(TrustBinding, string) (bool, error) { return true, nil }
	if _, _, err := ResolveIdentityForEnv(req); err == nil || !strings.Contains(err.Error(), "exceed") {
		t.Fatal("oversized merge accepted")
	}
	after, err := os.ReadFile(path)
	autoMust(t, err)
	if !bytes.Equal(data, after) {
		t.Fatal("registry changed on failed merge")
	}
}
