//go:build unix

package cli_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/kairxa/segel/internal/config"
)

const certFlag = "--file-env=TEST_CERT=cert.pem.segel"

func sealRunFile(t *testing.T, root string, env []string, environment, name, data string) {
	t.Helper()
	splitWrite(t, filepath.Join(root, name), []byte(data))
	mustSegel(t, root, env, "seal", name, "-e", environment, "--kind", "file", "--rm")
}

func fileEnvRepo(t *testing.T) (string, []string) {
	t.Helper()
	for _, key := range []string{"API_KEY", "DB_URL", "TEST_CERT", "TEST_SECOND", "SSL_CERT_FILE"} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
	root, env, _ := setupV02Repo(t)
	sealRunFile(t, root, env, "dev", "cert.pem", "file-data")
	return root, env
}

func updateFileEnvConfig(t *testing.T, root string, change func(*config.Config)) {
	t.Helper()
	cfg, err := config.LoadFromRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	change(cfg)
	raw, err := config.MarshalCanonical(cfg)
	if err != nil {
		t.Fatal(err)
	}
	splitWrite(t, filepath.Join(root, config.ConfigFileName), raw)
}

func TestFileEnvSelection(t *testing.T) {
	root, env := fileEnvRepo(t)
	env = append(env, "SEGEL_ENV=prod")
	for _, tc := range []struct {
		flags []string
		check string
	}{
		{nil, `test -z "${API_KEY+x}${DB_URL+x}"`},
		{[]string{"-e", "dev", "--no-env"}, `test -z "${API_KEY+x}${DB_URL+x}"`},
		{[]string{"--inject", "API_KEY"}, `test "$API_KEY" = initial_api_key && test -z "${DB_URL+x}"`},
		{[]string{"--file", ".env.dev.segel"}, `test "$API_KEY" = initial_api_key && test -n "$DB_URL"`},
		{[]string{"-e", "dev"}, `test "$API_KEY" = initial_api_key && test -n "$DB_URL"`},
	} {
		args := append([]string{"run", certFlag}, tc.flags...)
		r := mustSegel(t, root, env, append(args, "--", "sh", "-ec", `
			test "$(cat "$TEST_CERT")" = file-data
			test -z "${SEGEL_IDENTITY_FILE+x}${SEGEL_KEY+x}"
			test "$(ulimit -c)" = 0
			echo "$TEST_CERT"
		`+tc.check)...)
		path := strings.TrimSpace(r.stdout)
		if !filepath.IsAbs(path) || !strings.HasSuffix(path, "-cert.pem") {
			t.Fatal(r)
		}
		if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
			t.Fatal("not cleaned", err)
		}
	}
	r := runSegel(t, root, env, "run", "--file-env=DB_URL=cert.pem.segel", "--inject", "API_KEY", "--", "echo", "ran")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "conflicts") {
		t.Fatal(r)
	}
	r = runSegel(t, root, append(env, "TEST_CERT="), "run", certFlag, "--", "echo", "ran")
	if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "--override") {
		t.Fatal(r)
	}
	mustSegel(t, root, append(env, "TEST_CERT=existing"), "run", certFlag, "--override", "--", "sh", "-c", `test "$(cat "$TEST_CERT")" = file-data`)
	r = mustSegel(t, root, append(env, "API_KEY=existing"), "run", certFlag, "-e", "dev", "--", "sh", "-c", `test "$API_KEY" = existing`)
	if !strings.Contains(r.stderr, "shadows sealed") {
		t.Fatal(r)
	}
}

func TestFileEnvValidation(t *testing.T) {
	root, env := fileEnvRepo(t)
	sealRunFile(t, root, env, "prod", "other", "other")
	for _, tc := range []struct {
		flags []string
		hint  string
	}{
		{[]string{"--no-env"}, "require"},
		{[]string{"--allow-disk-temp"}, "require"},
		{[]string{certFlag, "--no-env", "--file", ".env.dev.segel"}, "--no-env"},
		{[]string{certFlag, "--no-env", "--inject", "API_KEY"}, "--no-env"},
		{[]string{"--file-env", "X"}, "VAR="},
		{[]string{"--file-env", "BAD-KEY=" + plaintextCanary}, "VAR="},
		{[]string{"--file-env=SEGEL_KEY=" + plaintextCanary}, "reserved"},
		{[]string{"--file-env=SEGEL_IDENTITY_FILE=cert.pem.segel"}, "reserved"},
		{[]string{"--file-env=SSL_CERT_FILE=cert.pem.segel"}, "allow_dangerous_env"},
		{[]string{certFlag, certFlag}, "duplicate"},
		{[]string{certFlag, "--inject", "TEST_CERT"}, "overlaps"},
		{[]string{certFlag, "--file-env=OTHER=other.segel"}, "environment"},
		{[]string{certFlag, "--file", ".env.prod.segel"}, "environment"},
		{[]string{certFlag, "--no-env", "-e", "prod"}, "environment"},
		{[]string{"--file-env=X=.env.dev.segel"}, "kind=file"},
	} {
		args := append([]string{"run"}, tc.flags...)
		r := runSegel(t, root, []string{"SEGEL_IDENTITY_FILE=/missing"}, append(args, "--", "echo", "ran")...)
		if r.code == 0 || r.code == 3 || r.stdout != "" || !strings.Contains(r.stderr, tc.hint) || strings.Contains(r.stderr, plaintextCanary) {
			t.Errorf("%v: %+v", tc, r)
		}
	}
	updateFileEnvConfig(t, root, func(cfg *config.Config) { cfg.Run.AllowDangerousEnv = []string{"SSL_CERT_FILE"} })
	mustSegel(t, root, env, "run", "--file-env=SSL_CERT_FILE=cert.pem.segel", "--", "sh", "-c", `test -f "$SSL_CERT_FILE"`)
	updateFileEnvConfig(t, root, func(cfg *config.Config) {
		dev := cfg.Environments["dev"]
		dev.Files = []config.FileConfig{{Path: "cert.pem.segel", Kind: "file"}}
		cfg.Environments["dev"] = dev
	})
	r := runSegel(t, root, append(env, "SEGEL_ENV=prod"), "run", certFlag, "--inject", "API_KEY", "--", "echo", "ran")
	if r.code == 0 || r.stdout != "" || !strings.Contains(r.stderr, "no kind=env") {
		t.Fatal(r)
	}
}

func TestFileEnvSyntaxBeforeIdentity(t *testing.T) {
	root, env := fileEnvRepo(t)
	key := strings.TrimPrefix(env[0], "SEGEL_IDENTITY_FILE=")
	original := splitRead(t, key)
	for _, flags := range [][]string{
		{"--file-env=INVALID"},
		{certFlag, certFlag},
		{certFlag, "--inject=TEST_CERT"},
		{"--file-env=SEGEL_KEY=cert.pem.segel"},
		{"--file-env=X=undeclared.segel", "--file-env=INVALID"},
	} {
		args := append([]string{"run", "--consume-identity"}, flags...)
		r := runSegel(t, root, env, append(args, "--", "echo", "ran")...)
		if r.code != 2 || r.stdout != "" || !bytes.Equal(splitRead(t, key), original) {
			t.Fatalf("expected usage error with untouched identity for %v: %+v", flags, r)
		}
	}
}

func TestFileEnvBudgetAndVerification(t *testing.T) {
	root, env := fileEnvRepo(t)
	sealRunFile(t, root, env, "dev", "one", "x")
	const binary = "data\x00\xff\n"
	sealRunFile(t, root, env, "dev", "data.bin", binary)
	got := mustSegel(t, root, env, "run", certFlag, "--file-env=TEST_SECOND=data.bin.segel", "--", "sh", "-ec", `test "$TEST_CERT" != "$TEST_SECOND"; cat "$TEST_SECOND"`)
	if got.stdout != binary {
		t.Fatalf("binary payload changed: %q", got.stdout)
	}
	splitWrite(t, filepath.Join(root, ".env.small"), []byte("VALUE=x\n"))
	mustSegel(t, root, env, "seal", ".env.small", "-e", "dev", "--rm")
	for limit, want := range map[int]int{8: 3, 9: 3, 10: 0} {
		r := runSegel(t, root, env, "run", certFlag, "--file-env=TEST_SECOND=one.segel", "--max-size", strconv.Itoa(limit), "--", "true")
		if r.code != want {
			t.Errorf("limit=%d: %+v", limit, r)
		}
	}
	for limit, want := range map[int]int{16: 3, 17: 0} {
		r := runSegel(t, root, env, "run", certFlag, "--file=.env.small.segel", "--max-size", strconv.Itoa(limit), "--", "true")
		if r.code != want {
			t.Errorf("limit=%d: %+v", limit, r)
		}
	}
	path := filepath.Join(root, "cert.pem.segel")
	orig := splitRead(t, path)
	tampered := append([]byte(nil), orig...)
	tampered[len(tampered)-1] ^= 1
	for _, data := range [][]byte{tampered, splitRead(t, filepath.Join(root, "one.segel"))} {
		splitWrite(t, path, data)
		r := runSegel(t, root, env, "run", certFlag, "--", "echo", "ran")
		if r.code != 3 || r.stdout != "" {
			t.Fatal(r)
		}
	}
	splitWrite(t, path, orig)
	_, pub := genTestIdentityFile(t, "bob")
	updateFileEnvConfig(t, root, func(cfg *config.Config) {
		cfg.Recipients["bob"] = config.RecipientEntry{Key: pub, Role: config.RoleHuman}
		dev := cfg.Environments["dev"]
		dev.Recipients = append(dev.Recipients, "bob")
		cfg.Environments["dev"] = dev
	})
	r := runSegel(t, root, append(env, "CI=true"), "run", certFlag, "--allow-disk-temp", "--", "echo", "ran")
	if r.code != 3 || r.stdout != "" || !strings.Contains(r.stderr, "recipient") {
		t.Fatal(r)
	}
	r = mustSegel(t, root, env, "run", certFlag, "--", "true")
	if !strings.Contains(r.stderr, "recipient set") {
		t.Fatal(r)
	}
}

func TestFileEnvLaunchAndCleanup(t *testing.T) {
	root, env := fileEnvRepo(t)
	bad := filepath.Join(root, "bad")
	splitWrite(t, bad, []byte("#!/missing/interpreter\n"))
	for _, tc := range []struct {
		cmd  string
		code int
	}{{"no-such-segel-test-command", 127}, {bad, 126}, {bad, 127}} {
		if tc.cmd == bad && tc.code == 127 {
			if err := os.Chmod(bad, 0700); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(getSegelBin(t), "run", certFlag, "--", tc.cmd)
		cmd.Dir = root
		tmp := t.TempDir()
		cmd.Env = append(env, "PATH=/bin:/usr/bin", "TMPDIR="+tmp)
		out, err := cmd.CombinedOutput()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != tc.code {
			t.Fatalf("%s %v %s", tc.cmd, err, out)
		}
		for _, base := range []string{"/dev/shm", tmp} {
			if matches, _ := filepath.Glob(filepath.Join(base, fmt.Sprintf("segel-run-%d-*", cmd.Process.Pid))); len(matches) != 0 {
				t.Fatal(matches)
			}
		}
	}
	for _, code := range []int{0, 27} {
		changed := runSegel(t, root, env, "run", certFlag, "--", "sh", "-ec", `chmod u+w "$TEST_CERT"; : >"$TEST_CERT"; exit `+strconv.Itoa(code))
		if changed.code != max(code, 1) || !strings.Contains(changed.stderr, "changed size") {
			t.Fatal(changed)
		}
		r := runSegel(t, root, env, "run", certFlag, "--", "sh", "-ec", `echo "$TEST_CERT"; touch "$(dirname "$TEST_CERT")/keep"; exit `+strconv.Itoa(code))
		path := strings.TrimSpace(r.stdout)
		if r.code != max(code, 1) || !strings.Contains(r.stderr, "cleanup") || strings.Contains(r.stderr, "file-data") || !filepath.IsAbs(path) {
			t.Fatal(r)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(filepath.Dir(path), "keep")); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Dir(path)); err != nil {
			t.Fatal(err)
		}
	}
	r := runSegel(t, root, env, "run", certFlag, "--", "sh", "-c", `echo "$TEST_CERT"; kill -TERM $$`)
	if r.code != 143 || strings.Contains(r.stderr, "exit") || r.stdout == "" {
		t.Fatal(r)
	}
	if _, err := os.Stat(filepath.Dir(strings.TrimSpace(r.stdout))); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	key := strings.TrimPrefix(env[0], "SEGEL_IDENTITY_FILE=")
	mustSegel(t, root, env, "run", certFlag, "--consume-identity", "--", "sh", "-ec", `test ! -e "$1"; test -f "$TEST_CERT"`, "child", key)
}

func TestFileEnvExecAndDescriptors(t *testing.T) {
	root, env := fileEnvRepo(t)
	cmd := exec.Command(getSegelBin(t), "run", "-e", "dev", "--", "/bin/sh", "-c", "echo $$")
	cmd.Dir = root
	cmd.Env = append(env, "PATH=/bin:/usr/bin")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	out, err := cmd.Output()
	if err != nil || strings.TrimSpace(string(out)) != strconv.Itoa(cmd.Process.Pid) {
		t.Fatal(string(out), err)
	}
	if runtime.GOOS == "linux" {
		// Compare against a baseline sh child so non-CLOEXEC fds inherited from
		// the outer test runner (e.g. GitHub Actions) do not cause false positives,
		// while any fd leaked by segel still fails immediately.
		const fdListScript = `
			for f in /proc/self/fd/*; do
				case "$f" in */0|*/1|*/2) continue;; esac
				target=$(readlink "$f" 2>/dev/null) || continue
				case "$target" in /proc/*/fd) continue;; esac
				printf '%s=%s\n' "${f##*/}" "$target"
			done | sort
		`
		baseOut, err := exec.Command("sh", "-ec", fdListScript).CombinedOutput()
		if err != nil {
			t.Fatalf("baseline fd list: %v\n%s", err, baseOut)
		}
		got := mustSegel(t, root, env, "run", certFlag, "--", "sh", "-ec", fdListScript).stdout
		if got != string(baseOut) {
			t.Fatalf("child inherited unexpected descriptors:\nbaseline:\n%s\nchild:\n%s", baseOut, got)
		}
	}
	if runtime.GOOS == "darwin" {
		env = append(env, "CI=true")
		r := runSegel(t, root, env, "run", certFlag, "--", "echo", "ran")
		if r.code != 1 || r.stdout != "" || !strings.Contains(r.stderr, "--allow-disk-temp") {
			t.Fatal(r)
		}
		r = mustSegel(t, root, env, "run", certFlag, "--allow-disk-temp", "--", "true")
		if !strings.Contains(r.stderr, "disk") {
			t.Fatal(r)
		}
	}
}

func TestFileEnvAutoIdentityAndDoctor(t *testing.T) {
	r := newSplitRepo(t)
	r.bootstrap(t)
	r.approve(t)
	sealRunFile(t, r.root, r.env, "prod", "cert.pem", "payload")
	mustSegel(t, r.root, r.env, "run", certFlag, "--", "sh", "-ec", `test "$(cat "$TEST_CERT")" = payload`)
	base := t.TempDir()
	left := filepath.Join(base, "segel-run-2147483647-stale")
	if err := os.Mkdir(left, 0700); err != nil {
		t.Fatal(err)
	}
	got := mustSegel(t, r.root, append(r.env, "TMPDIR="+base), "doctor")
	if !strings.Contains(got.stdout, "Stale run directory") || !strings.Contains(got.stdout, filepath.Base(left)) {
		t.Fatal(got)
	}
	if _, err := os.Stat(left); err != nil {
		t.Fatal(err)
	}
}
