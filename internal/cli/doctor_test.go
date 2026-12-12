package cli_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
)

func TestSplitInit(t *testing.T) {
	dir := t.TempDir()
	dev, devPub := genTestIdentityFile(t, "owner")
	prod, prodPub := genTestIdentityFile(t, "prod")
	// Only the public file is required on the machine doing the setup.
	if err := os.Remove(prod); err != nil {
		t.Fatal(err)
	}
	mustSegel(t, dir, nil, "-i", dev, "init", "--name", "sam", "--envs", "dev,staging,prod,production",
		"--prod-public-key", crypto.PubPathForKey(prod))
	cfg, err := config.LoadFromRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Recipients) != 2 || cfg.Recipients["sam"].Key != devPub || cfg.Recipients["sam-prod"].Key != prodPub {
		t.Fatal("expected separate human recipients")
	}
	for _, name := range []string{"dev", "staging", "prod", "production"} {
		want := "sam"
		if name == "prod" || name == "production" {
			want += "-prod"
		}
		if !slices.Equal(cfg.Environments[name].Recipients, []string{want}) {
			t.Fatalf("unexpected recipients for %s", name)
		}
	}
	r := mustSegel(t, dir, nil, "-i", dev, "doctor")
	if !strings.Contains(r.stdout, "Outside Git") || strings.Count(r.stdout, "Production recipients are separate") != 2 {
		t.Fatal(r.stdout)
	}
}

func TestSplitInitNoWritesOnError(t *testing.T) {
	dev, _ := genTestIdentityFile(t, "dev")
	prod, _ := genTestIdentityFile(t, "prod")
	pub := crypto.PubPathForKey(prod)
	classical, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	classicalPath := filepath.Join(t.TempDir(), "classical.pub")
	if err := os.WriteFile(classicalPath, []byte(classical.Recipient().String()), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(t.TempDir(), "link.pub")
	if err := os.Symlink(pub, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, key string
		flags     []string
	}{
		{"missing development key", pub, nil},
		{"same key", crypto.PubPathForKey(dev), []string{"-i", dev}},
		{"empty", "", nil},
		{"missing", pub + ".missing", nil},
		{"symlink", link, nil},
		{"private", prod, nil},
		{"classical", classicalPath, nil},
		{"single", pub, []string{"--single"}},
		{"dev only", pub, []string{"--envs", "dev"}},
		{"production only", pub, []string{"--envs", "prod,production"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir, home := t.TempDir(), t.TempDir()
			env := []string{"HOME=" + home, "XDG_CONFIG_HOME=" + home}
			args := append([]string{"--yes", "init", "--prod-public-key", tc.key}, tc.flags...)
			r := runSegel(t, dir, env, args...)
			want := 2
			if tc.name == "missing development key" {
				want = 3
			}
			if r.code != want || strings.Contains(r.stdout+r.stderr, "AGE-SECRET-KEY-") {
				t.Fatal("expected failure without disclosing private key")
			}
			for _, p := range []string{dir, home} {
				if files, err := os.ReadDir(p); err != nil || len(files) != 0 {
					t.Fatalf("expected no writes in %s: %v %v", p, files, err)
				}
			}
		})
	}
}

func TestDoctor(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	mustGit(t, dir, nil, "config", "core.hooksPath", ".git/local-hooks")
	r := mustSegel(t, dir, env, "doctor")
	for _, want := range []string{"Pre-commit hook missing", "alice also has access to dev", "No recovery recipient", "Fewer than two"} {
		if !strings.Contains(r.stdout, want) {
			t.Fatalf("missing %q in %s", want, r.stdout)
		}
	}
	if r := runSegel(t, dir, env, "doctor", "--strict"); r.code != 1 {
		t.Fatalf("strict should fail on warnings: %+v", r)
	}
	mustSegel(t, dir, env, "hook", "install")
	hook := filepath.Join(dir, ".git/local-hooks/pre-commit")
	if r := mustSegel(t, dir, env, "doctor"); !strings.Contains(r.stdout, "installed and executable") {
		t.Fatal(r.stdout)
	}
	if err := os.Chmod(hook, 0600); err != nil {
		t.Fatal(err)
	}
	if r := mustSegel(t, dir, env, "doctor"); !strings.Contains(r.stdout, "not executable") {
		t.Fatal(r.stdout)
	}
	if err := os.Chmod(hook, 0700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ script, want string }{
		{"# segel-managed-hook\n", "was modified"},
		{"#!/bin/sh\n# segel check --staged\ntouch hook-ran\n", "Custom pre-commit"},
	} {
		if err := os.WriteFile(hook, []byte(tc.script), 0700); err != nil {
			t.Fatal(err)
		}
		if r := mustSegel(t, dir, env, "doctor"); !strings.Contains(r.stdout, tc.want) {
			t.Fatal(r.stdout)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "hook-ran")); !os.IsNotExist(err) {
		t.Fatal("doctor must not run hooks")
	}
}

func TestDoctorIdentityMetadata(t *testing.T) {
	dir, env, _ := setupV02Repo(t)
	f := filepath.Join(t.TempDir(), "identity.key")
	if err := os.WriteFile(f, []byte(plaintextCanary), 0600); err != nil {
		t.Fatal(err)
	}
	rawEnv := []string{"SEGEL_KEY=" + plaintextCanary}
	for _, tc := range []struct {
		env  []string
		args []string
		want string
	}{
		{rawEnv, nil, "File permissions do not apply"},
		{append(env, rawEnv...), nil, "permissions are private"},
		{rawEnv, []string{"-i", f}, "permissions are private"},
		{env, []string{"-i", f + ".missing"}, "missing or inaccessible"},
		{env, []string{"-i", "/dev/fd/0"}, "descriptor permissions"},
	} {
		r := mustSegel(t, dir, tc.env, append([]string{"doctor"}, tc.args...)...)
		if !strings.Contains(r.stdout, tc.want) || strings.Contains(r.stdout+r.stderr, plaintextCanary) {
			t.Fatal("unexpected metadata diagnostics, wanted " + tc.want)
		}
	}
	if err := os.Chmod(f, 0644); err != nil {
		t.Fatal(err)
	}
	r := mustSegel(t, dir, []string{"CI=true"}, "doctor", "-i", f)
	if !strings.Contains(r.stdout, "chmod 0600") {
		t.Fatal(r.stdout)
	}
}
