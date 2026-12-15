//go:build unix

package cli_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/kairxa/segel/internal/cli"
)

func TestV04StaticCompletions(t *testing.T) {
	for _, shell := range []string{"bash", "zsh", "fish"} {
		t.Run(shell, func(t *testing.T) {
			dir := t.TempDir()
			script := mustSegel(t, dir, nil, "completion", shell).stdout
			for _, hook := range []string{"$(", "__complete", "`", "(__fish"} {
				if strings.Contains(script, hook) {
					t.Fatalf("unexpected dynamic hook %q", hook)
				}
			}
			if _, err := exec.LookPath(shell); err == nil || shell == "bash" {
				check := exec.Command(shell, "-n")
				check.Stdin = strings.NewReader(script)
				if out, err := check.CombinedOutput(); err != nil {
					t.Fatalf("%s -n: %v\n%s", shell, err, out)
				}
			}

			switch shell {
			case "bash":
				checkBashCompletions(t, dir, script)
			case "zsh":
				for command, tokens := range map[string][]string{
					"template": {"{-e,--env}", "*--file[", "*--inject[", "{-o,--out}", "--mode[", "--force[", "--stdout[", "1:template file:_files"},
					"set":      {"1:key:", "--generate[", "(" + strings.ReplaceAll(generateSpecs, ":", `\:`) + ")", "--overwrite["},
					"run":      {"*--file[", "*--inject[", "*--file-env[", "--no-env[", "--allow-disk-temp["},
				} {
					if !strings.Contains(script, "'"+command+":") {
						t.Errorf("missing command %s", command)
					}
					_, rest, _ := strings.Cut(script, "\n                "+command+")\n")
					block, _, _ := strings.Cut(rest, "\n                    ;;")
					for _, token := range append(tokens, "${global_flags[@]}") {
						if !strings.Contains(block, token) {
							t.Errorf("%s missing %q", command, token)
						}
					}
				}
			case "fish":
				for command, options := range map[string][]string{
					"template": {"-F", "-s e -l env -x", "-l file -r -F", "-l inject -x", "-s o -l out -r -F", "-l mode -x", "-l force", "-l stdout"},
					"set":      {"-l generate -xa \"" + generateSpecs + "\"", "-l overwrite"},
					"run":      {"-l file -r -F", "-l inject -x", "-l file-env -x", "-l no-env", "-l allow-disk-temp"},
				} {
					if !strings.Contains(script, `"not __fish_seen_subcommand_from $segel_cmds" -a "`+command+`"`) {
						t.Errorf("missing command %s", command)
					}
					for _, opt := range options {
						prefix := `-n "__fish_seen_subcommand_from ` + command + `" ` + opt
						if !strings.Contains(script, prefix+"\n") && !strings.Contains(script, prefix+" ") {
							t.Errorf("%s missing %q", command, opt)
						}
					}
				}
			}
		})
	}
}

const generateSpecs = "default hex:32 base64url:32 base64:32 alnum:32 uuid"

func checkBashCompletions(t *testing.T, dir, script string) {
	t.Helper()
	complete := func(words ...string) []string {
		t.Helper()
		cmd := exec.Command("bash", append([]string{"-s", "--", "segel"}, words...)...)
		cmd.Dir = dir
		cmd.Stdin = strings.NewReader(script + `
COMP_WORDS=("$@")
COMP_CWORD=$(( $# - 1 ))
_segel_completions
printf '%s\n' "${COMPREPLY[@]}"
`)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("bash completion: %v\n%s", err, out)
		}
		return strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
	}
	commands := complete("")
	for command, flags := range map[string]string{
		"template": "-e --env --file --inject -o --out --mode --force --stdout",
		"set":      "--generate --overwrite",
		"run":      "--file --inject --file-env --no-env --allow-disk-temp",
	} {
		if !slices.Contains(commands, command) {
			t.Errorf("missing command %s", command)
		}
		options := complete(command, "-")
		for _, flag := range strings.Fields(flags + " --identity --strict-perms --max-size --yes") {
			if !slices.Contains(options, flag) {
				t.Errorf("%s missing %s in %v", command, flag, options)
			}
		}
	}
	if got := complete("set", "KEY", "--generate", ""); !slices.Equal(got, strings.Fields(generateSpecs)) {
		t.Errorf("incorrect set --generate suggestions: %v", got)
	}
	const name = "app config.tmpl"
	if err := os.WriteFile(filepath.Join(dir, name), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(complete("template", "app"), name) {
		t.Error("missing template file")
	}
}

func TestReleaseNotes(t *testing.T) {
	workflow, err := os.ReadFile("../../.github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	_, publish, ok := strings.Cut(string(workflow), "- name: Publish GitHub Release\n")
	if !ok {
		t.Fatal("missing publish step")
	}
	_, run, ok := strings.Cut(publish, "run: |\n")
	if !ok {
		t.Fatal("missing publish script")
	}
	var script strings.Builder
	// Run the workflow verbatim with a stand-in for gh, including flag selection.
	script.WriteString("gh() { printf '%s\\n' \"$@\"; }\n")
	for line := range strings.Lines(run) {
		if strings.TrimSpace(line) != "" && !strings.HasPrefix(line, "          ") {
			break
		}
		script.WriteString(strings.TrimPrefix(line, "          "))
	}

	const log = "# Changelog\n## [v1x2x3] - 2026-12-15\nwrong\n## [v1.2.3] - 2026-12-15\n\n### Added\n- One\n## [1.2.2]\nTwo\n## [v1.2.1]\n  \n\n## [v1.2.0-rc.1] - 2026-12-11\nLast"
	for _, tc := range []struct{ tag, changelog, notes string }{
		{"v1.2.3", log, "### Added\n- One\n"},
		{"v1.2.2", log, "Two\n"},
		{"v1.2.1", log, ""},
		{"v1.2.0-rc.1", log, "Last\n"},
		{"v1.2.0", log, ""},
		{"v1.2.4-rc.2", "", ""},
	} {
		t.Run(tc.tag, func(t *testing.T) {
			dir, temp := t.TempDir(), t.TempDir()
			if tc.changelog != "" {
				if err := os.WriteFile(filepath.Join(dir, "CHANGELOG.md"), []byte(tc.changelog), 0600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("bash", "-c", script.String())
			cmd.Dir = dir
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TAG=" + tc.tag, "RUNNER_TEMP=" + temp}
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("publish script: %v\n%s", err, out)
			}
			path := filepath.Join(temp, "release-notes.md")
			args := strings.Split(strings.TrimSpace(string(out)), "\n")
			if slices.Contains(args, "--prerelease") != strings.Contains(tc.tag, "-") {
				t.Errorf("wrong prerelease flags: %q", args)
			}
			if tc.notes == "" {
				if !slices.Contains(args, "--generate-notes") || slices.Contains(args, "--notes-file") {
					t.Errorf("expected generated notes: %q", args)
				}
				return
			}
			i := slices.Index(args, "--notes-file")
			if i < 0 || i+1 >= len(args) || args[i+1] != path || slices.Contains(args, "--generate-notes") {
				t.Fatalf("wrong notes flags: %q", args)
			}
			if got, err := os.ReadFile(path); err != nil || string(got) != tc.notes {
				t.Fatalf("notes = %q, %v, want %q", got, err, tc.notes)
			}
		})
	}

	t.Run("repo-changelog-current-version", func(t *testing.T) {
		temp := t.TempDir()
		tag := "v" + cli.Version
		cmd := exec.Command("bash", "-c", script.String())
		cmd.Dir = "../.."
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "TAG=" + tag, "RUNNER_TEMP=" + temp}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("publish script on real CHANGELOG.md: %v\n%s", err, out)
		}
		path := filepath.Join(temp, "release-notes.md")
		args := strings.Split(strings.TrimSpace(string(out)), "\n")
		i := slices.Index(args, "--notes-file")
		if i < 0 || i+1 >= len(args) || args[i+1] != path || slices.Contains(args, "--generate-notes") {
			t.Fatalf("expected --notes-file for %s, got: %q", tag, args)
		}
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(strings.TrimSpace(string(got))) == 0 {
			t.Fatalf("extracted notes for %s are empty", tag)
		}
	})
}
