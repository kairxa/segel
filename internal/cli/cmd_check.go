package cli

import (
	"errors"
	"fmt"
	"os"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/check"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/git"
)

func sealedFileCount(n int) string {
	if n == 1 {
		return "1 sealed file"
	}
	return fmt.Sprintf("%d sealed files", n)
}

func (a *App) cmdCheck(args []string) error {
	fs := a.newFlagSet("check")
	var staged, allMode, decryptFlag, recovery bool
	var rangeSpec, baseRev, envName string
	fs.BoolVar(&staged, "staged", false, "check staged Git index (used by pre-commit hook)")
	fs.BoolVar(&allMode, "all", false, "check full HEAD tree")
	fs.StringVar(&rangeSpec, "range", "", "check every commit in <base>..HEAD (e.g. origin/main..HEAD)")
	fs.StringVar(&baseRev, "base", "", "base commit/ref for config security-diff notice")
	fs.BoolVar(&decryptFlag, "decrypt", false, "perform full key-bearing AEAD + context + exact rcpt check (requires -e <env>)")
	fs.BoolVar(&recovery, "recovery", false, "verify every file at HEAD using an explicit recovery identity (-i FILE -e ENV)")
	fs.StringVarP(&envName, "env", "e", "", "environment name for --decrypt or --recovery")

	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("check accepts no positional arguments")
	}

	modeCount := 0
	if staged {
		modeCount++
	}
	if allMode {
		modeCount++
	}
	if rangeSpec != "" {
		modeCount++
	}
	if modeCount > 1 {
		return usageErr("--staged, --all, and --range are mutually exclusive")
	}
	mode := check.ModeAll
	switch {
	case staged:
		mode = check.ModeStaged
	case rangeSpec != "":
		mode = check.ModeRange
	default:
		mode = check.ModeAll
	}

	if recovery {
		if staged || fs.Changed("range") || fs.Changed("base") {
			return usageErr("--recovery checks HEAD only and cannot be combined with --staged, --range or --base")
		}
		if envName == "" || a.Globals.IdentityPath == "" || crypto.IsDescriptorPath(a.Globals.IdentityPath) {
			return usageErr("--recovery requires -e ENV and -i FILE pointing to a regular recovery identity file")
		}
		a.Globals.StrictPerms = true
		decryptFlag = true
	}
	if decryptFlag && envName == "" {
		return usageErr("--decrypt requires -e <env>")
	}
	if !decryptFlag && envName != "" {
		return usageErr("-e/--env requires --decrypt or --recovery")
	}

	// Find repo root via .segel.toml or Git toplevel (so `check --staged` still
	// fails cleanly with a check error if `.segel.toml` was staged for deletion!).
	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	repoRoot, err := config.FindRepoRoot(cwd)
	if err != nil {
		top, terr := git.Toplevel(cwd)
		if terr != nil {
			return fmt.Errorf("locate repository root: %w", err)
		}
		repoRoot = top
	}
	repoRoot, err = canonicalRepoRoot(repoRoot)
	if err != nil {
		return err
	}
	if err := a.requireGitRepo(repoRoot); err != nil {
		return err
	}

	var id *age.HybridIdentity
	var loader func(*config.Config, string) (*age.HybridIdentity, error)
	if recovery {
		loaded, lerr := a.loadIdentity()
		if lerr != nil {
			return lerr
		}
		id = loaded.Identity
	} else if decryptFlag {
		loader = func(activeCfg *config.Config, env string) (*age.HybridIdentity, error) {
			loaded, _, err := a.loadIdentityForEnv(repoRoot, activeCfg, env, true)
			if err != nil {
				return nil, err
			}
			return loaded.Identity, nil
		}
	}

	res, err := check.Run(check.Options{
		RepoRoot:        repoRoot,
		Mode:            mode,
		Range:           rangeSpec,
		BaseRev:         baseRev,
		DecryptEnv:      envName,
		Recovery:        recovery,
		Identity:        id,
		IdentityLoader:  loader,
		MaxPayloadBytes: int64(a.Globals.MaxSize),
	})
	if err != nil {
		return mapErr(err)
	}

	if len(res.SecurityDiff) > 0 {
		fmt.Fprintln(a.Stderr, "Security-relevant .segel.toml changes since base:")
		for _, line := range res.SecurityDiff {
			fmt.Fprintf(a.Stderr, "  %s\n", line)
		}
	}
	for _, w := range res.Warnings {
		fmt.Fprintf(a.Stderr, "segel: warning: %s\n", w)
	}
	if !res.OK() {
		for _, e := range res.Errors {
			fmt.Fprintf(a.Stderr, "segel check: FAIL: %s\n", e)
		}
		return &ExitError{Code: ExitRuntime, Err: errors.New("check failed"), Silent: true}
	}
	if recovery {
		_, err := fmt.Fprintf(a.Stdout, "Recovery verified for %s at %s (%s)\n", envName, res.Commit, sealedFileCount(res.VerifiedFiles))
		return err
	}
	fmt.Fprintf(a.Stdout, "segel check (%s): OK\n", mode)
	return nil
}

func (a *App) cmdVersion(args []string) error {
	if len(args) > 0 {
		return usageErr("version accepts no arguments")
	}
	fmt.Fprintf(a.Stdout, "segel v%s (PQ-only: ML-KEM-768 + X25519)\n", Version)
	return nil
}
