package cli

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/kairxa/segel/internal/check"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/dotenv"
	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/tx"
)

func (a *App) cmdEnvCheckKeys(args []string) error {
	fs := a.newFlagSet("env check-keys")
	var envFlag, againstPath string
	var allEnvs, strict bool
	fs.StringVarP(&envFlag, "env", "e", "", "environment to check")
	fs.BoolVar(&allEnvs, "all", false, "check all environments accessible to the active identity")
	fs.StringVar(&againstPath, "against", "", "plaintext .env.example schema file to check against (default: <repoRoot>/.env.example)")
	fs.BoolVar(&strict, "strict", false, "also fail (exit 1) if sealed env has extra keys not listed in --against")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("usage: segel env check-keys [-e <env> | --all] [--against <path>] [--strict]")
	}
	if envFlag != "" && allEnvs {
		return usageErr("-e/--env and --all are mutually exclusive")
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	if againstPath == "" {
		againstPath = filepath.Join(repoRoot, ".env.example")
	} else if !filepath.IsAbs(againstPath) {
		cwd, cerr := os.Getwd()
		if cerr != nil {
			return cerr
		}
		againstPath = filepath.Join(cwd, againstPath)
	}
	// Read schema file safely (no symlinks, no FIFOs, bounded size) and parse strictly
	// without ever printing any value from it!
	schemaBytes, err := readExternalRegularNoFollow(againstPath, int64(a.Globals.MaxSize))
	if err != nil {
		return fmt.Errorf("read schema file %q: %w", againstPath, err)
	}
	schemaEntries, err := dotenv.Parse(schemaBytes)
	clear(schemaBytes)
	if err != nil {
		return fmt.Errorf("parse schema file %q: %w", againstPath, err)
	}
	schemaSet := make(map[string]struct{}, len(schemaEntries))
	for _, e := range schemaEntries {
		schemaSet[e.Key] = struct{}{}
	}

	var resolved, source string
	if !allEnvs {
		resolved, source, err = resolveEnvNameWithSource(cfg, envFlag)
		if err != nil {
			return usageErr("%v", err)
		}
	}
	loaded, _, err := a.loadIdentityForEnv(repoRoot, cfg, resolved, source != "CI_ENVIRONMENT_NAME")
	if err != nil {
		return err
	}
	myFP := crypto.RecipientFingerprint(loaded.Identity.Recipient())

	var targetEnvs []string
	var skippedEnvs []string
	if allEnvs {
		// Determine expected decryptable envs upfront from config fingerprints so tampered
		// files NEVER fail open by being silently skipped!
		for _, eName := range envNames(cfg) {
			if len(cfg.Environments[eName].Files) == 0 {
				continue
			}
			hasEnvFile := false
			for _, f := range cfg.Environments[eName].Files {
				if f.Kind == crypto.KindEnv {
					hasEnvFile = true
					break
				}
			}
			if !hasEnvFile {
				continue
			}
			fps, ferr := cfg.EnvFingerprints(eName)
			if ferr != nil {
				return ferr
			}
			if slices.Contains(fps, myFP) {
				targetEnvs = append(targetEnvs, eName)
			} else {
				skippedEnvs = append(skippedEnvs, eName)
			}
		}
		if len(skippedEnvs) > 0 {
			fmt.Fprintf(a.Stderr, "Skipped environments (no decrypt access): %s\n", strings.Join(skippedEnvs, ", "))
		}
		if len(targetEnvs) == 0 {
			return cryptoErr(errors.New("active identity has no decrypt access to any non-empty kind=env environment"))
		}
	} else {
		targetEnvs = []string{resolved}
	}

	failed := false
	for _, eName := range targetEnvs {
		entries, derr := a.decryptNamedEnv(repoRoot, cfg, eName, loaded)
		if derr != nil {
			return derr
		}
		envSet := make(map[string]struct{}, len(entries))
		for _, e := range entries {
			envSet[e.Key] = struct{}{}
		}
		var missing, extra []string
		for k := range schemaSet {
			if _, ok := envSet[k]; !ok {
				missing = append(missing, k)
			}
		}
		for k := range envSet {
			if _, ok := schemaSet[k]; !ok {
				extra = append(extra, k)
			}
		}
		slices.Sort(missing)
		slices.Sort(extra)

		if len(missing) > 0 {
			failed = true
			fmt.Fprintf(a.Stderr, "env %q: MISSING %d key(s) declared in %s:\n", eName, len(missing), againstPath)
			for _, k := range missing {
				fmt.Fprintf(a.Stderr, "  - %s\n", k)
			}
		}
		if len(extra) > 0 {
			if strict {
				failed = true
				fmt.Fprintf(a.Stderr, "env %q: EXTRA %d key(s) not declared in %s (--strict):\n", eName, len(extra), againstPath)
			} else {
				fmt.Fprintf(a.Stderr, "env %q: warning: %d extra key(s) not declared in %s:\n", eName, len(extra), againstPath)
			}
			for _, k := range extra {
				fmt.Fprintf(a.Stderr, "  + %s\n", k)
			}
		}
		if len(missing) == 0 && (len(extra) == 0 || !strict) {
			fmt.Fprintf(a.Stdout, "env %q: OK (%d keys match %s)\n", eName, len(schemaSet), againstPath)
		}
	}

	if failed {
		return &ExitError{Code: ExitRuntime, Err: errors.New("env key parity check failed"), Silent: true}
	}
	return nil
}

func (a *App) cmdEnvSyncExample(args []string) error {
	fs := a.newFlagSet("env sync-example")
	var envFlag, outFlag string
	fs.StringVarP(&envFlag, "env", "e", "", "source environment to extract key names from")
	fs.StringVarP(&outFlag, "out", "o", "", "output example file path inside repo (default: <repoRoot>/.env.example)")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("usage: segel env sync-example [-e <env>] [-o <path>]")
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	envName, source, err := resolveEnvNameWithSource(cfg, envFlag)
	if err != nil {
		return usageErr("%v", err)
	}

	// Default -o is <repoRoot>/.env.example regardless of CWD!
	var relOut string
	if outFlag == "" {
		relOut = ".env.example"
	} else {
		relOut, err = a.resolveRepoRelPath(repoRoot, outFlag)
		if err != nil {
			return err
		}
	}

	// Enforce inverse safety contract: target MUST be safe to track as plaintext
	// (never a .segel file, config, .git/, managed counterpart, or non-allowlisted denylisted file!).
	if err := validateSyncExampleTarget(cfg, relOut); err != nil {
		return err
	}

	loaded, binding, err := a.loadIdentityForEnv(repoRoot, cfg, envName, source != "CI_ENVIRONMENT_NAME")
	if err != nil {
		return err
	}

	lk, err := tx.LockRepo(repoRoot)
	if err != nil {
		return err
	}
	defer lk.Release()
	curCfg, err := config.LoadFromRoot(repoRoot)
	if err != nil {
		return err
	}
	if err := revalidateAutoIdentity(repoRoot, curCfg, envName, loaded, binding); err != nil {
		return err
	}
	if err := validateSyncExampleTarget(curCfg, relOut); err != nil {
		return err
	}

	// Decrypt source env and extract ONLY key names in deterministic declaration order!
	entries, err := a.decryptNamedEnv(repoRoot, curCfg, envName, loaded)
	if err != nil {
		return err
	}
	sourceKeys := make([]string, len(entries))
	for i, e := range entries {
		sourceKeys[i] = e.Key
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return err
	}
	defer root.Close()

	// Refuse symlink traversal on target path or any ancestor!
	if err := fsutil.CheckNoSymlinkPath(root, relOut, true); err != nil {
		return err
	}

	var existing []byte
	if info, lerr := root.Lstat(relOut); lerr == nil {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing sync-example target %q: not a regular file", relOut)
		}
		f, oerr := fsutil.OpenFileNoFollow(repoRoot, relOut, os.O_RDONLY, 0)
		if oerr != nil {
			return oerr
		}
		existing, oerr = readAllBounded(f, int64(a.Globals.MaxSize))
		_ = f.Close()
		if oerr != nil {
			return oerr
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		return lerr
	}

	updated, added, removed, err := dotenv.SyncExample(existing, sourceKeys)
	if err != nil {
		return err
	}

	// Refuse writing if either the existing or resulting example file contains real private key markers!
	if crypto.ContainsPrivateKeyPEM(string(existing)) || crypto.ContainsValidAgeSecretKey(string(existing)) ||
		crypto.ContainsPrivateKeyPEM(string(updated)) || crypto.ContainsValidAgeSecretKey(string(updated)) {
		return fmt.Errorf("refusing to write %s: file contains a private key marker (remove real secrets from %s)", relOut, relOut)
	}

	if err := fsutil.WriteAtomicRoot(root, repoRoot, relOut, updated, 0644); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Synced %s from env %q (+%d added, -%d removed, %d total keys).\n",
		relOut, envName, len(added), len(removed), len(sourceKeys))
	return nil
}

func validateSyncExampleTarget(cfg *config.Config, relPath string) error {
	if fsutil.HasGitPathSegment(relPath) {
		return fmt.Errorf("refusing sync-example target %q: inside .git directory", relPath)
	}
	lower := strings.ToLower(relPath)
	if strings.HasSuffix(lower, ".segel") {
		return fmt.Errorf("refusing sync-example target %q: cannot overwrite a .segel file", relPath)
	}
	switch relPath {
	case config.ConfigFileName, ".gitattributes", ".gitignore":
		return fmt.Errorf("refusing sync-example target %q: protected repository config file", relPath)
	}
	for cp := range cfg.ManagedCounterparts() {
		if strings.ToLower(cp) == lower {
			return fmt.Errorf("refusing sync-example target %q: plaintext counterpart of a managed .segel file", relPath)
		}
	}
	// Require -o to be listed in [check].allow_plaintext (default: [".env.example"]) so
	// typos like `-o .env` or `-o .env.prod` can never overwrite real secrets or fail `segel check`!
	if blocked, _ := check.IsDenylistedFilename(relPath); blocked {
		if !slices.Contains(cfg.Check.AllowPlaintext, relPath) {
			return fmt.Errorf("refusing sync-example target %q: must be explicitly listed in [check].allow_plaintext in %s", relPath, config.ConfigFileName)
		}
	} else if !slices.Contains(cfg.Check.AllowPlaintext, relPath) {
		return fmt.Errorf("refusing sync-example target %q: must be listed in [check].allow_plaintext in %s (default: .env.example)", relPath, config.ConfigFileName)
	}
	return nil
}

func (a *App) decryptNamedEnv(repoRoot string, cfg *config.Config, envName string, loaded *crypto.LoadedIdentity) ([]dotenv.Entry, error) {
	targets, _, err := a.resolveEnvTargets(repoRoot, cfg, envName, nil)
	if err != nil {
		return nil, err
	}
	return a.decryptAndParseEnvEntries(repoRoot, cfg, targets, loaded)
}
