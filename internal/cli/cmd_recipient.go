package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/dotenv"
	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/git"
	"github.com/kairxa/segel/internal/tx"
)

func (a *App) cmdRecipient(args []string) error {
	if len(args) == 0 {
		return usageErr("usage: segel recipient <add|remove|rotate|list> [flags] [args...]")
	}
	switch args[0] {
	case "add":
		return a.cmdRecipientAdd(args[1:])
	case "remove", "rm":
		return a.cmdRecipientRemove(args[1:])
	case "rotate":
		return a.cmdRecipientRotate(args[1:])
	case "list", "ls":
		return a.cmdRecipientList(args[1:])
	default:
		return usageErr("unknown recipient subcommand %q (expected add, remove, rotate, or list)", args[0])
	}
}

func (a *App) cmdRecipientAdd(args []string) error {
	fs := a.newFlagSet("recipient add")
	var roleStr, envCSV string
	var allEnvs, allowDirty bool
	fs.StringVar(&roleStr, "role", string(config.RoleHuman), "recipient role: human, ci, or recovery")
	fs.StringVarP(&envCSV, "env", "e", "", "comma-separated target environments")
	fs.BoolVar(&allEnvs, "all", false, "add recipient to all environments")
	fs.BoolVar(&allowDirty, "allow-dirty", false, "allow uncommitted modifications on target files")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 2 {
		return usageErr("usage: segel recipient add <name> <age1pq1...> [--role human|ci|recovery] [--env <e1,e2> | --all]")
	}
	if envCSV != "" && allEnvs {
		return usageErr("--env and --all are mutually exclusive")
	}

	name := fs.Arg(0)
	parsedPub, err := age.ParseHybridRecipient(strings.TrimSpace(fs.Arg(1)))
	if err != nil {
		return usageErr("invalid PQ public key %q: %v", strings.TrimSpace(fs.Arg(1)), err)
	}
	pubKey := parsedPub.String()
	role := config.Role(roleStr)
	switch role {
	case config.RoleHuman, config.RoleCI, config.RoleRecovery:
	default:
		return usageErr("invalid --role %q (expected human, ci, or recovery)", roleStr)
	}

	repoRoot, oldCfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}

	targetEnvs, err := selectTargetEnvs(oldCfg, envCSV, allEnvs)
	if err != nil {
		return usageErr("%v", err)
	}

	newCfg, err := cloneConfig(oldCfg)
	if err != nil {
		return err
	}
	if existing, exists := newCfg.Recipients[name]; exists {
		if existing.Key != pubKey {
			return fmt.Errorf("recipient %q already exists with a different public key (use `segel recipient rotate %s <new-key>` to replace it)", name, name)
		}
		// Only change an existing recipient's role when --role was explicitly passed
		// (prevents silently downgrading a `ci` recipient to `human`!).
		if fs.Changed("role") && existing.Role != role {
			existing.Role = role
			newCfg.Recipients[name] = existing
		} else {
			role = existing.Role
		}
	} else {
		newCfg.Recipients[name] = config.RecipientEntry{Key: pubKey, Role: role}
	}

	for _, envName := range targetEnvs {
		envCfg := newCfg.Environments[envName]
		if !slices.Contains(envCfg.Recipients, name) {
			envCfg.Recipients = append(envCfg.Recipients, name)
			newCfg.Environments[envName] = envCfg
		}
	}
	if err := newCfg.Validate(); err != nil {
		return err
	}

	var autoEnv string
	if !allEnvs && len(targetEnvs) == 1 {
		autoEnv = targetEnvs[0]
	}
	var id *age.HybridIdentity
	var check func() error
	if anyNonEmptyEnv(newCfg, targetEnvs) {
		loaded, binding, lerr := a.loadIdentityForEnv(repoRoot, oldCfg, autoEnv, true)
		if lerr != nil {
			return lerr
		}
		id = loaded.Identity
		check = autoIdentityCheck(repoRoot, oldCfg, autoEnv, loaded, binding)
	}

	res, err := tx.Execute(tx.ResealOptions{
		PreCommitCheck:  check,
		RepoRoot:        repoRoot,
		OldConfig:       oldCfg,
		NewConfig:       newCfg,
		TargetEnvs:      targetEnvs,
		Identity:        id,
		MaxPayloadBytes: int64(a.Globals.MaxSize),
		AllowDirty:      allowDirty,
		Yes:             a.Globals.Yes,
		ConfirmFunc:     a.confirmTTY,
		ErrWriter:       a.Stderr,
	})
	if err != nil {
		return mapErr(err)
	}
	fmt.Fprintf(a.Stdout, "Added recipient %q (%s) to [%s]; re-sealed %d file(s).\n",
		name, role, strings.Join(targetEnvs, ", "), len(res.ResealedFiles))
	return nil
}

func (a *App) cmdRecipientRotate(args []string) error {
	fs := a.newFlagSet("recipient rotate")
	var allowDirty bool
	fs.BoolVar(&allowDirty, "allow-dirty", false, "allow uncommitted modifications on target files")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 2 {
		return usageErr("usage: segel recipient rotate <name> <new-age1pq1...>")
	}

	name := fs.Arg(0)
	parsedNew, err := age.ParseHybridRecipient(strings.TrimSpace(fs.Arg(1)))
	if err != nil {
		return usageErr("invalid new PQ public key %q: %v", strings.TrimSpace(fs.Arg(1)), err)
	}
	newKey := parsedNew.String()

	repoRoot, oldCfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	entry, exists := oldCfg.Recipients[name]
	if !exists {
		return fmt.Errorf("recipient %q is not declared in %s", name, config.ConfigFileName)
	}
	if entry.Key == newKey {
		return fmt.Errorf("recipient %q already uses that exact public key", name)
	}

	newCfg, err := cloneConfig(oldCfg)
	if err != nil {
		return err
	}
	entry.Key = newKey
	newCfg.Recipients[name] = entry
	if err := newCfg.Validate(); err != nil {
		return err
	}

	var targetEnvs []string
	for _, envName := range envNames(oldCfg) {
		if slices.Contains(oldCfg.Environments[envName].Recipients, name) {
			targetEnvs = append(targetEnvs, envName)
		}
	}

	var id *age.HybridIdentity
	if anyNonEmptyEnv(newCfg, targetEnvs) {
		loaded, lerr := a.loadIdentity()
		if lerr != nil {
			return lerr
		}
		id = loaded.Identity
	}

	res, err := tx.Execute(tx.ResealOptions{
		RepoRoot:           repoRoot,
		OldConfig:          oldCfg,
		NewConfig:          newCfg,
		TargetEnvs:         targetEnvs,
		Identity:           id,
		MaxPayloadBytes:    int64(a.Globals.MaxSize),
		RotateToken:        true,
		AllowPartialAccess: true,
		AllowDirty:         allowDirty,
		Yes:                a.Globals.Yes,
		ConfirmFunc:        a.confirmTTY,
		ErrWriter:          a.Stderr,
	})
	if err != nil {
		return mapErr(err)
	}

	fmt.Fprintf(a.Stdout, "Rotated key for %q repo-wide across [%s]; re-sealed %d file(s), rotated env_token in [%s].\n",
		name, strings.Join(targetEnvs, ", "), len(res.ResealedFiles), strings.Join(res.RotatedTokenEnvs, ", "))
	for _, pend := range res.PendingRekeyEnvs {
		fmt.Fprintf(a.Stderr, "PENDING REKEY: environment %q could not be decrypted by your identity — an authorized %q keyholder must run `segel rekey -e %s`.\n", pend, pend, pend)
	}
	return nil
}

func (a *App) cmdRecipientRemove(args []string) error {
	fs := a.newFlagSet("recipient remove")
	var envCSV string
	var allEnvs, confirmSelf, allowDirty bool
	fs.StringVarP(&envCSV, "env", "e", "", "comma-separated environments to remove recipient from")
	fs.BoolVar(&allEnvs, "all", false, "remove recipient from all environments and [recipients]")
	fs.BoolVar(&confirmSelf, "confirm-self-removal", false, "allow removing your own active identity")
	fs.BoolVar(&allowDirty, "allow-dirty", false, "allow uncommitted modifications on target files")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 1 {
		return usageErr("usage: segel recipient remove <name> [--env <e1,e2> | --all] [--confirm-self-removal]")
	}
	if envCSV != "" && allEnvs {
		return usageErr("--env and --all are mutually exclusive")
	}

	name := fs.Arg(0)
	repoRoot, oldCfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	entry, exists := oldCfg.Recipients[name]
	if !exists {
		return fmt.Errorf("recipient %q is not declared in %s", name, config.ConfigFileName)
	}
	removedRcpt, err := age.ParseHybridRecipient(entry.Key)
	if err != nil {
		return err
	}
	removedFP := crypto.RecipientFingerprint(removedRcpt)

	// Determine target environments containing `name`.
	var targetEnvs []string
	var autoEnv string
	if allEnvs || (envCSV == "" && len(oldCfg.Environments) == 1) {
		for _, envName := range envNames(oldCfg) {
			if slices.Contains(oldCfg.Environments[envName].Recipients, name) {
				targetEnvs = append(targetEnvs, envName)
			}
		}
		if !allEnvs && len(targetEnvs) == 1 {
			autoEnv = targetEnvs[0]
		}
		allEnvs = true
	} else {
		sel, serr := selectTargetEnvs(oldCfg, envCSV, false)
		if serr != nil {
			return usageErr("%v", serr)
		}
		if len(sel) == 1 {
			autoEnv = sel[0]
		}
		for _, envName := range sel {
			if slices.Contains(oldCfg.Environments[envName].Recipients, name) {
				targetEnvs = append(targetEnvs, envName)
			}
		}
		if len(targetEnvs) == 0 {
			return fmt.Errorf("recipient %q is not assigned to any of [%s]", name, strings.Join(sel, ", "))
		}
	}

	// Load identity (if any target env is non-empty, or to check self-removal!).
	var loaded *crypto.LoadedIdentity
	var binding *crypto.TrustBinding
	var id *age.HybridIdentity
	var check func() error
	if anyNonEmptyEnv(oldCfg, targetEnvs) {
		loaded, binding, err = a.loadIdentityForEnv(repoRoot, oldCfg, autoEnv, true)
		if err != nil {
			return err
		}
		id = loaded.Identity
		check = autoIdentityCheck(repoRoot, oldCfg, autoEnv, loaded, binding)
	} else if !confirmSelf {
		if autoEnv != "" && !a.hasIdentityOverride() && !IsCI() {
			candidate, err := a.probeSplitIdentity(repoRoot, oldCfg, autoEnv)
			if err != nil {
				fmt.Fprintf(a.Stderr, "segel: warning: could not check split identity for empty environment %q: %v\n", autoEnv, err)
			} else if candidate != nil && candidate.Fingerprint == removedFP {
				return errors.New("refusing to remove your own active identity without --confirm-self-removal")
			}
		}
		if pub, _, perr := a.probeActivePubkey(); perr == nil {
			if r, rerr := age.ParseHybridRecipient(pub); rerr == nil && crypto.RecipientFingerprint(r) == removedFP {
				return errors.New("refusing to remove your own active identity without --confirm-self-removal")
			}
		}
	}
	if id != nil && crypto.RecipientFingerprint(id.Recipient()) == removedFP && !confirmSelf {
		return errors.New("refusing to remove your own active identity without --confirm-self-removal")
	}

	newCfg, err := cloneConfig(oldCfg)
	if err != nil {
		return err
	}
	for _, envName := range targetEnvs {
		envCfg := newCfg.Environments[envName]
		filtered := make([]string, 0, len(envCfg.Recipients))
		for _, r := range envCfg.Recipients {
			if r != name {
				filtered = append(filtered, r)
			}
		}
		if len(filtered) == 0 {
			return fmt.Errorf("refusing to remove %q from environment %q: would leave 0 recipients", name, envName)
		}
		envCfg.Recipients = filtered
		newCfg.Environments[envName] = envCfg
	}
	// If `name` is no longer referenced in ANY environment, delete from [recipients].
	stillUsed := false
	for _, envCfg := range newCfg.Environments {
		if slices.Contains(envCfg.Recipients, name) {
			stillUsed = true
			break
		}
	}
	if allEnvs || !stillUsed {
		delete(newCfg.Recipients, name)
	}
	if err := newCfg.Validate(); err != nil {
		return err
	}

	// Collect Git-history-aware upstream rotation checklist BEFORE mutating files
	// (uses current identity to inspect historical commits where `removedFP` was authorized).
	envVarKeys, nonEnvFiles := collectUpstreamRotationChecklist(repoRoot, oldCfg, targetEnvs, removedFP, loaded, binding, int64(a.Globals.MaxSize))

	res, err := tx.Execute(tx.ResealOptions{
		PreCommitCheck:     check,
		RepoRoot:           repoRoot,
		OldConfig:          oldCfg,
		NewConfig:          newCfg,
		TargetEnvs:         targetEnvs,
		Identity:           id,
		MaxPayloadBytes:    int64(a.Globals.MaxSize),
		RotateToken:        true,
		AllowPartialAccess: true,
		AllowDirty:         allowDirty,
		Yes:                a.Globals.Yes,
		ConfirmFunc:        a.confirmTTY,
		ErrWriter:          a.Stderr,
	})
	if err != nil {
		return mapErr(err)
	}

	fmt.Fprintf(a.Stdout, "Removed recipient %q from [%s]; re-sealed %d file(s), rotated env_token in [%s].\n",
		name, strings.Join(targetEnvs, ", "), len(res.ResealedFiles), strings.Join(res.RotatedTokenEnvs, ", "))
	for _, pend := range res.PendingRekeyEnvs {
		fmt.Fprintf(a.Stderr, "PENDING REKEY: environment %q could not be decrypted by your identity — an authorized %q keyholder must run `segel rekey -e %s` (CI will fail closed until rekeyed).\n", pend, pend, pend)
	}

	// Print history-aware upstream credential rotation checklist (KEY NAMES ONLY, NEVER VALUES!).
	if len(envVarKeys) > 0 || len(nonEnvFiles) > 0 || len(res.PendingRekeyEnvs) > 0 {
		fmt.Fprintf(a.Stdout, "\nUpstream Rotation Checklist for %q (secrets this key could previously decrypt in current or Git history):\n", name)
		if len(envVarKeys) > 0 {
			fmt.Fprintf(a.Stdout, "  Environment variable keys to rotate (%d):\n", len(envVarKeys))
			for _, k := range envVarKeys {
				fmt.Fprintf(a.Stdout, "    - %s\n", k)
			}
		}
		if len(nonEnvFiles) > 0 {
			fmt.Fprintf(a.Stdout, "  Non-dotenv or unverifiable secret files to rotate (%d):\n", len(nonEnvFiles))
			for _, p := range nonEnvFiles {
				fmt.Fprintf(a.Stdout, "    - %s\n", p)
			}
		}
		if len(res.PendingRekeyEnvs) > 0 {
			fmt.Fprintf(a.Stdout, "  INCOMPLETE CHECKLIST: your identity could not decrypt [%s] — an authorized keyholder must review and rotate those environments' secrets too!\n",
				strings.Join(res.PendingRekeyEnvs, ", "))
		}
	}
	return nil
}

// collectUpstreamRotationChecklist scans current accessible files AND historical
// Git commits of affected sealed files (verifying each historical commit against
// `<rev>:.segel.toml`) and returns the sorted union of env variable names (keys
// only!) and non-env file paths that `removedFP` could ever have read.
func collectUpstreamRotationChecklist(repoRoot string, curCfg *config.Config, targetEnvs []string, removedFP string, loaded *crypto.LoadedIdentity, binding *crypto.TrustBinding, maxPayload int64) (envKeys []string, otherFiles []string) {
	var id *age.HybridIdentity
	if loaded != nil {
		id = loaded.Identity
	}
	keySet := make(map[string]struct{})
	fileSet := make(map[string]struct{})

	// Scan current on-disk files in targetEnvs (covers unborn HEAD, non-Git, and --allow-dirty!).
	for _, envName := range targetEnvs {
		fps, _ := curCfg.EnvFingerprints(envName)
		for _, f := range curCfg.Environments[envName].Files {
			if f.Kind != crypto.KindEnv {
				fileSet[f.Path] = struct{}{}
				continue
			}
			if id == nil {
				continue
			}
			inF, oerr := fsutil.OpenFileNoFollow(repoRoot, f.Path, os.O_RDONLY, 0)
			if oerr != nil {
				continue
			}
			sf, derr := crypto.Open(inF, id, maxPayload)
			_ = inF.Close()
			if derr != nil {
				if !errors.Is(derr, age.ErrIncorrectIdentity) {
					fileSet[f.Path+" (unverifiable envelope — rotate all keys in this file)"] = struct{}{}
				}
				continue
			}
			expected := crypto.ExpectedContext{
				RepoID:  curCfg.RepoID,
				Env:     envName,
				Path:    f.Path,
				Kind:    f.Kind,
				TokenID: curCfg.Environments[envName].TokenID,
				Rcpt:    fps,
			}
			if _, verr := crypto.VerifyContext(&sf.Header, expected); verr == nil {
				if entries, perr := dotenv.Parse(sf.Payload); perr == nil {
					for _, e := range entries {
						keySet[e.Key] = struct{}{}
					}
				}
			} else {
				fileSet[f.Path+" (unverifiable envelope — rotate all keys in this file)"] = struct{}{}
			}
			clear(sf.Payload)
		}
	}

	if id == nil || git.VerifyToplevelMatches(repoRoot) != nil {
		return sortedKeys(keySet), sortedKeys(fileSet)
	}

	// Walk commits that touched any affected file path (or current files) in Git history.
	targetEnvSet := make(map[string]struct{}, len(targetEnvs))
	for _, e := range targetEnvs {
		targetEnvSet[e] = struct{}{}
	}
	histCommits, err := git.FirstParentConfigHistory(repoRoot)
	if err != nil {
		return sortedKeys(keySet), sortedKeys(fileSet)
	}

	// Track all paths that ever belonged to targetEnvs while removedFP was authorized.
	pathSet := make(map[string]struct{})
	for _, envName := range targetEnvs {
		for _, f := range curCfg.Environments[envName].Files {
			pathSet[f.Path] = struct{}{}
		}
	}
	for _, ci := range histCommits {
		rawCfg, rerr := git.ReadFileAtRev(repoRoot, ci.SHA, config.ConfigFileName)
		if rerr != nil {
			continue
		}
		hCfg, derr := config.Decode(rawCfg)
		if derr != nil {
			continue
		}
		for envName := range targetEnvSet {
			fps, ferr := hCfg.EnvFingerprints(envName)
			if ferr != nil || !slices.Contains(fps, removedFP) {
				continue
			}
			for _, f := range hCfg.Environments[envName].Files {
				pathSet[f.Path] = struct{}{}
				if f.Kind != crypto.KindEnv {
					fileSet[f.Path] = struct{}{}
				}
			}
		}
	}

	for _, relPath := range sortedKeys(pathSet) {
		fileCommits, ferr := git.FileCommitHistory(repoRoot, relPath)
		if ferr != nil {
			continue
		}
		for _, ci := range fileCommits {
			rawCfg, rerr := git.ReadFileAtRev(repoRoot, ci.SHA, config.ConfigFileName)
			if rerr != nil {
				continue
			}
			hCfg, derr := config.Decode(rawCfg)
			if derr != nil {
				continue
			}
			envName, fcfg, found := hCfg.FindFile(relPath)
			if !found {
				continue
			}
			fps, fperr := hCfg.EnvFingerprints(envName)
			if fperr != nil || !slices.Contains(fps, removedFP) {
				continue
			}
			if err := authorizeAutoSnapshot(hCfg, envName, loaded, binding); err != nil {
				fileSet[fmt.Sprintf("%s at %s (unverifiable with automatic identity — rotate all keys in this file)", relPath, ci.SHA)] = struct{}{}
				continue
			}
			if _, ok := targetEnvSet[envName]; !ok {
				continue
			}
			if fcfg.Kind != crypto.KindEnv {
				fileSet[relPath] = struct{}{}
				continue
			}
			blob, berr := git.ReadFileAtRev(repoRoot, ci.SHA, relPath)
			if berr != nil {
				continue
			}
			sf, oerr := crypto.Open(bytes.NewReader(blob), id, maxPayload)
			if oerr != nil {
				if !errors.Is(oerr, age.ErrIncorrectIdentity) {
					fileSet[relPath+" (unverifiable envelope — rotate all keys in this file)"] = struct{}{}
				}
				continue
			}
			// Verify historical context against `<rev>:.segel.toml`!
			expected := crypto.ExpectedContext{
				RepoID:  hCfg.RepoID,
				Env:     envName,
				Path:    relPath,
				Kind:    fcfg.Kind,
				TokenID: hCfg.Environments[envName].TokenID,
				Rcpt:    fps,
			}
			if _, verr := crypto.VerifyContext(&sf.Header, expected); verr == nil {
				if entries, perr := dotenv.Parse(sf.Payload); perr == nil {
					for _, e := range entries {
						keySet[e.Key] = struct{}{}
					}
				}
			} else {
				fileSet[relPath+" (unverifiable envelope — rotate all keys in this file)"] = struct{}{}
			}
			clear(sf.Payload)
		}
	}

	return sortedKeys(keySet), sortedKeys(fileSet)
}

func (a *App) cmdRecipientList(args []string) error {
	fs := a.newFlagSet("recipient list")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("recipient list accepts no positional arguments")
	}

	_, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	names := make([]string, 0, len(cfg.Recipients))
	for name := range cfg.Recipients {
		names = append(names, name)
	}
	slices.Sort(names)

	fmt.Fprintf(a.Stdout, "%-20s %-10s %-26s %s\n", "NAME", "ROLE", "FINGERPRINT", "ENVIRONMENTS")
	for _, name := range names {
		entry := cfg.Recipients[name]
		fp := "(invalid)"
		if r, err := age.ParseHybridRecipient(entry.Key); err == nil {
			fp = crypto.ShortFingerprint(crypto.RecipientFingerprint(r))
		}
		var envs []string
		for _, envName := range envNames(cfg) {
			if slices.Contains(cfg.Environments[envName].Recipients, name) {
				envs = append(envs, envName)
			}
		}
		fmt.Fprintf(a.Stdout, "%-20s %-10s %-26s %s\n", name, entry.Role, fp, strings.Join(envs, ", "))
	}
	return nil
}

func (a *App) cmdRekey(args []string) error {
	fs := a.newFlagSet("rekey")
	var envName string
	var allEnvs, force, rotateToken, recoverTokenMismatch, confirmTokenRecovery, allowDirty bool
	fs.StringVarP(&envName, "env", "e", "", "target environment to rekey")
	fs.BoolVar(&allEnvs, "all", false, "rekey all environments")
	fs.BoolVar(&force, "force", false, "re-seal all files even if recipients already match")
	fs.BoolVar(&rotateToken, "rotate-token", false, "rotate env_token and re-seal all files in target env(s)")
	fs.BoolVar(&recoverTokenMismatch, "recover-token-mismatch", false, "recover legitimate historical mixed-token skew (requires --rotate-token)")
	fs.BoolVar(&confirmTokenRecovery, "confirm-token-recovery", false, "explicitly confirm historical token-skew recovery in non-TTY mode")
	fs.BoolVar(&allowDirty, "allow-dirty", false, "allow uncommitted modifications on target files")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("rekey accepts no positional arguments")
	}
	if envName != "" && allEnvs {
		return usageErr("-e/--env and --all are mutually exclusive")
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	var targetEnvs []string
	var resolved, source string
	if allEnvs {
		targetEnvs = envNames(cfg)
	} else {
		var rerr error
		resolved, source, rerr = resolveEnvNameWithSource(cfg, envName)
		if rerr != nil {
			return usageErr("%v", rerr)
		}
		targetEnvs = []string{resolved}
	}

	loaded, binding, err := a.loadIdentityForEnv(repoRoot, cfg, resolved, source != "CI_ENVIRONMENT_NAME")
	if err != nil {
		return err
	}

	res, err := tx.Execute(tx.ResealOptions{
		PreCommitCheck:       autoIdentityCheck(repoRoot, cfg, resolved, loaded, binding),
		RepoRoot:             repoRoot,
		OldConfig:            cfg,
		NewConfig:            cfg,
		TargetEnvs:           targetEnvs,
		Identity:             loaded.Identity,
		MaxPayloadBytes:      int64(a.Globals.MaxSize),
		Force:                force,
		RotateToken:          rotateToken,
		RecoverTokenMismatch: recoverTokenMismatch,
		ConfirmTokenRecovery: confirmTokenRecovery,
		AllowDirty:           allowDirty,
		Yes:                  a.Globals.Yes,
		ConfirmFunc:          a.confirmTTY,
		ErrWriter:            a.Stderr,
	})
	if err != nil {
		return mapErr(err)
	}
	if len(res.ResealedFiles) == 0 {
		fmt.Fprintln(a.Stdout, "All target files are already up to date (0 files re-sealed).")
		return nil
	}
	fmt.Fprintf(a.Stdout, "Re-sealed %d file(s) across [%s]", len(res.ResealedFiles), strings.Join(targetEnvs, ", "))
	if len(res.RotatedTokenEnvs) > 0 {
		fmt.Fprintf(a.Stdout, " (rotated env_token in [%s])", strings.Join(res.RotatedTokenEnvs, ", "))
	}
	fmt.Fprintln(a.Stdout, ".")
	return nil
}

func (a *App) cmdEnv(args []string) error {
	if len(args) == 0 {
		return usageErr("usage: segel env <rename|check-keys|sync-example> [flags] [args...]")
	}
	switch args[0] {
	case "rename":
		return a.cmdEnvRename(args[1:])
	case "check-keys":
		return a.cmdEnvCheckKeys(args[1:])
	case "sync-example":
		return a.cmdEnvSyncExample(args[1:])
	default:
		return usageErr("unknown env subcommand %q (expected rename, check-keys, or sync-example)", args[0])
	}
}

func (a *App) cmdEnvRename(args []string) error {
	fs := a.newFlagSet("env rename")
	var allowDirty bool
	fs.BoolVar(&allowDirty, "allow-dirty", false, "allow uncommitted modifications on target files")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 2 {
		return usageErr("usage: segel env rename <old> <new>")
	}
	oldName, newName := fs.Arg(0), fs.Arg(1)
	if oldName == newName {
		return usageErr("old and new environment names are identical (%q)", oldName)
	}

	repoRoot, oldCfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	envCfg, exists := oldCfg.Environments[oldName]
	if !exists {
		return fmt.Errorf("environment %q does not exist", oldName)
	}
	if _, dup := oldCfg.Environments[newName]; dup {
		return fmt.Errorf("environment %q already exists", newName)
	}

	newCfg, err := cloneConfig(oldCfg)
	if err != nil {
		return err
	}
	newCfg.Environments[newName] = envCfg
	delete(newCfg.Environments, oldName)
	if err := newCfg.Validate(); err != nil {
		return err
	}

	var id *age.HybridIdentity
	var check func() error
	if len(envCfg.Files) > 0 {
		loaded, binding, lerr := a.loadIdentityForEnv(repoRoot, oldCfg, oldName, true)
		if lerr != nil {
			return lerr
		}
		id = loaded.Identity
		check = autoIdentityCheck(repoRoot, oldCfg, oldName, loaded, binding)
	}

	res, err := tx.Execute(tx.ResealOptions{
		PreCommitCheck:  check,
		RepoRoot:        repoRoot,
		OldConfig:       oldCfg,
		NewConfig:       newCfg,
		TargetEnvs:      []string{newName},
		Identity:        id,
		MaxPayloadBytes: int64(a.Globals.MaxSize),
		AllowDirty:      allowDirty,
		Yes:             a.Globals.Yes,
		ConfirmFunc:     a.confirmTTY,
		ErrWriter:       a.Stderr,
		EnvRenameOld:    oldName,
		EnvRenameNew:    newName,
	})
	if err != nil {
		return mapErr(err)
	}
	fmt.Fprintf(a.Stdout, "Renamed environment %q -> %q (%d file(s) re-sealed).\n", oldName, newName, len(res.ResealedFiles))
	return nil
}

func selectTargetEnvs(cfg *config.Config, envCSV string, all bool) ([]string, error) {
	names := envNames(cfg)
	if all {
		return names, nil
	}
	if envCSV == "" {
		if len(names) == 1 {
			return names, nil
		}
		return nil, fmt.Errorf("specify --env <e1,e2> or --all (declared environments: %s)", strings.Join(names, ", "))
	}
	var out []string
	seen := make(map[string]struct{})
	for _, part := range strings.Split(envCSV, ",") {
		e := strings.TrimSpace(part)
		if e == "" {
			continue
		}
		if _, ok := cfg.Environments[e]; !ok {
			return nil, fmt.Errorf("unknown environment %q (declared: %s)", e, strings.Join(names, ", "))
		}
		if _, dup := seen[e]; !dup {
			seen[e] = struct{}{}
			out = append(out, e)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("--env specified no valid environments")
	}
	slices.Sort(out)
	return out, nil
}

func cloneConfig(cfg *config.Config) (*config.Config, error) {
	raw, err := config.MarshalCanonical(cfg)
	if err != nil {
		return nil, err
	}
	return config.Decode(raw)
}

func anyNonEmptyEnv(cfg *config.Config, envs []string) bool {
	for _, e := range envs {
		if len(cfg.Environments[e].Files) > 0 {
			return true
		}
	}
	return false
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
