package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"unicode/utf8"

	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/dotenv"
	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/tx"
	"golang.org/x/sys/unix"
)

type generateFlagValue struct {
	set bool
	raw string
}

func (*generateFlagValue) Type() string   { return "spec" }
func (*generateFlagValue) String() string { return "" } // Never expose raw input in flag help.

func (v *generateFlagValue) Set(raw string) error {
	if v.set {
		return errors.New("--generate may only be specified once")
	}
	if raw == "" {
		return errors.New("--generate requires a non-empty spec")
	}
	v.set, v.raw = true, raw
	return nil
}

const setUsage = "segel set <KEY> [-e <env>] [--file <path.segel>] [--stdin [--raw] | --generate <spec> [--overwrite]]"

func (a *App) cmdSet(args []string) error {
	fs := a.newFlagSet("set")
	var envFlag, fileFlag string
	var fromStdin, rawMode, overwrite bool
	var generate generateFlagValue
	fs.StringVarP(&envFlag, "env", "e", "", "target environment")
	fs.StringVar(&fileFlag, "file", "", "target sealed kind=env file (required when env has >1 .env files)")
	fs.BoolVar(&fromStdin, "stdin", false, "read secret value from stdin (required for multiline, large, or non-interactive input)")
	fs.BoolVar(&rawMode, "raw", false, "with --stdin, preserve exact bytes without stripping a trailing newline")
	fs.Var(&generate, "generate", "generate a secret without printing it: default (base64url:32), hex:N, base64url:N, base64:N (16..1024 bytes), alnum:N (22..1024 characters), or uuid (v4 identifier, 122 random bits)")
	fs.BoolVar(&overwrite, "overwrite", false, "with --generate, replace an existing key, including an empty one")
	fs.Usage = func() {
		fmt.Fprintf(a.Stderr, "Usage: %s\n\nOmit --stdin and --generate for a hidden prompt. Never pass secret values as arguments.\n\n", setUsage)
		fs.PrintDefaults()
	}
	if help, err := parseFlags(fs, args); err != nil {
		// Never return raw pflag error text (it echoes unknown shorthand flags like
		// `-sk_live_...` or `--stdin=<secret>`, leaking a secret starting with '-').
		return usageErr("invalid flags or arguments for `segel set` (run `segel set --help`; never pass secret values as CLI arguments or flags)")
	} else if help {
		return nil
	}
	var genSpec crypto.GenerateSpec
	if generate.set {
		if fs.Changed("stdin") || fs.Changed("raw") {
			return usageErr("--generate cannot be used with --stdin or --raw")
		}
		var err error
		genSpec, err = crypto.ParseGenerateSpec(generate.raw)
		if err != nil {
			return usageErr("%v", err)
		}
	} else if fs.Changed("overwrite") {
		return usageErr("--overwrite is only valid with --generate")
	}
	if rawMode && !fromStdin {
		return usageErr("--raw is only valid with --stdin")
	}

	// Reject missing args, extra positional args, or KEY=VALUE WITHOUT ever echoing the rejected arg!
	if fs.NArg() != 1 {
		return usageErr("usage: %s (never pass secret values as CLI arguments)", setUsage)
	}
	rawKeyArg := fs.Arg(0)
	if strings.ContainsRune(rawKeyArg, '=') {
		return usageErr("refusing KEY=VALUE on command line (leaks secret to shell history and ps aux); pass only <KEY> and use the hidden TTY prompt, --stdin, or --generate <spec>")
	}
	key := rawKeyArg
	if !dotenv.ValidKey(key) {
		return usageErr("invalid environment variable name (must match ^[A-Za-z_][A-Za-z0-9_]*$)")
	}
	// Fast-fail --stdin on a TTY before prompting for identity passphrase or decrypting.
	if fromStdin {
		if f, ok := a.Stdin.(*os.File); ok && isTerminalFD(int(f.Fd())) {
			return usageErr("refusing --stdin when stdin is a terminal (would echo secret); omit --stdin for hidden TTY prompt or pipe input")
		}
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	// Fast-fail dangerous key check before prompting!
	setKeys := []dotenv.Entry{{Key: key}}
	if err := dotenv.ValidateKeysForConsumption(setKeys, cfg.Run.AllowDangerousEnv); err != nil {
		return err
	}

	envName, targetRel, implicitSrc, err := a.resolveWriteEnvAndFile(repoRoot, cfg, envFlag, fileFlag, true)
	if err != nil {
		return err
	}
	if implicitSrc != "" {
		fmt.Fprintf(a.Stderr, "Using env=%s (%s), file=%s\n", envName, implicitSrc, targetRel)
	}

	// Load identity BEFORE prompting for the secret value and BEFORE acquiring the repo lock!
	loaded, binding, err := a.loadIdentityForEnv(repoRoot, cfg, envName, true)
	if err != nil {
		return err
	}

	// Pre-flight decrypt & verify target file so non-recipients and PENDING REKEY
	// fail fast BEFORE making the user type or paste a secret!
	preFPs, err := cfg.EnvFingerprints(envName)
	if err != nil {
		return err
	}
	expected := crypto.ExpectedContext{
		RepoID:  cfg.RepoID,
		Env:     envName,
		Path:    targetRel,
		Kind:    crypto.KindEnv,
		TokenID: cfg.Environments[envName].TokenID,
		Rcpt:    preFPs,
	}
	if err := a.preflightSet(repoRoot, expected, loaded, key, generate.set && !overwrite); err != nil {
		return err
	}

	// Read user input before locking. Generated values wait for the locked checks.
	var valBytes []byte
	if !generate.set {
		if fromStdin {
			valBytes, err = a.readSecretFromStdin(rawMode)
			if err != nil {
				return err
			}
		} else {
			valBytes, err = a.readConfirmedSecretTTY(key, envName, targetRel)
			if err != nil {
				return cryptoErr(err)
			}
		}
		defer clear(valBytes)
		if bytes.IndexByte(valBytes, 0) >= 0 {
			return fmt.Errorf("value for %q contains NUL byte (forbidden)", key)
		}
		if !utf8.Valid(valBytes) {
			return fmt.Errorf("value for %q is not valid UTF-8", key)
		}
	}

	// Acquire repo lock AFTER reading user input, reload .segel.toml, and perform
	// the full verify -> sibling check -> mutate -> seal -> atomic write cleanly!
	lk, err := tx.LockRepo(repoRoot)
	if err != nil {
		return fmt.Errorf("acquire repo lock: %w", err)
	}
	defer func() { _ = lk.Release() }()

	curCfg, err := config.LoadFromRoot(repoRoot)
	if err != nil {
		return err
	}
	if err := revalidateAutoIdentity(repoRoot, curCfg, envName, loaded, binding); err != nil {
		return err
	}
	if err := dotenv.ValidateKeysForConsumption(setKeys, curCfg.Run.AllowDangerousEnv); err != nil {
		return err
	}
	curEnv, curFC, found := curCfg.FindFile(targetRel)
	if !found || curEnv != envName || curFC.Kind != crypto.KindEnv {
		return fmt.Errorf("%q is no longer declared as kind=env in environment %q", targetRel, envName)
	}
	curFPs, err := curCfg.EnvFingerprints(envName)
	if err != nil {
		return err
	}
	recipients, err := curCfg.EnvRecipients(envName)
	if err != nil {
		return err
	}

	// Decrypt & verify ALL kind=env files in env under lock to check PENDING REKEY
	// and prevent creating cross-file duplicate keys!
	var targetHash [32]byte
	var targetSF *crypto.SealedFile
	var targetDiff crypto.RcptDiff
	defer func() {
		if targetSF != nil {
			clear(targetSF.Payload)
		}
	}()

	for _, f := range curCfg.Environments[envName].Files {
		if f.Kind != crypto.KindEnv {
			continue
		}
		h, sf, oerr := hashAndOpenRootFile(repoRoot, f.Path, loaded.Identity, int64(a.Globals.MaxSize))
		if oerr != nil {
			return mapErr(fmt.Errorf("decrypt %s: %w", f.Path, oerr))
		}
		diff, verr := crypto.VerifyContext(&sf.Header, crypto.ExpectedContext{
			RepoID:  curCfg.RepoID,
			Env:     envName,
			Path:    f.Path,
			Kind:    f.Kind,
			TokenID: curCfg.Environments[envName].TokenID,
			Rcpt:    curFPs,
		})
		if verr != nil {
			clear(sf.Payload)
			return cryptoErr(fmt.Errorf("verify %s: %w", f.Path, verr))
		}
		if len(diff.Removed) > 0 {
			clear(sf.Payload)
			return fmt.Errorf("environment %q has pending recipient removal(s) on %s; run `segel rekey -e %s` first", envName, f.Path, envName)
		}
		if f.Path == targetRel {
			targetHash = h
			targetSF = sf
			targetDiff = diff
			continue
		}
		// Check sibling file does not already define `key`.
		sibEntries, perr := dotenv.Parse(sf.Payload)
		clear(sf.Payload)
		if perr != nil {
			return fmt.Errorf("parse sibling %s: %w", f.Path, perr)
		}
		for _, e := range sibEntries {
			if e.Key == key {
				return fmt.Errorf("key %q already exists in sibling file %s (use --file %s to update it there; duplicate keys across files in env %q are forbidden)", key, f.Path, f.Path, envName)
			}
		}
	}
	if targetSF == nil {
		return fmt.Errorf("target file %q not found in environment %q", targetRel, envName)
	}

	if generate.set {
		// Another writer may have created the key since pre-flight.
		if err := checkGenerateTarget(targetSF.Payload, key, targetRel, overwrite); err != nil {
			return err
		}
		valBytes, err = crypto.GenerateSecret(genSpec)
		if err != nil {
			return cryptoErr(err)
		}
		defer clear(valBytes)
	}

	updated, warnDollar, changed, err := dotenv.SetKey(targetSF.Payload, key, string(valBytes))
	if err != nil {
		return err
	}
	if changed {
		defer clear(updated)
	}
	if !changed && !targetDiff.Changed() {
		fmt.Fprintf(a.Stdout, "No changes made (%s already has that value in %s).\n", key, targetRel)
		return nil
	}
	if warnDollar {
		fmt.Fprintf(a.Stderr, "segel: warning: key %q was double-quoted (contains single quote or CR) and contains '$' — Docker Compose may interpolate '$'\n", key)
	}

	// Enforce --max-size BEFORE sealing so we never produce an unopenable .segel file!
	if int64(len(updated)) > int64(a.Globals.MaxSize) {
		return cryptoErr(fmt.Errorf("%w: updated %s would be %d bytes (limit %d; pass --max-size to raise cap)",
			crypto.ErrPayloadTooLarge, targetRel, len(updated), int64(a.Globals.MaxSize)))
	}

	if err := a.confirmRecipientDrift(targetRel, targetSF.Header.Rcpt, curFPs); err != nil {
		return err
	}

	newCT, err := crypto.Seal(crypto.Header{
		RepoID:   curCfg.RepoID,
		Env:      envName,
		Path:     targetRel,
		Kind:     crypto.KindEnv,
		EnvToken: targetSF.Header.EnvToken,
	}, updated, recipients)
	if err != nil {
		return cryptoErr(err)
	}
	insp, err := crypto.InspectCiphertext(bytes.NewReader(newCT), int64(len(newCT)))
	if err != nil {
		return cryptoErr(fmt.Errorf("verify sealed ciphertext: %w", err))
	}
	if insp.StanzaCount != len(recipients) {
		return fmt.Errorf("sealed stanza count %d != expected %d", insp.StanzaCount, len(recipients))
	}

	// Guard against concurrent non-segel writers (e.g. `git pull`) between decrypt and write!
	postHash, err := hashRootFileNoFollow(repoRoot, targetRel)
	if err != nil {
		return err
	}
	if postHash != targetHash {
		return fmt.Errorf("%s changed concurrently on disk before commit; aborting overwrite", targetRel)
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := fsutil.WriteAtomicRoot(root, repoRoot, targetRel, newCT, 0644); err != nil {
		return err
	}
	if generate.set {
		fmt.Fprintf(a.Stdout, "Generated and set %s in %s (%s).\n", key, targetRel, genSpec.Canonical)
	} else {
		fmt.Fprintf(a.Stdout, "Set %s in %s (env=%s).\n", key, targetRel, envName)
	}
	return nil
}

// Keep the decrypted pre-flight payload only until verification completes.
func (a *App) preflightSet(repoRoot string, expected crypto.ExpectedContext, loaded *crypto.LoadedIdentity, key string, requireNew bool) error {
	_, preSF, err := hashAndOpenRootFile(repoRoot, expected.Path, loaded.Identity, int64(a.Globals.MaxSize))
	if err != nil {
		return mapErr(fmt.Errorf("pre-flight decrypt %s: %w", expected.Path, err))
	}
	defer clear(preSF.Payload)
	preDiff, err := crypto.VerifyContext(&preSF.Header, expected)
	if err != nil {
		return cryptoErr(err)
	}
	if len(preDiff.Removed) > 0 {
		return fmt.Errorf("environment %q has pending recipient removal(s) on %s; run `segel rekey -e %s` first so env_token is rotated before setting keys", expected.Env, expected.Path, expected.Env)
	}
	if requireNew {
		return checkGenerateTarget(preSF.Payload, key, expected.Path, false)
	}
	return nil
}

func checkGenerateTarget(payload []byte, key, path string, overwrite bool) error {
	entries, err := dotenv.Parse(payload)
	if err != nil {
		return fmt.Errorf("parse %s: %w", path, err)
	}
	if !overwrite {
		for _, entry := range entries {
			if entry.Key == key {
				return fmt.Errorf("key %q already exists in %s (use --overwrite to replace it)", key, path)
			}
		}
	}
	return nil
}

func (a *App) cmdUnset(args []string) error {
	fs := a.newFlagSet("unset")
	var envFlag, fileFlag string
	fs.StringVarP(&envFlag, "env", "e", "", "target environment")
	fs.StringVar(&fileFlag, "file", "", "target sealed kind=env file (optional; auto-discovers across env when omitted)")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 1 {
		return usageErr("usage: segel unset <KEY> [-e <env>] [--file <path.segel>]")
	}
	key := fs.Arg(0)
	if !dotenv.ValidKey(key) {
		return usageErr("invalid environment variable name (must match ^[A-Za-z_][A-Za-z0-9_]*$)")
	}
	// Note: unset intentionally does NOT reject IsDangerousKey so operators can remove
	// an accidentally sealed dangerous variable (e.g. PATH / LD_PRELOAD).

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	envName, explicitRel, implicitSrc, err := a.resolveWriteEnvAndFile(repoRoot, cfg, envFlag, fileFlag, false)
	if err != nil {
		return err
	}
	if implicitSrc != "" {
		fmt.Fprintf(a.Stderr, "Using env=%s (%s)\n", envName, implicitSrc)
	}

	// Load identity BEFORE acquiring repo lock!
	loaded, binding, err := a.loadIdentityForEnv(repoRoot, cfg, envName, true)
	if err != nil {
		return err
	}

	lk, err := tx.LockRepo(repoRoot)
	if err != nil {
		return fmt.Errorf("acquire repo lock: %w", err)
	}
	defer func() { _ = lk.Release() }()

	curCfg, err := config.LoadFromRoot(repoRoot)
	if err != nil {
		return err
	}
	if err := revalidateAutoIdentity(repoRoot, curCfg, envName, loaded, binding); err != nil {
		return err
	}
	if _, ok := curCfg.Environments[envName]; !ok {
		return fmt.Errorf("environment %q no longer exists in %s", envName, config.ConfigFileName)
	}
	curFPs, err := curCfg.EnvFingerprints(envName)
	if err != nil {
		return err
	}
	recipients, err := curCfg.EnvRecipients(envName)
	if err != nil {
		return err
	}

	type candidate struct {
		relPath string
		hash    [32]byte
		sf      *crypto.SealedFile
		diff    crypto.RcptDiff
	}
	var matches []candidate
	defer func() {
		for i := range matches {
			if matches[i].sf != nil {
				clear(matches[i].sf.Payload)
			}
		}
	}()

	var scanFiles []config.FileConfig
	if explicitRel != "" {
		eName, fc, ok := curCfg.FindFile(explicitRel)
		if !ok || eName != envName || fc.Kind != crypto.KindEnv {
			return fmt.Errorf("%q is not declared as kind=env in environment %q", explicitRel, envName)
		}
		scanFiles = []config.FileConfig{fc}
	} else {
		for _, f := range curCfg.Environments[envName].Files {
			if f.Kind == crypto.KindEnv {
				scanFiles = append(scanFiles, f)
			}
		}
		if len(scanFiles) == 0 {
			return fmt.Errorf("environment %q has no kind=env sealed files", envName)
		}
	}

	for _, f := range scanFiles {
		h, sf, oerr := hashAndOpenRootFile(repoRoot, f.Path, loaded.Identity, int64(a.Globals.MaxSize))
		if oerr != nil {
			return mapErr(fmt.Errorf("decrypt %s: %w", f.Path, oerr))
		}
		diff, verr := crypto.VerifyContext(&sf.Header, crypto.ExpectedContext{
			RepoID:  curCfg.RepoID,
			Env:     envName,
			Path:    f.Path,
			Kind:    f.Kind,
			TokenID: curCfg.Environments[envName].TokenID,
			Rcpt:    curFPs,
		})
		if verr != nil {
			clear(sf.Payload)
			return cryptoErr(fmt.Errorf("verify %s: %w", f.Path, verr))
		}
		if len(diff.Removed) > 0 {
			clear(sf.Payload)
			return fmt.Errorf("environment %q has pending recipient removal(s) on %s; run `segel rekey -e %s` first", envName, f.Path, envName)
		}
		entries, perr := dotenv.Parse(sf.Payload)
		if perr != nil {
			clear(sf.Payload)
			return fmt.Errorf("parse %s: %w", f.Path, perr)
		}
		hasKey := false
		for _, e := range entries {
			if e.Key == key {
				hasKey = true
				break
			}
		}
		if hasKey {
			matches = append(matches, candidate{relPath: f.Path, hash: h, sf: sf, diff: diff})
		} else {
			clear(sf.Payload)
		}
	}

	if len(matches) == 0 {
		return fmt.Errorf("key %q not found in environment %q", key, envName)
	}
	if len(matches) > 1 {
		paths := make([]string, len(matches))
		for i, m := range matches {
			paths[i] = m.relPath
		}
		return fmt.Errorf("key %q exists in multiple files in environment %q (%s); specify --file <path.segel> to resolve the duplicate", key, envName, strings.Join(paths, ", "))
	}

	chosen := matches[0]
	updated, found, err := dotenv.UnsetKey(chosen.sf.Payload, key)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("key %q not found in %s", key, chosen.relPath)
	}
	defer clear(updated)

	if err := a.confirmRecipientDrift(chosen.relPath, chosen.sf.Header.Rcpt, curFPs); err != nil {
		return err
	}

	newCT, err := crypto.Seal(crypto.Header{
		RepoID:   curCfg.RepoID,
		Env:      envName,
		Path:     chosen.relPath,
		Kind:     crypto.KindEnv,
		EnvToken: chosen.sf.Header.EnvToken,
	}, updated, recipients)
	if err != nil {
		return cryptoErr(err)
	}
	insp, err := crypto.InspectCiphertext(bytes.NewReader(newCT), int64(len(newCT)))
	if err != nil {
		return cryptoErr(fmt.Errorf("verify sealed ciphertext: %w", err))
	}
	if insp.StanzaCount != len(recipients) {
		return fmt.Errorf("sealed stanza count %d != expected %d", insp.StanzaCount, len(recipients))
	}

	postHash, err := hashRootFileNoFollow(repoRoot, chosen.relPath)
	if err != nil {
		return err
	}
	if postHash != chosen.hash {
		return fmt.Errorf("%s changed concurrently on disk before commit; aborting overwrite", chosen.relPath)
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	if err := fsutil.WriteAtomicRoot(root, repoRoot, chosen.relPath, newCT, 0644); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Unset %s from %s (env=%s).\n", key, chosen.relPath, envName)
	return nil
}

func (a *App) cmdGet(args []string) error {
	fs := a.newFlagSet("get")
	var envFlag, fileFlag string
	var rawMode bool
	fs.StringVarP(&envFlag, "env", "e", "", "target environment")
	fs.StringVar(&fileFlag, "file", "", "specific sealed kind=env file to read")
	fs.BoolVar(&rawMode, "raw", false, "print exact raw value bytes without trailing newline")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 1 {
		return usageErr("usage: segel get <KEY> [-e <env>] [--file <path.segel>] [--raw]")
	}
	key := fs.Arg(0)
	if !dotenv.ValidKey(key) {
		return usageErr("invalid environment variable name (must match ^[A-Za-z_][A-Za-z0-9_]*$)")
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	var extraFiles []string
	if fileFlag != "" {
		extraFiles = []string{fileFlag}
	}
	targets, loaded, err := a.loadEnvTargets(repoRoot, cfg, envFlag, extraFiles)
	if err != nil {
		return err
	}
	entries, err := a.decryptAndParseEnvEntries(repoRoot, cfg, targets, loaded)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.Key == key {
			if rawMode {
				_, err = io.WriteString(a.Stdout, e.Value)
			} else {
				_, err = fmt.Fprintln(a.Stdout, e.Value)
			}
			return err
		}
	}
	return fmt.Errorf("key %q not found", key)
}

// resolveWriteEnvAndFile resolves the target environment and file for mutating
// commands (`set` / `unset`), deliberately ignoring CI_ENVIRONMENT_NAME so CI
// environment defaults can never silently redirect a write!
func (a *App) resolveWriteEnvAndFile(repoRoot string, cfg *config.Config, envFlag, fileFlag string, requireFile bool) (envName, relPath, implicitSource string, err error) {
	if fileFlag != "" {
		rel, rerr := a.resolveRepoRelPath(repoRoot, fileFlag)
		if rerr != nil {
			return "", "", "", rerr
		}
		foundEnv, fcfg, found := cfg.FindFile(rel)
		if !found {
			return "", "", "", fmt.Errorf("--file %q is not declared in %s", rel, config.ConfigFileName)
		}
		if fcfg.Kind != crypto.KindEnv {
			return "", "", "", fmt.Errorf("--file %q has kind=%q (expected kind=env)", rel, fcfg.Kind)
		}
		if envFlag != "" && foundEnv != envFlag {
			return "", "", "", fmt.Errorf("--file %q belongs to environment %q, not -e %q", rel, foundEnv, envFlag)
		}
		return foundEnv, rel, "", nil
	}

	names := envNames(cfg)
	switch {
	case envFlag != "":
		if _, ok := cfg.Environments[envFlag]; !ok {
			return "", "", "", usageErr("unknown environment %q (declared: %s)", envFlag, strings.Join(names, ", "))
		}
		envName = envFlag
	case strings.TrimSpace(os.Getenv("SEGEL_ENV")) != "":
		env := strings.TrimSpace(os.Getenv("SEGEL_ENV"))
		if _, ok := cfg.Environments[env]; !ok {
			return "", "", "", usageErr("SEGEL_ENV=%q is not a declared environment (declared: %s)", env, strings.Join(names, ", "))
		}
		envName = env
		implicitSource = "from SEGEL_ENV"
	case len(names) == 1:
		envName = names[0]
	default:
		return "", "", "", usageErr("multiple environments declared (%s); specify -e <env> or set SEGEL_ENV (CI_ENVIRONMENT_NAME is ignored for writes)", strings.Join(names, ", "))
	}

	var envFiles []string
	for _, f := range cfg.Environments[envName].Files {
		if f.Kind == crypto.KindEnv {
			envFiles = append(envFiles, f.Path)
		}
	}
	if len(envFiles) == 0 {
		return "", "", "", fmt.Errorf("environment %q has no kind=env sealed files (use `segel seal` to create the first file)", envName)
	}
	if len(envFiles) == 1 {
		return envName, envFiles[0], implicitSource, nil
	}
	if requireFile {
		return "", "", "", usageErr("environment %q has multiple kind=env files (%s); specify --file <path.segel>", envName, strings.Join(envFiles, ", "))
	}
	return envName, "", implicitSource, nil
}

func (a *App) readSecretFromStdin(rawMode bool) ([]byte, error) {
	// Refuse --stdin when fd 0 is a TTY (otherwise the typed secret would echo visibly!).
	if f, ok := a.Stdin.(*os.File); ok {
		if isTerminalFD(int(f.Fd())) {
			return nil, usageErr("refusing --stdin when stdin is a terminal (would echo secret); omit --stdin for hidden TTY prompt or pipe input")
		}
	}
	maxRead := int64(a.Globals.MaxSize)
	// Allow +2 bytes before trimming one trailing "\r\n" so an exact MaxSize payload piped with echo succeeds.
	limit := maxRead + 2
	if rawMode {
		limit = maxRead
	}
	data, err := io.ReadAll(io.LimitReader(a.Stdin, limit+1))
	if err != nil {
		return nil, fmt.Errorf("read secret from stdin: %w", err)
	}
	if int64(len(data)) > limit {
		clear(data)
		return nil, cryptoErr(fmt.Errorf("%w: stdin value exceeds --max-size (%d bytes)", crypto.ErrPayloadTooLarge, maxRead))
	}
	if !rawMode {
		if bytes.HasSuffix(data, []byte("\r\n")) {
			data = data[:len(data)-2]
		} else if bytes.HasSuffix(data, []byte("\n")) {
			data = data[:len(data)-1]
		}
	}
	if int64(len(data)) > maxRead {
		clear(data)
		return nil, cryptoErr(fmt.Errorf("%w: stdin value exceeds --max-size (%d bytes)", crypto.ErrPayloadTooLarge, maxRead))
	}
	return data, nil
}

func (a *App) readConfirmedSecretTTY(key, envName, relPath string) ([]byte, error) {
	promptFn := a.secretPromptFunc
	if promptFn == nil {
		promptFn = crypto.ReadSecretValueTTY
	}
	v1, err := promptFn(fmt.Sprintf("Enter value for %s (env=%s, file=%s): ", key, envName, relPath))
	if err != nil {
		return nil, err
	}
	if len(v1) == 0 {
		clear(v1)
		return nil, errors.New("empty value rejected on TTY prompt (use `printf '' | segel set <KEY> --stdin --raw` if intentionally setting an empty value)")
	}
	v2, err := promptFn(fmt.Sprintf("Confirm value for %s: ", key))
	if err != nil {
		clear(v1)
		return nil, err
	}
	defer clear(v2)
	if !bytes.Equal(v1, v2) {
		clear(v1)
		return nil, errors.New("entered values do not match")
	}
	return v1, nil
}

func isTerminalFD(fd int) bool {
	_, err := unix.IoctlGetTermios(fd, ioctlTermiosProbe)
	return err == nil
}
