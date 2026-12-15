package cli

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"

	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/dotenv"
	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/git"
	"github.com/kairxa/segel/internal/proc"
)

func (a *App) cmdRun(args []string) error {
	fs := a.newFlagSet("run")
	// SetInterspersed(false) ensures flags belonging to `<cmd>` are never parsed by segel!
	fs.SetInterspersed(false)
	var envFlag string
	var extraFiles, inject []string
	var override, strictFlag, consumeIdentity bool
	fs.StringVarP(&envFlag, "env", "e", "", "environment to decrypt")
	fs.StringArrayVar(&extraFiles, "file", nil, "explicit sealed .env file(s) to load (may be repeated; literal filenames)")
	fs.StringArrayVar(&inject, "inject", nil, "add only this sealed `KEY` (repeat for more, default all). All inputs are checked and inherited variables remain")
	fs.BoolVar(&override, "override", false, "let sealed secrets override existing process env vars")
	fs.BoolVar(&strictFlag, "strict", false, "fail if an inherited variable shadows a selected sealed key (default in CI unless --override)")
	fs.BoolVar(&consumeIdentity, "consume-identity", false, "wipe & unlink SEGEL_IDENTITY_FILE before execve (only valid with SEGEL_IDENTITY_FILE)")

	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if strictFlag && override {
		return usageErr("--strict and --override are mutually exclusive")
	}
	requested, err := parseInjectKeys(inject)
	if err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return usageErr("usage: segel run [-e <env>] [--file <path.segel>...] [--inject KEY]... [--override] [--strict] [--consume-identity] -- <cmd> [args...]")
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}

	targets, source, targetErr := a.resolveEnvTargets(repoRoot, cfg, envFlag, extraFiles)
	if targetErr != nil && !consumeIdentity {
		return targetErr
	}
	if consumeIdentity && os.Getenv("SEGEL_IDENTITY_FILE") == "" {
		return cryptoErr(errors.New("--consume-identity requires SEGEL_IDENTITY_FILE"))
	}
	allowAuto := !consumeIdentity && source != "CI_ENVIRONMENT_NAME"
	loaded, _, err := a.loadIdentityForEnv(repoRoot, cfg, singleTargetEnv(targets), allowAuto)
	if err != nil {
		return err
	}

	// Validate --consume-identity BEFORE doing anything else (fail closed!),
	// and ensure the identity file is wiped & unlinked on EVERY exit path once
	// validated so pre-exec errors (denylist, shadow, decrypt) don't leave it behind.
	consumed := false
	consumeNow := func() error {
		if !consumeIdentity || consumed {
			return nil
		}
		consumed = true
		return fsutil.WipeAndRemoveFile(loaded.Path)
	}
	if consumeIdentity {
		if loaded.Source != crypto.SourceEnvFile || loaded.Path == "" {
			return cryptoErr(errors.New("--consume-identity is ONLY allowed when identity is loaded from SEGEL_IDENTITY_FILE (never removes ~/.config/segel/identity.key or --identity files)"))
		}
		if loaded.IsDevFD {
			return cryptoErr(errors.New("--consume-identity cannot unlink /dev/fd or /proc/self/fd descriptor paths"))
		}
		defer func() {
			_ = consumeNow()
		}()
	}

	if targetErr != nil {
		return targetErr
	}
	entries, err := a.decryptAndParseEnvEntries(repoRoot, cfg, targets, loaded)
	if err != nil {
		return err
	}
	entries, err = selectEnvEntries(entries, requested, cfg.Run.AllowDangerousEnv)
	if err != nil {
		return err
	}

	// Build clean child environment: clone os.Environ(), strip SEGEL_KEY & SEGEL_IDENTITY_FILE!
	baseEnv := os.Environ()
	envMap := make(map[string]string, len(baseEnv)+len(entries))
	order := make([]string, 0, len(baseEnv)+len(entries))
	for _, kv := range baseEnv {
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if dotenv.IsReservedIdentityKey(k) {
			continue
		}
		if _, exists := envMap[k]; !exists {
			order = append(order, k)
		}
		envMap[k] = v
	}

	// Precedence: existing process env (os.LookupEnv, including empty "") wins unless --override.
	var shadowed []string
	for _, e := range entries {
		if _, existsInProc := os.LookupEnv(e.Key); existsInProc {
			if override {
				if _, inMap := envMap[e.Key]; !inMap {
					order = append(order, e.Key)
				}
				envMap[e.Key] = e.Value
			} else {
				shadowed = append(shadowed, e.Key)
			}
			continue
		}
		if _, inMap := envMap[e.Key]; !inMap {
			order = append(order, e.Key)
		}
		envMap[e.Key] = e.Value
	}

	effectiveStrict := strictFlag || (IsCI() && !override)
	if len(shadowed) > 0 {
		slices.Sort(shadowed)
		scope := ""
		if requested != nil {
			scope = "selected "
		}
		if effectiveStrict {
			return fmt.Errorf("refusing to run: existing environment variables shadow %ssealed secrets: %s (unset them or pass --override explicitly)", scope, strings.Join(shadowed, ", "))
		}
		fmt.Fprintf(a.Stderr, "segel: warning: existing process environment shadows %ssealed keys (kept existing values; pass --override to replace): %s\n", scope, strings.Join(shadowed, ", "))
	}

	childEnv := make([]string, 0, len(order))
	for _, k := range order {
		childEnv = append(childEnv, k+"="+envMap[k])
	}

	// Resolve binary path first so exit code 126/127 is preserved on failure
	// (the deferred consumeNow still wipes SEGEL_IDENTITY_FILE on error, ignoring
	// wipe errors to preserve 126/127), then explicitly consume before execve so
	// any wipe/unlink failure aborts execution.
	binPath, exitCode, err := proc.ResolveCommand(cmdArgs[0], envMap["PATH"])
	if err != nil {
		return &ExitError{Code: exitCode, Err: err}
	}

	// Consume SEGEL_IDENTITY_FILE explicitly before execve (returning error if wipe/unlink fails).
	if err := consumeNow(); err != nil {
		return fmt.Errorf("failed to consume SEGEL_IDENTITY_FILE %q before exec: %w", loaded.Path, err)
	}

	// Clear identity reference before execve (proc.Exec restores RLIMIT_CORE & resets signals).
	loaded.Identity = nil

	if code, err := proc.Exec(binPath, cmdArgs, childEnv, a.OrigCore); err != nil {
		return &ExitError{Code: code, Err: err}
	}
	return nil
}

func selectEnvEntries(entries []dotenv.Entry, requested map[string]struct{}, allowDangerous []string) ([]dotenv.Entry, error) {
	if err := dotenv.ValidateKeysForConsumption(entries, allowDangerous); err != nil {
		if requested != nil {
			return nil, fmt.Errorf("--inject checks all loaded keys before selection: %w", err)
		}
		return nil, err
	}
	// ParseMultiple guarantees unique keys. Match against sealed inputs only,
	// before inherited variables can satisfy or shadow a requested name.
	if requested != nil {
		selected := make([]dotenv.Entry, 0, len(requested))
		for _, e := range entries {
			if _, ok := requested[e.Key]; ok {
				selected = append(selected, e)
				delete(requested, e.Key)
			}
		}
		if len(requested) != 0 {
			return nil, fmt.Errorf("--inject keys missing from sealed inputs: %s", strings.Join(slices.Sorted(maps.Keys(requested)), ", "))
		}
		entries = selected
	}

	return entries, nil
}

func parseInjectKeys(names []string) (map[string]struct{}, error) {
	if len(names) == 0 {
		return nil, nil
	}
	keys := make(map[string]struct{}, len(names))
	for i, name := range names {
		// A mistaken KEY=value argument must never appear in diagnostics.
		if !dotenv.ValidKey(name) {
			return nil, usageErr("invalid --inject #%d: repeat --inject KEY for each literal variable name (no values, commas or patterns)", i+1)
		}
		if dotenv.IsReservedIdentityKey(name) {
			return nil, usageErr("--inject #%d names a reserved Segel identity variable", i+1)
		}
		if _, dup := keys[name]; dup {
			return nil, usageErr("--inject #%d repeats a variable name", i+1)
		}
		keys[name] = struct{}{}
	}
	return keys, nil
}

func (a *App) cmdExport(args []string) error {
	fs := a.newFlagSet("export")
	var envFlag, formatStr, outPath string
	var extraFiles []string
	var force bool
	fs.StringVarP(&envFlag, "env", "e", "", "environment to export")
	fs.StringArrayVar(&extraFiles, "file", nil, "explicit sealed .env file(s) to export (may be repeated)")
	fs.StringVar(&formatStr, "format", "dotenv", "output format: dotenv, shell, or json")
	fs.StringVarP(&outPath, "out", "o", "", "output file path (0600 atomic write; refuses tracked/unignored paths inside git repo)")
	fs.BoolVar(&force, "force", false, "allow writing to a tracked or unignored path inside the git repo")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("export accepts no positional arguments")
	}
	// Validate --format upfront before loading identity / prompting for passphrase!
	switch strings.ToLower(formatStr) {
	case "dotenv", "env", "shell", "sh", "json":
	default:
		return usageErr("invalid --format %q (expected dotenv, shell, or json)", formatStr)
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	targets, loaded, err := a.loadEnvTargets(repoRoot, cfg, envFlag, extraFiles)
	if err != nil {
		return err
	}

	entries, err := a.decryptAndParseEnvEntries(repoRoot, cfg, targets, loaded)
	if err != nil {
		return err
	}
	if err := dotenv.ValidateKeysForConsumption(entries, cfg.Run.AllowDangerousEnv); err != nil {
		return err
	}

	var output []byte
	switch strings.ToLower(formatStr) {
	case "dotenv", "env":
		s, warnings := dotenv.FormatDotenv(entries)
		for _, w := range warnings {
			fmt.Fprintf(a.Stderr, "segel: warning: %s\n", w)
		}
		output = []byte(s)
	case "shell", "sh":
		s, ferr := dotenv.FormatShell(entries)
		if ferr != nil {
			return ferr
		}
		output = []byte(s)
	case "json":
		js, ferr := dotenv.FormatJSON(entries)
		if ferr != nil {
			return ferr
		}
		output = js
	default:
		return usageErr("invalid --format %q (expected dotenv, shell, or json)", formatStr)
	}
	defer clear(output)

	if outPath != "" {
		if !force {
			unsafe, reason, serr := git.IsTrackedOrUnignored(repoRoot, outPath)
			if serr != nil {
				return fmt.Errorf("check gitignore safety for %q: %w", outPath, serr)
			}
			if unsafe {
				return fmt.Errorf("refusing to export plaintext to %q: %s (add to .gitignore or pass --force)", outPath, reason)
			}
		}
		if err := fsutil.WriteAtomicExternal(outPath, output, 0600); err != nil {
			return err
		}
		fmt.Fprintf(a.Stderr, "Exported %d variable(s) to %s (0600)\n", len(entries), outPath)
		return nil
	}

	_, err = a.Stdout.Write(output)
	return err
}

type envTarget struct {
	envName string
	relPath string
	kind    crypto.Kind
}

func (a *App) resolveEnvTargets(repoRoot string, cfg *config.Config, envFlag string, extraFiles []string) ([]envTarget, string, error) {
	var source string
	var targets []envTarget
	if len(extraFiles) > 0 {
		for _, rawPath := range extraFiles {
			rel, err := a.resolveRepoRelPath(repoRoot, rawPath)
			if err != nil {
				return nil, "", err
			}
			eName, fcfg, found := cfg.FindFile(rel)
			if !found {
				return nil, "", fmt.Errorf("--file %q is not declared in %s", rel, config.ConfigFileName)
			}
			if fcfg.Kind != crypto.KindEnv {
				return nil, "", fmt.Errorf("--file %q has kind=%q (expected kind=env)", rel, fcfg.Kind)
			}
			if envFlag != "" && eName != envFlag {
				return nil, "", fmt.Errorf("--file %q belongs to environment %q, not -e %q", rel, eName, envFlag)
			}
			targets = append(targets, envTarget{envName: eName, relPath: rel, kind: fcfg.Kind})
		}
	} else {
		envName, resolvedSource, err := resolveEnvNameWithSource(cfg, envFlag)
		source = resolvedSource
		if err != nil {
			return nil, "", usageErr("%v", err)
		}
		for _, f := range cfg.Environments[envName].Files {
			if f.Kind == crypto.KindEnv {
				targets = append(targets, envTarget{envName: envName, relPath: f.Path, kind: f.Kind})
			}
		}
		if len(targets) == 0 {
			return nil, "", fmt.Errorf("environment %q has no kind=env sealed files", envName)
		}
	}

	return targets, source, nil
}

func singleTargetEnv(targets []envTarget) string {
	if len(targets) == 0 {
		return ""
	}
	env := targets[0].envName
	for _, t := range targets[1:] {
		if t.envName != env {
			return ""
		}
	}
	return env
}

func (a *App) loadEnvTargets(repoRoot string, cfg *config.Config, envFlag string, extraFiles []string) ([]envTarget, *crypto.LoadedIdentity, error) {
	targets, source, err := a.resolveEnvTargets(repoRoot, cfg, envFlag, extraFiles)
	if err != nil {
		return nil, nil, err
	}
	loaded, _, err := a.loadIdentityForEnv(repoRoot, cfg, singleTargetEnv(targets), source != "CI_ENVIRONMENT_NAME")
	return targets, loaded, err
}

func (a *App) decryptAndParseEnvEntries(repoRoot string, cfg *config.Config, targets []envTarget, loaded *crypto.LoadedIdentity) ([]dotenv.Entry, error) {
	return a.decryptEnvEntries(repoRoot, cfg, targets, loaded, false)
}

// Existing run and export limits apply per file. Template also bounds the sum.
func (a *App) decryptEnvEntries(repoRoot string, cfg *config.Config, targets []envTarget, loaded *crypto.LoadedIdentity, aggregate bool) ([]dotenv.Entry, error) {
	remaining := int64(a.Globals.MaxSize)
	// Cache env fingerprints per env.
	fpCache := make(map[string][]string)
	var payloads []struct {
		Name string
		Data []byte
	}
	defer func() {
		for i := range payloads {
			clear(payloads[i].Data)
		}
	}()

	for _, t := range targets {
		fps, ok := fpCache[t.envName]
		if !ok {
			var ferr error
			fps, ferr = cfg.EnvFingerprints(t.envName)
			if ferr != nil {
				return nil, ferr
			}
			fpCache[t.envName] = fps
		}
		inFile, rerr := fsutil.OpenFileNoFollow(repoRoot, t.relPath, os.O_RDONLY, 0)
		if rerr != nil {
			return nil, rerr
		}
		// Open treats zero as the default limit. Explicitly check a one-byte
		// payload against an exhausted budget below.
		limit := remaining
		if aggregate {
			limit = max(remaining, 1)
		}
		sf, oerr := crypto.Open(inFile, loaded.Identity, limit)
		_ = inFile.Close()
		if oerr != nil {
			return nil, cryptoErr(fmt.Errorf("decrypt %s: %w", t.relPath, oerr))
		}
		if aggregate {
			if int64(len(sf.Payload)) > remaining {
				clear(sf.Payload)
				return nil, cryptoErr(crypto.ErrPayloadTooLarge)
			}
			remaining -= int64(len(sf.Payload))
		}
		expected := crypto.ExpectedContext{
			RepoID:          cfg.RepoID,
			Env:             t.envName,
			Path:            t.relPath,
			Kind:            t.kind,
			TokenID:         cfg.Environments[t.envName].TokenID,
			Rcpt:            fps,
			RejectRcptDrift: IsCI(),
		}
		diff, verr := crypto.VerifyContext(&sf.Header, expected)
		if verr != nil {
			clear(sf.Payload)
			return nil, cryptoErr(fmt.Errorf("verify %s: %w", t.relPath, verr))
		}
		if diff.Changed() {
			fmt.Fprintf(a.Stderr, "segel: warning: recipient set of %s differs from %s (run `segel rekey -e %s`)\n", t.relPath, config.ConfigFileName, t.envName)
		}
		payloads = append(payloads, struct {
			Name string
			Data []byte
		}{Name: t.relPath, Data: sf.Payload})
	}

	entries, err := dotenv.ParseMultiple(payloads)
	if err != nil {
		return nil, err
	}
	return entries, nil
}
