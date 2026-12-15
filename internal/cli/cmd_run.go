package cli

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/signal"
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
	return a.cmdRunWithPID(args, os.Getpid())
}

func (a *App) cmdRunWithPID(args []string, pid int) error {
	fs := a.newFlagSet("run")
	// SetInterspersed(false) ensures flags belonging to `<cmd>` are never parsed by segel!
	fs.SetInterspersed(false)
	var envFlag string
	var extraFiles, inject, fileEnv []string
	var noEnv, allowDisk bool
	var override, strictFlag, consumeIdentity bool
	fs.StringVarP(&envFlag, "env", "e", "", "environment to decrypt")
	fs.StringArrayVar(&extraFiles, "file", nil, "explicit sealed .env file(s) to load (may be repeated; literal filenames)")
	fs.StringArrayVar(&inject, "inject", nil, "add only this sealed `KEY` (repeat for more, default all). All inputs are checked and inherited variables remain")
	fs.StringArrayVar(&fileEnv, "file-env", nil, "set VAR to the temporary plaintext path of VAR=<path.segel> (repeatable)")
	fs.BoolVar(&noEnv, "no-env", false, "skip sealed env files when using --file-env")
	fs.BoolVar(&allowDisk, "allow-disk-temp", false, "allow disk-backed --file-env temporary files in CI")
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
	supervised := len(fileEnv) > 0
	if !supervised && (fs.Changed("no-env") || fs.Changed("allow-disk-temp")) {
		return usageErr("--no-env and --allow-disk-temp require --file-env")
	}
	if supervised && fs.Changed("env") && envFlag == "" {
		return usageErr("--env must not be empty with --file-env")
	}
	if noEnv && (len(extraFiles) > 0 || len(inject) > 0) {
		return usageErr("--no-env cannot be combined with --file or --inject")
	}
	requested, err := parseInjectKeys(inject)
	if err != nil {
		return err
	}
	fileSpecs, fileKeys, err := parseFileEnvFlags(fileEnv, requested)
	if err != nil {
		return err
	}
	cmdArgs := fs.Args()
	if len(cmdArgs) == 0 {
		return usageErr("usage: segel run [-e <env>] [--file <path.segel>...] [--inject KEY]... [--file-env VAR=<path.segel>...] [--no-env] [--allow-disk-temp] [--override] [--strict] [--consume-identity] -- <cmd> [args...]")
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}

	targets, targetErr := a.resolveRunTargets(repoRoot, cfg, envFlag, extraFiles, fileSpecs, requested, noEnv)
	if targetErr != nil && !consumeIdentity {
		return targetErr
	}
	if consumeIdentity && os.Getenv("SEGEL_IDENTITY_FILE") == "" {
		return cryptoErr(errors.New("--consume-identity requires SEGEL_IDENTITY_FILE"))
	}
	allowAuto := !consumeIdentity && targets.source != "CI_ENVIRONMENT_NAME"
	loaded, _, err := a.loadIdentityForEnv(repoRoot, cfg, targets.envName, allowAuto)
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
	if supervised {
		if pid == 1 {
			return errors.New("--file-env cannot supervise as PID 1 (use docker run --init or tini)")
		}
		if !a.OrigCore.Hardened {
			return errors.New("--file-env requires successful process hardening at startup")
		}
	}
	allEntries, err := a.decryptInputs(repoRoot, cfg, targets.env, targets.files, loaded, supervised)
	if err != nil {
		return err
	}
	defer targets.clearFiles()
	for _, e := range allEntries {
		if _, collision := fileKeys[e.Key]; collision {
			return fmt.Errorf("--file-env %s conflicts with a loaded sealed env key", e.Key)
		}
	}
	entries, err := selectEnvEntries(allEntries, requested, cfg.Run.AllowDangerousEnv)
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
	var shadowedEnv, shadowedFileEnv []string
	for _, e := range entries {
		if _, existsInProc := os.LookupEnv(e.Key); existsInProc {
			if override {
				if _, inMap := envMap[e.Key]; !inMap {
					order = append(order, e.Key)
				}
				envMap[e.Key] = e.Value
			} else {
				shadowedEnv = append(shadowedEnv, e.Key)
			}
			continue
		}
		if _, inMap := envMap[e.Key]; !inMap {
			order = append(order, e.Key)
		}
		envMap[e.Key] = e.Value
	}

	for _, file := range targets.files {
		if _, exists := envMap[file.key]; exists {
			if !override {
				shadowedFileEnv = append(shadowedFileEnv, file.key)
			}
			delete(envMap, file.key)
		}
	}
	if len(shadowedFileEnv) > 0 {
		slices.Sort(shadowedFileEnv)
		return fmt.Errorf("existing environment variables shadow --file-env: %s (unset them or pass --override explicitly)", strings.Join(shadowedFileEnv, ", "))
	}
	effectiveStrict := strictFlag || (IsCI() && !override)
	if len(shadowedEnv) > 0 {
		slices.Sort(shadowedEnv)
		scope := ""
		if requested != nil {
			scope = "selected "
		}
		if effectiveStrict {
			return fmt.Errorf("refusing to run: existing environment variables shadow %ssealed secrets: %s (unset them or pass --override explicitly)", scope, strings.Join(shadowedEnv, ", "))
		}
		fmt.Fprintf(a.Stderr, "segel: warning: existing process environment shadows %ssealed keys (kept existing values; pass --override to replace): %s\n", scope, strings.Join(shadowedEnv, ", "))
	}

	childEnv := make([]string, 0, len(order)+len(targets.files))
	for _, k := range order {
		if v, ok := envMap[k]; ok {
			childEnv = append(childEnv, k+"="+v)
		}
	}

	// Resolve binary path first so exit code 126/127 is preserved on failure
	// (the deferred consumeNow still wipes SEGEL_IDENTITY_FILE on error, ignoring
	// wipe errors to preserve 126/127), then explicitly consume before execve so
	// any wipe/unlink failure aborts execution.
	binPath, exitCode, err := proc.ResolveCommand(cmdArgs[0], envMap["PATH"])
	if err != nil {
		return &ExitError{Code: exitCode, Err: err}
	}

	if supervised {
		clear(envMap)
		clear(baseEnv)
		clear(entries)
		clear(allEntries)
		opts := proc.SuperviseOptions{
			ResolvedPath: binPath, Argv: cmdArgs, Env: childEnv,
			Stdin: a.Stdin, Stdout: a.Stdout, Stderr: a.Stderr,
			IgnoredSigs: a.StartupIgnoredSigs,
		}
		return a.runSupervised(repoRoot, targets.files, allowDisk, opts, loaded, consumeNow)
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

type runFileTarget struct {
	key     string
	target  envTarget
	payload []byte
}

type resolvedRunTargets struct {
	envName, source string
	env             []envTarget
	files           []runFileTarget
}

func (r resolvedRunTargets) clearFiles() {
	for i := range r.files {
		clear(r.files[i].payload)
		r.files[i].payload = nil
	}
}

type fileEnvSpec struct{ key, path string }

func parseFileEnvFlags(fileEnv []string, requested map[string]struct{}) ([]fileEnvSpec, map[string]struct{}, error) {
	specs := make([]fileEnvSpec, 0, len(fileEnv))
	keys := make(map[string]struct{}, len(fileEnv))
	for i, raw := range fileEnv {
		key, path, ok := strings.Cut(raw, "=")
		if !ok || !dotenv.ValidKey(key) || path == "" {
			return nil, nil, usageErr("invalid --file-env #%d: expected VAR=<path.segel>", i+1)
		}
		if dotenv.IsReservedIdentityKey(key) {
			return nil, nil, usageErr("--file-env #%d names a reserved Segel identity variable", i+1)
		}
		if _, dup := keys[key]; dup {
			return nil, nil, usageErr("duplicate --file-env variable %s", key)
		}
		if _, overlap := requested[key]; overlap {
			return nil, nil, usageErr("--file-env %s overlaps with --inject", key)
		}
		keys[key] = struct{}{}
		specs = append(specs, fileEnvSpec{key, path})
	}
	return specs, keys, nil
}

func (a *App) resolveRunTargets(root string, cfg *config.Config, envFlag string, extraFiles []string, fileEnv []fileEnvSpec, requested map[string]struct{}, noEnv bool) (resolvedRunTargets, error) {
	var r resolvedRunTargets
	if len(fileEnv) == 0 {
		targets, source, err := a.resolveEnvTargets(root, cfg, envFlag, extraFiles)
		return resolvedRunTargets{envName: singleTargetEnv(targets), source: source, env: targets}, err
	}
	r.envName = envFlag
	for i, spec := range fileEnv {
		key, path := spec.key, spec.path
		if err := dotenv.ValidateKeysForConsumption([]dotenv.Entry{{Key: key}}, cfg.Run.AllowDangerousEnv); err != nil {
			return r, usageErr("--file-env #%d: %v", i+1, err)
		}
		rel, err := a.resolveRepoRelPath(root, path)
		if err != nil {
			return r, err
		}
		env, f, found := cfg.FindFile(rel)
		if !found || f.Kind != crypto.KindFile {
			return r, fmt.Errorf("--file-env %q must be declared as kind=file in %s", rel, config.ConfigFileName)
		}
		if r.envName != "" && r.envName != env {
			return r, fmt.Errorf("--file-env %q belongs to environment %q, expected %q", rel, env, r.envName)
		}
		r.envName = env
		r.files = append(r.files, runFileTarget{key: key, target: envTarget{envName: env, relPath: rel, kind: crypto.KindFile}})
	}
	// Explicit file targets determine the identity and environment, even if
	// SEGEL_ENV points elsewhere. Only opt in to env files when requested.
	if noEnv || (envFlag == "" && len(extraFiles) == 0 && requested == nil) {
		return r, nil
	}
	var err error
	r.env, r.source, err = a.resolveEnvTargets(root, cfg, r.envName, extraFiles)
	return r, err
}

func (a *App) runSupervised(root string, files []runFileTarget, allowDisk bool, opts proc.SuperviseOptions, loaded *crypto.LoadedIdentity, consumeNow func() error) error {
	defer clear(opts.Env)
	sigCh := make(chan os.Signal, 8)
	for _, sig := range proc.SupervisedSignals {
		if !opts.IgnoredSigs[sig] {
			signal.Notify(sigCh, sig)
		}
	}
	defer signal.Stop(sigCh)
	opts.SigCh = sigCh

	ephem, err := fsutil.CreateEphemeralDir(root, allowDisk, IsCI())
	if err != nil {
		return err
	}
	defer a.cleanupRunDir(ephem)
	if !ephem.IsTmpfs {
		fmt.Fprintln(a.Stderr, "segel: warning: --file-env temporary files may store plaintext on disk, secure erasure is not guaranteed")
	}
	write := a.writeRunFile
	if write == nil {
		write = (*fsutil.EphemeralDir).WriteFile
	}
	for i, file := range files {
		path, err := write(ephem, i, file.target.relPath, file.payload)
		clear(file.payload)
		files[i].payload = nil
		if err != nil {
			return fmt.Errorf("materialize --file-env %s: %w", file.key, err)
		}
		opts.Env = append(opts.Env, file.key+"="+path)
	}
	if err := consumeNow(); err != nil {
		return fmt.Errorf("failed to consume SEGEL_IDENTITY_FILE before launch: %w", err)
	}
	loaded.Identity = nil
	code, startErr, waitErr := proc.Supervise(opts)
	failed := a.cleanupRunDir(ephem)
	switch {
	case startErr != nil:
		return &ExitError{Code: code, Err: startErr}
	case waitErr != nil:
		return waitErr
	case code != 0:
		return &ExitError{Code: code, Silent: true}
	case failed:
		return &ExitError{Code: ExitRuntime, Silent: true}
	default:
		return nil
	}
}

func (a *App) cleanupRunDir(ephem *fsutil.EphemeralDir) bool {
	anomalies, wipeErr := ephem.WipeAndClose()
	for _, anomaly := range anomalies {
		fmt.Fprintf(a.Stderr, "segel: warning: --file-env cleanup: %s\n", anomaly)
	}
	if wipeErr != nil {
		fmt.Fprintf(a.Stderr, "segel: warning: --file-env cleanup failed: %v\n", wipeErr)
	}
	return wipeErr != nil || len(anomalies) != 0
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

// Ordinary run and export limits apply per file. Template and supervised run also bound the sum.
func (a *App) decryptEnvEntries(repoRoot string, cfg *config.Config, targets []envTarget, loaded *crypto.LoadedIdentity, aggregate bool) ([]dotenv.Entry, error) {
	return a.decryptInputs(repoRoot, cfg, targets, nil, loaded, aggregate)
}

func (a *App) decryptInputs(repoRoot string, cfg *config.Config, targets []envTarget, files []runFileTarget, loaded *crypto.LoadedIdentity, aggregate bool) ([]dotenv.Entry, error) {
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

	envCount := len(targets)
	for _, file := range files {
		targets = append(targets, file.target)
	}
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

	entries, err := dotenv.ParseMultiple(payloads[:envCount])
	if err != nil {
		return nil, err
	}
	// Transfer ownership of binary payloads only after every input verifies.
	for i := range files {
		files[i].payload = payloads[envCount+i].Data
		payloads[envCount+i].Data = nil
	}
	return entries, nil
}
