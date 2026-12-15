package cli

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/editor"
	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/git"
	"github.com/kairxa/segel/internal/proc"
	"github.com/spf13/pflag"
)

// Version is the semantic version string (overrideable via -ldflags).
var Version = "0.4.0"

// Exit codes (stable contract).
const (
	ExitOK           = 0
	ExitRuntime      = 1
	ExitUsage        = 2
	ExitCryptoOrAuth = 3
	ExitExecNoPerm   = 126
	ExitExecNotFound = 127
	ExitSIGINT       = 130
	ExitSIGTERM      = 143
)

// ExitError carries an explicit process exit code.
type ExitError struct {
	Code   int
	Err    error
	Silent bool
}

func (e *ExitError) Error() string {
	if e.Err == nil {
		return fmt.Sprintf("exit %d", e.Code)
	}
	return e.Err.Error()
}

func (e *ExitError) Unwrap() error { return e.Err }

func usageErr(format string, args ...any) error {
	return &ExitError{Code: ExitUsage, Err: fmt.Errorf(format, args...)}
}

func cryptoErr(err error) error {
	if err == nil {
		return nil
	}
	var intr crypto.ErrInterrupted
	if errors.As(err, &intr) {
		return &ExitError{Code: intr.ExitCode(), Err: err}
	}
	var edSig editor.SignalError
	if errors.As(err, &edSig) {
		return &ExitError{Code: edSig.ExitCode(), Err: err}
	}
	return &ExitError{Code: ExitCryptoOrAuth, Err: err}
}

func mapErr(err error) error {
	if err == nil {
		return nil
	}
	var exitErr *ExitError
	if errors.As(err, &exitErr) {
		return err
	}
	var intr crypto.ErrInterrupted
	if errors.As(err, &intr) {
		return &ExitError{Code: intr.ExitCode(), Err: err}
	}
	var edSig editor.SignalError
	if errors.As(err, &edSig) {
		return &ExitError{Code: edSig.ExitCode(), Err: err}
	}
	if errors.Is(err, crypto.ErrContextMismatch) ||
		errors.Is(err, crypto.ErrTokenMismatch) ||
		errors.Is(err, crypto.ErrPayloadTooLarge) ||
		errors.Is(err, crypto.ErrInvalidPQEnvelope) ||
		errors.Is(err, age.ErrIncorrectIdentity) {
		return &ExitError{Code: ExitCryptoOrAuth, Err: err}
	}
	return &ExitError{Code: ExitRuntime, Err: err}
}

// SizeValue is a custom pflag.Value supporting bytes and human units
// (K/KB/KiB, M/MB/MiB, G/GB/GiB).
type SizeValue int64

func (s *SizeValue) String() string {
	v := int64(*s)
	switch {
	case v > 0 && v%(1024*1024*1024) == 0:
		return fmt.Sprintf("%dGiB", v/(1024*1024*1024))
	case v > 0 && v%(1024*1024) == 0:
		return fmt.Sprintf("%dMiB", v/(1024*1024))
	case v > 0 && v%1024 == 0:
		return fmt.Sprintf("%dKiB", v/1024)
	default:
		return strconv.FormatInt(v, 10)
	}
}

func (s *SizeValue) Type() string { return "size" }

func (s *SizeValue) Set(raw string) error {
	str := strings.TrimSpace(raw)
	if str == "" {
		return errors.New("empty size")
	}
	upper := strings.ToUpper(str)
	mult := int64(1)
	numStr := upper
	switch {
	case strings.HasSuffix(upper, "GIB"):
		mult = 1024 * 1024 * 1024
		numStr = strings.TrimSuffix(upper, "GIB")
	case strings.HasSuffix(upper, "GB"):
		mult = 1000 * 1000 * 1000
		numStr = strings.TrimSuffix(upper, "GB")
	case strings.HasSuffix(upper, "G"):
		mult = 1024 * 1024 * 1024
		numStr = strings.TrimSuffix(upper, "G")
	case strings.HasSuffix(upper, "MIB"):
		mult = 1024 * 1024
		numStr = strings.TrimSuffix(upper, "MIB")
	case strings.HasSuffix(upper, "MB"):
		mult = 1000 * 1000
		numStr = strings.TrimSuffix(upper, "MB")
	case strings.HasSuffix(upper, "M"):
		mult = 1024 * 1024
		numStr = strings.TrimSuffix(upper, "M")
	case strings.HasSuffix(upper, "KIB"):
		mult = 1024
		numStr = strings.TrimSuffix(upper, "KIB")
	case strings.HasSuffix(upper, "KB"):
		mult = 1000
		numStr = strings.TrimSuffix(upper, "KB")
	case strings.HasSuffix(upper, "K"):
		mult = 1024
		numStr = strings.TrimSuffix(upper, "K")
	case strings.HasSuffix(upper, "B"):
		mult = 1
		numStr = strings.TrimSuffix(upper, "B")
	}
	n, err := strconv.ParseInt(strings.TrimSpace(numStr), 10, 64)
	if err != nil || n <= 0 {
		return fmt.Errorf("invalid size %q (expected positive integer with optional K/KiB/M/MiB/G/GiB suffix)", raw)
	}
	if n > (1<<62)/mult {
		return fmt.Errorf("size %q overflows int64", raw)
	}
	*s = SizeValue(n * mult)
	return nil
}

// GlobalOpts holds flags accepted both before and after any subcommand.
type GlobalOpts struct {
	IdentityPath string
	MaxSize      SizeValue
	Yes          bool
	StrictPerms  bool
}

// IsCI reports whether Segel is running in CI mode (`CI=true` or `CI=1`, case-insensitive).
func IsCI() bool {
	return crypto.IsCI()
}

// App holds I/O streams, startup state, and parsed global flags.
type App struct {
	Stdin              io.Reader
	Stdout             io.Writer
	Stderr             io.Writer
	OrigCore           proc.CoreLimitState
	StartupIgnoredSigs map[os.Signal]bool
	Globals            GlobalOpts
	writeRunFile       func(*fsutil.EphemeralDir, int, string, []byte) (string, error) // nil uses EphemeralDir.WriteFile
	secretPromptFunc   func(prompt string) ([]byte, error)                             // nil in production -> crypto.ReadSecretValueTTY
}

// Run is the main CLI entrypoint.
func Run(args []string, origCore proc.CoreLimitState, stdin io.Reader, stdout, stderr io.Writer) error {
	app := &App{
		Stdin:              stdin,
		Stdout:             stdout,
		Stderr:             stderr,
		OrigCore:           origCore,
		StartupIgnoredSigs: proc.CaptureIgnoredSignals(),
		Globals: GlobalOpts{
			MaxSize: SizeValue(crypto.DefaultMaxPayloadBytes),
		},
	}

	// Parse leading global flags before the subcommand name.
	rootFS := pflag.NewFlagSet("segel", pflag.ContinueOnError)
	rootFS.SetOutput(io.Discard)
	rootFS.SetInterspersed(false)
	app.bindGlobalFlags(rootFS)
	var showHelp, showVersion bool
	rootFS.BoolVarP(&showHelp, "help", "h", false, "show help")
	rootFS.BoolVarP(&showVersion, "version", "v", false, "show version")

	if err := rootFS.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			fmt.Fprint(app.Stdout, mainUsage())
			return nil
		}
		return usageErr("%v\n\n%s", err, mainUsage())
	}
	if showVersion {
		return app.cmdVersion(nil)
	}
	rest := rootFS.Args()
	if showHelp || len(rest) == 0 {
		fmt.Fprint(app.Stdout, mainUsage())
		return nil
	}

	sub := rest[0]
	subArgs := rest[1:]
	switch sub {
	case "help":
		fmt.Fprint(app.Stdout, mainUsage())
		return nil
	case "version":
		return app.cmdVersion(subArgs)
	case "keygen":
		return app.cmdKeygen(subArgs)
	case "pubkey":
		return app.cmdPubkey(subArgs)
	case "key":
		return app.cmdKey(subArgs)
	case "init":
		return app.cmdInit(subArgs)
	case "doctor":
		return app.cmdDoctor(subArgs)
	case "status":
		return app.cmdStatus(subArgs)
	case "hook":
		return app.cmdHook(subArgs)
	case "recipient":
		return app.cmdRecipient(subArgs)
	case "rekey":
		return app.cmdRekey(subArgs)
	case "env":
		return app.cmdEnv(subArgs)
	case "seal":
		return app.cmdSeal(subArgs)
	case "rm":
		return app.cmdRm(subArgs)
	case "mv":
		return app.cmdMv(subArgs)
	case "edit":
		return app.cmdEdit(subArgs)
	case "set":
		return app.cmdSet(subArgs)
	case "unset":
		return app.cmdUnset(subArgs)
	case "get":
		return app.cmdGet(subArgs)
	case "decrypt":
		return app.cmdDecrypt(subArgs)
	case "diff":
		return app.cmdDiff(subArgs)
	case "merge":
		return app.cmdMerge(subArgs)
	case "run":
		return app.cmdRun(subArgs)
	case "template":
		return app.cmdTemplate(subArgs)
	case "export":
		return app.cmdExport(subArgs)
	case "check":
		return app.cmdCheck(subArgs)
	case "completion":
		return app.cmdCompletion(subArgs)
	default:
		return usageErr("unknown command %q\n\n%s", sub, mainUsage())
	}
}

func (a *App) bindGlobalFlags(fs *pflag.FlagSet) {
	fs.StringVarP(&a.Globals.IdentityPath, "identity", "i", a.Globals.IdentityPath, "path to hybrid PQ identity file")
	fs.Var(&a.Globals.MaxSize, "max-size", "maximum plaintext payload size (e.g. 16MiB, 64MiB)")
	fs.BoolVarP(&a.Globals.Yes, "yes", "y", a.Globals.Yes, "skip interactive confirmations (never bypasses --confirm-token-recovery)")
	fs.BoolVar(&a.Globals.StrictPerms, "strict-perms", a.Globals.StrictPerms, "refuse group/world-readable identity files even in CI")
}

func (a *App) newFlagSet(name string) *pflag.FlagSet {
	fs := pflag.NewFlagSet("segel "+name, pflag.ContinueOnError)
	fs.SetOutput(a.Stderr)
	a.bindGlobalFlags(fs)
	return fs
}

// parseFlags parses fs on args; returns (true, nil) when -h/--help was shown so
// the caller exits cleanly with code 0 instead of usage exit code 2.
func parseFlags(fs *pflag.FlagSet, args []string) (helpShown bool, err error) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, pflag.ErrHelp) {
			return true, nil
		}
		return false, usageErr("%v", err)
	}
	return false, nil
}

func (a *App) loadIdentity() (*crypto.LoadedIdentity, error) {
	loaded, err := crypto.ResolveIdentity(crypto.ResolveOptions{
		FlagPath:    a.Globals.IdentityPath,
		StrictPerms: a.Globals.StrictPerms,
		WarnWriter:  a.Stderr,
	})
	if err != nil {
		return nil, cryptoErr(err)
	}
	return loaded, nil
}

func (a *App) hasIdentityOverride() bool {
	return a.Globals.IdentityPath != "" || os.Getenv("SEGEL_IDENTITY_FILE") != "" || os.Getenv("SEGEL_KEY") != ""
}

func (a *App) loadIdentityForEnv(repoRoot string, cfg *config.Config, envName string, allowAuto bool) (*crypto.LoadedIdentity, *crypto.TrustBinding, error) {
	if !allowAuto || envName == "" {
		loaded, err := a.loadIdentity()
		return loaded, nil, err
	}
	fps, err := cfg.EnvFingerprints(envName)
	if err != nil {
		return nil, nil, err
	}
	humans, err := cfg.EnvHumanFingerprints(envName)
	if err != nil {
		return nil, nil, err
	}
	return a.resolveIdentityRequest(crypto.AutoIdentityRequest{
		RepoRoot: repoRoot, RepoID: cfg.RepoID, Env: envName, EnvFingerprints: fps, HumanFingerprints: humans,
	})
}

func (a *App) resolveIdentityRequest(req crypto.AutoIdentityRequest) (*crypto.LoadedIdentity, *crypto.TrustBinding, error) {
	req.FlagPath = a.Globals.IdentityPath
	req.StrictPerms = a.Globals.StrictPerms
	req.WarnWriter = a.Stderr
	// Approval is local and interactive even when --yes was supplied.
	req.ConfirmFunc = func(b crypto.TrustBinding, path string) (bool, error) {
		return a.confirmTTY(fmt.Sprintf("Trust automatic identity selection for this repository?\n  Repository: %s\n  repo_id: %s\n  Environment: %s\n  Key: %s\n  Fingerprint: %s",
			crypto.SanitizeDisplay(b.RepoRoot), crypto.SanitizeDisplay(b.RepoID), crypto.SanitizeDisplay(b.Env), crypto.SanitizeDisplay(path), crypto.SanitizeDisplay(b.Fingerprint)))
	}
	loaded, binding, err := crypto.ResolveIdentityForEnv(req)
	if err == nil && binding != nil {
		// Approval and unlocking may both have blocked on interactive input.
		if err := checkAutoRepoRoot(req.RepoRoot, binding); err != nil {
			return nil, nil, err
		}
	}
	return loaded, binding, cryptoErr(err)
}

func canonicalRepoRoot(root string) (string, error) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(abs)
}

func checkAutoRepoRoot(root string, binding *crypto.TrustBinding) error {
	current, err := canonicalRepoRoot(root)
	if err != nil || current != binding.RepoRoot {
		return cryptoErr(errors.New("automatic identity no longer matches the repository root"))
	}
	return nil
}

// Each snapshot decrypted with a split identity must independently authorize it.
func authorizeAutoSnapshot(curCfg *config.Config, envName string, loaded *crypto.LoadedIdentity, binding *crypto.TrustBinding) error {
	if binding == nil && (loaded == nil || loaded.Source != crypto.SourceAuto) {
		return nil
	}
	if binding == nil || loaded == nil || loaded.Source != crypto.SourceAuto || loaded.Identity == nil ||
		binding.Env != envName || binding.RepoID != curCfg.RepoID ||
		binding.Fingerprint != crypto.RecipientFingerprint(loaded.Identity.Recipient()) {
		return errors.New("automatic identity no longer matches the repository or environment")
	}
	fps, err := curCfg.EnvHumanFingerprints(envName)
	if err != nil {
		return err
	}
	if !slices.Contains(fps, binding.Fingerprint) {
		return errors.New("automatic identity is no longer a human recipient")
	}
	return nil
}

func revalidateAutoIdentity(repoRoot string, curCfg *config.Config, envName string, loaded *crypto.LoadedIdentity, binding *crypto.TrustBinding) error {
	if err := authorizeAutoSnapshot(curCfg, envName, loaded, binding); err != nil {
		return cryptoErr(err)
	}
	if binding == nil {
		return nil
	}
	if err := checkAutoRepoRoot(repoRoot, binding); err != nil {
		return err
	}
	return cryptoErr(crypto.VerifyTrustBinding(*binding))
}

// The transaction checks OldConfig against disk under lock before this runs.
func autoIdentityCheck(repoRoot string, cfg *config.Config, envName string, loaded *crypto.LoadedIdentity, binding *crypto.TrustBinding) func() error {
	return func() error { return revalidateAutoIdentity(repoRoot, cfg, envName, loaded, binding) }
}

func envNames(cfg *config.Config) []string {
	names := make([]string, 0, len(cfg.Environments))
	for name := range cfg.Environments {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func (a *App) findRepoAndConfig() (string, *config.Config, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", nil, err
	}
	repoRoot, err := config.FindRepoRoot(cwd)
	if err != nil {
		return "", nil, err
	}
	// Keep using the physical workspace if a logical PWD symlink is redirected.
	repoRoot, err = canonicalRepoRoot(repoRoot)
	if err != nil {
		return "", nil, err
	}
	cfg, err := config.LoadFromRoot(repoRoot)
	if err != nil {
		return "", nil, err
	}
	return repoRoot, cfg, nil
}

func (a *App) requireGitRepo(repoRoot string) error {
	if err := git.VerifyToplevelMatches(repoRoot); err != nil {
		return fmt.Errorf("git repository required: %w", err)
	}
	return nil
}

func (a *App) resolveRepoRelPath(repoRoot, inputPath string) (string, error) {
	if strings.TrimSpace(inputPath) == "" {
		return "", errors.New("empty file path")
	}
	absRepo, err := filepath.Abs(repoRoot)
	if err != nil {
		return "", err
	}
	realRepo, err := filepath.EvalSymlinks(absRepo)
	if err != nil {
		return "", err
	}
	absInput, err := filepath.Abs(inputPath)
	if err != nil {
		return "", err
	}
	// Walk parentDir upward to its nearest existing ancestor before EvalSymlinks,
	// then re-append non-existent tail segments (fixes macOS /var -> /private/var
	// and symlinked workspaces when targeting a new subdirectory), while keeping
	// leaf untouched so leaf-symlink checks still fire!
	parentDir := filepath.Dir(absInput)
	leaf := filepath.Base(absInput)
	resolvedParent, err := resolveExistingAncestor(parentDir)
	if err != nil {
		return "", fmt.Errorf("resolve parent directory of %q: %w", inputPath, err)
	}
	candidate := filepath.Join(resolvedParent, leaf)
	rel, err := filepath.Rel(realRepo, candidate)
	if err != nil {
		return "", fmt.Errorf("path %q is outside repository root: %w", inputPath, err)
	}
	relPOSIX := filepath.ToSlash(rel)
	if err := fsutil.ValidateRelPath(relPOSIX); err != nil {
		return "", fmt.Errorf("invalid repository path %q: %w", inputPath, err)
	}
	return relPOSIX, nil
}

func resolveExistingAncestor(absDir string) (string, error) {
	cur := filepath.Clean(absDir)
	var tail []string
	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return filepath.Clean(resolved), nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(absDir), nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

// resolveEnvNameWithSource resolves the target environment name according to precedence:
// explicit `-e` -> `SEGEL_ENV` -> `$CI_ENVIRONMENT_NAME` (if matching a declared env) -> sole env.
func resolveEnvNameWithSource(cfg *config.Config, explicit string) (string, string, error) {
	names := envNames(cfg)
	if explicit != "" {
		if _, ok := cfg.Environments[explicit]; !ok {
			return "", "", fmt.Errorf("unknown environment %q (declared: %s)", explicit, strings.Join(names, ", "))
		}
		return explicit, "flag", nil
	}
	if env := strings.TrimSpace(os.Getenv("SEGEL_ENV")); env != "" {
		if _, ok := cfg.Environments[env]; !ok {
			return "", "", fmt.Errorf("SEGEL_ENV=%q is not a declared environment (declared: %s)", env, strings.Join(names, ", "))
		}
		return env, "SEGEL_ENV", nil
	}
	if ciEnv := strings.TrimSpace(os.Getenv("CI_ENVIRONMENT_NAME")); ciEnv != "" {
		if _, ok := cfg.Environments[ciEnv]; ok {
			return ciEnv, "CI_ENVIRONMENT_NAME", nil
		}
	}
	if len(names) == 1 {
		return names[0], "sole", nil
	}
	return "", "", fmt.Errorf("multiple environments declared (%s); specify -e <env> or set SEGEL_ENV", strings.Join(names, ", "))
}

// confirmTTY prompts the user on /dev/tty (never piped stdin) to confirm an action.
func (a *App) confirmTTY(summary string) (bool, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return false, fmt.Errorf("interactive TTY required for confirmation: %w", err)
	}
	defer tty.Close()

	fmt.Fprintf(tty, "%s\nProceed? [y/N]: ", summary)
	rd := bufio.NewReader(tty)
	line, err := rd.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	ans := strings.ToLower(strings.TrimSpace(line))
	return ans == "y" || ans == "yes", nil
}

func (a *App) confirmRecipientDrift(filePath string, oldRcpt, newRcpt []string) error {
	diff := crypto.DiffFingerprints(oldRcpt, newRcpt)
	if !diff.Changed() {
		return nil
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "Recipient set changed for %s:\n", filePath)
	for _, fp := range diff.Added {
		fmt.Fprintf(&sb, "  + %s\n", crypto.ShortFingerprint(fp))
	}
	for _, fp := range diff.Removed {
		fmt.Fprintf(&sb, "  - %s\n", crypto.ShortFingerprint(fp))
	}
	if a.Globals.Yes {
		fmt.Fprint(a.Stderr, sb.String())
		return nil
	}
	ok, err := a.confirmTTY(strings.TrimRight(sb.String(), "\n"))
	if err != nil {
		return fmt.Errorf("%s\n%w", strings.TrimRight(sb.String(), "\n"), err)
	}
	if !ok {
		return errors.New("aborted by user")
	}
	return nil
}

func formatRecipientDiffLines(envName, path string, diff crypto.RcptDiff) string {
	var parts []string
	for _, fp := range diff.Added {
		parts = append(parts, "+"+crypto.ShortFingerprint(fp))
	}
	for _, fp := range diff.Removed {
		parts = append(parts, "-"+crypto.ShortFingerprint(fp))
	}
	return fmt.Sprintf("  [%s] %s: %s", envName, path, strings.Join(parts, ", "))
}

// isIdentityRecipient reports whether id's recipient is in the given list.
func isIdentityRecipient(id *age.HybridIdentity, rcpts []*age.HybridRecipient) bool {
	if id == nil {
		return false
	}
	myFP := crypto.RecipientFingerprint(id.Recipient())
	for _, r := range rcpts {
		if crypto.RecipientFingerprint(r) == myFP {
			return true
		}
	}
	return false
}

func mainUsage() string {
	return `segel — Post-quantum encrypted Git secrets for lean teams (ML-KEM-768 + X25519)

Usage:
  segel [global flags] <command> [command flags] [args...]

Setup & Keys:
  keygen      Generate a hybrid PQ identity (local or --ci)
  pubkey      Print the active identity's public key (age1pq1...)
  key         Protect or unprotect an identity file with a passphrase
  init        Initialize .segel.toml, .gitattributes, and .gitignore
  doctor      Check local permissions, Git hook, key separation and recovery setup
  status      Show active identity, decryptable envs, hooks, and warnings
  hook        Install fail-closed Git pre-commit hook

Team & Rotation:
  recipient   Manage recipients (add, remove, rotate, list)
  rekey       Re-seal environments (auto-rotates env_token on removals)
  env         Manage environments (rename, check-keys, sync-example)

Secrets & Consumption:
  seal        Encrypt a secret file into a tracked .segel file
  edit        Decrypt to tmpfs, edit with hardened editor, and re-seal
  set         Set one sealed key via hidden TTY, --stdin, or --generate <spec>
  unset       Remove a single key from a sealed kind=env file
  get         Print a single key value from a sealed kind=env file
  rm          Remove a managed .segel file from .segel.toml and disk
  mv          Move a managed .segel file and re-bind its header path
  run         Run with sealed variables (--inject KEY) or files (--file-env VAR=path.segel)
  template    Render a template with sealed variables to -o or --stdout
  export      Export decrypted env secrets (dotenv, shell, or json)
  decrypt     Decrypt a .segel file to stdout or a gitignored file
  diff        Diff a .segel file across Git revisions (keys-only by default)
  merge       Resolve a Git conflict on a .segel file

Verification & Shell:
  check       Check Git snapshots or test a backup with --recovery
  completion  Output static shell completion script (bash, zsh, fish)
  version     Print segel version

Global Flags:
  -i, --identity <path>   Path to hybrid PQ identity file
      --max-size <size>   Maximum plaintext payload size (default 16MiB)
  -y, --yes               Skip ordinary confirmations (never split-key trust approval)
      --strict-perms      Refuse group/world-readable identity files even in CI
`
}
