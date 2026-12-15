package cli

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/git"
)

const segelHookMarker = "# segel-managed-hook"
const segelHookScript = "#!/bin/sh\nset -e\n" + segelHookMarker + "\nexec segel check --staged\n"

func isProduction(name string) bool { return name == "prod" || name == "production" }

var managedGitignoreLines = []string{
	".env",
	".env.*",
	"*.env",
	".segel-tmp-*",
	".segel.toml.tmp-*",
	"!*.segel",
	"!.env.example",
	"!.env.sample",
	"!.env.template",
}

func (a *App) cmdInit(args []string) error {
	fs := a.newFlagSet("init")
	var single bool
	var envsCSV, rcptName, prodPublicKey string
	var noHook bool
	fs.BoolVar(&single, "single", false, "create a single 'default' environment")
	fs.StringVar(&envsCSV, "envs", "", "comma-separated environment names (default: dev,staging,prod)")
	fs.StringVar(&rcptName, "name", "", "recipient name for your local identity (defaults to OS username)")
	fs.StringVar(&prodPublicKey, "prod-public-key", "", "use a distinct public key `FILE` for prod and production (requires an existing development identity)")
	fs.BoolVar(&noHook, "no-hook", false, "skip installing the Git pre-commit hook")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("init accepts no positional arguments")
	}
	if single && envsCSV != "" {
		return usageErr("--single and --envs are mutually exclusive")
	}

	cwd, err := os.Getwd()
	if err != nil {
		return err
	}
	// If inside a Git repo, require running at the Git toplevel (DESIGN §3.4).
	if err := git.VerifyToplevelMatches(cwd); err != nil && !errors.Is(err, git.ErrNotGitRepo) {
		return fmt.Errorf("segel init must be run at the git repository root: %w", err)
	}

	cfgPath := filepath.Join(cwd, config.ConfigFileName)
	if _, err := os.Lstat(cfgPath); err == nil {
		return fmt.Errorf("%s already exists in %s", config.ConfigFileName, cwd)
	}

	var initEnvs []string
	switch {
	case single:
		initEnvs = []string{"default"}
	case envsCSV != "":
		for _, part := range strings.Split(envsCSV, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				initEnvs = append(initEnvs, p)
			}
		}
		if len(initEnvs) == 0 {
			return usageErr("--envs produced no valid environment names")
		}
	default:
		initEnvs = []string{"dev", "staging", "prod"}
	}

	if rcptName == "" {
		rcptName = defaultRecipientName()
	}
	var hasProd, hasOther bool
	for _, name := range initEnvs {
		if isProduction(name) {
			hasProd = true
		} else {
			hasOther = true
		}
	}
	var pubKey, prodKey string
	if fs.Changed("prod-public-key") {
		if prodPublicKey == "" || !hasProd || !hasOther {
			return usageErr("--prod-public-key requires a public key file, prod or production, and a non-production environment")
		}
		prodKey, err = crypto.ReadRecipientFile(prodPublicKey)
		if err != nil {
			return usageErr("--prod-public-key: %v", err)
		}
		// Never create either identity as a side effect of split setup.
		pubKey, _, err = a.probeActivePubkey()
		if err != nil {
			return cryptoErr(errors.New("cannot read the development public key (run segel keygen or select an existing identity with -i)"))
		}
		if pubKey == prodKey {
			return usageErr("--prod-public-key must differ from the development public key")
		}
	} else {
		pubKey, err = a.resolveOrCreateLocalPubkey()
		if err != nil {
			return err
		}
	}

	var repoIDBytes [16]byte
	if _, err := rand.Read(repoIDBytes[:]); err != nil {
		return fmt.Errorf("generate repo_id: %w", err)
	}

	envs := make(map[string]config.EnvConfig, len(initEnvs))
	for _, name := range initEnvs {
		alias := rcptName
		if prodKey != "" && isProduction(name) {
			alias += "-prod"
		}
		envs[name] = config.EnvConfig{
			Recipients: []string{alias},
			Files:      nil,
		}
	}
	cfg := &config.Config{
		Version: config.CurrentVersion,
		RepoID:  hex.EncodeToString(repoIDBytes[:]),
		Recipients: map[string]config.RecipientEntry{
			rcptName: {Key: pubKey, Role: config.RoleHuman},
		},
		Environments: envs,
		Check: config.CheckConfig{
			AllowPlaintext: []string{".env.example"},
		},
	}

	if prodKey != "" {
		cfg.Recipients[rcptName+"-prod"] = config.RecipientEntry{Key: prodKey, Role: config.RoleHuman}
	}
	rawCfg, err := config.MarshalCanonical(cfg)
	if err != nil {
		return err
	}

	root, err := os.OpenRoot(cwd)
	if err != nil {
		return err
	}
	defer root.Close()

	if err := fsutil.WriteAtomicRoot(root, cwd, config.ConfigFileName, rawCfg, 0644); err != nil {
		return err
	}
	if err := ensureLinesInRootFile(root, cwd, ".gitattributes", []string{"*.segel binary"}); err != nil {
		return fmt.Errorf("update .gitattributes: %w", err)
	}
	if err := ensureLinesInRootFile(root, cwd, ".gitignore", managedGitignoreLines); err != nil {
		return fmt.Errorf("update .gitignore: %w", err)
	}

	fmt.Fprintf(a.Stdout, "Initialized %s (repo_id=%s, envs=%s, recipient=%s)\n",
		config.ConfigFileName, cfg.RepoID, strings.Join(envNames(cfg), ","), rcptName)
	if prodKey != "" {
		fmt.Fprintf(a.Stdout, "Production recipient: %s-prod (separate key)\n", rcptName)
	} else if hasProd && hasOther {
		fmt.Fprintln(a.Stderr, "segel: warning: production shares a key with other environments. Separate recipients before sealing production secrets (see segel doctor).")
	}

	// Offer or install pre-commit hook when inside a Git repo.
	if !noHook && git.VerifyToplevelMatches(cwd) == nil {
		install := a.Globals.Yes
		if !install {
			if ok, cerr := a.confirmTTY("Install fail-closed Git pre-commit hook (`segel check --staged`)?"); cerr == nil && ok {
				install = true
			}
		}
		if install {
			if herr := a.installPreCommitHook(cwd, false); herr != nil {
				fmt.Fprintf(a.Stderr, "segel: warning: could not install pre-commit hook: %v\n", herr)
			}
		} else {
			fmt.Fprintf(a.Stderr, "Tip: run `segel hook install` to enable the pre-commit secret guard.\n")
		}
	}
	return nil
}

func (a *App) resolveOrCreateLocalPubkey() (string, error) {
	if a.Globals.IdentityPath != "" {
		return crypto.ReadPublicKey(a.Globals.IdentityPath)
	}
	if envFile := os.Getenv("SEGEL_IDENTITY_FILE"); envFile != "" {
		return crypto.ReadPublicKey(envFile)
	}
	if envKey := os.Getenv("SEGEL_KEY"); envKey != "" {
		id, err := crypto.ParseHybridIdentityText([]byte(envKey))
		if err != nil {
			return "", cryptoErr(err)
		}
		return id.Recipient().String(), nil
	}
	defPath, err := crypto.DefaultIdentityPath()
	if err != nil {
		return "", err
	}
	pub, err := crypto.ReadPublicKey(defPath)
	if err == nil {
		return pub, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", cryptoErr(err)
	}
	generate := a.Globals.Yes
	if !generate {
		ok, cerr := a.confirmTTY(fmt.Sprintf("No local identity found at %s. Generate a new hybrid PQ identity now?", defPath))
		if cerr != nil {
			return "", fmt.Errorf("no local identity found at %s; run `segel keygen` first", defPath)
		}
		generate = ok
	}
	if !generate {
		return "", fmt.Errorf("no local identity found at %s; run `segel keygen` first", defPath)
	}
	id, err := crypto.GenerateIdentity()
	if err != nil {
		return "", cryptoErr(err)
	}
	if err := crypto.SaveIdentity(defPath, id, "", 0, false); err != nil {
		return "", cryptoErr(err)
	}
	fmt.Fprintf(a.Stderr, "Generated hybrid PQ identity at %s\n", defPath)
	return id.Recipient().String(), nil
}

func defaultRecipientName() string {
	u, err := user.Current()
	var raw string
	if err == nil && u.Username != "" {
		raw = u.Username
	} else {
		raw = os.Getenv("USER")
	}
	// Sanitize to match config.reName (`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`).
	var sb strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			sb.WriteRune(r)
		}
	}
	name := strings.TrimLeft(sb.String(), "._-")
	if name == "" {
		return "owner"
	}
	if len(name) > 64 {
		name = name[:64]
	}
	return name
}

func ensureLinesInRootFile(root *os.Root, repoRoot, relPath string, wantLines []string) error {
	var existing []byte
	if _, err := root.Lstat(relPath); err == nil {
		f, oerr := fsutil.OpenFileNoFollow(repoRoot, relPath, os.O_RDONLY, 0)
		if oerr != nil {
			return oerr
		}
		existing, oerr = readAllBounded(f, 1024*1024)
		_ = f.Close()
		if oerr != nil {
			return oerr
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	present := make(map[string]struct{})
	for _, line := range strings.Split(string(existing), "\n") {
		present[strings.TrimSpace(line)] = struct{}{}
	}
	var toAdd []string
	for _, want := range wantLines {
		if _, ok := present[want]; !ok {
			toAdd = append(toAdd, want)
		}
	}
	if len(toAdd) == 0 && len(existing) > 0 {
		return nil
	}

	var buf bytes.Buffer
	buf.Write(existing)
	if len(existing) > 0 && !bytes.HasSuffix(existing, []byte("\n")) {
		buf.WriteByte('\n')
	}
	for _, line := range toAdd {
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	return fsutil.WriteAtomicRoot(root, repoRoot, relPath, buf.Bytes(), 0644)
}

func (a *App) cmdHook(args []string) error {
	if len(args) == 0 || args[0] != "install" {
		return usageErr("usage: segel hook install [--force]")
	}
	fs := a.newFlagSet("hook install")
	var force bool
	fs.BoolVar(&force, "force", false, "overwrite existing non-segel pre-commit hook")
	if help, err := parseFlags(fs, args[1:]); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("hook install accepts no positional arguments")
	}

	repoRoot, _, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	if err := a.requireGitRepo(repoRoot); err != nil {
		return err
	}
	return a.installPreCommitHook(repoRoot, force)
}

func (a *App) installPreCommitHook(repoRoot string, force bool) error {
	hooksDir, err := git.HooksDir(repoRoot)
	if err != nil {
		return fmt.Errorf("locate git hooks directory: %w", err)
	}
	// Warn if core.hooksPath resolves outside this repository (shared global hooks dir).
	if realRepo, rerr := filepath.EvalSymlinks(repoRoot); rerr == nil {
		if realHooks, herr := resolveExistingAncestor(hooksDir); herr == nil {
			if rel, relErr := filepath.Rel(realRepo, realHooks); relErr != nil || strings.HasPrefix(rel, "..") {
				fmt.Fprintf(a.Stderr, "segel: warning: git hooks directory %q is outside this repository (global core.hooksPath) — installing pre-commit there will affect other repositories using that hooksPath!\n", hooksDir)
			}
		}
	}
	if err := os.MkdirAll(hooksDir, 0755); err != nil {
		return fmt.Errorf("create hooks directory %q: %w", hooksDir, err)
	}
	hookPath := filepath.Join(hooksDir, "pre-commit")
	if info, err := os.Lstat(hookPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlinked hook %q", hookPath)
		}
		existing, rerr := os.ReadFile(hookPath)
		if rerr != nil {
			return rerr
		}
		if !bytes.Contains(existing, []byte(segelHookMarker)) && !force {
			return fmt.Errorf("existing pre-commit hook at %s is not managed by segel (add `segel check --staged` to it manually, or re-run with --force)", hookPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	if err := fsutil.WriteAtomicExternal(hookPath, []byte(segelHookScript), 0755); err != nil {
		return fmt.Errorf("write pre-commit hook: %w", err)
	}
	fmt.Fprintf(a.Stdout, "Installed pre-commit hook at %s\n", hookPath)
	return nil
}

func (a *App) cmdStatus(args []string) error {
	fs := a.newFlagSet("status")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("status accepts no positional arguments")
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}

	fmt.Fprintf(a.Stdout, "Repository: %s (repo_id=%s)\n", repoRoot, cfg.RepoID)

	// Identity status (best-effort without failing if no key configured yet).
	var myFP string
	var myName string
	if pub, source, perr := a.probeActivePubkey(); perr == nil {
		rcpt, rerr := age.ParseHybridRecipient(pub)
		if rerr == nil {
			myFP = crypto.RecipientFingerprint(rcpt)
			for name, entry := range cfg.Recipients {
				if r2, e2 := age.ParseHybridRecipient(entry.Key); e2 == nil && crypto.RecipientFingerprint(r2) == myFP {
					myName = name
					break
				}
			}
			label := crypto.ShortFingerprint(myFP)
			if myName != "" {
				label = fmt.Sprintf("%s (%s)", myName, label)
			}
			fmt.Fprintf(a.Stdout, "Identity:   %s [%s]\n", label, source)
		}
	} else {
		fmt.Fprintf(a.Stdout, "Identity:   not configured (%v)\n", perr)
	}

	// Hook status (must exist, contain segel check, AND be executable!).
	if git.VerifyToplevelMatches(repoRoot) == nil {
		if hooksDir, herr := git.HooksDir(repoRoot); herr == nil {
			hookPath := filepath.Join(hooksDir, "pre-commit")
			if info, serr := os.Stat(hookPath); serr == nil {
				if raw, rerr := os.ReadFile(hookPath); rerr == nil && bytes.Contains(raw, []byte("segel check")) {
					if info.Mode().Perm()&0111 != 0 {
						fmt.Fprintf(a.Stdout, "Git hook:   installed (%s)\n", hookPath)
					} else {
						fmt.Fprintf(a.Stdout, "Git hook:   NOT executable (%s — run `chmod +x %s`)\n", hookPath, hookPath)
					}
				} else {
					fmt.Fprintf(a.Stdout, "Git hook:   NOT installed (run `segel hook install`)\n")
				}
			} else {
				fmt.Fprintf(a.Stdout, "Git hook:   NOT installed (run `segel hook install`)\n")
			}
		}
	}

	fmt.Fprintln(a.Stdout, "\nEnvironments:")

	for _, envName := range envNames(cfg) {
		envCfg := cfg.Environments[envName]
		canDecrypt := false
		if myFP != "" {
			if fps, ferr := cfg.EnvFingerprints(envName); ferr == nil {
				for _, fp := range fps {
					if fp == myFP {
						canDecrypt = true
						break
					}
				}
			}
		}
		accessStr := "no-access"
		if canDecrypt {
			accessStr = "decryptable"
		} else if !a.hasIdentityOverride() && !IsCI() {
			if candidate, err := a.probeSplitIdentity(repoRoot, cfg, envName); err == nil && candidate != nil {
				trust := "untrusted"
				if crypto.VerifyTrustBinding(*candidate) == nil {
					trust = "trusted"
				}
				accessStr = fmt.Sprintf("configured recipient match (%s, %s)", candidate.KeyName, trust)
			}
		}
		var notes []string
		if cfg.NonCIRecipientCount(envName) < 2 {
			notes = append(notes, "bus-factor<2")
		}
		// Keyless stanza-count check for pending rekey detection.
		for _, f := range envCfg.Files {
			fp, oerr := fsutil.OpenFileNoFollow(repoRoot, f.Path, os.O_RDONLY, 0)
			if oerr != nil {
				notes = append(notes, fmt.Sprintf("missing:%s", f.Path))
				continue
			}
			info, serr := fp.Stat()
			var insp *crypto.StanzaReport
			if serr != nil {
				oerr = serr
			} else {
				insp, oerr = crypto.InspectCiphertext(fp, info.Size())
			}
			_ = fp.Close()
			if oerr != nil {
				notes = append(notes, fmt.Sprintf("invalid:%s", f.Path))
			} else if insp != nil && insp.StanzaCount != len(envCfg.Recipients) {
				notes = append(notes, fmt.Sprintf("PENDING REKEY (%s has %d stanzas, config lists %d)", f.Path, insp.StanzaCount, len(envCfg.Recipients)))
			}
		}
		noteStr := ""
		if len(notes) > 0 {
			noteStr = "  [" + strings.Join(notes, "; ") + "]"
		}
		fmt.Fprintf(a.Stdout, "  %-12s %-12s %d files, %d recipients%s\n",
			envName, accessStr, len(envCfg.Files), len(envCfg.Recipients), noteStr)
	}
	return nil
}

func (a *App) probeSplitIdentity(repoRoot string, cfg *config.Config, envName string) (*crypto.TrustBinding, error) {
	humans, err := cfg.EnvHumanFingerprints(envName)
	if err != nil {
		return nil, err
	}
	fps, err := cfg.EnvFingerprints(envName)
	if err != nil {
		return nil, err
	}
	return crypto.ProbeSplitIdentity(crypto.AutoIdentityRequest{
		RepoRoot: repoRoot, RepoID: cfg.RepoID, Env: envName, EnvFingerprints: fps, HumanFingerprints: humans, StrictPerms: a.Globals.StrictPerms,
	})
}

func (a *App) probeActivePubkey() (pub, source string, err error) {
	if a.Globals.IdentityPath != "" {
		pub, err = crypto.ReadPublicKey(a.Globals.IdentityPath)
		return pub, "--identity", err
	}
	if envFile := os.Getenv("SEGEL_IDENTITY_FILE"); envFile != "" {
		pub, err = crypto.ReadPublicKey(envFile)
		return pub, "SEGEL_IDENTITY_FILE", err
	}
	if envKey := os.Getenv("SEGEL_KEY"); envKey != "" {
		id, perr := crypto.ParseHybridIdentityText([]byte(envKey))
		if perr != nil {
			return "", "SEGEL_KEY", perr
		}
		return id.Recipient().String(), "SEGEL_KEY", nil
	}
	defPath, derr := crypto.DefaultIdentityPath()
	if derr != nil {
		return "", "default", derr
	}
	pub, err = crypto.ReadPublicKey(defPath)
	return pub, defPath, err
}

func readAllBounded(f *os.File, maxBytes int64) ([]byte, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if info.Size() > maxBytes {
		return nil, fmt.Errorf("file exceeds %d bytes", maxBytes)
	}
	buf := make([]byte, 0, info.Size())
	tmp := make([]byte, 32*1024)
	for {
		n, rerr := f.Read(tmp)
		if n > 0 {
			if int64(len(buf)+n) > maxBytes {
				return nil, fmt.Errorf("file exceeds %d bytes", maxBytes)
			}
			buf = append(buf, tmp[:n]...)
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return nil, rerr
		}
	}
	return buf, nil
}
