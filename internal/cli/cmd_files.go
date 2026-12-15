package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/dotenv"
	"github.com/kairxa/segel/internal/editor"
	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/git"
	"github.com/kairxa/segel/internal/tx"
	"golang.org/x/sys/unix"
)

var reConflictMarkerLine = regexp.MustCompile(`(?m)^(<{7}|\|{7}|={7}|>{7})( |$)`)

func (a *App) cmdSeal(args []string) error {
	fs := a.newFlagSet("seal")
	var envFlag, kindFlag, outFlag string
	var rmSrc bool
	fs.StringVarP(&envFlag, "env", "e", "", "target environment")
	fs.StringVar(&kindFlag, "kind", "", "file kind: env or file (auto-inferred if omitted)")
	fs.StringVarP(&outFlag, "out", "o", "", "output .segel path relative to repo root (defaults to <src>.segel)")
	fs.BoolVar(&rmSrc, "rm", false, "delete plaintext source file after atomic write and decrypt-verification")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 1 {
		return usageErr("usage: segel seal <src-path> [-e <env>] [--kind env|file] [--out <path.segel>] [--rm]")
	}

	srcArg := fs.Arg(0)
	if strings.HasSuffix(strings.ToLower(srcArg), ".segel") {
		return usageErr("refusing to double-seal input already ending in .segel (%q)", srcArg)
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	envName, source, err := resolveEnvNameWithSource(cfg, envFlag)
	if err != nil {
		return usageErr("%v", err)
	}

	// Read source plaintext safely (refusing symlinks & non-regular files!).
	plaintext, err := readExternalRegularNoFollow(srcArg, int64(a.Globals.MaxSize))
	if err != nil {
		return err
	}
	defer clear(plaintext)

	if bytes.HasPrefix(plaintext, []byte("age-encryption.org/v1\n")) {
		return errors.New("refusing to double-seal input that already starts with an age header (age-encryption.org/v1)")
	}

	// Determine target sealed path relative to repo root.
	var relSealedPath string
	if outFlag != "" {
		relSealedPath, err = a.resolveRepoRelPath(repoRoot, outFlag)
		if err != nil {
			return err
		}
	} else {
		relSrc, rerr := a.resolveRepoRelPath(repoRoot, srcArg)
		if rerr != nil {
			return fmt.Errorf("source %q is outside repo; specify --out <repo-relative.segel>: %w", srcArg, rerr)
		}
		relSealedPath = relSrc + ".segel"
	}
	if err := crypto.ValidateSealedPath(relSealedPath); err != nil {
		return usageErr("%v", err)
	}

	// Infer kind if omitted.
	var kind crypto.Kind
	if kindFlag == "" {
		kind = inferFileKind(strings.TrimSuffix(relSealedPath, ".segel"))
		fmt.Fprintf(a.Stderr, "Inferred kind=%q for %s\n", kind, relSealedPath)
	} else {
		kind = crypto.Kind(kindFlag)
		if kind != crypto.KindEnv && kind != crypto.KindFile {
			return usageErr("invalid --kind %q (expected env or file)", kindFlag)
		}
	}

	if kind == crypto.KindEnv {
		if _, err := dotenv.Parse(plaintext); err != nil {
			return fmt.Errorf("validate .env syntax before sealing: %w", err)
		}
	}

	// Bootstrap needs no private key unless --rm requires verification.
	var loadedID *crypto.LoadedIdentity
	var binding *crypto.TrustBinding
	if rmSrc || len(cfg.Environments[envName].Files) > 0 {
		loadedID, binding, err = a.loadIdentityForEnv(repoRoot, cfg, envName, source != "CI_ENVIRONMENT_NAME")
		if err != nil {
			if rmSrc {
				return cryptoErr(fmt.Errorf("--rm requires loading your identity to decrypt-verify the sealed output: %w", err))
			}
			return cryptoErr(fmt.Errorf("decrypt access to an existing file in env %q is required to recover env_token: %w", envName, err))
		}
	}

	// Acquire repo lock and reload .segel.toml to avoid concurrent bootstrap races.
	lk, err := tx.LockRepo(repoRoot)
	if err != nil {
		return fmt.Errorf("acquire repo lock: %w", err)
	}
	defer func() { _ = lk.Release() }()

	cfg, err = config.LoadFromRoot(repoRoot)
	if err != nil {
		return err
	}
	envCfg, ok := cfg.Environments[envName]
	if !ok {
		return fmt.Errorf("environment %q no longer exists in %s", envName, config.ConfigFileName)
	}
	if err := revalidateAutoIdentity(repoRoot, cfg, envName, loadedID, binding); err != nil {
		return err
	}
	if loadedID == nil && len(envCfg.Files) > 0 {
		return errors.New("environment was bootstrapped concurrently; retry seal")
	}
	recipients, err := cfg.EnvRecipients(envName)
	if err != nil {
		return err
	}
	targetFPs, err := cfg.EnvFingerprints(envName)
	if err != nil {
		return err
	}

	if rmSrc && !isIdentityRecipient(loadedID.Identity, recipients) {
		return errors.New("refusing --rm: your identity is not a recipient of this environment and cannot decrypt-verify the sealed output")
	}

	// Check if path is already declared in a DIFFERENT environment.
	if existingEnv, existingFC, found := cfg.FindFile(relSealedPath); found && existingEnv != envName {
		return fmt.Errorf("%q is already declared in environment %q (cannot re-assign to %q)", relSealedPath, existingEnv, envName)
	} else if found && existingFC.Kind != kind {
		return fmt.Errorf("%q is already declared with kind=%q (got --kind=%q)", relSealedPath, existingFC.Kind, kind)
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return err
	}
	defer root.Close()

	// Obtain env_token:
	// - First file in env -> bootstrap fresh 32-byte env_token & set token_id.
	// - Non-first file in env -> MUST decrypt an existing file in env to recover
	//   env_token (enforcing T6 capability boundary!).
	var envToken string
	if len(envCfg.Files) == 0 {
		envToken, err = crypto.GenerateEnvToken()
		if err != nil {
			return cryptoErr(err)
		}
		tokID, err := crypto.EnvTokenCommitmentHex(envToken)
		if err != nil {
			return cryptoErr(err)
		}
		envCfg.TokenID = tokID
	} else {
		// Prefer decrypting relSealedPath itself if already declared (also checks recipient drift!),
		// else decrypt the first existing sibling in env.
		probeFile := envCfg.Files[0]
		reSealingExisting := false
		for _, f := range envCfg.Files {
			if f.Path == relSealedPath {
				probeFile = f
				reSealingExisting = true
				break
			}
		}
		probeF, perr := fsutil.OpenFileNoFollow(repoRoot, probeFile.Path, os.O_RDONLY, 0)
		if perr != nil {
			return fmt.Errorf("open existing env file %q to recover env_token: %w", probeFile.Path, perr)
		}
		sf, oerr := crypto.Open(probeF, loadedID.Identity, int64(a.Globals.MaxSize))
		_ = probeF.Close()
		if oerr != nil {
			return cryptoErr(fmt.Errorf("decrypt existing env file %q to recover env_token: %w", probeFile.Path, oerr))
		}
		clear(sf.Payload)
		expected := crypto.ExpectedContext{
			RepoID:  cfg.RepoID,
			Env:     envName,
			Path:    probeFile.Path,
			Kind:    probeFile.Kind,
			TokenID: envCfg.TokenID,
			Rcpt:    targetFPs,
		}
		diff, verr := crypto.VerifyContext(&sf.Header, expected)
		if verr != nil {
			return cryptoErr(fmt.Errorf("existing env file %q failed context verification: %w", probeFile.Path, verr))
		}
		// NEVER reuse an old env_token when a recipient was removed from .segel.toml
		// (would silently disarm PENDING REKEY without rotating env_token!).
		if len(diff.Removed) > 0 {
			return fmt.Errorf("environment %q has pending recipient removal(s) on %s; run `segel rekey -e %s` first so env_token is rotated before sealing", envName, probeFile.Path, envName)
		}
		if reSealingExisting && diff.Changed() {
			if cerr := a.confirmRecipientDrift(relSealedPath, sf.Header.Rcpt, targetFPs); cerr != nil {
				return cerr
			}
		}
		envToken = sf.Header.EnvToken
	}

	// Ensure parent directory inside root exists without symlink traversal.
	if err := fsutil.CheckNoSymlinkPath(root, relSealedPath, true); err != nil {
		return err
	}
	if parent := path.Dir(relSealedPath); parent != "." {
		if err := root.MkdirAll(parent, 0755); err != nil {
			return fmt.Errorf("create parent directory %q: %w", parent, err)
		}
	}

	ct, err := crypto.Seal(crypto.Header{
		RepoID:   cfg.RepoID,
		Env:      envName,
		Path:     relSealedPath,
		Kind:     kind,
		EnvToken: envToken,
	}, plaintext, recipients)
	if err != nil {
		return cryptoErr(err)
	}

	// Structural PQ check before committing.
	insp, err := crypto.InspectCiphertext(bytes.NewReader(ct), int64(len(ct)))
	if err != nil {
		return cryptoErr(fmt.Errorf("verify sealed ciphertext: %w", err))
	}
	if insp.StanzaCount != len(recipients) {
		return fmt.Errorf("sealed stanza count %d != expected %d", insp.StanzaCount, len(recipients))
	}

	// Commit sealed file atomically.
	if err := fsutil.WriteAtomicRoot(root, repoRoot, relSealedPath, ct, 0644); err != nil {
		return err
	}

	// Register file in .segel.toml if new (or first file bootstrapping token_id).
	alreadyListed := false
	for _, f := range envCfg.Files {
		if f.Path == relSealedPath {
			alreadyListed = true
			break
		}
	}
	if !alreadyListed {
		envCfg.Files = append(envCfg.Files, config.FileConfig{Path: relSealedPath, Kind: kind})
	}
	cfg.Environments[envName] = envCfg
	cfgBytes, err := config.MarshalCanonical(cfg)
	if err != nil {
		return err
	}
	if err := fsutil.WriteAtomicRoot(root, repoRoot, config.ConfigFileName, cfgBytes, 0644); err != nil {
		return err
	}

	// Verify written file from disk before optional --rm!
	if rmSrc {
		diskF, rerr := fsutil.OpenFileNoFollow(repoRoot, relSealedPath, os.O_RDONLY, 0)
		if rerr != nil {
			return fmt.Errorf("verify written sealed file before --rm: %w", rerr)
		}
		sf, oerr := crypto.Open(diskF, loadedID.Identity, int64(a.Globals.MaxSize))
		_ = diskF.Close()
		if oerr != nil {
			return cryptoErr(fmt.Errorf("decrypt-verify failed before --rm (source kept): %w", oerr))
		}
		match := bytes.Equal(sf.Payload, plaintext)
		clear(sf.Payload)
		if !match {
			return errors.New("decrypt-verify byte mismatch before --rm (source kept)")
		}
		if err := os.Remove(srcArg); err != nil {
			return fmt.Errorf("sealed successfully to %s, but failed to remove source %q: %w", relSealedPath, srcArg, err)
		}
		fmt.Fprintf(a.Stdout, "Sealed %s -> %s (env=%s, kind=%s) and removed source.\n", srcArg, relSealedPath, envName, kind)
		return nil
	}

	if unsafe, reason, uerr := git.IsTrackedOrUnignored(repoRoot, srcArg); uerr == nil && unsafe {
		fmt.Fprintf(a.Stderr, "segel: warning: plaintext source %q remains on disk and %s — remove it or pass --rm next time.\n", srcArg, reason)
	}
	fmt.Fprintf(a.Stdout, "Sealed %s -> %s (env=%s, kind=%s).\n", srcArg, relSealedPath, envName, kind)
	return nil
}

func inferFileKind(plainPath string) crypto.Kind {
	base := strings.ToLower(path.Base(plainPath))
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return crypto.KindEnv
	}
	return crypto.KindFile
}

func (a *App) cmdRm(args []string) error {
	fs := a.newFlagSet("rm")
	var allowDirty bool
	fs.BoolVar(&allowDirty, "allow-dirty", false, "allow uncommitted modifications on target files")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 1 {
		return usageErr("usage: segel rm <file.segel>")
	}

	repoRoot, oldCfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	relPath, err := a.resolveRepoRelPath(repoRoot, fs.Arg(0))
	if err != nil {
		return err
	}
	envName, _, found := oldCfg.FindFile(relPath)
	if !found {
		return fmt.Errorf("%q is not declared in %s", relPath, config.ConfigFileName)
	}

	newCfg, err := cloneConfig(oldCfg)
	if err != nil {
		return err
	}
	envCfg := newCfg.Environments[envName]
	filtered := make([]config.FileConfig, 0, len(envCfg.Files))
	for _, f := range envCfg.Files {
		if f.Path != relPath {
			filtered = append(filtered, f)
		}
	}
	envCfg.Files = filtered
	if len(envCfg.Files) == 0 {
		envCfg.TokenID = ""
	}
	newCfg.Environments[envName] = envCfg
	if err := newCfg.Validate(); err != nil {
		return err
	}

	if _, err := tx.Execute(tx.ResealOptions{
		RepoRoot:   repoRoot,
		OldConfig:  oldCfg,
		NewConfig:  newCfg,
		TargetEnvs: []string{envName},
		AllowDirty: allowDirty,
		RemovePath: relPath,
		ErrWriter:  a.Stderr,
	}); err != nil {
		return mapErr(err)
	}
	fmt.Fprintf(a.Stdout, "Removed %s from environment %q.\n", relPath, envName)
	return nil
}

func (a *App) cmdMv(args []string) error {
	fs := a.newFlagSet("mv")
	var allowDirty bool
	fs.BoolVar(&allowDirty, "allow-dirty", false, "allow uncommitted modifications on target files")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 2 {
		return usageErr("usage: segel mv <old.segel> <new.segel>")
	}

	repoRoot, oldCfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	oldRel, err := a.resolveRepoRelPath(repoRoot, fs.Arg(0))
	if err != nil {
		return err
	}
	newRel, err := a.resolveRepoRelPath(repoRoot, fs.Arg(1))
	if err != nil {
		return err
	}
	if err := crypto.ValidateSealedPath(newRel); err != nil {
		return usageErr("%v", err)
	}
	if oldRel == newRel {
		return usageErr("source and destination paths are identical (%q)", oldRel)
	}
	envName, fcfg, found := oldCfg.FindFile(oldRel)
	if !found {
		return fmt.Errorf("%q is not declared in %s", oldRel, config.ConfigFileName)
	}
	if _, _, dup := oldCfg.FindFile(newRel); dup {
		return fmt.Errorf("destination %q is already declared in %s", newRel, config.ConfigFileName)
	}

	newCfg, err := cloneConfig(oldCfg)
	if err != nil {
		return err
	}
	envCfg := newCfg.Environments[envName]
	for i := range envCfg.Files {
		if envCfg.Files[i].Path == oldRel {
			envCfg.Files[i] = config.FileConfig{Path: newRel, Kind: fcfg.Kind}
			break
		}
	}
	newCfg.Environments[envName] = envCfg
	if err := newCfg.Validate(); err != nil {
		return err
	}

	loaded, binding, err := a.loadIdentityForEnv(repoRoot, oldCfg, envName, true)
	if err != nil {
		return err
	}

	if _, err := tx.Execute(tx.ResealOptions{
		RepoRoot:        repoRoot,
		OldConfig:       oldCfg,
		NewConfig:       newCfg,
		TargetEnvs:      []string{envName},
		Identity:        loaded.Identity,
		MaxPayloadBytes: int64(a.Globals.MaxSize),
		AllowDirty:      allowDirty,
		Yes:             a.Globals.Yes,
		ConfirmFunc:     a.confirmTTY,
		ErrWriter:       a.Stderr,
		MoveOldPath:     oldRel,
		PreCommitCheck:  autoIdentityCheck(repoRoot, oldCfg, envName, loaded, binding),
		MoveNewPath:     newRel,
	}); err != nil {
		return mapErr(err)
	}
	fmt.Fprintf(a.Stdout, "Moved %s -> %s (env=%s, header.path updated).\n", oldRel, newRel, envName)
	return nil
}

func (a *App) cmdEdit(args []string) error {
	fs := a.newFlagSet("edit")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 1 {
		return usageErr("usage: segel edit <file.segel>")
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	relPath, err := a.resolveRepoRelPath(repoRoot, fs.Arg(0))
	if err != nil {
		return err
	}
	envName, fcfg, found := cfg.FindFile(relPath)
	if !found {
		return fmt.Errorf("%q is not declared in %s", relPath, config.ConfigFileName)
	}
	loaded, binding, err := a.loadIdentityForEnv(repoRoot, cfg, envName, true)
	if err != nil {
		return err
	}

	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return err
	}
	defer root.Close()

	// Stream ciphertext through sha256 + crypto.Open (supports arbitrary --max-size cleanly).
	origHash, sf, err := hashAndOpenRootFile(repoRoot, relPath, loaded.Identity, int64(a.Globals.MaxSize))
	if err != nil {
		return mapErr(err)
	}
	defer clear(sf.Payload)

	targetFPs, err := cfg.EnvFingerprints(envName)
	if err != nil {
		return err
	}
	expected := crypto.ExpectedContext{
		RepoID:  cfg.RepoID,
		Env:     envName,
		Path:    relPath,
		Kind:    fcfg.Kind,
		TokenID: cfg.Environments[envName].TokenID,
		Rcpt:    targetFPs,
	}
	diff, err := crypto.VerifyContext(&sf.Header, expected)
	if err != nil {
		return cryptoErr(err)
	}
	// Block editing while a recipient removal is pending so `edit` never disarms
	// PENDING REKEY by reusing the old env_token!
	if len(diff.Removed) > 0 {
		return fmt.Errorf("environment %q has pending recipient removal(s) on %s; run `segel rekey -e %s` first so env_token is rotated before editing", envName, relPath, envName)
	}

	guard, err := newTempDirGuard("segel-edit-*")
	if err != nil {
		return err
	}
	defer guard.Close()

	plainBase := path.Base(strings.TrimSuffix(relPath, ".segel"))
	if plainBase == "" || plainBase == "." || plainBase == "/" {
		plainBase = "secret.tmp"
	}
	editPath := filepath.Join(guard.Dir(), plainBase)
	if err := fsutil.WriteAtomicExternal(editPath, sf.Payload, 0600); err != nil {
		return err
	}

	runner := &editor.Runner{
		Stdin:  a.Stdin,
		Stdout: a.Stdout,
		Stderr: a.Stderr,
	}
	editorCmd := editor.ResolveEditorCmd()

	var edited []byte
	for {
		guard.SuspendSignalExit()
		eres, rerr := runner.Run(editorCmd, editPath)
		guard.ResumeSignalExit()
		if rerr != nil {
			return mapErr(rerr)
		}
		edited, err = readExternalRegularNoFollow(editPath, int64(a.Globals.MaxSize))
		if err != nil {
			return fmt.Errorf("re-open edited temp file: %w", err)
		}

		if bytes.Equal(edited, sf.Payload) {
			if eres.ImmediateExit {
				fmt.Fprintf(a.Stderr, "segel: warning: editor %q exited in %v without changes (if using a GUI editor, pass --wait).\n", editorCmd, eres.Elapsed.Round(1e6))
				if !a.Globals.Yes {
					if ok, cerr := a.confirmTTY("Re-check buffer after saving in your editor? (No = abort & discard)"); cerr == nil && ok {
						clear(edited)
						edited, err = readExternalRegularNoFollow(editPath, int64(a.Globals.MaxSize))
						if err != nil {
							return err
						}
						if !bytes.Equal(edited, sf.Payload) {
							goto validateEdited
						}
					}
				}
			}
			clear(edited)
			fmt.Fprintln(a.Stdout, "No changes made; file untouched.")
			return nil
		}

	validateEdited:
		if fcfg.Kind == crypto.KindEnv {
			if _, perr := dotenv.Parse(edited); perr != nil {
				clear(edited)
				fmt.Fprintf(a.Stderr, "segel: .env syntax error: %v\n", perr)
				if !a.Globals.Yes {
					if ok, cerr := a.confirmTTY("Re-open editor to fix syntax error?"); cerr == nil && ok {
						continue
					}
				}
				return fmt.Errorf("aborted edit due to .env syntax error: %w", perr)
			}
		}
		break
	}
	defer clear(edited)

	// Re-acquire repo lock and verify optimistic concurrency on BOTH the sealed file
	// AND `.segel.toml` (token_id, file declaration, pending removals)!
	lk, err := tx.LockRepo(repoRoot)
	if err != nil {
		return err
	}
	defer func() { _ = lk.Release() }()

	curHash, err := hashRootFileNoFollow(repoRoot, relPath)
	if err != nil {
		guard.Preserve()
		return fmt.Errorf("%s could not be verified after edit (%w); your edited buffer has been preserved at %s (delete it manually once recovered)", relPath, err, editPath)
	}
	if curHash != origHash {
		guard.Preserve()
		return fmt.Errorf("%s changed on disk while you were editing (e.g. concurrent git pull); aborting overwrite. Your edited buffer has been preserved at %s (delete it manually once recovered)", relPath, editPath)
	}

	curCfg, err := config.LoadFromRoot(repoRoot)
	if err != nil {
		guard.Preserve()
		return fmt.Errorf("reload %s after edit (%w); your edited buffer has been preserved at %s (delete it manually once recovered)", config.ConfigFileName, err, editPath)
	}
	if err := revalidateAutoIdentity(repoRoot, curCfg, envName, loaded, binding); err != nil {
		guard.Preserve()
		return cryptoErr(fmt.Errorf("%w; your edited buffer has been preserved at %s (delete it manually once recovered)", err, editPath))
	}
	curEnv, curFC, stillDeclared := curCfg.FindFile(relPath)
	if !stillDeclared || curEnv != envName || curFC.Kind != fcfg.Kind || curCfg.Environments[envName].TokenID != expected.TokenID {
		guard.Preserve()
		return fmt.Errorf("%s changed concurrently while you were editing (file declaration or token_id changed); aborting overwrite. Your edited buffer has been preserved at %s (delete it manually once recovered)", config.ConfigFileName, editPath)
	}
	curFPs, err := curCfg.EnvFingerprints(envName)
	if err != nil {
		guard.Preserve()
		return err
	}
	postDiff := crypto.DiffFingerprints(sf.Header.Rcpt, curFPs)
	if len(postDiff.Removed) > 0 {
		guard.Preserve()
		return fmt.Errorf("recipient(s) were removed from env %q in %s while you were editing; run `segel rekey -e %s` first. Your edited buffer has been preserved at %s (delete it manually once recovered)", envName, config.ConfigFileName, envName, editPath)
	}
	if err := a.confirmRecipientDrift(relPath, sf.Header.Rcpt, curFPs); err != nil {
		return err
	}
	recipients, err := curCfg.EnvRecipients(envName)
	if err != nil {
		return err
	}

	newCT, err := crypto.Seal(crypto.Header{
		RepoID:   curCfg.RepoID,
		Env:      envName,
		Path:     relPath,
		Kind:     fcfg.Kind,
		EnvToken: sf.Header.EnvToken,
	}, edited, recipients)
	if err != nil {
		return cryptoErr(err)
	}
	insp, err := crypto.InspectCiphertext(bytes.NewReader(newCT), int64(len(newCT)))
	if err != nil {
		return cryptoErr(err)
	}
	if insp.StanzaCount != len(recipients) {
		return cryptoErr(fmt.Errorf("sealed ciphertext stanza count (%d) != expected recipients (%d)", insp.StanzaCount, len(recipients)))
	}
	if err := fsutil.WriteAtomicRoot(root, repoRoot, relPath, newCT, 0644); err != nil {
		return err
	}
	fmt.Fprintf(a.Stdout, "Updated %s.\n", relPath)
	return nil
}

func (a *App) cmdDecrypt(args []string) error {
	fs := a.newFlagSet("decrypt")
	var outPath, modeStr string
	var force bool
	fs.StringVarP(&outPath, "out", "o", "", "output file path (default: stdout)")
	fs.StringVar(&modeStr, "mode", "0600", "file permission mode in octal when using -o")
	fs.BoolVar(&force, "force", false, "allow writing to a tracked or unignored path inside the git repo")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 1 {
		return usageErr("usage: segel decrypt <file.segel> [-o <path>] [--mode 0600] [--force]")
	}

	perm, err := parseSafeFileMode(modeStr)
	if err != nil {
		return usageErr("%v", err)
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	relPath, err := a.resolveRepoRelPath(repoRoot, fs.Arg(0))
	if err != nil {
		return err
	}
	envName, fcfg, found := cfg.FindFile(relPath)
	if !found {
		return fmt.Errorf("%q is not declared in %s (if you ran raw `git mv`, use `segel mv` instead)", relPath, config.ConfigFileName)
	}
	loaded, _, err := a.loadIdentityForEnv(repoRoot, cfg, envName, true)
	if err != nil {
		return err
	}

	expectedFPs, err := cfg.EnvFingerprints(envName)
	if err != nil {
		return err
	}
	expected := crypto.ExpectedContext{
		RepoID:          cfg.RepoID,
		Env:             envName,
		Path:            relPath,
		Kind:            fcfg.Kind,
		TokenID:         cfg.Environments[envName].TokenID,
		Rcpt:            expectedFPs,
		RejectRcptDrift: IsCI(),
	}

	inFile, err := fsutil.OpenFileNoFollow(repoRoot, relPath, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer inFile.Close()

	if outPath != "" {
		if !force {
			unsafe, reason, serr := git.IsTrackedOrUnignored(repoRoot, outPath)
			if serr != nil {
				return fmt.Errorf("check gitignore safety for %q: %w", outPath, serr)
			}
			if unsafe {
				return fmt.Errorf("refusing to write plaintext to %q: %s (add to .gitignore or pass --force)", outPath, reason)
			}
		}
		// RejectRcptDrift: IsCI() ensures ZERO bytes touch disk on CI recipient drift!
		_, diff, err := crypto.OpenToFile(inFile, loaded.Identity, expected, outPath, perm, int64(a.Globals.MaxSize))
		if err != nil {
			return cryptoErr(err)
		}
		if diff.Changed() {
			fmt.Fprintf(a.Stderr, "segel: warning: recipient set of %s differs from %s (run `segel rekey -e %s`)\n", relPath, config.ConfigFileName, envName)
		}
		fmt.Fprintf(a.Stderr, "Decrypted %s -> %s (%04o)\n", relPath, outPath, perm)
		return nil
	}

	sf, err := crypto.Open(inFile, loaded.Identity, int64(a.Globals.MaxSize))
	if err != nil {
		return cryptoErr(err)
	}
	defer clear(sf.Payload)
	diff, err := crypto.VerifyContext(&sf.Header, expected)
	if err != nil {
		return cryptoErr(err)
	}
	if diff.Changed() {
		fmt.Fprintf(a.Stderr, "segel: warning: recipient set of %s differs from %s (run `segel rekey -e %s`)\n", relPath, config.ConfigFileName, envName)
	}
	_, err = a.Stdout.Write(sf.Payload)
	return err
}

func parseSafeFileMode(s string) (os.FileMode, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 8, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid octal --mode %q: %w", s, err)
	}
	if v&07000 != 0 {
		return 0, fmt.Errorf("refusing --mode %q: setuid, setgid, and sticky bits are forbidden", s)
	}
	if v > 0777 {
		return 0, fmt.Errorf("refusing --mode %q: value exceeds 0777", s)
	}
	if v&0022 != 0 {
		return 0, fmt.Errorf("refusing --mode %q: group-writable and world-writable bits are forbidden", s)
	}
	if v == 0 {
		return 0, errors.New("refusing --mode 0000")
	}
	return os.FileMode(v), nil
}

func (a *App) cmdDiff(args []string) error {
	fs := a.newFlagSet("diff")
	var showValues, showText bool
	fs.BoolVar(&showValues, "values", false, "show plaintext secret values for kind=env diffs (default: keys only)")
	fs.BoolVar(&showText, "text", false, "show plaintext line diff for kind=file (default: SHA-256 + byte delta)")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() < 1 || fs.NArg() > 3 {
		return usageErr("usage: segel diff <file.segel> [rev1 [rev2]] [--values] [--text]")
	}

	repoRoot, workCfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	if err := a.requireGitRepo(repoRoot); err != nil {
		return err
	}
	relPath, err := a.resolveRepoRelPath(repoRoot, fs.Arg(0))
	if err != nil {
		return err
	}
	rev1 := "HEAD"
	rev2 := "" // empty => working tree
	if fs.NArg() >= 2 {
		rev1 = fs.Arg(1)
	}
	if fs.NArg() == 3 {
		rev2 = fs.Arg(2)
	}

	oldCfg, oldSHA, err := configAtGitRev(repoRoot, rev1)
	if err != nil {
		return cryptoErr(err)
	}
	newCfg, newSHA := workCfg, ""
	if rev2 != "" {
		newCfg, newSHA, err = configAtGitRev(repoRoot, rev2)
		if err != nil {
			return cryptoErr(err)
		}
	}
	loaded, err := a.loadDiffIdentity(repoRoot, relPath, oldCfg, newCfg)
	if err != nil {
		return err
	}

	oldSF, oldKind, err := decryptAtGitRev(repoRoot, oldSHA, oldCfg, relPath, loaded.Identity, int64(a.Globals.MaxSize))
	if err != nil {
		return cryptoErr(fmt.Errorf("decrypt %s at %s: %w", relPath, rev1, err))
	}
	defer clear(oldSF.Payload)

	var newSF *crypto.SealedFile
	var newKind crypto.Kind
	if rev2 == "" {
		newSF, newKind, err = decryptAtWorktree(repoRoot, workCfg, relPath, loaded.Identity, int64(a.Globals.MaxSize))
		if err != nil {
			return cryptoErr(fmt.Errorf("decrypt %s in working tree: %w", relPath, err))
		}
	} else {
		newSF, newKind, err = decryptAtGitRev(repoRoot, newSHA, newCfg, relPath, loaded.Identity, int64(a.Globals.MaxSize))
		if err != nil {
			return cryptoErr(fmt.Errorf("decrypt %s at %s: %w", relPath, rev2, err))
		}
	}
	defer clear(newSF.Payload)

	if oldKind == crypto.KindEnv && newKind == crypto.KindEnv {
		oldEntries, err := dotenv.Parse(oldSF.Payload)
		if err != nil {
			return fmt.Errorf("parse %s at %s: %w", relPath, rev1, err)
		}
		newEntries, err := dotenv.Parse(newSF.Payload)
		if err != nil {
			return fmt.Errorf("parse %s (new): %w", relPath, err)
		}
		diffs := dotenv.Diff(oldEntries, newEntries)
		if len(diffs) == 0 {
			fmt.Fprintln(a.Stdout, "No changes.")
			return nil
		}
		fmt.Fprint(a.Stdout, dotenv.FormatDiff(diffs, showValues))
		return nil
	}

	// kind == file
	oldSum := sha256.Sum256(oldSF.Payload)
	newSum := sha256.Sum256(newSF.Payload)
	if oldSum == newSum {
		fmt.Fprintln(a.Stdout, "No changes.")
		return nil
	}
	fmt.Fprintf(a.Stdout, "--- %s (%s): sha256:%s (%d bytes)\n+++ %s (%s): sha256:%s (%d bytes)\n",
		relPath, rev1, hex.EncodeToString(oldSum[:])[:16], len(oldSF.Payload),
		relPath, labelRev(rev2), hex.EncodeToString(newSum[:])[:16], len(newSF.Payload))
	if showText {
		printSimpleLineDiff(a.Stdout, string(oldSF.Payload), string(newSF.Payload))
	}
	return nil
}

func labelRev(rev string) string {
	if rev == "" {
		return "working-tree"
	}
	return rev
}

func printSimpleLineDiff(w io.Writer, oldText, newText string) {
	oldLines := strings.Split(strings.TrimSuffix(oldText, "\n"), "\n")
	newLines := strings.Split(strings.TrimSuffix(newText, "\n"), "\n")
	// Build O(n) next-occurrence index to avoid O(n^2) scans on large files.
	newPos := make(map[string][]int, len(newLines))
	for idx, ln := range newLines {
		newPos[ln] = append(newPos[ln], idx)
	}
	hasLater := func(line string, from int) bool {
		positions := newPos[line]
		for len(positions) > 0 && positions[0] < from {
			positions = positions[1:]
		}
		newPos[line] = positions
		return len(positions) > 0
	}
	i, j := 0, 0
	for i < len(oldLines) || j < len(newLines) {
		switch {
		case i < len(oldLines) && j < len(newLines) && oldLines[i] == newLines[j]:
			fmt.Fprintf(w, "  %s\n", oldLines[i])
			i++
			j++
		case i < len(oldLines) && (j >= len(newLines) || !hasLater(oldLines[i], j)):
			fmt.Fprintf(w, "- %s\n", oldLines[i])
			i++
		case j < len(newLines):
			fmt.Fprintf(w, "+ %s\n", newLines[j])
			j++
		}
	}
}

// A split key must be authorized as human in both snapshots. A legacy
// default key takes precedence if either snapshot lists it as a recipient.
func (a *App) loadDiffIdentity(root, path string, oldCfg, newCfg *config.Config) (*crypto.LoadedIdentity, error) {
	env, _, oldOK := oldCfg.FindFile(path)
	other, _, newOK := newCfg.FindFile(path)
	if !oldOK || !newOK {
		return nil, cryptoErr(fmt.Errorf("%q must be declared in both revisions", path))
	}
	if env != other || oldCfg.RepoID != newCfg.RepoID {
		return a.loadIdentity()
	}
	req := crypto.AutoIdentityRequest{RepoRoot: root, RepoID: oldCfg.RepoID, Env: env}
	for _, cfg := range []*config.Config{oldCfg, newCfg} {
		fps, err := cfg.EnvFingerprints(env)
		if err != nil {
			return nil, err
		}
		req.EnvFingerprints = append(req.EnvFingerprints, fps...)
		humans, err := cfg.EnvHumanFingerprints(env)
		if err != nil {
			return nil, err
		}
		if cfg == oldCfg {
			req.HumanFingerprints = humans
		} else {
			req.HumanFingerprints = slices.DeleteFunc(req.HumanFingerprints, func(fp string) bool { return !slices.Contains(humans, fp) })
		}
	}
	loaded, _, err := a.resolveIdentityRequest(req)
	return loaded, err
}

func configAtGitRev(repoRoot, rev string) (*config.Config, string, error) {
	sha, err := git.VerifyCommitRev(repoRoot, rev)
	if err != nil {
		return nil, "", err
	}
	rawCfg, err := git.ReadFileAtRev(repoRoot, sha, config.ConfigFileName)
	if err != nil {
		return nil, "", fmt.Errorf("read %s at %s: %w", config.ConfigFileName, rev, err)
	}
	hCfg, err := config.Decode(rawCfg)
	if err != nil {
		return nil, "", fmt.Errorf("decode %s at %s: %w", config.ConfigFileName, rev, err)
	}
	return hCfg, sha, nil
}

func decryptAtGitRev(repoRoot, sha string, hCfg *config.Config, relPath string, id *age.HybridIdentity, maxPayload int64) (*crypto.SealedFile, crypto.Kind, error) {
	envName, fcfg, found := hCfg.FindFile(relPath)
	if !found {
		return nil, "", fmt.Errorf("%q not declared in %s at %s", relPath, config.ConfigFileName, sha)
	}
	fps, err := hCfg.EnvFingerprints(envName)
	if err != nil {
		return nil, "", err
	}
	blob, err := git.ReadFileAtRev(repoRoot, sha, relPath)
	if err != nil {
		return nil, "", fmt.Errorf("read %s at %s: %w", relPath, sha, err)
	}
	sf, err := crypto.Open(bytes.NewReader(blob), id, maxPayload)
	if err != nil {
		return nil, "", err
	}
	expected := crypto.ExpectedContext{
		RepoID:  hCfg.RepoID,
		Env:     envName,
		Path:    relPath,
		Kind:    fcfg.Kind,
		TokenID: hCfg.Environments[envName].TokenID,
		Rcpt:    fps,
	}
	if _, err := crypto.VerifyContext(&sf.Header, expected); err != nil {
		clear(sf.Payload)
		return nil, "", err
	}
	return sf, fcfg.Kind, nil
}

func decryptAtWorktree(repoRoot string, cfg *config.Config, relPath string, id *age.HybridIdentity, maxPayload int64) (*crypto.SealedFile, crypto.Kind, error) {
	envName, fcfg, found := cfg.FindFile(relPath)
	if !found {
		return nil, "", fmt.Errorf("%q not declared in %s", relPath, config.ConfigFileName)
	}
	fps, err := cfg.EnvFingerprints(envName)
	if err != nil {
		return nil, "", err
	}
	inF, err := fsutil.OpenFileNoFollow(repoRoot, relPath, os.O_RDONLY, 0)
	if err != nil {
		return nil, "", err
	}
	sf, err := crypto.Open(inF, id, maxPayload)
	_ = inF.Close()
	if err != nil {
		return nil, "", err
	}
	expected := crypto.ExpectedContext{
		RepoID:  cfg.RepoID,
		Env:     envName,
		Path:    relPath,
		Kind:    fcfg.Kind,
		TokenID: cfg.Environments[envName].TokenID,
		Rcpt:    fps,
	}
	if _, err := crypto.VerifyContext(&sf.Header, expected); err != nil {
		clear(sf.Payload)
		return nil, "", err
	}
	return sf, fcfg.Kind, nil
}

func (a *App) cmdMerge(args []string) error {
	fs := a.newFlagSet("merge")
	var pickOurs, pickTheirs bool
	fs.BoolVar(&pickOurs, "ours", false, "resolve conflict by taking stage :2: (ours)")
	fs.BoolVar(&pickTheirs, "theirs", false, "resolve conflict by taking stage :3: (theirs)")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 1 {
		return usageErr("usage: segel merge <file.segel> [--ours | --theirs]")
	}
	if pickOurs && pickTheirs {
		return usageErr("--ours and --theirs are mutually exclusive")
	}

	repoRoot, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}
	if err := a.requireGitRepo(repoRoot); err != nil {
		return err
	}

	// Precondition: .segel.toml itself must be conflict-free first!
	cfgUnmerged, err := git.HasUnmergedPath(repoRoot, config.ConfigFileName)
	if err != nil {
		return err
	}
	if cfgUnmerged {
		return fmt.Errorf("%s has unresolved merge conflicts; resolve and `git add %s` before running `segel merge`", config.ConfigFileName, config.ConfigFileName)
	}

	relPath, err := a.resolveRepoRelPath(repoRoot, fs.Arg(0))
	if err != nil {
		return err
	}
	envName, fcfg, found := cfg.FindFile(relPath)
	if !found {
		return fmt.Errorf("%q is not declared in resolved %s", relPath, config.ConfigFileName)
	}

	mstate, err := git.ResolveMergeState(repoRoot)
	if err != nil {
		return err
	}
	fmt.Fprintf(a.Stderr, "Merge mode: %s (ours=%s, theirs=%s)\n", mstate.Mode, mstate.OursLabel, mstate.TheirsLabel)

	stages, err := git.ConflictStages(repoRoot, relPath)
	if err != nil {
		return err
	}
	if len(stages) == 0 {
		return fmt.Errorf("%q has no unmerged conflict stages in the git index", relPath)
	}

	loaded, binding, err := a.loadIdentityForEnv(repoRoot, cfg, envName, true)
	if err != nil {
		return err
	}

	// Decrypt and verify each present stage against its respective commit's .segel.toml!
	stageRev := map[int]string{
		1: mstate.BaseRev,
		2: mstate.OursRev,
		3: mstate.TheirsRev,
	}
	decStages := make(map[int]*crypto.SealedFile)
	defer func() {
		for _, sf := range decStages {
			if sf != nil {
				clear(sf.Payload)
			}
		}
	}()

	errStageScope := errors.New("merge stage is outside the automatic identity approval")
	decryptStage := func(stNum int) (*crypto.SealedFile, error) {
		if sf, ok := decStages[stNum]; ok {
			return sf, nil
		}
		if _, present := stages[stNum]; !present {
			return nil, nil
		}
		rev := stageRev[stNum]
		if rev == "" {
			return nil, fmt.Errorf("stage :%d: present for %q but no commit revision available for mode %s", stNum, relPath, mstate.Mode)
		}
		stageBlob, berr := git.ReadFileAtRev(repoRoot, fmt.Sprintf(":%d", stNum), relPath)
		if berr != nil {
			return nil, fmt.Errorf("read index stage :%d:%s: %w", stNum, relPath, berr)
		}
		stageCfgRaw, cerr := git.ReadFileAtRev(repoRoot, rev, config.ConfigFileName)
		if cerr != nil {
			return nil, fmt.Errorf("read %s at %s for stage :%d:: %w", config.ConfigFileName, rev, stNum, cerr)
		}
		stageCfg, derr := config.Decode(stageCfgRaw)
		if derr != nil {
			return nil, fmt.Errorf("decode %s at %s for stage :%d:: %w", config.ConfigFileName, rev, stNum, derr)
		}
		sEnv, sFC, sFound := stageCfg.FindFile(relPath)
		if !sFound {
			return nil, fmt.Errorf("stage :%d: %q not declared in %s at %s", stNum, relPath, config.ConfigFileName, rev)
		}
		if err := authorizeAutoSnapshot(stageCfg, sEnv, loaded, binding); err != nil {
			return nil, cryptoErr(fmt.Errorf("%w (:%d: %s): %v; use an explicit -i <path>", errStageScope, stNum, relPath, err))
		}
		sFPs, fperr := stageCfg.EnvFingerprints(sEnv)
		if fperr != nil {
			return nil, fperr
		}
		sf, oerr := crypto.Open(bytes.NewReader(stageBlob), loaded.Identity, int64(a.Globals.MaxSize))
		if oerr != nil {
			return nil, cryptoErr(fmt.Errorf("decrypt stage :%d:%s: %w", stNum, relPath, oerr))
		}
		expected := crypto.ExpectedContext{
			RepoID:  stageCfg.RepoID,
			Env:     sEnv,
			Path:    relPath,
			Kind:    sFC.Kind,
			TokenID: stageCfg.Environments[sEnv].TokenID,
			Rcpt:    sFPs,
		}
		if _, verr := crypto.VerifyContext(&sf.Header, expected); verr != nil {
			clear(sf.Payload)
			return nil, cryptoErr(fmt.Errorf("stage :%d:%s failed context check against %s: %w", stNum, relPath, rev, verr))
		}
		decStages[stNum] = sf
		return sf, nil
	}

	// Only decrypt required stages when --ours / --theirs is specified (avoids failing on
	// a discarded stage encrypted to an old rotated key!).
	var neededStages []int
	switch {
	case pickOurs:
		neededStages = []int{2}
	case pickTheirs:
		neededStages = []int{3}
	default:
		neededStages = []int{1, 2, 3}
	}
	for _, stNum := range neededStages {
		if _, err := decryptStage(stNum); err != nil {
			return err
		}
	}

	// Determine merged plaintext bytes.
	var merged []byte
	var generatedFileConflict bool
	switch {
	case pickOurs:
		if decStages[2] == nil {
			return fmt.Errorf("--ours (%s) has no content (file deleted on ours side; use `segel rm %s` if keeping deletion)", mstate.OursLabel, relPath)
		}
		merged = append([]byte(nil), decStages[2].Payload...)
	case pickTheirs:
		if decStages[3] == nil {
			return fmt.Errorf("--theirs (%s) has no content (file deleted on theirs side; use `segel rm %s` if keeping deletion)", mstate.TheirsLabel, relPath)
		}
		merged = append([]byte(nil), decStages[3].Payload...)
	default:
		if decStages[2] == nil || decStages[3] == nil {
			return fmt.Errorf("modify/delete conflict on %q (ours=%s present=%v, theirs=%s present=%v); specify --ours or --theirs",
				relPath, mstate.OursLabel, decStages[2] != nil, mstate.TheirsLabel, decStages[3] != nil)
		}
		var baseBytes []byte
		if decStages[1] != nil {
			baseBytes = decStages[1].Payload
		}
		if fcfg.Kind == crypto.KindEnv {
			mStr, conflicts, merr := dotenv.Merge3Way(baseBytes, decStages[2].Payload, decStages[3].Payload, mstate.OursLabel, mstate.TheirsLabel)
			if merr != nil {
				return fmt.Errorf("3-way .env merge failed: %w", merr)
			}
			merged = []byte(mStr)
			if len(conflicts) > 0 {
				fmt.Fprintf(a.Stderr, "%d key conflict(s) detected in %s; opening editor to resolve...\n", len(conflicts), relPath)
				merged, err = a.resolveConflictInEditor(relPath, fcfg.Kind, merged)
				if err != nil {
					return err
				}
			}
		} else {
			mBytes, hasConf, merr := git.MergeFileWithGit(baseBytes, decStages[2].Payload, decStages[3].Payload, mstate.OursLabel, mstate.TheirsLabel)
			if merr != nil {
				return fmt.Errorf("3-way file merge failed: %w", merr)
			}
			merged = mBytes
			if hasConf {
				generatedFileConflict = true
				fmt.Fprintf(a.Stderr, "Conflict markers detected in %s; opening editor to resolve...\n", relPath)
				merged, err = a.resolveConflictInEditor(relPath, fcfg.Kind, merged)
				if err != nil {
					return err
				}
			}
		}
	}
	defer clear(merged)

	// Final safety gate: NEVER seal unresolved conflict markers!
	// For kind=env, strict dotenv.Parse rejects conflict markers everywhere;
	// for kind=file, enforce marker check whenever conflict markers were generated
	// (so --ours/--theirs or clean merges of files with `=======` dividers aren't falsely rejected).
	if fcfg.Kind == crypto.KindEnv {
		if _, perr := dotenv.Parse(merged); perr != nil {
			return fmt.Errorf("merged .env failed validation: %w", perr)
		}
	} else if generatedFileConflict && reConflictMarkerLine.Match(merged) {
		return errors.New("refusing to seal file containing unresolved git conflict markers (<<<<<<< / ||||||| / ======= / >>>>>>>)")
	}

	// Acquire repo lock and reload .segel.toml before recovering token & sealing.
	lk, err := tx.LockRepo(repoRoot)
	if err != nil {
		return err
	}
	defer func() { _ = lk.Release() }()

	cfg, err = config.LoadFromRoot(repoRoot)
	if err != nil {
		return err
	}
	envName, fcfg, found = cfg.FindFile(relPath)
	if !found {
		return fmt.Errorf("%q is no longer declared in %s", relPath, config.ConfigFileName)
	}

	if err := revalidateAutoIdentity(repoRoot, cfg, envName, loaded, binding); err != nil {
		return err
	}

	// Recover the env_token matching the resolved .segel.toml's token_id!
	resolvedTokID := cfg.Environments[envName].TokenID
	envToken := ""
	// Prefer the selected side before attempting any discarded stage.
	tokenStages := []int{2, 3, 1}
	if pickTheirs {
		tokenStages = []int{3, 2, 1}
	}
	for _, stNum := range tokenStages {
		sf := decStages[stNum]
		if sf == nil {
			// Best-effort decrypt other stages ONLY if needed to find resolved token_id.
			s2, serr := decryptStage(stNum)
			if errors.Is(serr, errStageScope) {
				return serr
			}
			sf = s2
		}
		if sf != nil {
			if tid, err := crypto.EnvTokenCommitmentHex(sf.Header.EnvToken); err == nil && tid == resolvedTokID {
				envToken = sf.Header.EnvToken
				break
			}
		}
	}
	root, err := os.OpenRoot(repoRoot)
	if err != nil {
		return err
	}
	defer root.Close()
	if envToken == "" {
		for _, sib := range cfg.Environments[envName].Files {
			if sib.Path == relPath {
				continue
			}
			sibF, rerr := fsutil.OpenFileNoFollow(repoRoot, sib.Path, os.O_RDONLY, 0)
			if rerr != nil {
				continue
			}
			sf, oerr := crypto.Open(sibF, loaded.Identity, int64(a.Globals.MaxSize))
			_ = sibF.Close()
			if oerr != nil {
				continue
			}
			clear(sf.Payload)
			if tid, err := crypto.EnvTokenCommitmentHex(sf.Header.EnvToken); err == nil && tid == resolvedTokID {
				envToken = sf.Header.EnvToken
				break
			}
		}
	}
	if envToken == "" {
		return fmt.Errorf("none of the conflict stages or sibling files carry an env_token matching resolved %s token_id (%s)",
			config.ConfigFileName, crypto.ShortFingerprint(resolvedTokID))
	}

	// Warn if an incorporated stage carried a different env_token than resolved .segel.toml.
	for _, stNum := range neededStages {
		if sf := decStages[stNum]; sf != nil {
			if tid, err := crypto.EnvTokenCommitmentHex(sf.Header.EnvToken); err == nil && tid != resolvedTokID {
				fmt.Fprintf(a.Stderr, "segel: warning: stage :%d: carried a different env_token (%s) than resolved %s (%s); review merged content carefully\n",
					stNum, crypto.ShortFingerprint(tid), config.ConfigFileName, crypto.ShortFingerprint(resolvedTokID))
			}
		}
	}

	targetFPs, err := cfg.EnvFingerprints(envName)
	if err != nil {
		return err
	}
	refStage := decStages[2]
	if refStage == nil {
		refStage = decStages[3]
	}
	if refStage != nil {
		refDiff := crypto.DiffFingerprints(refStage.Header.Rcpt, targetFPs)
		if err := a.confirmRecipientDrift(relPath, refStage.Header.Rcpt, targetFPs); err != nil {
			return err
		}
		if len(refDiff.Removed) > 0 {
			if refTID, err := crypto.EnvTokenCommitmentHex(refStage.Header.EnvToken); err == nil && refTID == resolvedTokID {
				fmt.Fprintf(a.Stderr, "segel: warning: recipient(s) were removed from env %q while keeping the pre-removal env_token; run `segel rekey --rotate-token -e %s` immediately after finishing this merge!\n", envName, envName)
			}
		}
	}
	recipients, err := cfg.EnvRecipients(envName)
	if err != nil {
		return err
	}

	newCT, err := crypto.Seal(crypto.Header{
		RepoID:   cfg.RepoID,
		Env:      envName,
		Path:     relPath,
		Kind:     fcfg.Kind,
		EnvToken: envToken,
	}, merged, recipients)
	if err != nil {
		return cryptoErr(err)
	}
	insp, err := crypto.InspectCiphertext(bytes.NewReader(newCT), int64(len(newCT)))
	if err != nil {
		return cryptoErr(err)
	}
	if insp.StanzaCount != len(recipients) {
		return cryptoErr(fmt.Errorf("sealed ciphertext stanza count (%d) != expected recipients (%d)", insp.StanzaCount, len(recipients)))
	}
	if err := fsutil.WriteAtomicRoot(root, repoRoot, relPath, newCT, 0644); err != nil {
		return err
	}
	if err := git.StagePath(repoRoot, relPath); err != nil {
		return fmt.Errorf("stage resolved %s: %w", relPath, err)
	}
	fmt.Fprintf(a.Stdout, "Merged, re-sealed, and staged %s.\n", relPath)

	// Post-merge sibling token-skew detection (B6): ONLY print recovery hint when
	// EVERY skewed file's token_id matched HEAD's --first-parent .segel.toml history!
	skew, serr := tx.CheckPostMergeTokenSkew(repoRoot, cfg, envName, loaded.Identity, int64(a.Globals.MaxSize))
	if serr != nil {
		fmt.Fprintf(a.Stderr, "segel: warning: could not verify sibling files in env %q for post-merge token skew: %v\n", envName, serr)
	} else if len(skew.Skewed) > 0 {
		if skew.AllHistoricallyCommitted() {
			fmt.Fprintf(a.Stderr, "\nWarning: %d sibling file(s) in env %q still carry a previously committed historical env_token:\n", len(skew.Skewed), envName)
			for _, sf := range skew.Skewed {
				fmt.Fprintf(a.Stderr, "  - %s (token %s, committed in %s by %s)\n",
					sf.Path, crypto.ShortFingerprint(sf.FileTokenID), sf.HistoricalMatch.Commit.SHA[:12], sf.HistoricalMatch.Commit.AuthorName)
			}
			fmt.Fprintf(a.Stderr, "After finishing this merge, run:\n  segel rekey --rotate-token --recover-token-mismatch -e %s\n", envName)
		} else {
			fmt.Fprintf(a.Stderr, "\nFORGERY ALERT: %d sibling file(s) in env %q carry an env_token that was NEVER committed on HEAD's --first-parent .segel.toml history!\n", len(skew.Skewed), envName)
			for _, sf := range skew.Skewed {
				fmt.Fprintf(a.Stderr, "  - %s (unrecognized token %s)\n", sf.Path, crypto.ShortFingerprint(sf.FileTokenID))
			}
			fmt.Fprintf(a.Stderr, "Inspect git history immediately; do NOT trust these files.\n")
		}
	}
	return nil
}

func (a *App) resolveConflictInEditor(relPath string, kind crypto.Kind, initial []byte) ([]byte, error) {
	guard, err := newTempDirGuard("segel-merge-*")
	if err != nil {
		return nil, err
	}
	defer guard.Close()

	plainBase := path.Base(strings.TrimSuffix(relPath, ".segel"))
	if plainBase == "" || plainBase == "." {
		plainBase = "merge.tmp"
	}
	editPath := filepath.Join(guard.Dir(), plainBase)
	if err := fsutil.WriteAtomicExternal(editPath, initial, 0600); err != nil {
		return nil, err
	}

	runner := &editor.Runner{Stdin: a.Stdin, Stdout: a.Stdout, Stderr: a.Stderr}
	editorCmd := editor.ResolveEditorCmd()

	for {
		guard.SuspendSignalExit()
		_, err := runner.Run(editorCmd, editPath)
		guard.ResumeSignalExit()
		if err != nil {
			return nil, mapErr(err)
		}
		edited, err := readExternalRegularNoFollow(editPath, int64(a.Globals.MaxSize))
		if err != nil {
			return nil, err
		}
		if kind == crypto.KindEnv {
			if _, perr := dotenv.Parse(edited); perr != nil {
				clear(edited)
				fmt.Fprintf(a.Stderr, "segel: unresolved conflict or .env syntax error: %v\n", perr)
				if !a.Globals.Yes && !IsCI() {
					if ok, cerr := a.confirmTTY("Re-open editor to resolve?"); cerr == nil && ok {
						continue
					}
				}
				return nil, fmt.Errorf("merge aborted: %w", perr)
			}
			return edited, nil
		}
		if reConflictMarkerLine.Match(edited) {
			clear(edited)
			fmt.Fprintln(a.Stderr, "segel: file still contains unresolved conflict markers (<<<<<<< / ||||||| / ======= / >>>>>>>)")
			if !a.Globals.Yes && !IsCI() {
				if ok, cerr := a.confirmTTY("Re-open editor to resolve?"); cerr == nil && ok {
					continue
				}
			}
			return nil, errors.New("merge aborted: unresolved conflict markers remain")
		}
		return edited, nil
	}
}

func readExternalRegularNoFollow(filePath string, maxBytes int64) ([]byte, error) {
	fd, err := unix.Open(filePath, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", filePath, err)
	}
	f := os.NewFile(uintptr(fd), filePath)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, fmt.Errorf("%q is not a regular file", filePath)
	}
	if flags, ferr := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0); ferr == nil {
		_, _ = unix.FcntlInt(uintptr(fd), unix.F_SETFL, flags&^unix.O_NONBLOCK)
	}
	if st.Size > maxBytes {
		return nil, fmt.Errorf("%q exceeds max payload size (%d > %d bytes)", filePath, st.Size, maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		clear(data)
		return nil, fmt.Errorf("%q exceeds max payload size (%d bytes)", filePath, maxBytes)
	}
	return data, nil
}

func hashAndOpenRootFile(repoRootAbs, relPath string, id *age.HybridIdentity, maxPayloadBytes int64) ([32]byte, *crypto.SealedFile, error) {
	var zero [32]byte
	f, err := fsutil.OpenFileNoFollow(repoRootAbs, relPath, os.O_RDONLY, 0)
	if err != nil {
		return zero, nil, err
	}
	defer f.Close()
	h := sha256.New()
	sf, err := crypto.Open(io.TeeReader(f, h), id, maxPayloadBytes)
	if err != nil {
		return zero, nil, err
	}
	// Drain any remaining EOF bytes (age.Decrypt already reads to EOF) so sha256 covers the full file.
	_, _ = io.Copy(h, f)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, sf, nil
}

func hashRootFileNoFollow(repoRootAbs, relPath string) ([32]byte, error) {
	var zero [32]byte
	f, err := fsutil.OpenFileNoFollow(repoRootAbs, relPath, os.O_RDONLY, 0)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return zero, err
	}
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum, nil
}
