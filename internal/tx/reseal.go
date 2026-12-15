package tx

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/git"
	"golang.org/x/sys/unix"
)

// ConfirmFunc prompts for interactive confirmation when recipient sets change
// or when recovering historical mixed-token skew.
type ConfirmFunc func(summary string) (bool, error)

// LockRepo acquires an exclusive advisory flock on a stable, never-renamed
// lock file: `<git-common-dir>/segel.lock` inside Git repos, or
// `<repoRoot>/.segel.lock` outside Git.
func LockRepo(repoRoot string) (*fsutil.RepoLock, error) {
	if commonDir, err := git.CommonDir(repoRoot); err == nil {
		return fsutil.AcquireRepoLock(filepath.Join(commonDir, "segel.lock"))
	}
	return fsutil.AcquireRepoLock(filepath.Join(repoRoot, ".segel.lock"))
}

// HistoricalTokenMatch describes a committed token_id found on HEAD's
// --first-parent chain of `.segel.toml`.
type HistoricalTokenMatch struct {
	TokenID         string
	Commit          git.CommitInfo
	PredatesRemoval bool // true if a later first-parent commit removed a recipient from this env
}

// SkewedFile describes one file in an environment whose env_token commitment
// does not match the current .segel.toml token_id.
type SkewedFile struct {
	Path              string
	FileTokenID       string
	HistoricalMatch   *HistoricalTokenMatch // nil => NEVER committed on HEAD --first-parent (FORGERY!)
	IntroducingCommit *git.CommitInfo
}

// SkewReport summarizes token_id skew across an environment.
type SkewReport struct {
	EnvName        string
	CurrentTokenID string
	Skewed         []SkewedFile
}

// AllHistoricallyCommitted returns true iff every skewed file's token_id
// matched a committed token_id on HEAD's --first-parent .segel.toml chain.
func (s *SkewReport) AllHistoricallyCommitted() bool {
	if len(s.Skewed) == 0 {
		return false
	}
	for _, f := range s.Skewed {
		if f.HistoricalMatch == nil {
			return false
		}
	}
	return true
}

// FirstParentEnvTokens scans ONLY HEAD's --first-parent chain of `.segel.toml`
// and returns all historical token_id commitments for envName along with
// whether a subsequent first-parent commit removed any recipient from envName.
func FirstParentEnvTokens(repoRoot, envName string) (map[string]HistoricalTokenMatch, error) {
	commits, err := git.FirstParentConfigHistory(repoRoot)
	if err != nil {
		return nil, fmt.Errorf("read first-parent .segel.toml history: %w", err)
	}
	type snap struct {
		info    git.CommitInfo
		tokenID string
		rcptSet map[string]struct{}
	}
	var history []snap
	for i := len(commits) - 1; i >= 0; i-- {
		ci := commits[i]
		raw, rerr := git.ReadFileAtRev(repoRoot, ci.SHA, config.ConfigFileName)
		if rerr != nil {
			continue
		}
		cfg, derr := config.Decode(raw)
		if derr != nil {
			continue
		}
		envCfg, ok := cfg.Environments[envName]
		if !ok || envCfg.TokenID == "" {
			continue
		}
		fps, ferr := cfg.EnvFingerprints(envName)
		if ferr != nil {
			continue
		}
		set := make(map[string]struct{}, len(fps))
		for _, fp := range fps {
			set[fp] = struct{}{}
		}
		history = append(history, snap{info: ci, tokenID: envCfg.TokenID, rcptSet: set})
	}

	removalAt := make([]bool, len(history))
	for i := 1; i < len(history); i++ {
		for fp := range history[i-1].rcptSet {
			if _, still := history[i].rcptSet[fp]; !still {
				removalAt[i] = true
				break
			}
		}
	}

	out := make(map[string]HistoricalTokenMatch)
	for i, s := range history {
		predatesRemoval := false
		for j := i + 1; j < len(history); j++ {
			if removalAt[j] {
				predatesRemoval = true
				break
			}
		}
		if existing, seen := out[s.tokenID]; !seen {
			out[s.tokenID] = HistoricalTokenMatch{
				TokenID:         s.tokenID,
				Commit:          s.info,
				PredatesRemoval: predatesRemoval,
			}
		} else if predatesRemoval {
			existing.PredatesRemoval = true
			out[s.tokenID] = existing
		}
	}
	return out, nil
}

// CheckPostMergeTokenSkew inspects all files in envName against cfg's current
// token_id and classifies any mismatched files against HEAD's --first-parent
// .segel.toml history (used by `segel merge` to decide between recovery hint
// vs hard forgery alert).
func CheckPostMergeTokenSkew(repoRoot string, cfg *config.Config, envName string, id *age.HybridIdentity, maxPayload int64) (*SkewReport, error) {
	envCfg, ok := cfg.Environments[envName]
	if !ok {
		return nil, fmt.Errorf("unknown environment %q", envName)
	}
	if len(envCfg.Files) == 0 {
		return &SkewReport{EnvName: envName, CurrentTokenID: envCfg.TokenID}, nil
	}
	expectedRcpt, err := cfg.EnvFingerprints(envName)
	if err != nil {
		return nil, err
	}
	histTokens, err := FirstParentEnvTokens(repoRoot, envName)
	if err != nil {
		return nil, err
	}

	rep := &SkewReport{
		EnvName:        envName,
		CurrentTokenID: envCfg.TokenID,
	}
	for _, f := range envCfg.Files {
		fp, err := fsutil.OpenFileNoFollow(repoRoot, f.Path, unix.O_RDONLY, 0)
		if err != nil {
			return nil, err
		}
		sf, oerr := crypto.Open(fp, id, maxPayload)
		_ = fp.Close()
		if oerr != nil {
			return nil, fmt.Errorf("open %q: %w", f.Path, oerr)
		}
		clear(sf.Payload)
		if _, verr := crypto.VerifyContext(&sf.Header, crypto.ExpectedContext{
			RepoID:         cfg.RepoID,
			Env:            envName,
			Path:           f.Path,
			Kind:           f.Kind,
			TokenID:        envCfg.TokenID,
			Rcpt:           expectedRcpt,
			SkipTokenCheck: true,
		}); verr != nil {
			return nil, fmt.Errorf("verify %q: %w", f.Path, verr)
		}
		fileTokID, err := crypto.EnvTokenCommitmentHex(sf.Header.EnvToken)
		if err != nil {
			return nil, err
		}
		if fileTokID != envCfg.TokenID {
			sfEntry := SkewedFile{
				Path:        f.Path,
				FileTokenID: fileTokID,
			}
			if m, ok := histTokens[fileTokID]; ok {
				mc := m
				sfEntry.HistoricalMatch = &mc
			}
			if fileHist, herr := git.FileCommitHistory(repoRoot, f.Path); herr == nil && len(fileHist) > 0 {
				ci := fileHist[0]
				sfEntry.IntroducingCommit = &ci
			}
			rep.Skewed = append(rep.Skewed, sfEntry)
		}
	}
	return rep, nil
}

// ResealOptions configures a transactional 3-phase multi-file re-seal mutation.
type ResealOptions struct {
	// PreCommitCheck revalidates the caller’s authorization under the repo lock.
	PreCommitCheck       func() error
	RepoRoot             string
	OldConfig            *config.Config
	NewConfig            *config.Config
	TargetEnvs           []string
	Identity             *age.HybridIdentity // may be nil ONLY when all TargetEnvs have 0 files
	MaxPayloadBytes      int64
	Force                bool
	RotateToken          bool
	RecoverTokenMismatch bool
	ConfirmTokenRecovery bool // explicit non-interactive override for --recover-token-mismatch (plain Yes is NEVER enough)
	AllowPartialAccess   bool // true for recipient remove / rotate across multi-env when caller lacks access to an env
	AllowDirty           bool
	Yes                  bool
	ConfirmFunc          ConfirmFunc
	ErrWriter            io.Writer
	// EnvRenameOld / EnvRenameNew renames one env (`segel env rename`).
	EnvRenameOld string
	EnvRenameNew string
	// MoveOldPath / MoveNewPath moves one file (`segel mv`).
	MoveOldPath string
	MoveNewPath string
	// RemovePath deletes one managed .segel file (`segel rm`).
	RemovePath string
	// testFailAfterFirstRename is unexported test hook for mid-Phase-3 rollback testing.
	testFailAfterFirstRename bool
}

// ResealResult summarizes what the transactional commit did.
type ResealResult struct {
	ResealedFiles    []string
	RotatedTokenEnvs []string
	PendingRekeyEnvs []string
	SkippedEnvs      []string
}

// Execute runs the 3-phase transactional multi-file mutation protocol.
func Execute(opts ResealOptions) (*ResealResult, error) {
	if opts.RepoRoot == "" || opts.OldConfig == nil || opts.NewConfig == nil {
		return nil, errors.New("ResealOptions requires RepoRoot, OldConfig, and NewConfig")
	}
	if opts.MaxPayloadBytes <= 0 {
		opts.MaxPayloadBytes = crypto.DefaultMaxPayloadBytes
	}
	if opts.ErrWriter == nil {
		opts.ErrWriter = io.Discard
	}
	if opts.RecoverTokenMismatch && !opts.RotateToken {
		return nil, errors.New("--recover-token-mismatch requires --rotate-token")
	}
	if opts.AllowPartialAccess && (opts.EnvRenameNew != "" || opts.MoveNewPath != "") {
		return nil, errors.New("AllowPartialAccess cannot be combined with env rename or file move (would leave un-verifiable headers)")
	}

	lk, err := LockRepo(opts.RepoRoot)
	if err != nil {
		return nil, fmt.Errorf("acquire repo lock: %w", err)
	}
	defer func() { _ = lk.Release() }()

	// Verify on-disk .segel.toml has not changed concurrently before we took the lock!
	if err := verifyConfigNotStale(opts.RepoRoot, opts.OldConfig); err != nil {
		return nil, err
	}

	if opts.PreCommitCheck != nil {
		if err := opts.PreCommitCheck(); err != nil {
			return nil, err
		}
	}

	// Phase 0: clean-tree precondition (inside Git repos; fail closed on toplevel mismatch!).
	if err := checkCleanTree(opts); err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(opts.RepoRoot)
	if err != nil {
		return nil, fmt.Errorf("open repo root: %w", err)
	}
	defer root.Close()

	finalCfgRaw, err := config.MarshalCanonical(opts.NewConfig)
	if err != nil {
		return nil, fmt.Errorf("validate target config: %w", err)
	}
	finalCfg, err := config.Decode(finalCfgRaw)
	if err != nil {
		return nil, err
	}

	// Special path: `segel rm <path>`.
	if opts.RemovePath != "" {
		return executeRemove(root, opts, finalCfg)
	}

	// Phase 1: Decrypt & verify ALL target files in memory (zero writes!).
	type pendingWrite struct {
		oldRelPath string
		newRelPath string
		envName    string
		kind       crypto.Kind
		header     crypto.Header
		payload    []byte
		recipients []*age.HybridRecipient
		isNewPath  bool
	}
	var writes []pendingWrite
	var diffLines []string
	var recoverySummary []string
	res := &ResealResult{}

	// Ensure all plaintext payloads are wiped on return.
	defer func() {
		for i := range writes {
			clear(writes[i].payload)
		}
	}()

	targetEnvs := slices.Clone(opts.TargetEnvs)
	slices.Sort(targetEnvs)
	foundMoveTarget := false

	for _, envName := range targetEnvs {
		oldEnvName := envName
		isRenamedEnv := opts.EnvRenameNew != "" && envName == opts.EnvRenameNew
		if isRenamedEnv {
			oldEnvName = opts.EnvRenameOld
		}
		oldEnvCfg, hadOldEnv := opts.OldConfig.Environments[oldEnvName]
		newEnvCfg, hasNewEnv := finalCfg.Environments[envName]
		if !hasNewEnv {
			return nil, fmt.Errorf("target environment %q missing in new config", envName)
		}

		// Empty environment: no files to decrypt/re-seal; config update alone suffices.
		if len(newEnvCfg.Files) == 0 {
			res.SkippedEnvs = append(res.SkippedEnvs, envName)
			continue
		}

		targetRecipients, err := finalCfg.EnvRecipients(envName)
		if err != nil {
			return nil, err
		}
		targetFPs, err := finalCfg.EnvFingerprints(envName)
		if err != nil {
			return nil, err
		}

		if opts.Identity == nil {
			if opts.AllowPartialAccess {
				if hadOldEnv {
					newEnvCfg.TokenID = oldEnvCfg.TokenID
					finalCfg.Environments[envName] = newEnvCfg
				}
				res.PendingRekeyEnvs = append(res.PendingRekeyEnvs, envName)
				continue
			}
			return nil, fmt.Errorf("identity required to re-seal non-empty environment %q", envName)
		}

		type decFile struct {
			oldRelPath string
			newRelPath string
			kind       crypto.Kind
			sf         *crypto.SealedFile
			diff       crypto.RcptDiff
			isNewPath  bool
		}
		var decFiles []decFile
		clearDecFiles := func() {
			for _, df := range decFiles {
				clear(df.sf.Payload)
			}
		}

		var accessDenied bool
		var envHasRemovedRcpt bool
		var envHasAnyRcptDiff bool
		var envHasMovedFile bool
		var envToken string

		var histTokens map[string]HistoricalTokenMatch
		if opts.RecoverTokenMismatch {
			histTokens, err = FirstParentEnvTokens(opts.RepoRoot, oldEnvName)
			if err != nil {
				return nil, err
			}
		}

		for _, fCfg := range newEnvCfg.Files {
			oldRel := fCfg.Path
			isNewPath := false
			if opts.MoveNewPath != "" && fCfg.Path == opts.MoveNewPath {
				oldRel = opts.MoveOldPath
				isNewPath = true
				envHasMovedFile = true
				foundMoveTarget = true
				if _, lerr := root.Lstat(opts.MoveNewPath); lerr == nil {
					clearDecFiles()
					return nil, fmt.Errorf("destination %q already exists (refusing to overwrite)", opts.MoveNewPath)
				} else if !errors.Is(lerr, os.ErrNotExist) {
					clearDecFiles()
					return nil, fmt.Errorf("lstat destination %q: %w", opts.MoveNewPath, lerr)
				}
			}

			fp, oerr := fsutil.OpenFileNoFollow(opts.RepoRoot, oldRel, unix.O_RDONLY, 0)
			if oerr != nil {
				clearDecFiles()
				return nil, fmt.Errorf("open %q: %w", oldRel, oerr)
			}
			sf, derr := crypto.Open(fp, opts.Identity, opts.MaxPayloadBytes)
			_ = fp.Close()
			if derr != nil {
				var noMatch *age.NoIdentityMatchError
				if opts.AllowPartialAccess && errors.As(derr, &noMatch) {
					accessDenied = true
					break
				}
				clearDecFiles()
				return nil, fmt.Errorf("decrypt %q in env %q: %w", oldRel, envName, derr)
			}

			expectedTokID := oldEnvCfg.TokenID
			if !hadOldEnv {
				expectedTokID = newEnvCfg.TokenID
			}
			rcptDiff, verr := crypto.VerifyContext(&sf.Header, crypto.ExpectedContext{
				RepoID:         opts.OldConfig.RepoID,
				Env:            oldEnvName,
				Path:           oldRel,
				Kind:           fCfg.Kind,
				TokenID:        expectedTokID,
				Rcpt:           targetFPs,
				SkipTokenCheck: opts.RecoverTokenMismatch,
			})
			if verr != nil {
				clear(sf.Payload)
				clearDecFiles()
				return nil, fmt.Errorf("verify %q: %w", oldRel, verr)
			}

			if opts.RecoverTokenMismatch {
				fileTokID, terr := crypto.EnvTokenCommitmentHex(sf.Header.EnvToken)
				if terr != nil {
					clear(sf.Payload)
					clearDecFiles()
					return nil, terr
				}
				if fileTokID != expectedTokID {
					match, committed := histTokens[fileTokID]
					if !committed {
						clear(sf.Payload)
						clearDecFiles()
						return nil, fmt.Errorf("FORGERY ALERT: %q carries env_token commitment %s that was NEVER committed on HEAD's --first-parent .segel.toml history for env %q (unconditionally refused)", oldRel, fileTokID, oldEnvName)
					}
					blobCommit := "unknown"
					if fh, herr := git.FileCommitHistory(opts.RepoRoot, oldRel); herr == nil && len(fh) > 0 {
						blobCommit = fmt.Sprintf("%s by %s <%s>", shortSHA(fh[0].SHA), fh[0].AuthorName, fh[0].AuthorEmail)
					}
					warnNote := ""
					if match.PredatesRemoval {
						warnNote = " [WARNING: predates a recipient-removal rotation!]"
					}
					recoverySummary = append(recoverySummary,
						fmt.Sprintf("  - %s: token %s (committed in %s by %s <%s>; file blob from %s)%s",
							oldRel, crypto.ShortFingerprint(fileTokID),
							shortSHA(match.Commit.SHA), match.Commit.AuthorName, match.Commit.AuthorEmail,
							blobCommit, warnNote))
				}
			}

			if envToken == "" {
				envToken = sf.Header.EnvToken
			}
			if len(rcptDiff.Removed) > 0 {
				envHasRemovedRcpt = true
			}
			if rcptDiff.Changed() {
				envHasAnyRcptDiff = true
				for _, fpAdd := range rcptDiff.Added {
					alias, _ := finalCfg.AliasByFingerprint(fpAdd)
					diffLines = append(diffLines, fmt.Sprintf("  [%s] %s: + %s (%s)", envName, fCfg.Path, aliasOrUnknown(alias), crypto.ShortFingerprint(fpAdd)))
				}
				for _, fpRem := range rcptDiff.Removed {
					alias, ok := opts.OldConfig.AliasByFingerprint(fpRem)
					if !ok {
						alias, _ = finalCfg.AliasByFingerprint(fpRem)
					}
					diffLines = append(diffLines, fmt.Sprintf("  [%s] %s: - %s (%s)", envName, fCfg.Path, aliasOrUnknown(alias), crypto.ShortFingerprint(fpRem)))
				}
			}

			decFiles = append(decFiles, decFile{
				oldRelPath: oldRel,
				newRelPath: fCfg.Path,
				kind:       fCfg.Kind,
				sf:         sf,
				diff:       rcptDiff,
				isNewPath:  isNewPath,
			})
		}

		if accessDenied {
			clearDecFiles()
			if hadOldEnv {
				newEnvCfg.TokenID = oldEnvCfg.TokenID
				finalCfg.Environments[envName] = newEnvCfg
			}
			res.PendingRekeyEnvs = append(res.PendingRekeyEnvs, envName)
			continue
		}

		rotateThisEnv := opts.RotateToken || opts.RecoverTokenMismatch || envHasRemovedRcpt
		needEnvReseal := opts.Force || rotateThisEnv || envHasAnyRcptDiff || isRenamedEnv || envHasMovedFile
		if !needEnvReseal {
			clearDecFiles()
			res.SkippedEnvs = append(res.SkippedEnvs, envName)
			continue
		}

		if rotateThisEnv {
			freshTok, err := crypto.GenerateEnvToken()
			if err != nil {
				clearDecFiles()
				return nil, err
			}
			freshTokID, err := crypto.EnvTokenCommitmentHex(freshTok)
			if err != nil {
				clearDecFiles()
				return nil, err
			}
			envToken = freshTok
			newEnvCfg.TokenID = freshTokID
			finalCfg.Environments[envName] = newEnvCfg
			res.RotatedTokenEnvs = append(res.RotatedTokenEnvs, envName)
		}

		for _, df := range decFiles {
			if envHasMovedFile && !df.isNewPath && !rotateThisEnv && !df.diff.Changed() && !opts.Force {
				clear(df.sf.Payload)
				continue
			}
			writes = append(writes, pendingWrite{
				oldRelPath: df.oldRelPath,
				newRelPath: df.newRelPath,
				envName:    envName,
				kind:       df.kind,
				header: crypto.Header{
					RepoID:   finalCfg.RepoID,
					Env:      envName,
					Path:     df.newRelPath,
					Kind:     df.kind,
					EnvToken: envToken,
				},
				payload:    df.sf.Payload,
				recipients: targetRecipients,
				isNewPath:  df.isNewPath,
			})
		}
	}

	if opts.MoveNewPath != "" && !foundMoveTarget {
		return nil, fmt.Errorf("move destination %q was not found in target environment configuration", opts.MoveNewPath)
	}

	// Independent confirmation gates BEFORE any disk write!
	// Both token recovery AND recipient changes are checked independently so
	// --confirm-token-recovery NEVER silently hides or bypasses recipient changes.
	if len(recoverySummary) > 0 {
		msg := "Token-mismatch recovery verified against HEAD --first-parent .segel.toml history:\n" + strings.Join(recoverySummary, "\n")
		if len(diffLines) > 0 {
			msg += "\nAND recipient changes detected:\n" + strings.Join(diffLines, "\n")
		}
		msg += "\nRotate env_token and re-seal?"
		if !opts.ConfirmTokenRecovery {
			if opts.ConfirmFunc == nil {
				return nil, errors.New("token-mismatch recovery requires interactive TTY confirmation or explicit --confirm-token-recovery (plain --yes is not sufficient)")
			}
			ok, cerr := opts.ConfirmFunc(msg)
			if cerr != nil {
				return nil, cerr
			}
			if !ok {
				return nil, errors.New("aborted by user")
			}
		} else if len(diffLines) > 0 && !opts.Yes {
			// Caller passed --confirm-token-recovery without --yes while recipients ALSO changed!
			if opts.ConfirmFunc == nil {
				return nil, errors.New("recipient set also changed during token recovery; interactive TTY confirmation or --yes is ALSO required")
			}
			ok, cerr := opts.ConfirmFunc("Recipient changes detected during token recovery:\n" + strings.Join(diffLines, "\n") + "\nProceed with re-seal?")
			if cerr != nil {
				return nil, cerr
			}
			if !ok {
				return nil, errors.New("aborted by user")
			}
		}
	} else if len(diffLines) > 0 && !opts.Yes {
		msg := "Recipient changes detected:\n" + strings.Join(diffLines, "\n") + "\nProceed with re-seal?"
		if opts.ConfirmFunc == nil {
			return nil, errors.New("recipient set changed; interactive TTY confirmation or --yes is required")
		}
		ok, cerr := opts.ConfirmFunc(msg)
		if cerr != nil {
			return nil, cerr
		}
		if !ok {
			return nil, errors.New("aborted by user")
		}
	}

	// Phase 2: Stage & Verify all re-sealed files + canonical .segel.toml.
	type stagedItem struct {
		tmpRel    string
		finalRel  string
		oldRel    string
		isNewPath bool
	}
	var staged []stagedItem
	cleanupStaged := func() {
		for _, s := range staged {
			_ = root.Remove(s.tmpRel)
		}
	}

	var callerFP string
	if opts.Identity != nil {
		callerFP = crypto.RecipientFingerprint(opts.Identity.Recipient())
	}

	for _, w := range writes {
		ct, err := crypto.Seal(w.header, w.payload, w.recipients)
		if err != nil {
			cleanupStaged()
			return nil, fmt.Errorf("seal %q: %w", w.newRelPath, err)
		}
		rep, err := crypto.InspectCiphertext(bytes.NewReader(ct), int64(len(ct)))
		if err != nil {
			cleanupStaged()
			return nil, fmt.Errorf("verify staged PQ structure for %q: %w", w.newRelPath, err)
		}
		if rep.StanzaCount != len(w.recipients) {
			cleanupStaged()
			return nil, fmt.Errorf("internal error: staged %q has %d stanzas, want %d", w.newRelPath, rep.StanzaCount, len(w.recipients))
		}
		// Full decrypt-verify against finalCfg's TokenID (non-circular!) if caller remains a recipient.
		expectedFPs, _ := crypto.RecipientFingerprints(w.recipients)
		if opts.Identity != nil && slices.Contains(expectedFPs, callerFP) {
			sfCheck, derr := crypto.Open(bytes.NewReader(ct), opts.Identity, opts.MaxPayloadBytes)
			if derr != nil {
				cleanupStaged()
				return nil, fmt.Errorf("decrypt-verify staged %q: %w", w.newRelPath, derr)
			}
			clear(sfCheck.Payload)
			if _, verr := crypto.VerifyContext(&sfCheck.Header, crypto.ExpectedContext{
				RepoID:  finalCfg.RepoID,
				Env:     w.envName,
				Path:    w.newRelPath,
				Kind:    w.kind,
				TokenID: finalCfg.Environments[w.envName].TokenID,
				Rcpt:    expectedFPs,
			}); verr != nil {
				cleanupStaged()
				return nil, fmt.Errorf("context-verify staged %q: %w", w.newRelPath, verr)
			}
		}

		tmpRel, err := fsutil.StageTempInRoot(root, opts.RepoRoot, w.newRelPath, ct, 0644)
		if err != nil {
			cleanupStaged()
			return nil, err
		}
		staged = append(staged, stagedItem{
			tmpRel:    tmpRel,
			finalRel:  w.newRelPath,
			oldRel:    w.oldRelPath,
			isNewPath: w.isNewPath,
		})
	}

	cfgBytes, err := config.MarshalCanonical(finalCfg)
	if err != nil {
		cleanupStaged()
		return nil, fmt.Errorf("marshal final .segel.toml: %w", err)
	}
	cfgTmpRel, err := fsutil.StageTempInRoot(root, opts.RepoRoot, config.ConfigFileName, cfgBytes, 0644)
	if err != nil {
		cleanupStaged()
		return nil, err
	}
	staged = append(staged, stagedItem{tmpRel: cfgTmpRel, finalRel: config.ConfigFileName})

	// Phase 3: Commit renames (.segel files first, .segel.toml LAST), fsync parent dirs.
	dirsToSync := make(map[string]struct{})
	var committedExisting []string
	var committedNew []string

	for i, s := range staged {
		if opts.testFailAfterFirstRename && i == 1 {
			cleanupStaged()
			return nil, formatPhase3Error(errors.New("simulated mid-Phase-3 I/O error"), committedExisting, committedNew)
		}
		if s.isNewPath {
			if err := fsutil.MoveNoClobberRoot(root, s.tmpRel, s.finalRel); err != nil {
				cleanupStaged()
				return nil, formatPhase3Error(err, committedExisting, committedNew)
			}
			committedNew = append(committedNew, s.finalRel)
		} else {
			if err := root.Rename(s.tmpRel, s.finalRel); err != nil {
				cleanupStaged()
				return nil, formatPhase3Error(err, committedExisting, committedNew)
			}
			if s.finalRel != config.ConfigFileName {
				committedExisting = append(committedExisting, s.finalRel)
			}
		}
		dirsToSync[path.Dir(s.finalRel)] = struct{}{}
		if s.finalRel != config.ConfigFileName {
			res.ResealedFiles = append(res.ResealedFiles, s.finalRel)
		}
	}

	if opts.MoveOldPath != "" && opts.MoveOldPath != opts.MoveNewPath {
		if err := root.Remove(opts.MoveOldPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, formatPhase3Error(fmt.Errorf("remove old path %q: %w", opts.MoveOldPath, err), committedExisting, committedNew)
		}
		dirsToSync[path.Dir(opts.MoveOldPath)] = struct{}{}
	}

	for d := range dirsToSync {
		if err := fsutil.SyncDirRoot(root, d); err != nil {
			return nil, err
		}
	}
	return res, nil
}

func verifyConfigNotStale(repoRoot string, expectedOld *config.Config) error {
	diskCfg, err := config.LoadFromRoot(repoRoot)
	if err != nil {
		return fmt.Errorf("reload .segel.toml under lock: %w", err)
	}
	diskCanon, err := config.MarshalCanonical(diskCfg)
	if err != nil {
		return err
	}
	expCanon, err := config.MarshalCanonical(expectedOld)
	if err != nil {
		return err
	}
	if !bytes.Equal(diskCanon, expCanon) {
		return errors.New(".segel.toml changed concurrently before lock acquisition; aborting to prevent lost update")
	}
	return nil
}

func executeRemove(root *os.Root, opts ResealOptions, finalCfg *config.Config) (*ResealResult, error) {
	if err := crypto.ValidateSealedPath(opts.RemovePath); err != nil {
		return nil, fmt.Errorf("invalid remove target %q: %w", opts.RemovePath, err)
	}
	if _, _, declared := opts.OldConfig.FindFile(opts.RemovePath); !declared {
		return nil, fmt.Errorf("%q is not declared in .segel.toml", opts.RemovePath)
	}
	if _, _, stillDeclared := finalCfg.FindFile(opts.RemovePath); stillDeclared {
		return nil, fmt.Errorf("new config still declares removed file %q", opts.RemovePath)
	}
	if err := fsutil.CheckNoSymlinkPath(root, opts.RemovePath, false); err != nil {
		return nil, err
	}
	info, err := root.Lstat(opts.RemovePath)
	if err != nil {
		return nil, fmt.Errorf("lstat %q: %w", opts.RemovePath, err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to remove non-regular file %q", opts.RemovePath)
	}
	cfgBytes, err := config.MarshalCanonical(finalCfg)
	if err != nil {
		return nil, err
	}
	if err := fsutil.WriteAtomicRoot(root, opts.RepoRoot, config.ConfigFileName, cfgBytes, 0644); err != nil {
		return nil, err
	}
	if err := root.Remove(opts.RemovePath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("remove %q: %w", opts.RemovePath, err)
	}
	if err := fsutil.SyncDirRoot(root, path.Dir(opts.RemovePath)); err != nil {
		return nil, err
	}
	return &ResealResult{}, nil
}

func checkCleanTree(opts ResealOptions) error {
	if err := git.VerifyToplevelMatches(opts.RepoRoot); err != nil {
		if errors.Is(err, git.ErrNotGitRepo) {
			return nil
		}
		// Inside a Git repo with mismatched toplevel or git error: fail closed!
		return err
	}
	paths := []string{config.ConfigFileName}
	for _, envName := range opts.TargetEnvs {
		oldEnvName := envName
		if opts.EnvRenameNew != "" && envName == opts.EnvRenameNew {
			oldEnvName = opts.EnvRenameOld
		}
		if oldEnv, ok := opts.OldConfig.Environments[oldEnvName]; ok {
			for _, f := range oldEnv.Files {
				paths = append(paths, f.Path)
			}
		}
	}
	if opts.RemovePath != "" {
		paths = append(paths, opts.RemovePath)
	}
	if opts.MoveOldPath != "" {
		paths = append(paths, opts.MoveOldPath)
	}
	if opts.MoveNewPath != "" {
		paths = append(paths, opts.MoveNewPath)
	}

	dirty, err := git.DirtyPaths(opts.RepoRoot, paths)
	if err != nil {
		return fmt.Errorf("check git clean tree: %w", err)
	}
	if len(dirty) == 0 {
		return nil
	}
	if opts.AllowDirty {
		fmt.Fprintf(opts.ErrWriter, "segel: warning: proceeding with uncommitted changes (%s); automatic rollback via 'git restore' is NOT guaranteed\n", strings.Join(dirty, ", "))
		return nil
	}
	return fmt.Errorf("refusing multi-file re-seal with uncommitted changes in: %s (commit/stash them first, or pass --allow-dirty)", strings.Join(dirty, ", "))
}

func formatPhase3Error(cause error, committedExisting, committedNew []string) error {
	var sb strings.Builder
	fmt.Fprintf(&sb, "Phase 3 commit interrupted: %v\n", cause)
	if len(committedExisting) > 0 || len(committedNew) > 0 {
		sb.WriteString("Recovery steps:\n")
		restoreArgs := append([]string{config.ConfigFileName}, committedExisting...)
		fmt.Fprintf(&sb, "  git restore -- %s\n", strings.Join(restoreArgs, " "))
		if len(committedNew) > 0 {
			fmt.Fprintf(&sb, "  rm -f -- %s\n", strings.Join(committedNew, " "))
		}
	}
	return errors.New(sb.String())
}

func aliasOrUnknown(a string) string {
	if a == "" {
		return "<unknown>"
	}
	return a
}

func shortSHA(sha string) string {
	if len(sha) > 10 {
		return sha[:10]
	}
	return sha
}
