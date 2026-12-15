package check

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/git"
)

// Mode selects which Git source `segel check` validates.
type Mode string

const (
	ModeStaged Mode = "staged"
	ModeAll    Mode = "all"
	ModeRange  Mode = "range"
)

// Options configures a `segel check` execution.
type Options struct {
	RepoRoot        string
	Mode            Mode
	Range           string // required when Mode == ModeRange
	BaseRev         string // optional --base <sha> for SecurityDiff
	DecryptEnv      string // optional --decrypt -e <env> for key-bearing check
	Recovery        bool   // require a recovery recipient and a nonempty committed environment
	Identity        *age.HybridIdentity
	IdentityLoader  func(activeCfg *config.Config, envName string) (*age.HybridIdentity, error)
	MaxPayloadBytes int64
}

// Result collects all fail-closed errors, non-fatal warnings, and security diffs.
type Result struct {
	Errors        []string
	Warnings      []string
	SecurityDiff  []string
	Commit        string // pinned snapshot for ModeAll
	VerifiedFiles int    // files in a successfully decrypted environment
}

func (r *Result) OK() bool {
	return len(r.Errors) == 0
}

func (r *Result) addErr(format string, args ...any) {
	r.Errors = append(r.Errors, fmt.Sprintf(format, args...))
}

func (r *Result) addWarn(format string, args ...any) {
	r.Warnings = append(r.Warnings, fmt.Sprintf(format, args...))
}

func hasSegelSuffixCI(p string) bool {
	return strings.HasSuffix(strings.ToLower(p), ".segel")
}

func lowerCounterpartsMap(cfg *config.Config) map[string]string {
	raw := cfg.ManagedCounterparts()
	out := make(map[string]string, len(raw))
	for plain, sealed := range raw {
		out[strings.ToLower(plain)] = sealed
	}
	return out
}

// Run executes all fail-closed security checks against the selected Git source.
func Run(opts Options) (*Result, error) {
	if opts.Recovery && (opts.Mode != ModeAll || opts.BaseRev != "" || opts.Range != "" || opts.DecryptEnv == "" || opts.Identity == nil) {
		return nil, errors.New("recovery requires a HEAD-only check with an environment and identity")
	}
	if opts.RepoRoot == "" {
		return nil, errors.New("empty RepoRoot")
	}
	if err := git.VerifyToplevelMatches(opts.RepoRoot); err != nil {
		return nil, err
	}
	if opts.MaxPayloadBytes <= 0 {
		opts.MaxPayloadBytes = crypto.DefaultMaxPayloadBytes
	}

	res := &Result{}
	var activeCfg *config.Config
	var activeEntries []git.TreeEntry

	switch opts.Mode {
	case ModeStaged:
		entries, err := git.IndexEntries(opts.RepoRoot)
		if err != nil {
			return nil, fmt.Errorf("read git index: %w", err)
		}
		for _, e := range entries {
			if e.Stage != 0 {
				res.addErr("unmerged conflict in git index for %q (stage %d) — resolve conflicts first", e.Path, e.Stage)
			}
		}
		if !res.OK() {
			return res, nil
		}
		cfg, err := validateSnapshot(opts.RepoRoot, entries, true, "", res)
		if err != nil {
			return nil, err
		}
		activeCfg = cfg
		activeEntries = entries

	case ModeAll:
		hasHead, err := git.HasHeadCommit(opts.RepoRoot)
		if err != nil {
			return nil, err
		}
		if !hasHead {
			return nil, errors.New("repository has no commits yet (unborn HEAD); use 'segel check --staged' before your first commit")
		}
		// Use the same immutable snapshot for the tree, attributes and receipt.
		res.Commit, err = git.VerifyCommitRev(opts.RepoRoot, "HEAD")
		if err != nil {
			return nil, err
		}
		entries, err := git.TreeEntries(opts.RepoRoot, res.Commit)
		if err != nil {
			return nil, fmt.Errorf("read HEAD tree: %w", err)
		}
		cfg, err := validateSnapshot(opts.RepoRoot, entries, false, res.Commit, res)
		if err != nil {
			return nil, err
		}
		activeCfg = cfg
		activeEntries = entries

	case ModeRange:
		if opts.Range == "" {
			return nil, errors.New("--range requires <base>..<head>")
		}
		baseSHA, headSHA, commits, changes, err := git.RangeCommits(opts.RepoRoot, opts.Range)
		if err != nil {
			return nil, err
		}
		entries, err := git.TreeEntries(opts.RepoRoot, headSHA)
		if err != nil {
			return nil, fmt.Errorf("read %s tree: %w", headSHA, err)
		}
		headCfg, err := validateSnapshot(opts.RepoRoot, entries, false, headSHA, res)
		if err != nil {
			return nil, err
		}
		activeCfg = headCfg
		activeEntries = entries

		if headCfg != nil {
			if err := validateRangeHistory(opts.RepoRoot, baseSHA, headSHA, commits, changes, headCfg, res); err != nil {
				return nil, err
			}
		}

	default:
		return nil, fmt.Errorf("unknown check mode %q", opts.Mode)
	}

	// Optional --base <sha> security diff notice.
	if opts.BaseRev != "" && activeCfg != nil {
		baseSHA, err := git.VerifyCommitRev(opts.RepoRoot, opts.BaseRev)
		if err != nil {
			return nil, fmt.Errorf("verify --base %q: %w", opts.BaseRev, err)
		}
		var baseCfg *config.Config
		if rawBase, rerr := git.ReadFileAtRev(opts.RepoRoot, baseSHA, config.ConfigFileName); rerr == nil {
			bc, derr := config.Decode(rawBase)
			if derr != nil {
				res.addErr("invalid %s at --base %s: %v", config.ConfigFileName, shortSHA(baseSHA), derr)
			} else {
				baseCfg = bc
			}
		}
		res.SecurityDiff = config.SecurityDiff(baseCfg, activeCfg)
	}

	// Optional --decrypt -e <env> key-bearing full AEAD + context + exact rcpt check.
	if opts.DecryptEnv != "" && activeCfg != nil && res.OK() {
		if opts.Identity == nil && opts.IdentityLoader != nil && !opts.Recovery {
			id, err := opts.IdentityLoader(activeCfg, opts.DecryptEnv)
			if err != nil {
				return nil, err
			}
			opts.Identity = id
		}
		if opts.Identity == nil {
			return nil, errors.New("--decrypt requires a loaded hybrid PQ identity")
		}
		if opts.Recovery {
			env, ok := activeCfg.Environments[opts.DecryptEnv]
			if !ok || len(env.Files) == 0 {
				res.addErr("recovery needs at least one committed sealed file in environment %q", opts.DecryptEnv)
				return res, nil
			}
			pub := opts.Identity.Recipient().String()
			if !slices.ContainsFunc(env.Recipients, func(name string) bool {
				r := activeCfg.Recipients[name]
				return r.Role == config.RoleRecovery && r.Key == pub
			}) {
				res.addErr("the selected identity is not a recovery recipient for %q in the committed configuration", opts.DecryptEnv)
				return res, nil
			}
		}
		if err := validateDecryptEnv(opts.RepoRoot, activeCfg, activeEntries, opts.DecryptEnv, opts.Identity, opts.MaxPayloadBytes, res); err != nil {
			return nil, err
		}
		if res.OK() {
			res.VerifiedFiles = len(activeCfg.Environments[opts.DecryptEnv].Files)
		}
	}

	return res, nil
}

// validateSnapshot validates a complete Git index or tree snapshot (all 7 keyless checks).
func validateSnapshot(repoRoot string, entries []git.TreeEntry, cached bool, rev string, res *Result) (*config.Config, error) {
	byPath := make(map[string]git.TreeEntry, len(entries))
	symlinkPaths := make(map[string]struct{})
	for _, e := range entries {
		if e.Mode == git.ModeGitlink {
			continue // skip submodules (foreign commit OIDs)
		}
		byPath[e.Path] = e
		if e.Mode == git.ModeSymlink {
			symlinkPaths[e.Path] = struct{}{}
		}
	}

	// 1. Load & validate .segel.toml strictly from Git blob (not working tree!).
	cfgEntry, hasCfg := byPath[config.ConfigFileName]
	if !hasCfg {
		res.addErr("%s is missing (or staged for deletion)", config.ConfigFileName)
		return nil, nil
	}
	if cfgEntry.Mode == git.ModeSymlink {
		res.addErr("%s must not be a git symlink (mode 120000)", config.ConfigFileName)
		return nil, nil
	}
	var cfgRaw []byte
	if err := git.StreamBlobsBatch(repoRoot, []string{cfgEntry.OID}, func(_ string, size int64, r io.Reader) error {
		if size > config.MaxConfigBytes {
			return fmt.Errorf("%s exceeds max size (%d bytes)", config.ConfigFileName, config.MaxConfigBytes)
		}
		var rerr error
		cfgRaw, rerr = io.ReadAll(r)
		return rerr
	}); err != nil {
		return nil, fmt.Errorf("read %s blob: %w", config.ConfigFileName, err)
	}
	cfg, err := config.Decode(cfgRaw)
	if err != nil {
		res.addErr("invalid %s: %v", config.ConfigFileName, err)
		return nil, nil
	}

	// Build declared file list before checking .gitattributes so nested paths are probed too!
	declaredFiles := make(map[string]struct {
		envName   string
		rcptCount int
	})
	var declaredPathList []string
	for envName, envCfg := range cfg.Environments {
		for _, f := range envCfg.Files {
			declaredFiles[f.Path] = struct {
				envName   string
				rcptCount int
			}{envName: envName, rcptCount: len(envCfg.Recipients)}
			declaredPathList = append(declaredPathList, f.Path)
		}
		if cfg.NonCIRecipientCount(envName) < 2 {
			res.addWarn("environment %q has fewer than 2 non-CI recipients (bus factor risk; consider adding a second human or offline recovery key)", envName)
		}
	}
	slices.Sort(declaredPathList)

	// 2. Check .gitattributes symlink & effective `-diff -merge -text` on root & all declared .segel paths.
	if attrEntry, hasAttr := byPath[".gitattributes"]; hasAttr && attrEntry.Mode == git.ModeSymlink {
		res.addErr(".gitattributes must not be a git symlink (mode 120000)")
	}
	binOK, badAttrPath, err := git.CheckSegelBinaryAttr(repoRoot, cached, rev, declaredPathList)
	if err != nil {
		res.addErr("failed to verify .gitattributes `*.segel binary`: %v", err)
	} else if !binOK {
		res.addErr(".gitattributes does not enforce binary (-diff -merge -text) for %q (check for `* text=auto`, `*.segel text`, `-binary`, or nested .gitattributes overrides)", badAttrPath)
	}

	counterpartsLower := lowerCounterpartsMap(cfg)
	allowPlain := make(map[string]struct{}, len(cfg.Check.AllowPlaintext))
	for _, p := range cfg.Check.AllowPlaintext {
		allowPlain[p] = struct{}{}
	}

	// Check every declared file exists and neither it nor any ancestor is a symlink.
	for _, declPath := range declaredPathList {
		e, ok := byPath[declPath]
		if !ok {
			res.addErr("declared sealed file %q is missing from git snapshot", declPath)
			continue
		}
		if e.Mode == git.ModeSymlink {
			res.addErr("declared sealed file %q must not be a git symlink (mode 120000)", declPath)
		}
		if sym := findAncestorSymlink(declPath, symlinkPaths); sym != "" {
			res.addErr("declared sealed file %q traverses git symlink ancestor %q", declPath, sym)
		}
	}

	// Classify all entries for batched blob inspection.
	var segelOIDs []string
	segelPathByOID := make(map[string][]string)

	var contentOIDs []string
	contentPathsByOID := make(map[string][]string)
	pemOIDs := make(map[string][]string)

	for _, e := range entries {
		if e.Mode == git.ModeGitlink {
			continue
		}
		if e.Mode == git.ModeSymlink {
			if hasSegelSuffixCI(e.Path) {
				if _, isDecl := declaredFiles[e.Path]; !isDecl {
					res.addErr("git symlink (mode 120000) %q must not use .segel suffix", e.Path)
				}
			}
			continue
		}
		// Match .segel suffix CASE-INSENSITIVELY so .SEGEL/.Segel cannot bypass orphan/PQ checks!
		if hasSegelSuffixCI(e.Path) {
			if _, ok := declaredFiles[e.Path]; !ok {
				res.addErr("undeclared orphan .segel file %q is not listed in %s", e.Path, config.ConfigFileName)
			} else {
				if _, seen := segelPathByOID[e.OID]; !seen {
					segelOIDs = append(segelOIDs, e.OID)
				}
				segelPathByOID[e.OID] = append(segelPathByOID[e.OID], e.Path)
			}
			continue
		}

		// Non-exemptible unsealed counterpart block (case-insensitive for APFS/Windows safety).
		if sealedTwin, isCounterpart := counterpartsLower[strings.ToLower(e.Path)]; isCounterpart {
			res.addErr("unsealed plaintext counterpart %q of managed sealed file %q is forbidden", e.Path, sealedTwin)
		}

		// Filename denylist (case-insensitive on basename, honoring exact-path allow_plaintext).
		blocked, isPEM := IsDenylistedFilename(e.Path)
		_, exempted := allowPlain[e.Path]
		if blocked && !exempted {
			if isPEM {
				pemOIDs[e.OID] = append(pemOIDs[e.OID], e.Path)
			} else {
				res.addErr("plaintext secret filename %q is blocked by denylist (seal it with 'segel seal' or add exact path to [check].allow_plaintext)", e.Path)
			}
		}

		// Non-exemptible content scan on all non-.segel blobs (including allow_plaintext & .segel.toml).
		if _, seen := contentPathsByOID[e.OID]; !seen {
			contentOIDs = append(contentOIDs, e.OID)
		}
		contentPathsByOID[e.OID] = append(contentPathsByOID[e.OID], e.Path)
	}

	// 3. Keyless bounded-prefix PQC stanza + count parity check on declared .segel blobs.
	if len(segelOIDs) > 0 {
		err := git.StreamBlobsBatch(repoRoot, segelOIDs, func(oid string, size int64, r io.Reader) error {
			rep, ierr := crypto.InspectCiphertext(r, size)
			for _, p := range segelPathByOID[oid] {
				meta := declaredFiles[p]
				if ierr != nil {
					res.addErr("sealed file %q failed PQ structure check: %v", p, ierr)
					continue
				}
				if rep.StanzaCount != meta.rcptCount {
					res.addErr("sealed file %q has %d PQ stanzas, but env %q declares %d recipients (run 'segel rekey -e %s')", p, rep.StanzaCount, meta.envName, meta.rcptCount, meta.envName)
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("inspect .segel blobs: %w", err)
		}
	}

	// 4. Bounded sliding-window content scan + strict *.pem public-only validation.
	if len(contentOIDs) > 0 {
		err := git.StreamBlobsBatch(repoRoot, contentOIDs, func(oid string, size int64, r io.Reader) error {
			pemPaths := pemOIDs[oid]
			if len(pemPaths) > 0 {
				const maxPEMBytes = 2 * 1024 * 1024
				if size > maxPEMBytes {
					for _, p := range pemPaths {
						res.addErr("PEM file %q exceeds 2 MiB public-certificate inspection cap", p)
					}
					return nil
				}
				buf, rerr := io.ReadAll(r)
				if rerr != nil {
					return rerr
				}
				if !IsPublicOnlyPEM(buf) {
					for _, p := range pemPaths {
						res.addErr("PEM file %q is not a valid public-only x509 certificate/public-key file (seal private keys with 'segel seal')", p)
					}
				}
				if leak, _ := scanStreamForLeaks(bytes.NewReader(buf)); leak != "" {
					for _, p := range contentPathsByOID[oid] {
						res.addErr("file %q contains %s (non-exemptible)", p, leak)
					}
				}
				return nil
			}
			leak, serr := scanStreamForLeaks(r)
			if serr != nil {
				return serr
			}
			if leak != "" {
				for _, p := range contentPathsByOID[oid] {
					res.addErr("file %q contains %s (non-exemptible)", p, leak)
				}
			}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("scan content blobs: %w", err)
		}
	}

	return cfg, nil
}

// validateRangeHistory scans every commit and every introduced/modified blob in
// <base>..<head>, catching commit-then-delete leaks, evil merges, symlink->file
// type changes, .segel.toml deletions, and transient intermediate token_id values.
func validateRangeHistory(repoRoot, baseSHA, headSHA string, commits []string, changes []git.RangeChange, headCfg *config.Config, res *Result) error {
	var baseCfg *config.Config
	if rawBase, err := git.ReadFileAtRev(repoRoot, baseSHA, config.ConfigFileName); err == nil {
		bc, derr := config.Decode(rawBase)
		if derr != nil {
			res.addErr("invalid %s at range base %s: %v", config.ConfigFileName, shortSHA(baseSHA), derr)
		} else {
			baseCfg = bc
		}
	}

	headAllowPlain := make(map[string]struct{}, len(headCfg.Check.AllowPlaintext))
	for _, p := range headCfg.Check.AllowPlaintext {
		headAllowPlain[p] = struct{}{}
	}
	headCounterpartsLower := lowerCounterpartsMap(headCfg)

	// Collect unique .segel.toml blob OIDs modified in range commits and batch-load them!
	cfgOIDByCommit := make(map[string]string)
	var cfgOIDs []string
	seenCfgOID := make(map[string]struct{})
	for _, ch := range changes {
		if ch.Path == config.ConfigFileName && ch.Status != 'D' && ch.NewMode != git.ModeSymlink && ch.NewMode != git.ModeGitlink {
			cfgOIDByCommit[ch.CommitSHA] = ch.NewOID
			if _, seen := seenCfgOID[ch.NewOID]; !seen {
				seenCfgOID[ch.NewOID] = struct{}{}
				cfgOIDs = append(cfgOIDs, ch.NewOID)
			}
		}
	}

	cfgByOID := make(map[string]*config.Config, len(cfgOIDs))
	cfgErrByOID := make(map[string]error)
	if len(cfgOIDs) > 0 {
		if err := git.StreamBlobsBatch(repoRoot, cfgOIDs, func(oid string, size int64, r io.Reader) error {
			if size > config.MaxConfigBytes {
				cfgErrByOID[oid] = fmt.Errorf("%s exceeds max size (%d bytes)", config.ConfigFileName, config.MaxConfigBytes)
				return nil
			}
			raw, rerr := io.ReadAll(r)
			if rerr != nil {
				return rerr
			}
			cCfg, derr := config.Decode(raw)
			if derr != nil {
				cfgErrByOID[oid] = derr
				return nil
			}
			cfgByOID[oid] = cCfg
			return nil
		}); err != nil {
			return fmt.Errorf("read historical %s blobs: %w", config.ConfigFileName, err)
		}
	}

	// Build union of managed counterparts across base, every range commit, and HEAD
	// (blocks C1-add-plaintext + C2-drop-declaration-and-delete attacks).
	unionCounterparts := make(map[string]string, len(headCounterpartsLower))
	for k, v := range headCounterpartsLower {
		unionCounterparts[k] = v
	}
	if baseCfg != nil {
		for k, v := range lowerCounterpartsMap(baseCfg) {
			if _, exists := unionCounterparts[k]; !exists {
				unionCounterparts[k] = v
			}
		}
	}
	for _, sha := range commits {
		oid, modified := cfgOIDByCommit[sha]
		if !modified {
			continue
		}
		if derr, hasErr := cfgErrByOID[oid]; hasErr {
			res.addErr("commit %s contains invalid %s: %v", shortSHA(sha), config.ConfigFileName, derr)
			continue
		}
		cCfg := cfgByOID[oid]
		for k, v := range lowerCounterpartsMap(cCfg) {
			if _, exists := unionCounterparts[k]; !exists {
				unionCounterparts[k] = v
			}
		}

		// Value-level transient token_id rule (Mode 2 R4):
		for envName, envCfg := range cCfg.Environments {
			if envCfg.TokenID == "" {
				continue
			}
			baseTok := ""
			if baseCfg != nil {
				baseTok = baseCfg.Environments[envName].TokenID
			}
			headTok := headCfg.Environments[envName].TokenID
			if envCfg.TokenID != baseTok && envCfg.TokenID != headTok {
				res.addErr("commit %s introduces transient intermediate token_id (%s) for env %q equal to neither base nor HEAD (blocks commit-then-revert token laundering; squash multi-rotation MRs)",
					shortSHA(sha), crypto.ShortFingerprint(envCfg.TokenID), envName)
			}
		}
	}

	// Inspect every raw change across all commits in the range.
	var segelOIDs []string
	segelMetaByOID := make(map[string][]git.RangeChange)

	var contentOIDs []string
	contentMetaByOID := make(map[string][]git.RangeChange)
	pemMetaByOID := make(map[string][]git.RangeChange)

	for _, ch := range changes {
		if ch.Status == 'D' {
			if ch.Path == config.ConfigFileName {
				res.addErr("commit %s deletes %s (forbidden)", shortSHA(ch.CommitSHA), config.ConfigFileName)
			}
			continue
		}
		if ch.NewMode == git.ModeGitlink {
			continue
		}

		if ch.NewMode == git.ModeSymlink {
			if ch.Path == config.ConfigFileName || ch.Path == ".gitattributes" || hasSegelSuffixCI(ch.Path) {
				res.addErr("commit %s introduces git symlink (mode 120000) at %q", shortSHA(ch.CommitSHA), ch.Path)
			}
			continue
		}

		// Case-insensitive .segel match catches .SEGEL/.Segel in history too!
		if hasSegelSuffixCI(ch.Path) {
			if _, seen := segelMetaByOID[ch.NewOID]; !seen {
				segelOIDs = append(segelOIDs, ch.NewOID)
			}
			segelMetaByOID[ch.NewOID] = append(segelMetaByOID[ch.NewOID], ch)
			continue
		}

		// Non-exemptible unsealed counterpart check (case-insensitive) against union of base, range commits, and HEAD.
		lowerPath := strings.ToLower(ch.Path)
		if twin, ok := unionCounterparts[lowerPath]; ok {
			res.addErr("commit %s introduces unsealed counterpart %q of managed sealed file %q", shortSHA(ch.CommitSHA), ch.Path, twin)
		}

		// Filename denylist honoring ONLY HEAD's allow_plaintext (blocks C1-allowlist/C2-delete sneak attack).
		blocked, isPEM := IsDenylistedFilename(ch.Path)
		_, exempted := headAllowPlain[ch.Path]
		if blocked && !exempted {
			if isPEM {
				pemMetaByOID[ch.NewOID] = append(pemMetaByOID[ch.NewOID], ch)
			} else {
				res.addErr("commit %s introduces denylisted plaintext secret file %q", shortSHA(ch.CommitSHA), ch.Path)
			}
		}

		if _, seen := contentMetaByOID[ch.NewOID]; !seen {
			contentOIDs = append(contentOIDs, ch.NewOID)
		}
		contentMetaByOID[ch.NewOID] = append(contentMetaByOID[ch.NewOID], ch)
	}

	// Per-commit PQ-only structural stanza check (NO stanza-count parity on intermediate commits).
	if len(segelOIDs) > 0 {
		err := git.StreamBlobsBatch(repoRoot, segelOIDs, func(oid string, size int64, r io.Reader) error {
			if _, ierr := crypto.InspectCiphertext(r, size); ierr != nil {
				for _, ch := range segelMetaByOID[oid] {
					res.addErr("commit %s sealed file %q failed PQ structure check: %v", shortSHA(ch.CommitSHA), ch.Path, ierr)
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("inspect range .segel blobs: %w", err)
		}
	}

	// Deduplicated bounded-memory content scan across all non-.segel blobs introduced in range.
	if len(contentOIDs) > 0 {
		err := git.StreamBlobsBatch(repoRoot, contentOIDs, func(oid string, size int64, r io.Reader) error {
			pemList := pemMetaByOID[oid]
			if len(pemList) > 0 {
				const maxPEMBytes = 2 * 1024 * 1024
				if size > maxPEMBytes {
					for _, ch := range pemList {
						res.addErr("commit %s PEM file %q exceeds 2 MiB public-certificate inspection cap", shortSHA(ch.CommitSHA), ch.Path)
					}
					return nil
				}
				buf, rerr := io.ReadAll(r)
				if rerr != nil {
					return rerr
				}
				if !IsPublicOnlyPEM(buf) {
					for _, ch := range pemList {
						res.addErr("commit %s introduces non-public PEM file %q", shortSHA(ch.CommitSHA), ch.Path)
					}
				}
				if leak, _ := scanStreamForLeaks(bytes.NewReader(buf)); leak != "" {
					for _, ch := range contentMetaByOID[oid] {
						res.addErr("commit %s file %q contains %s (non-exemptible)", shortSHA(ch.CommitSHA), ch.Path, leak)
					}
				}
				return nil
			}
			leak, serr := scanStreamForLeaks(r)
			if serr != nil {
				return serr
			}
			if leak != "" {
				for _, ch := range contentMetaByOID[oid] {
					res.addErr("commit %s file %q contains %s (non-exemptible)", shortSHA(ch.CommitSHA), ch.Path, leak)
				}
			}
			return nil
		})
		if err != nil {
			return fmt.Errorf("scan range content blobs: %w", err)
		}
	}

	return nil
}

// validateDecryptEnv verifies full AEAD-to-EOF decryption, SEGEL-V1 context
// binding (repo_id, env, path, kind, token_id), and exact recipient fingerprint
// match for every declared file in envName.
func validateDecryptEnv(repoRoot string, cfg *config.Config, entries []git.TreeEntry, envName string, id *age.HybridIdentity, maxPayload int64, res *Result) error {
	envCfg, ok := cfg.Environments[envName]
	if !ok {
		res.addErr("unknown environment %q for --decrypt", envName)
		return nil
	}
	expectedRcpt, err := cfg.EnvFingerprints(envName)
	if err != nil {
		return err
	}
	byPath := make(map[string]git.TreeEntry, len(entries))
	for _, e := range entries {
		byPath[e.Path] = e
	}

	var oids []string
	fileByOID := make(map[string][]config.FileConfig)
	for _, f := range envCfg.Files {
		e, exists := byPath[f.Path]
		if !exists {
			res.addErr("sealed file %q missing for --decrypt -e %s", f.Path, envName)
			continue
		}
		if _, seen := fileByOID[e.OID]; !seen {
			oids = append(oids, e.OID)
		}
		fileByOID[e.OID] = append(fileByOID[e.OID], f)
	}
	if len(oids) == 0 {
		return nil
	}

	return git.StreamBlobsBatch(repoRoot, oids, func(oid string, _ int64, r io.Reader) error {
		files := fileByOID[oid]
		var reader io.Reader = r
		var shared []byte
		if len(files) > 1 {
			var rerr error
			shared, rerr = io.ReadAll(io.LimitReader(r, maxPayload+crypto.MaxAgeHeaderBytes+crypto.MaxHeaderBytes+1024))
			if rerr != nil {
				return rerr
			}
		}
		for _, f := range files {
			if len(files) > 1 {
				reader = bytes.NewReader(shared)
			}
			sf, oerr := crypto.Open(reader, id, maxPayload)
			if oerr != nil {
				res.addErr("failed to decrypt %q: %v", f.Path, oerr)
				continue
			}
			clear(sf.Payload)
			diff, verr := crypto.VerifyContext(&sf.Header, crypto.ExpectedContext{
				RepoID:  cfg.RepoID,
				Env:     envName,
				Path:    f.Path,
				Kind:    f.Kind,
				TokenID: envCfg.TokenID,
				Rcpt:    expectedRcpt,
			})
			if verr != nil {
				res.addErr("context verification failed for %q: %v", f.Path, verr)
				continue
			}
			if diff.Changed() {
				res.addErr("sealed file %q recipients do not match .segel.toml (added=%d removed=%d; run 'segel rekey -e %s')",
					f.Path, len(diff.Added), len(diff.Removed), envName)
			}
		}
		return nil
	})
}

// IsDenylistedFilename reports whether relPath's basename matches Segel's
// case-insensitive plaintext secret filename denylist (and whether it is a PEM file).
func IsDenylistedFilename(relPath string) (blocked bool, isPEM bool) {
	base := strings.ToLower(path.Base(relPath))
	if strings.HasSuffix(base, ".segel") {
		return false, false
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") || strings.HasSuffix(base, ".env") {
		return true, false
	}
	if strings.HasSuffix(base, ".pem") {
		return true, true
	}
	if strings.HasSuffix(base, ".key") || strings.HasSuffix(base, ".p12") || strings.HasSuffix(base, ".pfx") {
		return true, false
	}
	switch base {
	case "id_ed25519", "id_rsa", "id_ecdsa", "id_dsa":
		return true, false
	}
	return false, false
}

func findAncestorSymlink(relPath string, symlinkPaths map[string]struct{}) string {
	parts := strings.Split(relPath, "/")
	cur := ""
	for i := 0; i < len(parts)-1; i++ {
		if cur == "" {
			cur = parts[i]
		} else {
			cur = cur + "/" + parts[i]
		}
		if _, isSym := symlinkPaths[cur]; isSym {
			return cur
		}
	}
	return ""
}

// scanStreamForLeaks scans an arbitrary stream using bounded 64 KiB windows
// with 256-byte tail overlap so huge blobs never OOM. Checks the first 8 KiB
// for private-key markers before short-circuiting binary files (NUL byte).
func scanStreamForLeaks(r io.Reader) (string, error) {
	const (
		probeSize   = 8 * 1024
		chunkSize   = 64 * 1024
		overlapSize = 256
	)
	first := make([]byte, probeSize)
	n, err := io.ReadFull(r, first)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return "", err
	}
	first = first[:n]
	if msg := checkChunkForLeaks(string(first)); msg != "" {
		return msg, nil
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return "", nil
	}
	if bytes.IndexByte(first, 0) >= 0 {
		return "", nil
	}

	var tail []byte
	if len(first) > overlapSize {
		tail = slices.Clone(first[len(first)-overlapSize:])
	} else {
		tail = slices.Clone(first)
	}

	buf := make([]byte, chunkSize)
	for {
		rn, rerr := r.Read(buf)
		if rn > 0 {
			window := make([]byte, len(tail)+rn)
			copy(window, tail)
			copy(window[len(tail):], buf[:rn])
			if msg := checkChunkForLeaks(string(window)); msg != "" {
				return msg, nil
			}
			if len(window) > overlapSize {
				tail = append(tail[:0], window[len(window)-overlapSize:]...)
			} else {
				tail = append(tail[:0], window...)
			}
		}
		if errors.Is(rerr, io.EOF) {
			return "", nil
		}
		if rerr != nil {
			return "", rerr
		}
	}
}

func checkChunkForLeaks(s string) string {
	if crypto.ContainsPrivateKeyPEM(s) {
		return "unencrypted PEM private key material"
	}
	if crypto.ContainsValidAgeSecretKey(s) {
		return "unencrypted AGE-SECRET-KEY private key"
	}
	return ""
}

func shortSHA(sha string) string {
	if len(sha) > 10 {
		return sha[:10]
	}
	return sha
}
