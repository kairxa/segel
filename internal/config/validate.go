package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/fsutil"
)

var (
	reRepoID     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	reTokenID    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	reAlias      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	reEnvName    = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]*$`)
	reEnvVarName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// Validate enforces all .segel.toml schema and security invariants.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("nil config")
	}
	if c.Version != CurrentVersion {
		return fmt.Errorf("unsupported .segel.toml version %d (expected %d)", c.Version, CurrentVersion)
	}
	if !reRepoID.MatchString(c.RepoID) {
		return fmt.Errorf("invalid repo_id %q (expected 32 lowercase hex chars)", c.RepoID)
	}
	if len(c.Recipients) == 0 {
		return errors.New("[recipients] must define at least one hybrid PQ recipient")
	}

	seenKeys := make(map[string]string, len(c.Recipients))
	for alias, entry := range c.Recipients {
		if !reAlias.MatchString(alias) {
			return fmt.Errorf("invalid recipient alias %q", alias)
		}
		switch entry.Role {
		case RoleHuman, RoleCI, RoleRecovery:
		default:
			return fmt.Errorf("recipient %q has invalid role %q (expected human, ci, or recovery)", alias, entry.Role)
		}
		if !utf8.ValidString(entry.Key) {
			return fmt.Errorf("recipient %q key is not valid UTF-8", alias)
		}
		if crypto.ContainsValidAgeSecretKey(entry.Key) {
			return fmt.Errorf("recipient %q contains a private key (AGE-SECRET-KEY-...) instead of a public age1pq1... key", alias)
		}
		rec, err := age.ParseHybridRecipient(entry.Key)
		if err != nil {
			return fmt.Errorf("recipient %q has invalid hybrid PQ public key (age1pq1... required): %w", alias, err)
		}
		canonical := rec.String()
		if canonical != entry.Key {
			return fmt.Errorf("recipient %q public key is not in canonical lowercase form", alias)
		}
		if prevAlias, dup := seenKeys[canonical]; dup {
			return fmt.Errorf("duplicate public key shared by recipients %q and %q", prevAlias, alias)
		}
		seenKeys[canonical] = alias
	}

	if len(c.Environments) == 0 {
		return errors.New("[environments] must define at least one environment")
	}

	seenFiles := make(map[string]string)
	for envName, envCfg := range c.Environments {
		if !reEnvName.MatchString(envName) {
			return fmt.Errorf("invalid environment name %q", envName)
		}
		if len(envCfg.Recipients) == 0 {
			return fmt.Errorf("environment %q must have at least one recipient", envName)
		}
		if len(envCfg.Recipients) > crypto.MaxEnvRecipients {
			return fmt.Errorf("environment %q has too many recipients (%d, maximum %d)", envName, len(envCfg.Recipients), crypto.MaxEnvRecipients)
		}
		seenEnvRcpt := make(map[string]struct{}, len(envCfg.Recipients))
		for _, alias := range envCfg.Recipients {
			if _, ok := c.Recipients[alias]; !ok {
				return fmt.Errorf("environment %q references unknown recipient %q", envName, alias)
			}
			if _, dup := seenEnvRcpt[alias]; dup {
				return fmt.Errorf("environment %q lists duplicate recipient %q", envName, alias)
			}
			seenEnvRcpt[alias] = struct{}{}
		}

		if len(envCfg.Files) == 0 {
			if envCfg.TokenID != "" {
				return fmt.Errorf("environment %q has no files and must not set token_id", envName)
			}
		} else {
			if !reTokenID.MatchString(envCfg.TokenID) {
				return fmt.Errorf("environment %q has invalid or missing token_id %q", envName, envCfg.TokenID)
			}
		}

		for _, f := range envCfg.Files {
			if err := crypto.ValidateSealedPath(f.Path); err != nil {
				return fmt.Errorf("environment %q has invalid file path %q: %w", envName, f.Path, err)
			}
			if f.Kind != crypto.KindEnv && f.Kind != crypto.KindFile {
				return fmt.Errorf("environment %q file %q has invalid kind %q", envName, f.Path, f.Kind)
			}
			if prevEnv, dup := seenFiles[f.Path]; dup {
				return fmt.Errorf("file %q is declared in multiple environments (%q and %q)", f.Path, prevEnv, envName)
			}
			seenFiles[f.Path] = envName
		}
	}

	seenDangerous := make(map[string]struct{}, len(c.Run.AllowDangerousEnv))
	for _, k := range c.Run.AllowDangerousEnv {
		if !reEnvVarName.MatchString(k) {
			return fmt.Errorf("[run].allow_dangerous_env entry %q must be an exact env var identifier (no wildcards)", k)
		}
		if _, dup := seenDangerous[k]; dup {
			return fmt.Errorf("duplicate entry %q in [run].allow_dangerous_env", k)
		}
		seenDangerous[k] = struct{}{}
	}

	seenPlain := make(map[string]struct{}, len(c.Check.AllowPlaintext))
	for _, p := range c.Check.AllowPlaintext {
		if strings.ContainsAny(p, "*?[]") {
			return fmt.Errorf("[check].allow_plaintext entry %q must be an exact repo-relative path (globs are forbidden)", p)
		}
		if err := fsutil.ValidateRelPath(p); err != nil {
			return fmt.Errorf("[check].allow_plaintext entry %q is invalid: %w", p, err)
		}
		if fsutil.HasGitPathSegment(p) {
			return fmt.Errorf("[check].allow_plaintext entry %q cannot contain a .git segment", p)
		}
		if _, dup := seenPlain[p]; dup {
			return fmt.Errorf("duplicate entry %q in [check].allow_plaintext", p)
		}
		seenPlain[p] = struct{}{}
	}

	return nil
}

// EnvRecipients parses and returns the HybridRecipients for envName in deterministic alias order.
func (c *Config) EnvRecipients(envName string) ([]*age.HybridRecipient, error) {
	envCfg, ok := c.Environments[envName]
	if !ok {
		return nil, fmt.Errorf("unknown environment %q", envName)
	}
	aliases := slices.Clone(envCfg.Recipients)
	slices.Sort(aliases)
	out := make([]*age.HybridRecipient, 0, len(aliases))
	for _, alias := range aliases {
		entry, ok := c.Recipients[alias]
		if !ok {
			return nil, fmt.Errorf("unknown recipient %q in environment %q", alias, envName)
		}
		rec, err := age.ParseHybridRecipient(entry.Key)
		if err != nil {
			return nil, fmt.Errorf("parse recipient %q: %w", alias, err)
		}
		out = append(out, rec)
	}
	return out, nil
}

// EnvFingerprints returns sorted canonical sha256:... fingerprints for envName.
func (c *Config) EnvFingerprints(envName string) ([]string, error) {
	recs, err := c.EnvRecipients(envName)
	if err != nil {
		return nil, err
	}
	return crypto.RecipientFingerprints(recs)
}

// FindFile locates relPath across all declared environments.
func (c *Config) FindFile(relPath string) (string, FileConfig, bool) {
	for envName, envCfg := range c.Environments {
		for _, f := range envCfg.Files {
			if f.Path == relPath {
				return envName, f, true
			}
		}
	}
	return "", FileConfig{}, false
}

// AliasByFingerprint maps a full "sha256:..." fingerprint back to its configured alias.
func (c *Config) AliasByFingerprint(fp string) (string, bool) {
	for alias, entry := range c.Recipients {
		rec, err := age.ParseHybridRecipient(entry.Key)
		if err != nil {
			continue
		}
		if crypto.RecipientFingerprint(rec) == fp {
			return alias, true
		}
	}
	return "", false
}

// NonCIRecipientCount counts recipients in envName with Role != RoleCI.
func (c *Config) NonCIRecipientCount(envName string) int {
	envCfg, ok := c.Environments[envName]
	if !ok {
		return 0
	}
	count := 0
	for _, alias := range envCfg.Recipients {
		if entry, exists := c.Recipients[alias]; exists && entry.Role != RoleCI {
			count++
		}
	}
	return count
}

// SoleEnvName returns the single environment name if len(Environments) == 1.
func (c *Config) SoleEnvName() (string, bool) {
	if len(c.Environments) != 1 {
		return "", false
	}
	for name := range c.Environments {
		return name, true
	}
	return "", false
}

// ManagedCounterparts returns the set of unsealed plaintext counterpart paths
// (stripping ".segel") for every managed file in the config.
func (c *Config) ManagedCounterparts() map[string]string {
	out := make(map[string]string)
	for _, envCfg := range c.Environments {
		for _, f := range envCfg.Files {
			plain := strings.TrimSuffix(f.Path, ".segel")
			out[plain] = f.Path
		}
	}
	return out
}
