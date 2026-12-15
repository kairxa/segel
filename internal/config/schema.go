package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode/utf8"

	"filippo.io/age"
	"github.com/BurntSushi/toml"
	"github.com/kairxa/segel/internal/crypto"
)

const (
	ConfigFileName = ".segel.toml"
	CurrentVersion = 1
)

// Role classifies a recipient for bus-factor warnings and display.
type Role string

const (
	RoleHuman    Role = "human"
	RoleCI       Role = "ci"
	RoleRecovery Role = "recovery"
)

// RecipientEntry supports both shorthand ("age1pq1...") and inline-table
// ({ key = "age1pq1...", role = "ci" }) representations in .segel.toml.
type RecipientEntry struct {
	Key  string
	Role Role
}

// UnmarshalTOML strictly parses either a string or an inline table with only
// "key" (required string) and "role" (optional string, default "human").
func (r *RecipientEntry) UnmarshalTOML(data any) error {
	switch v := data.(type) {
	case string:
		r.Key = v
		r.Role = RoleHuman
		return nil
	case map[string]any:
		var (
			keyStr  string
			hasKey  bool
			roleStr = string(RoleHuman)
		)
		for k, val := range v {
			switch k {
			case "key":
				s, ok := val.(string)
				if !ok {
					return fmt.Errorf("recipient.key must be a string, got %T", val)
				}
				keyStr = s
				hasKey = true
			case "role":
				s, ok := val.(string)
				if !ok {
					return fmt.Errorf("recipient.role must be a string, got %T", val)
				}
				roleStr = s
			default:
				return fmt.Errorf("unknown field %q in recipient entry", k)
			}
		}
		if !hasKey {
			return errors.New("recipient table is missing required \"key\" field")
		}
		r.Key = keyStr
		r.Role = Role(roleStr)
		return nil
	default:
		return fmt.Errorf("recipient entry must be a string or { key, role } table, got %T", data)
	}
}

// FileConfig declares a single managed sealed file within an environment.
type FileConfig struct {
	Path string      `toml:"path"`
	Kind crypto.Kind `toml:"kind"`
}

// EnvConfig declares recipients, token_id commitment, and sealed files for an environment.
type EnvConfig struct {
	TokenID    string       `toml:"token_id"`
	Recipients []string     `toml:"recipients"`
	Files      []FileConfig `toml:"files"`
}

// RunConfig configures segel run policy overrides.
type RunConfig struct {
	AllowDangerousEnv []string `toml:"allow_dangerous_env"`
}

// CheckConfig configures segel check exact-path plaintext allowlist.
type CheckConfig struct {
	AllowPlaintext []string `toml:"allow_plaintext"`
}

// Config represents .segel.toml at the repository root.
type Config struct {
	Version      int                       `toml:"version"`
	RepoID       string                    `toml:"repo_id"`
	Recipients   map[string]RecipientEntry `toml:"recipients"`
	Environments map[string]EnvConfig      `toml:"environments"`
	Run          RunConfig                 `toml:"run"`
	Check        CheckConfig               `toml:"check"`
}

// Decode strictly parses .segel.toml bytes, rejecting invalid UTF-8, unknown
// TOML keys, case-variant schema keys (which BurntSushi/toml otherwise matches
// case-insensitively), and any config invariant violation.
func Decode(raw []byte) (*Config, error) {
	if !utf8.Valid(raw) {
		return nil, errors.New(".segel.toml is not valid UTF-8")
	}
	var cfg Config
	md, err := toml.Decode(string(raw), &cfg)
	if err != nil {
		return nil, fmt.Errorf("parse .segel.toml: %w", err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		return nil, fmt.Errorf(".segel.toml contains unknown keys: %v", undecoded)
	}
	if err := checkExactSchemaKeys(md); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// checkExactSchemaKeys rejects non-canonical case-variant struct field keys
// (e.g. TOKEN_ID alongside or instead of token_id) that BurntSushi/toml matches
// case-insensitively.
func checkExactSchemaKeys(md toml.MetaData) error {
	for _, key := range md.Keys() {
		if len(key) == 0 {
			continue
		}
		top := key[0]
		switch top {
		case "version", "repo_id":
			if len(key) != 1 {
				return fmt.Errorf(".segel.toml unexpected nested key %q", key.String())
			}
		case "recipients":
			// key[1] is a user alias (case-sensitive), key[2] if present must be "key" or "role" (checked in UnmarshalTOML too).
			if len(key) == 3 && key[2] != "key" && key[2] != "role" {
				return fmt.Errorf(".segel.toml non-canonical recipient key %q", key.String())
			}
		case "environments":
			if len(key) >= 3 {
				field := key[2]
				switch field {
				case "token_id", "recipients":
				case "files":
					if len(key) == 4 && key[3] != "path" && key[3] != "kind" {
						return fmt.Errorf(".segel.toml non-canonical file key %q", key.String())
					}
				default:
					return fmt.Errorf(".segel.toml non-canonical environment key %q", key.String())
				}
			}
		case "run":
			if len(key) >= 2 && key[1] != "allow_dangerous_env" {
				return fmt.Errorf(".segel.toml non-canonical [run] key %q", key.String())
			}
		case "check":
			if len(key) >= 2 && key[1] != "allow_plaintext" {
				return fmt.Errorf(".segel.toml non-canonical [check] key %q", key.String())
			}
		default:
			return fmt.Errorf(".segel.toml non-canonical top-level key %q (expected lowercase %q)", key.String(), strings.ToLower(top))
		}
	}
	return nil
}

// EnvHumanFingerprints returns only human recipients eligible for split identities.
func (c *Config) EnvHumanFingerprints(envName string) ([]string, error) {
	env, ok := c.Environments[envName]
	if !ok {
		return nil, fmt.Errorf("unknown environment %q", envName)
	}
	var fps []string
	for _, name := range env.Recipients {
		entry, ok := c.Recipients[name]
		if !ok {
			return nil, fmt.Errorf("unknown recipient %q in environment %q", name, envName)
		}
		if entry.Role != RoleHuman {
			continue
		}
		r, err := age.ParseHybridRecipient(entry.Key)
		if err != nil {
			return nil, fmt.Errorf("invalid recipient %q", name)
		}
		fps = append(fps, crypto.RecipientFingerprint(r))
	}
	slices.Sort(fps)
	return fps, nil
}
