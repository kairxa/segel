package config

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
)

// MarshalCanonical serializes cfg to deterministic, cleanly formatted TOML 1.0
// with sorted recipients, environments, files, and allowlists.
func MarshalCanonical(cfg *Config) ([]byte, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	var b bytes.Buffer
	fmt.Fprintf(&b, "version = %d\n", cfg.Version)
	fmt.Fprintf(&b, "repo_id = %s\n", quoteTOMLString(cfg.RepoID))

	// [recipients]
	b.WriteString("\n[recipients]\n")
	aliases := make([]string, 0, len(cfg.Recipients))
	for alias := range cfg.Recipients {
		aliases = append(aliases, alias)
	}
	slices.Sort(aliases)
	for _, alias := range aliases {
		entry := cfg.Recipients[alias]
		keyName := formatTOMLKey(alias)
		if entry.Role == RoleHuman {
			fmt.Fprintf(&b, "%s = %s\n", keyName, quoteTOMLString(entry.Key))
		} else {
			fmt.Fprintf(&b, "%s = { key = %s, role = %s }\n", keyName, quoteTOMLString(entry.Key), quoteTOMLString(string(entry.Role)))
		}
	}

	// [environments.<name>]
	envNames := make([]string, 0, len(cfg.Environments))
	for name := range cfg.Environments {
		envNames = append(envNames, name)
	}
	slices.Sort(envNames)
	for _, envName := range envNames {
		envCfg := cfg.Environments[envName]
		fmt.Fprintf(&b, "\n[environments.%s]\n", formatTOMLKey(envName))
		if envCfg.TokenID != "" {
			fmt.Fprintf(&b, "token_id = %s\n", quoteTOMLString(envCfg.TokenID))
		}
		rcpts := slices.Clone(envCfg.Recipients)
		slices.Sort(rcpts)
		b.WriteString("recipients = [")
		for i, r := range rcpts {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(quoteTOMLString(r))
		}
		b.WriteString("]\n")

		files := slices.Clone(envCfg.Files)
		slices.SortFunc(files, func(a, c FileConfig) int {
			if a.Path < c.Path {
				return -1
			}
			if a.Path > c.Path {
				return 1
			}
			return 0
		})
		if len(files) == 0 {
			b.WriteString("files = []\n")
		} else {
			b.WriteString("files = [\n")
			for _, f := range files {
				fmt.Fprintf(&b, "  { path = %s, kind = %s },\n", quoteTOMLString(f.Path), quoteTOMLString(string(f.Kind)))
			}
			b.WriteString("]\n")
		}
	}

	// [run]
	if len(cfg.Run.AllowDangerousEnv) > 0 {
		allow := slices.Clone(cfg.Run.AllowDangerousEnv)
		slices.Sort(allow)
		b.WriteString("\n[run]\nallow_dangerous_env = [")
		for i, k := range allow {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(quoteTOMLString(k))
		}
		b.WriteString("]\n")
	}

	// [check]
	if len(cfg.Check.AllowPlaintext) > 0 {
		allow := slices.Clone(cfg.Check.AllowPlaintext)
		slices.Sort(allow)
		b.WriteString("\n[check]\nallow_plaintext = [")
		for i, p := range allow {
			if i > 0 {
				b.WriteString(", ")
			}
			b.WriteString(quoteTOMLString(p))
		}
		b.WriteString("]\n")
	}

	return b.Bytes(), nil
}

// quoteTOMLString formats s as a strictly valid TOML 1.0 basic string, using
// ONLY legal TOML 1.0 escapes (\b, \t, \n, \f, \r, \", \\, \uXXXX).
func quoteTOMLString(s string) string {
	var sb strings.Builder
	sb.Grow(len(s) + 2)
	sb.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			sb.WriteString(`\"`)
		case '\\':
			sb.WriteString(`\\`)
		case '\b':
			sb.WriteString(`\b`)
		case '\t':
			sb.WriteString(`\t`)
		case '\n':
			sb.WriteString(`\n`)
		case '\f':
			sb.WriteString(`\f`)
		case '\r':
			sb.WriteString(`\r`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&sb, `\u%04x`, r)
			} else {
				sb.WriteRune(r)
			}
		}
	}
	sb.WriteByte('"')
	return sb.String()
}

func formatTOMLKey(k string) string {
	for i := 0; i < len(k); i++ {
		c := k[i]
		isBare := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-'
		if !isBare {
			return quoteTOMLString(k)
		}
	}
	if k == "" {
		return `""`
	}
	return k
}
