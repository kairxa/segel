package config

import (
	"fmt"
	"slices"

	"filippo.io/age"
	"github.com/kairxa/segel/internal/crypto"
)

// SecurityDiff computes human-readable security-relevant differences between
// oldCfg and newCfg for `segel check --base <sha>`, covering [recipients],
// [environments.*.recipients], [environments.*.files], token_id,
// allow_plaintext, and allow_dangerous_env.
func SecurityDiff(oldCfg, newCfg *Config) []string {
	var changes []string
	if oldCfg == nil && newCfg == nil {
		return nil
	}
	if oldCfg == nil {
		return []string{"[config] .segel.toml added"}
	}
	if newCfg == nil {
		return []string{"[config] .segel.toml deleted"}
	}

	if oldCfg.RepoID != newCfg.RepoID {
		changes = append(changes, fmt.Sprintf("[config] repo_id changed: %s -> %s", oldCfg.RepoID, newCfg.RepoID))
	}

	// [recipients]
	allAliases := unionKeys(oldCfg.Recipients, newCfg.Recipients)
	for _, alias := range allAliases {
		oldE, inOld := oldCfg.Recipients[alias]
		newE, inNew := newCfg.Recipients[alias]
		switch {
		case !inOld && inNew:
			changes = append(changes, fmt.Sprintf("[recipients] added %s (role=%s, %s)", alias, newE.Role, shortKeyFP(newE.Key)))
		case inOld && !inNew:
			changes = append(changes, fmt.Sprintf("[recipients] removed %s (role=%s, %s)", alias, oldE.Role, shortKeyFP(oldE.Key)))
		default:
			if oldE.Key != newE.Key {
				changes = append(changes, fmt.Sprintf("[recipients] rotated key for %s: %s -> %s", alias, shortKeyFP(oldE.Key), shortKeyFP(newE.Key)))
			}
			if oldE.Role != newE.Role {
				changes = append(changes, fmt.Sprintf("[recipients] role changed for %s: %s -> %s", alias, oldE.Role, newE.Role))
			}
		}
	}

	// [environments.*]
	allEnvs := unionKeys(oldCfg.Environments, newCfg.Environments)
	for _, env := range allEnvs {
		oldEnv, inOld := oldCfg.Environments[env]
		newEnv, inNew := newCfg.Environments[env]
		switch {
		case !inOld && inNew:
			changes = append(changes, fmt.Sprintf("[environments.%s] added environment (recipients=%v, token_id=%s)", env, sortedSlice(newEnv.Recipients), shortOrEmpty(newEnv.TokenID)))
			for _, f := range sortedFiles(newEnv.Files) {
				changes = append(changes, fmt.Sprintf("[environments.%s] added file %s (kind=%s)", env, f.Path, f.Kind))
			}
		case inOld && !inNew:
			changes = append(changes, fmt.Sprintf("[environments.%s] removed environment", env))
		default:
			if oldEnv.TokenID != newEnv.TokenID {
				changes = append(changes, fmt.Sprintf("[environments.%s] token_id changed: %s -> %s", env, shortOrEmpty(oldEnv.TokenID), shortOrEmpty(newEnv.TokenID)))
			}
			addedR, removedR := diffStrings(oldEnv.Recipients, newEnv.Recipients)
			for _, r := range addedR {
				changes = append(changes, fmt.Sprintf("[environments.%s] added recipient %s", env, r))
			}
			for _, r := range removedR {
				changes = append(changes, fmt.Sprintf("[environments.%s] removed recipient %s", env, r))
			}
			oldFiles := fileMap(oldEnv.Files)
			newFiles := fileMap(newEnv.Files)
			for _, p := range unionKeys(oldFiles, newFiles) {
				oldKind, inOldF := oldFiles[p]
				newKind, inNewF := newFiles[p]
				switch {
				case !inOldF && inNewF:
					changes = append(changes, fmt.Sprintf("[environments.%s] added file %s (kind=%s)", env, p, newKind))
				case inOldF && !inNewF:
					changes = append(changes, fmt.Sprintf("[environments.%s] removed file %s", env, p))
				case oldKind != newKind:
					changes = append(changes, fmt.Sprintf("[environments.%s] file %s kind changed: %s -> %s", env, p, oldKind, newKind))
				}
			}
		}
	}

	// [check].allow_plaintext
	addedP, removedP := diffStrings(oldCfg.Check.AllowPlaintext, newCfg.Check.AllowPlaintext)
	for _, p := range addedP {
		changes = append(changes, fmt.Sprintf("[check.allow_plaintext] added %s", p))
	}
	for _, p := range removedP {
		changes = append(changes, fmt.Sprintf("[check.allow_plaintext] removed %s", p))
	}

	// [run].allow_dangerous_env
	addedD, removedD := diffStrings(oldCfg.Run.AllowDangerousEnv, newCfg.Run.AllowDangerousEnv)
	for _, k := range addedD {
		changes = append(changes, fmt.Sprintf("[run.allow_dangerous_env] added %s", k))
	}
	for _, k := range removedD {
		changes = append(changes, fmt.Sprintf("[run.allow_dangerous_env] removed %s", k))
	}

	return changes
}

func shortKeyFP(pub string) string {
	rec, err := age.ParseHybridRecipient(pub)
	if err != nil {
		return "<invalid-key>"
	}
	return crypto.ShortFingerprint(crypto.RecipientFingerprint(rec))
}

func shortOrEmpty(tok string) string {
	if tok == "" {
		return "<unset>"
	}
	return crypto.ShortFingerprint(tok)
}

func unionKeys[V any](a, b map[string]V) []string {
	set := make(map[string]struct{}, len(a)+len(b))
	for k := range a {
		set[k] = struct{}{}
	}
	for k := range b {
		set[k] = struct{}{}
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func diffStrings(oldS, newS []string) (added, removed []string) {
	oldSet := make(map[string]struct{}, len(oldS))
	for _, s := range oldS {
		oldSet[s] = struct{}{}
	}
	newSet := make(map[string]struct{}, len(newS))
	for _, s := range newS {
		newSet[s] = struct{}{}
	}
	for s := range newSet {
		if _, ok := oldSet[s]; !ok {
			added = append(added, s)
		}
	}
	for s := range oldSet {
		if _, ok := newSet[s]; !ok {
			removed = append(removed, s)
		}
	}
	slices.Sort(added)
	slices.Sort(removed)
	return added, removed
}

func sortedSlice(in []string) []string {
	out := slices.Clone(in)
	slices.Sort(out)
	return out
}

func sortedFiles(in []FileConfig) []FileConfig {
	out := slices.Clone(in)
	slices.SortFunc(out, func(a, b FileConfig) int {
		if a.Path < b.Path {
			return -1
		}
		if a.Path > b.Path {
			return 1
		}
		return 0
	})
	return out
}

func fileMap(files []FileConfig) map[string]crypto.Kind {
	m := make(map[string]crypto.Kind, len(files))
	for _, f := range files {
		m[f.Path] = f.Kind
	}
	return m
}
