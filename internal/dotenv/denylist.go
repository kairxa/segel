package dotenv

import (
	"fmt"
	"slices"
	"strings"
)

var dangerousExactKeys = map[string]struct{}{
	// Shell & terminal execution hooks
	"BASH_ENV":        {},
	"BASHOPTS":        {},
	"ENV":             {},
	"HOME":            {},
	"IFS":             {},
	"PATH":            {},
	"PROMPT_COMMAND":  {},
	"PS0":             {},
	"PS1":             {},
	"PS4":             {},
	"SHELLOPTS":       {},
	"XDG_CONFIG_HOME": {},
	"ZDOTDIR":         {},
	"EDITOR":          {},
	"VISUAL":          {},
	"PAGER":           {},
	"MANPAGER":        {},
	"LESSOPEN":        {},
	"LESSCLOSE":       {},
	"BROWSER":         {},
	// Dynamic linker / glibc / OpenSSL / CA trust
	"GCONV_PATH":          {},
	"GLIBC_TUNABLES":      {},
	"OPENSSL_CONF":        {},
	"OPENSSL_ENGINES":     {},
	"SSLKEYLOGFILE":       {},
	"SSL_CERT_FILE":       {},
	"NODE_EXTRA_CA_CERTS": {},
	// Language runtime & build-tool injection hooks
	"NODE_OPTIONS":         {},
	"NODE_PATH":            {},
	"PYTHONSTARTUP":        {},
	"PYTHONPATH":           {},
	"PYTHONHOME":           {},
	"PYTHONINSPECT":        {},
	"PYTHONUSERBASE":       {},
	"PYTHONWARNINGS":       {},
	"PYTHONBREAKPOINT":     {},
	"PERL5OPT":             {},
	"PERL5LIB":             {},
	"PERLLIB":              {},
	"PERL5DB":              {},
	"PHPRC":                {},
	"PHP_INI_SCAN_DIR":     {},
	"RUBYOPT":              {},
	"RUBYLIB":              {},
	"LUA_INIT":             {},
	"LUA_PATH":             {},
	"LUA_CPATH":            {},
	"TCLLIBPATH":           {},
	"R_PROFILE_USER":       {},
	"JAVA_TOOL_OPTIONS":    {},
	"_JAVA_OPTIONS":        {},
	"JDK_JAVA_OPTIONS":     {},
	"CLASSPATH":            {},
	"MAVEN_OPTS":           {},
	"GRADLE_OPTS":          {},
	"SBT_OPTS":             {},
	"GOFLAGS":              {},
	"DOTNET_STARTUP_HOOKS": {},
	// Git & SSH execution hooks
	"GIT_CONFIG":          {},
	"GIT_DIR":             {},
	"GIT_WORK_TREE":       {},
	"GIT_COMMON_DIR":      {},
	"GIT_SSH":             {},
	"GIT_SSH_COMMAND":     {},
	"GIT_EXEC_PATH":       {},
	"GIT_EXTERNAL_DIFF":   {},
	"GIT_TEMPLATE_DIR":    {},
	"GIT_ASKPASS":         {},
	"SSH_ASKPASS":         {},
	"GIT_PROXY_COMMAND":   {},
	"GIT_PAGER":           {},
	"GIT_EDITOR":          {},
	"GIT_SEQUENCE_EDITOR": {},
}

var dangerousKeyPrefixes = []string{
	"LD_",
	"DYLD_",
	"GIT_CONFIG_", // covers COUNT, KEY_*, VALUE_*, PARAMETERS, GLOBAL, SYSTEM, NOSYSTEM, etc.
	"CORECLR_",    // covers PROFILER, PROFILER_PATH, ENABLE_PROFILING
	"npm_config_", // npm script/lifecycle hook injection
	"SEGEL_",
}

// IsDangerousKey reports whether key is blocked by the anti-RCE environment
// variable denylist unless explicitly listed in allowlist.
func IsDangerousKey(key string, allowlist []string) bool {
	if slices.Contains(allowlist, key) {
		return false
	}
	if _, bad := dangerousExactKeys[key]; bad {
		return true
	}
	for _, prefix := range dangerousKeyPrefixes {
		if strings.HasPrefix(key, prefix) {
			return true
		}
	}
	// npm treats npm_config_* case-insensitively when scanning process.env.
	if strings.HasPrefix(strings.ToLower(key), "npm_config_") {
		return true
	}
	return false
}

// ValidateKeysSafe checks every entry against the dangerous env-var denylist.
func ValidateKeysSafe(entries []Entry, allowlist []string) error {
	for _, e := range entries {
		if IsDangerousKey(e.Key, allowlist) {
			return fmt.Errorf("refusing dangerous environment variable %q (add %q to [run].allow_dangerous_env in .segel.toml if intentional)", e.Key, e.Key)
		}
	}
	return nil
}
