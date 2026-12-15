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
	"FPATH":           {},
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
	"SUDO_ASKPASS":    {},
	"SUDO_EDITOR":     {},
	"SYSTEMD_EDITOR":  {},
	"SYSTEMD_PAGER":   {},
	// Dynamic linker / glibc / OpenSSL / TLS & CA trust / resolver hijack
	"GCONV_PATH":                   {},
	"GLIBC_TUNABLES":               {},
	"HOSTALIASES":                  {},
	"OPENSSL_CONF":                 {},
	"OPENSSL_ENGINES":              {},
	"OPENSSL_MODULES":              {},
	"SSLKEYLOGFILE":                {},
	"SSL_CERT_FILE":                {},
	"SSL_CERT_DIR":                 {},
	"CURL_CA_BUNDLE":               {},
	"CURL_HOME":                    {},
	"REQUESTS_CA_BUNDLE":           {},
	"AWS_CA_BUNDLE":                {},
	"PIP_CERT":                     {},
	"PIP_TRUSTED_HOST":             {},
	"PIP_CONFIG_FILE":              {},
	"DENO_CERT":                    {},
	"NODE_EXTRA_CA_CERTS":          {},
	"NODE_TLS_REJECT_UNAUTHORIZED": {},
	"PYTHONHTTPSVERIFY":            {},
	// Language runtime & build-tool injection hooks
	"NODE_OPTIONS":                        {},
	"NODE_PATH":                           {},
	"PYTHONSTARTUP":                       {},
	"PYTHONPATH":                          {},
	"PYTHONHOME":                          {},
	"PYTHONINSPECT":                       {},
	"PYTHONUSERBASE":                      {},
	"PYTHONWARNINGS":                      {},
	"PYTHONBREAKPOINT":                    {},
	"PERL5OPT":                            {},
	"PERL5LIB":                            {},
	"PERLLIB":                             {},
	"PERL5DB":                             {},
	"PHPRC":                               {},
	"PHP_INI_SCAN_DIR":                    {},
	"RUBYOPT":                             {},
	"RUBYLIB":                             {},
	"LUA_INIT":                            {},
	"LUA_PATH":                            {},
	"LUA_CPATH":                           {},
	"TCLLIBPATH":                          {},
	"R_PROFILE_USER":                      {},
	"JAVA_TOOL_OPTIONS":                   {},
	"_JAVA_OPTIONS":                       {},
	"JDK_JAVA_OPTIONS":                    {},
	"CLASSPATH":                           {},
	"MAVEN_OPTS":                          {},
	"GRADLE_OPTS":                         {},
	"SBT_OPTS":                            {},
	"MAKEFILES":                           {},
	"MAKEFLAGS":                           {},
	"GNUMAKEFLAGS":                        {},
	"CC":                                  {},
	"CXX":                                 {},
	"PKG_CONFIG":                          {},
	"CGO_CFLAGS":                          {},
	"CGO_CPPFLAGS":                        {},
	"CGO_CXXFLAGS":                        {},
	"CGO_LDFLAGS":                         {},
	"GOFLAGS":                             {},
	"GOENV":                               {},
	"GOTOOLCHAIN":                         {},
	"GOSUMDB":                             {},
	"GONOSUMDB":                           {},
	"GONOSUMCHECK":                        {},
	"GOINSECURE":                          {},
	"GOROOT":                              {},
	"RUSTC":                               {},
	"RUSTDOC":                             {},
	"RUSTC_WRAPPER":                       {},
	"RUSTC_WORKSPACE_WRAPPER":             {},
	"RUSTFLAGS":                           {},
	"CARGO_ENCODED_RUSTFLAGS":             {},
	"CARGO_BUILD_RUSTC":                   {},
	"CARGO_BUILD_RUSTFLAGS":               {},
	"CARGO_BUILD_RUSTC_WRAPPER":           {},
	"CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER": {},
	"DOTNET_STARTUP_HOOKS":                {},
	// Git & SSH execution / TLS trust hooks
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
	"GIT_SSL_NO_VERIFY":   {},
	"GIT_SSL_CAINFO":      {},
	"GIT_SSL_CAPATH":      {},
}

var dangerousKeyPrefixes = []string{
	"LD_",
	"DYLD_",
	"GIT_CONFIG_", // covers COUNT, KEY_*, VALUE_*, PARAMETERS, GLOBAL, SYSTEM, NOSYSTEM, etc.
	"CORECLR_",    // covers PROFILER, PROFILER_PATH, ENABLE_PROFILING
	"LUA_INIT_",   // Lua 5.2+ checks LUA_INIT_5_x before LUA_INIT
	"LUA_PATH_",   // Lua 5.2+ checks LUA_PATH_5_x before LUA_PATH
	"LUA_CPATH_",  // Lua 5.2+ checks LUA_CPATH_5_x before LUA_CPATH
	"npm_config_", // npm script/lifecycle hook injection
	"SEGEL_",
}

// IsDangerousKey reports whether key is blocked by the anti-RCE / TLS-trust
// environment variable denylist unless explicitly listed in allowlist.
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
	// Cargo executes CARGO_TARGET_<triple>_LINKER and CARGO_TARGET_<triple>_RUNNER
	// directly while CARGO_TARGET_DIR is a harmless build directory override.
	if strings.HasPrefix(key, "CARGO_TARGET_") &&
		(strings.HasSuffix(key, "_LINKER") || strings.HasSuffix(key, "_RUNNER")) {
		return true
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

// IsReservedIdentityKey reports whether key controls Segel's own identity.
func IsReservedIdentityKey(key string) bool {
	return key == "SEGEL_KEY" || key == "SEGEL_IDENTITY_FILE"
}

// ValidateKeysForConsumption rejects identity keys even when allowlisted,
// then applies the ordinary dangerous-variable policy.
func ValidateKeysForConsumption(entries []Entry, allowlist []string) error {
	for _, e := range entries {
		if IsReservedIdentityKey(e.Key) {
			return fmt.Errorf("refusing dangerous environment variable %q (reserved Segel identity variable)", e.Key)
		}
	}
	return ValidateKeysSafe(entries, allowlist)
}
