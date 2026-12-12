package cli

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/kairxa/segel/internal/config"
	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/fsutil"
	"github.com/kairxa/segel/internal/git"
	"golang.org/x/sys/unix"
)

func (a *App) cmdDoctor(args []string) error {
	fs := a.newFlagSet("doctor")
	strict := fs.Bool("strict", false, "exit 1 if any check warns")
	if help, err := parseFlags(fs, args); err != nil || help {
		return err
	}
	if fs.NArg() != 0 {
		return usageErr("usage: segel doctor [--strict]")
	}
	root, cfg, err := a.findRepoAndConfig()
	if err != nil {
		return err
	}

	warnings := 0
	report := func(level, message string) {
		if level == "WARN" {
			warnings++
		}
		fmt.Fprintf(a.Stdout, "%-5s %s\n", level, message)
	}
	fmt.Fprintln(a.Stdout, "Working configuration and local permissions (no decryption)")
	report(doctorIdentity(a.Globals.IdentityPath))
	report(doctorHook(root))

	// Configuration validation guarantees that two aliases never share a key.
	names := envNames(cfg)
	nonProd := make(map[string][]string)
	for _, name := range names {
		if !isProduction(name) {
			for _, alias := range cfg.Environments[name].Recipients {
				nonProd[alias] = append(nonProd[alias], name)
			}
		}
	}
	hasProd := false
	for _, name := range names {
		env := cfg.Environments[name]
		fmt.Fprintf(a.Stdout, "\n%s (%s)\n", name, sealedFileCount(len(env.Files)))
		if isProduction(name) {
			hasProd = true
			shared := false
			for _, alias := range env.Recipients {
				if others := nonProd[alias]; len(others) > 0 {
					shared = true
					report("WARN", fmt.Sprintf("%s also has access to %s. Assign separate production keys.", alias, strings.Join(others, ", ")))
				}
			}
			if !shared && len(nonProd) > 0 {
				report("OK", "Production recipients are separate from non-production recipients.")
			}
		}
		if cfg.NonCIRecipientCount(name) < 2 {
			report("WARN", "Fewer than two non-CI recipients. Add a second custodian.")
		}
		if !slices.ContainsFunc(env.Recipients, func(alias string) bool {
			return cfg.Recipients[alias].Role == config.RoleRecovery
		}) {
			report("WARN", "No recovery recipient. Add a separate public key with --role recovery --env "+name+".")
		} else if len(env.Files) == 0 {
			report("INFO", "Recovery recipient configured. Seal and commit a file before testing recovery.")
		} else {
			report("INFO", "Recovery configured, untested here. Run segel -i /path/to/backup.key check --recovery -e "+name)
		}
	}
	if !hasProd || len(nonProd) == 0 {
		fmt.Fprintln(a.Stdout)
		report("INFO", "Separation check needs prod or production and a non-production environment.")
	}
	summary := fmt.Sprintf("%d warnings", warnings)
	if warnings == 1 {
		summary = "1 warning"
	}
	if _, err := fmt.Fprintln(a.Stdout, "\n"+summary); err != nil {
		return err
	}
	if *strict && warnings > 0 {
		return &ExitError{Code: ExitRuntime, Silent: true}
	}
	return nil
}

// Do not unlock an identity, read its bytes or trust a public sidecar as
// evidence that the corresponding private file exists.
func doctorIdentity(path string) (string, string) {
	if path == "" {
		path = os.Getenv("SEGEL_IDENTITY_FILE")
	}
	if path == "" {
		if os.Getenv("SEGEL_KEY") != "" {
			return "INFO", "SEGEL_KEY selected. File permissions do not apply."
		}
		var err error
		path, err = crypto.DefaultIdentityPath()
		if err != nil {
			return "WARN", "No default identity location. Specify -i FILE."
		}
	}
	if crypto.IsDescriptorPath(path) {
		return "WARN", "Cannot inspect descriptor permissions. Select a regular identity file with -i."
	}
	var st unix.Stat_t
	if err := unix.Lstat(path, &st); err != nil {
		return "WARN", "Identity file missing or inaccessible. Check -i or run segel keygen for a new identity."
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return "WARN", "Select a regular identity file directly."
	}
	if os.Geteuid() != 0 && int(st.Uid) != os.Geteuid() {
		return "WARN", "Identity has a different owner. Select a key owned by your user."
	}
	if st.Mode&0077 != 0 || st.Mode&0400 == 0 || unix.Access(path, unix.R_OK) != nil {
		return "WARN", "Identity permissions need attention. Check ownership and use chmod 0600 on your private key."
	}
	return "OK", "Identity file permissions are private. Key contents were not checked."
}

func doctorHook(root string) (string, string) {
	if err := git.VerifyToplevelMatches(root); errors.Is(err, git.ErrNotGitRepo) {
		return "INFO", "Outside Git. Pre-commit hook check skipped."
	} else if err != nil {
		return "WARN", "Cannot verify Git root. Check Git and the project directory."
	}
	dir, err := git.HooksDir(root)
	if err != nil {
		return "WARN", "Cannot locate pre-commit hook. Check core.hooksPath."
	}
	f, err := fsutil.OpenFileNoFollow(dir, "pre-commit", os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return "WARN", "Pre-commit hook missing. Run segel hook install."
	}
	if err != nil {
		return "WARN", "Cannot inspect pre-commit hook. Check its file type and permissions."
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode().Perm()&0111 == 0 || unix.Access(f.Name(), unix.X_OK) != nil {
		return "WARN", "Pre-commit hook is not executable. Check its permissions."
	}
	raw, err := readAllBounded(f, 64*1024)
	if err != nil {
		return "WARN", "Cannot read pre-commit hook within 64 KiB. Review it manually."
	}
	script := string(raw)
	if script == segelHookScript {
		return "OK", "Managed pre-commit hook installed and executable."
	}
	if strings.Contains(script, segelHookMarker) {
		return "WARN", "Managed pre-commit hook was modified. Review it before reinstalling."
	}
	return "WARN", "Custom pre-commit hook. Verify that it runs segel check --staged."
}
