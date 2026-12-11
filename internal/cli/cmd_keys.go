package cli

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/kairxa/segel/internal/crypto"
	"github.com/kairxa/segel/internal/fsutil"
)

func (a *App) cmdKeygen(args []string) error {
	fs := a.newFlagSet("keygen")
	var passphrase, ciMode, stdoutMode, force bool
	var outPath string
	fs.BoolVar(&passphrase, "passphrase", false, "protect private key at rest with scrypt passphrase")
	fs.BoolVar(&ciMode, "ci", false, "generate a CI identity keypair (writes 0600 temp file by default)")
	fs.BoolVar(&stdoutMode, "stdout", false, "with --ci, print secret key to stdout instead of writing temp file")
	fs.StringVarP(&outPath, "out", "o", "", "output path for identity key (default ~/.config/segel/identity.key)")
	fs.BoolVar(&force, "force", false, "overwrite existing identity file")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("keygen accepts no positional arguments")
	}
	if ciMode && passphrase {
		return usageErr("--ci and --passphrase cannot be combined (CI keys are unwrapped)")
	}
	if ciMode && outPath != "" {
		return usageErr("--ci and -o/--out are mutually exclusive")
	}
	if stdoutMode && !ciMode {
		return usageErr("--stdout is only valid with --ci")
	}

	id, err := crypto.GenerateIdentity()
	if err != nil {
		return cryptoErr(err)
	}
	pub := id.Recipient().String()

	if ciMode {
		if stdoutMode {
			fmt.Fprintln(a.Stdout, id.String())
			fmt.Fprintf(a.Stderr, "Public key (add to .segel.toml with --role ci):\n  %s\n", pub)
			return nil
		}
		tmpDir, _, err := fsutil.SecureTempDir("segel-ci-key-*")
		if err != nil {
			return err
		}
		keyFile := filepath.Join(tmpDir, "ci-identity.key")
		ciKeyBytes := []byte(id.String() + "\n")
		defer clear(ciKeyBytes)
		if err := fsutil.WriteAtomicExternal(keyFile, ciKeyBytes, 0600); err != nil {
			_ = fsutil.WipeAndRemoveDir(tmpDir)
			return err
		}
		fmt.Fprintf(a.Stdout, "Public key (add to .segel.toml with --role ci):\n  %s\n", pub)
		fmt.Fprintf(a.Stderr, "\nCI private key written to 0600 file (avoiding terminal scrollback):\n  %s\n\nNext steps:\n  1. Upload its contents as a Protected + Masked + Hidden GitLab CI variable (SEGEL_KEY or File SEGEL_IDENTITY_FILE).\n  2. Delete the temporary directory immediately:\n       rm -rf %q\n", keyFile, tmpDir)
		return nil
	}

	if outPath == "" {
		outPath, err = crypto.DefaultIdentityPath()
		if err != nil {
			return err
		}
	}

	var pass []byte
	if passphrase {
		pass, err = readConfirmedPassphrase()
		if err != nil {
			return cryptoErr(err)
		}
		defer clear(pass)
	}

	if err := crypto.SaveIdentity(outPath, id, string(pass), crypto.DefaultScryptWorkFactor, force); err != nil {
		return cryptoErr(err)
	}
	fmt.Fprintf(a.Stdout, "%s\n", pub)
	fmt.Fprintf(a.Stderr, "Saved hybrid PQ identity to %s (sidecar: %s)\n", outPath, crypto.PubPathForKey(outPath))
	return nil
}

func (a *App) cmdPubkey(args []string) error {
	fs := a.newFlagSet("pubkey")
	if help, err := parseFlags(fs, args); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("pubkey accepts no positional arguments")
	}

	// Follow the exact same precedence as ResolveIdentity, without prompting
	// for a passphrase when identity.pub sidecar is present!
	if a.Globals.IdentityPath != "" {
		pub, err := crypto.ReadPublicKey(a.Globals.IdentityPath)
		if err != nil {
			return cryptoErr(err)
		}
		fmt.Fprintln(a.Stdout, pub)
		return nil
	}
	if envFile := os.Getenv("SEGEL_IDENTITY_FILE"); envFile != "" {
		pub, err := crypto.ReadPublicKey(envFile)
		if err != nil {
			return cryptoErr(err)
		}
		fmt.Fprintln(a.Stdout, pub)
		return nil
	}
	if envKey := os.Getenv("SEGEL_KEY"); envKey != "" {
		id, err := crypto.ParseHybridIdentityText([]byte(envKey))
		if err != nil {
			return cryptoErr(fmt.Errorf("parse SEGEL_KEY: %w", err))
		}
		fmt.Fprintln(a.Stdout, id.Recipient().String())
		return nil
	}
	defPath, err := crypto.DefaultIdentityPath()
	if err != nil {
		return err
	}
	pub, err := crypto.ReadPublicKey(defPath)
	if err != nil {
		return cryptoErr(err)
	}
	fmt.Fprintln(a.Stdout, pub)
	return nil
}

func (a *App) cmdKey(args []string) error {
	if len(args) == 0 {
		return usageErr("usage: segel key <protect|unprotect>")
	}
	sub := args[0]
	subArgs := args[1:]
	fs := a.newFlagSet("key " + sub)
	if help, err := parseFlags(fs, subArgs); err != nil {
		return err
	} else if help {
		return nil
	}
	if fs.NArg() != 0 {
		return usageErr("key %s accepts no positional arguments", sub)
	}

	keyPath := a.Globals.IdentityPath
	src := crypto.SourceFlag
	if keyPath == "" {
		if envFile := os.Getenv("SEGEL_IDENTITY_FILE"); envFile != "" {
			keyPath = envFile
			src = crypto.SourceEnvFile
		}
	}
	if keyPath == "" {
		var err error
		keyPath, err = crypto.DefaultIdentityPath()
		if err != nil {
			return err
		}
		src = crypto.SourceDefault
	}

	loaded, err := crypto.LoadIdentityFromFile(keyPath, src, crypto.ResolveOptions{
		StrictPerms: a.Globals.StrictPerms,
		WarnWriter:  a.Stderr,
	})
	if err != nil {
		return cryptoErr(err)
	}

	switch sub {
	case "protect":
		pass, err := readConfirmedPassphrase()
		if err != nil {
			return cryptoErr(err)
		}
		defer clear(pass)
		if err := crypto.SaveIdentity(keyPath, loaded.Identity, string(pass), crypto.DefaultScryptWorkFactor, true); err != nil {
			return cryptoErr(err)
		}
		fmt.Fprintf(a.Stderr, "Protected identity %s with scrypt passphrase (work factor %d)\n", keyPath, crypto.DefaultScryptWorkFactor)
		return nil

	case "unprotect":
		if err := crypto.SaveIdentity(keyPath, loaded.Identity, "", 0, true); err != nil {
			return cryptoErr(err)
		}
		fmt.Fprintf(a.Stderr, "Removed passphrase wrapper from identity %s (0600 plaintext key)\n", keyPath)
		return nil

	default:
		return usageErr("unknown key subcommand %q (expected protect or unprotect)", sub)
	}
}

func readConfirmedPassphrase() ([]byte, error) {
	p1, err := crypto.ReadPassphraseTTY("Enter passphrase for identity key: ")
	if err != nil {
		return nil, err
	}
	if len(p1) == 0 {
		clear(p1)
		return nil, errors.New("passphrase must not be empty")
	}
	p2, err := crypto.ReadPassphraseTTY("Confirm passphrase: ")
	if err != nil {
		clear(p1)
		return nil, err
	}
	defer clear(p2)
	if !bytes.Equal(p1, p2) {
		clear(p1)
		return nil, errors.New("passphrases do not match")
	}
	return p1, nil
}
