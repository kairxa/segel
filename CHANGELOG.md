# Changelog

This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [v0.4.0] - 2026-12-15

### Added

- Generate secrets in memory with `segel set --generate`. Replacing an existing key requires `--overwrite`.
- Select a local `<env>.key` for a human recipient after approving the repository and key on a terminal. Inspect candidates with `status` and check permissions with `doctor`.
- Render trusted templates with `segel template`, eight encoders, a repeatable `--inject` allowlist and explicit output to a file or stdout.
- Pass temporary read-only files to a supervised child with `segel run --file-env`. Use `--no-env` to skip sealed variables and `doctor` to find stale directories.
- Extend static shell completions and the fictional-data demo. GitHub Releases now use the matching changelog entry when available.

### Changed

- `export` now rejects `SEGEL_KEY` and `SEGEL_IDENTITY_FILE` even when allowlisted. The same rule applies to `set`, `template` and `run`, including `--file-env`. Inspect and remove existing entries with `get` and `unset`.
- Local config and identity discovery requires an absolute `XDG_CONFIG_HOME` or, when it is unset, an absolute `HOME`.

## [v0.3.0] - 2026-12-12

### Added

- Limit sealed variables passed to a command with repeatable `segel run --inject KEY`.
- Initialize separate production access with `init --prod-public-key`.
- Check local setup with `segel doctor` and verify an offline recovery identity against committed files with `segel check --recovery`.

### Changed

- `run` rejects sealed entries named `SEGEL_KEY` or `SEGEL_IDENTITY_FILE` even when allowlisted.

## [v0.2.1] - 2026-12-11

### Security

- Disable Vim and Neovim plugin loading while editing secrets and expand the environment variable denylist.
- Enforce post-quantum stanza framing and recipient counts during decryption. Flag unverifiable files in the upstream rotation checklist.

## [v0.2.0] - 2026-12-11

### Added

- Read and update individual sealed variables with `set`, `unset` and `get`.
- Compare key names and maintain plaintext examples with `env check-keys` and `env sync-example`.
- Generate static Bash, Zsh and Fish completions.
- Publish a multi-architecture Linux image built `FROM scratch` with the static Segel binary.

## [v0.1.0] - 2026-12-11

### Added

- Initial CLI for hybrid ML-KEM-768 + X25519 encryption of environment and binary files in Git, with recipient management, rekeying and recovery.
- Edit, diff and merge sealed files. Run commands with sealed variables, export values or decrypt files.
- Check staged files and committed history for plaintext and ciphertext policy violations. Build static Linux and macOS releases in CI.
