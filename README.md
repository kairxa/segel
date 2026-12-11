# segel

**Segel** is a single-binary, pure-Go (`CGO_ENABLED=0`) CLI for small, lean Unix/Linux teams (<10 developers) to store encrypted secret files safely in Git using **mandatory post-quantum hybrid encryption** (`ML-KEM-768 + X25519` via `filippo.io/age v1.4.0`), fail-closed Git/CI leak checks, and framework-agnostic runtime consumption.

> Full architecture & threat model: [DESIGN.md](DESIGN.md) | Implementation plan: [PLAN.md](PLAN.md)

## Features

- **Post-quantum only in v1:** Every sealed `.segel` file uses hybrid `ML-KEM-768 + X25519` (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`). No classical X25519 or SSH key downgrade paths exist.
- **Standard `age` escape hatch:** Sealed files are standard `age` STREAM ciphertexts containing a single-line authenticated `SEGEL-V1 <json>\n` header followed by the raw file payload:
  ```sh
  set -o pipefail && age -d -i ~/.config/segel/identity.key .env.prod.segel | tail -n +2 > .env.prod
  ```
- **Context & capability binding:** Every file cryptographically binds `repo_id`, `env`, `path`, `kind`, `rcpt` fingerprints, and a per-environment `env_token` (committed as `token_id = sha256("segel-env-token:" || raw_32B_token)` in `.segel.toml`), blocking cross-repo/cross-env replay, non-keyholder forgery, and post-offboarding rollback.
- **Framework-agnostic consumption:**
  - `segel run -e dev -- <cmd> [args...]` — decrypts `.env` files to memory, strips `SEGEL_KEY`/`SEGEL_IDENTITY_FILE`, enforces an anti-RCE env-var denylist, restores `RLIMIT_CORE`, and replaces itself via `execve`.
  - `segel export -e prod --format dotenv|shell|json [-o <path>]` — round-trip-safe quoting (prevents Docker Compose `$` interpolation bugs) and refuses writing to tracked/unignored Git paths.
  - `segel decrypt <file.segel> [-o <path>] [--mode 0600]` — verifies AEAD-to-EOF and inner context before releasing a single byte.
- **Safe single-key updates, editing, diffing, and merging:**
  - `segel set <KEY> [-e <env>] [--stdin [--raw]]` / `segel unset <KEY>` / `segel get <KEY>` — layout-preserving `.env` CRUD with hidden `/dev/tty` double-prompt (never accepts values as CLI args) and multi-line paste protection.
  - `segel edit <file.segel>` — private `0700` tmpfs directory, hardened `vim`/`nvim` flags (`-u NONE --noplugin -n -i NONE`, `nomodeline`, `BufReadPre` — blocking plugins/AI autocomplete), optimistic SHA-256 concurrency protection, and best-effort zero-overwrite cleanup.
  - `segel diff <file.segel> [rev1 [rev2]]` — keys-only by default (`--values` opt-in), verifies historical commits against `<rev>:.segel.toml`.
  - `segel merge <file.segel>` — explicit conflict resolver supporting `MERGE_HEAD`, `REBASE_HEAD`, `CHERRY_PICK_HEAD`, and `REVERT_HEAD`.
- **Schema parity & `.env.example` sync:**
  - `segel env check-keys [-e <env> | --all] [--against .env.example] [--strict]` — catches missing or extra keys in CI before deploy without ever printing values.
  - `segel env sync-example [-e <env>] [-o .env.example]` — updates `.env.example` with key names only (never copies comments or values from encrypted files).
- **Fail-closed Git & CI checks (`segel check`):**
  - `--staged` (index-only, zero TOCTOU), `--all`, and `--range <base>..HEAD` (every commit in MR history, blocking shallow clones, evil merges, commit-then-delete leaks, transient `token_id` laundering, `.segel.toml` deletions, symlinks, unsealed counterparts, and non-public PEMs).
  - `--decrypt -e <env>` for deploy jobs to verify full AEAD + exact `rcpt` parity.

## Install

### Prebuilt static binary (Linux & macOS)

Download from [GitHub Releases](https://github.com/kairxa/segel/releases) and verify `SHA256SUMS`:

```sh
# Example (Linux amd64):
VERSION="v0.2.1"
curl -fsSLO "https://github.com/kairxa/segel/releases/download/${VERSION}/segel_${VERSION}_linux_amd64.tar.gz"
curl -fsSLO "https://github.com/kairxa/segel/releases/download/${VERSION}/SHA256SUMS"
grep "segel_${VERSION}_linux_amd64.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "segel_${VERSION}_linux_amd64.tar.gz" segel
install -m 0755 segel ~/.local/bin/segel
```

### Container image (`FROM scratch`, `linux/amd64` + `linux/arm64`)

Copy the static binary straight into any multi-stage Dockerfile (pin a release tag or `@sha256:` digest):

```dockerfile
COPY --from=ghcr.io/kairxa/segel:v0.2.1 /segel /usr/local/bin/segel
ENTRYPOINT ["segel", "run", "-e", "prod", "--"]
CMD ["./my-server"]
```

### Go install (Go 1.26+)

```sh
go install github.com/kairxa/segel/cmd/segel@v0.2.1
```

### Shell completion

```sh
# bash
eval "$(segel completion bash)"
# zsh (requires compinit loaded first, e.g. `autoload -Uz compinit && compinit`)
eval "$(segel completion zsh)"
# fish
segel completion fish | source
```

## Quickstart

```sh
# 1. Or build static binary from source (Go 1.26+)
CGO_ENABLED=0 go build -o segel ./cmd/segel

# 2. Generate your local hybrid PQ identity (~/.config/segel/identity.key + .pub)
segel keygen                # or: segel keygen --passphrase

# 3. Initialize repository (.segel.toml, .gitattributes, .gitignore, pre-commit hook)
segel init --envs dev,staging,prod

# 4. Seal secret files
segel seal .env.dev -e dev --rm
segel seal .env.prod -e prod --rm
segel seal config/service-account.json -e prod --kind file --rm

# 5. Run any app or tool with secrets in memory (zero plaintext on disk)
segel run -e dev -- npm run dev
segel run -e dev -- go test ./...

# 6. Update a single key, edit, diff, sync .env.example, or export
segel set API_KEY -e dev                  # hidden double-prompt on /dev/tty
printf '%s' "$TOKEN" | segel set API_KEY -e dev --stdin
segel unset OLD_KEY -e dev
segel get API_KEY -e dev
segel env sync-example -e dev             # updates .env.example (key names only)
segel env check-keys -e prod              # verify prod has all keys in .env.example
segel edit .env.dev.segel
segel diff .env.dev.segel
segel export -e dev --format dotenv -o .env.local
```

## Team Onboarding & Offboarding

```sh
# Generate a CI key (writes 0600 temp file to avoid terminal scrollback)
segel keygen --ci

# Onboard a teammate or CI runner
segel recipient add bob age1pq1... --role human --env dev,staging
segel recipient add ci-prod age1pq1... --role ci --env prod

# Rotate a compromised or periodic key repo-wide (auto-rotates env_token)
segel recipient rotate alice age1pq1...

# Offboard a teammate (rotates env_token, marks inaccessible envs PENDING REKEY,
# and prints a Git-history-aware upstream credential rotation checklist!)
segel recipient remove bob --all

# Finish pending rekey on prod as a prod keyholder (auto-rotates env_token)
segel rekey -e prod
```

## Separate Identities for Dev vs. Prod (Recommended)

You can keep day-to-day `dev`/`staging` work zero-prompt while protecting `prod` behind a separate passphrase-locked key — so local coding agents, dev dependencies, or an accidental leak of your default `~/.config/segel/identity.key` can never decrypt `prod`:

```sh
# 1. Keep the default key unencrypted for dev/staging, and generate a passphrase-protected prod key
segel keygen
segel keygen --passphrase -o ~/.config/segel/prod.key

# 2. Scope each key to its environments (e.g., when onboarding a teammate)
segel recipient add alice      "$(cat ~/.config/segel/identity.pub)" --role human --env dev,staging
segel recipient add alice-prod "$(cat ~/.config/segel/prod.pub)"     --role human --env prod

# Or, if `alice` was already added to `prod` by `segel init`:
#   segel recipient add alice-prod "$(cat ~/.config/segel/prod.pub)" --role human --env prod
#   git commit -am "chore: add alice-prod key to prod"   # (or pass --allow-dirty below)
#   segel -i ~/.config/segel/prod.key recipient remove alice --env prod

# 3. Daily usage: dev stays automatic; prod requires explicit `-i` + passphrase
segel run -e dev -- npm run dev
segel -i ~/.config/segel/prod.key edit .env.prod.segel

# Optional shell alias for prod operations:
alias segel-prod='segel -i ~/.config/segel/prod.key'
```

## Where to Run `segel run` (Local, CI, Docker & VPS)

`segel run` replaces itself via `execve` with your command after decrypting secrets into memory, and strips `SEGEL_KEY`/`SEGEL_IDENTITY_FILE` from the child environment. You only ever provision **one** private key per machine/environment:

| Where | Key delivery | Example |
|---|---|---|
| **Local dev** | Automatic `~/.config/segel/identity.key` (no env vars needed) | `segel run -e dev -- npm run dev` |
| **GitLab CI (standard)** | CI Variable `SEGEL_KEY` (Protected, Masked, Hidden) | `segel run -e prod -- ./scripts/deploy.sh` |
| **GitLab CI (hardened)** | CI File Variable `SEGEL_IDENTITY_FILE` (Protected) | `segel run -e prod --consume-identity -- ./scripts/deploy.sh` |
| **Docker / Kubernetes** | Mounted secret file (`SEGEL_IDENTITY_FILE=/run/secrets/segel.key`), works **without `.git`** | `ENTRYPOINT ["segel", "run", "-e", "prod", "--"]`<br>`CMD ["./my-server"]` |
| **VPS / systemd** | Root/service-owned `0600` key file (`Environment=SEGEL_IDENTITY_FILE=/etc/segel/prod.key`) | `ExecStart=/usr/local/bin/segel run -e prod -- /srv/app/my-server` |

With `--consume-identity` (only valid with `SEGEL_IDENTITY_FILE`), `segel` reads the key file, decrypts your secrets into memory, **wipes and unlinks the key file** before `execve`, and then launches your command — so a compromised dependency cannot read the decryption key afterward.

## Using Segel with Coding Agents

Because `.segel` files are encrypted and `.segel.toml` is plain metadata, coding agents can safely inspect repo config and run tests without ever seeing raw secret values:

- **Run commands & tests:** `segel run -e dev -- go test ./...` (secrets stay in child process memory, never printed).
- **Check what changed & key parity:** `segel diff .env.dev.segel` and `segel env check-keys -e dev` print **key names only** (avoid `segel diff --values`, `segel get`, `segel decrypt`, or `segel export` to stdout in agent logs).
- **Check repo health:** `segel status` and `segel check --staged` / `segel check --all` are completely secret-free.
- **Add to a project's `AGENTS.md`:** tell agents *"Run dev/test commands via `segel run -e dev -- <cmd>`; use `segel diff` (never `--values` or `segel decrypt`) to inspect secret changes."*

## GitLab CI/CD Example

1. Create a Protected + Masked + Hidden CI variable `SEGEL_KEY` (Type: Variable) or a Protected File variable `SEGEL_IDENTITY_FILE` scoped to your environment (`prod`).
2. Add a keyless MR guard + key-bearing deploy job:

```yaml
variables:
  SEGEL_VERSION: "v0.2.1"
  # Copy exact hash from https://github.com/kairxa/segel/releases/download/v0.2.1/SHA256SUMS
  SEGEL_SHA256: "<sha256-of-segel_v0.2.1_linux_amd64>"

.install-segel: &install-segel
  - curl -fsSL -o /usr/local/bin/segel "https://github.com/kairxa/segel/releases/download/${SEGEL_VERSION}/segel_${SEGEL_VERSION}_linux_amd64"
  - echo "${SEGEL_SHA256}  /usr/local/bin/segel" | sha256sum -c -
  - chmod 0755 /usr/local/bin/segel

secret-guard:mr:
  stage: test
  variables:
    GIT_DEPTH: 0 # Required so --range scans full MR commit history
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
  script:
    - *install-segel
    - segel check --range "${CI_MERGE_REQUEST_DIFF_BASE_SHA}..HEAD" --base "${CI_MERGE_REQUEST_DIFF_BASE_SHA}"

secret-guard:main:
  stage: test
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH'
  script:
    - *install-segel
    - segel check --all

deploy-prod:
  stage: deploy
  environment:
    name: prod
  script:
    - *install-segel
    - segel check --all --decrypt -e prod
    - segel env check-keys -e prod
    # Hardened single-command mode (with File-type SEGEL_IDENTITY_FILE):
    # - segel run -e prod --consume-identity -- ./scripts/deploy.sh
    - segel run -e prod -- ./scripts/deploy.sh
```

## License

MIT — see [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
