# segel

**Segel** is a single-binary, pure-Go (`CGO_ENABLED=0`) CLI for small, lean Unix/Linux teams (<10 developers) to store encrypted secret files safely in Git using **mandatory post-quantum hybrid encryption** (`ML-KEM-768 + X25519` via `filippo.io/age v1.4.0`), fail-closed Git/CI leak checks, and framework-agnostic runtime consumption.

> Full architecture & threat model: [DESIGN.md](https://github.com/kairxa/segel/blob/v0.4.0/DESIGN.md) | Implementation plan: [PLAN.md](https://github.com/kairxa/segel/blob/v0.4.0/PLAN.md)

**[Try the public demo](https://github.com/kairxa/segel/tree/v0.4.0/examples)** with `./examples/demo.sh` from a source checkout. It checks a real encrypted sample, generates a secret, renders a greeting without the API token and verifies temporary file cleanup.

## What does Segel protect?

Imagine your tests need a database URL and your app also has a payment token. Both live in one encrypted file. Someone who downloads the repository sees ciphertext. Once you run the tests with both values, the test code can read and log both. **Threat modelling** means following a secret through steps like these, deciding who should see it at each step, then testing that decision.

| What could happen? | What to do |
|---|---|
| Someone copies the Git repo | Keep private keys outside Git. File paths, recipient names and public keys are visible. |
| A plaintext file gets pushed | Run `segel check --staged` before committing and check the full change range in CI. If a secret reached the remote, replace it at the service that issued it. |
| A test only needs one value | Use test credentials. Limit what `run` adds with [`--inject`](#give-a-command-only-the-sealed-values-it-needs). |
| Someone leaves the team | Remove their recipient, finish pending rekeys and replace credentials they could read. They can still decrypt old commits with their old key. |
| The only laptop with a key is lost | Add a separate recovery key and [test it](#test-recovery-before-you-need-it) while you still have access. |

## What’s new in v0.4.0

- [Generate a value in memory](#generate-secrets-in-memory) with `segel set --generate`.
- [Choose a local key by environment](#automatic-split-identity-selection) after a one-time trust prompt.
- [Render a configuration](#render-config-templates) with `segel template` and an encoder for the target format.
- [Give a command a temporary file](#mount-ephemeral-secret-files) with `segel run --file-env`.

**Two upgrade notes** apply even if you keep using the same commands.

- `segel export`, `set`, `template` and `run` (including `--file-env`) reject `SEGEL_KEY` and `SEGEL_IDENTITY_FILE` even if listed in `[run].allow_dangerous_env`. Use `segel get` in a private session to inspect old entries and `segel unset` to remove them. Choose other names for application variables.
- When locating local config and identities, Segel rejects relative `XDG_CONFIG_HOME` paths and, when using the home directory, relative `HOME` paths.

See the [changelog](https://github.com/kairxa/segel/blob/v0.4.0/CHANGELOG.md) for earlier releases.

## Features

- **Post-quantum only in v1:** Every sealed `.segel` file uses hybrid `ML-KEM-768 + X25519` (`age1pq1...` / `AGE-SECRET-KEY-PQ-1...`). No classical X25519 or SSH key downgrade paths exist.
- **Standard `age` recovery:** Each encrypted file contains a single `SEGEL-V1 <json>\n` header followed by the original bytes. Prefer `segel decrypt` for routine use. Raw `age` recovery also exposes the private header and skips Segel's checks against your repository configuration.
- **Context checks:** Segel compares the encrypted header with the expected repository, environment, path, file type, recipients and environment token. Review changes to `.segel.toml` alongside encrypted files. These checks depend on having a trusted configuration and cannot tell whether an entire checkout is current.
- **Framework-agnostic consumption:**
  - `segel run -e dev -- <cmd> [args...]` — decrypts `.env` files to memory, strips `SEGEL_KEY`/`SEGEL_IDENTITY_FILE`, enforces an anti-RCE env-var denylist, restores `RLIMIT_CORE`, and replaces itself via `execve`.
  - `segel export -e prod --format dotenv|shell|json [-o <path>]` — quotes values and warns about potential Docker Compose `$` interpolation and refuses writing to tracked/unignored Git paths.
  - `segel decrypt <file.segel> [-o <path>] [--mode 0600]` — verifies AEAD-to-EOF and inner context before releasing a single byte.
- **Safe single-key updates, editing, diffing, and merging:**
  - `segel set <KEY> [-e <env>] [--stdin [--raw] | --generate <spec> [--overwrite]]` / `segel unset <KEY>` / `segel get <KEY>` — layout-preserving `.env` CRUD with hidden `/dev/tty` double-prompt (never accepts values as CLI args) and multi-line paste protection.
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
VERSION="v0.4.0"
curl -fsSLO "https://github.com/kairxa/segel/releases/download/${VERSION}/segel_${VERSION}_linux_amd64.tar.gz"
curl -fsSLO "https://github.com/kairxa/segel/releases/download/${VERSION}/SHA256SUMS"
grep "segel_${VERSION}_linux_amd64.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "segel_${VERSION}_linux_amd64.tar.gz" segel
install -m 0755 segel ~/.local/bin/segel
```

### Container image (`FROM scratch`, `linux/amd64` + `linux/arm64`)

Copy the static binary straight into any multi-stage Dockerfile (pin a release tag or `@sha256:` digest):

```dockerfile
COPY --from=ghcr.io/kairxa/segel:v0.4.0 /segel /usr/local/bin/segel
ENTRYPOINT ["segel", "run", "-e", "prod", "--"]
CMD ["./my-server"]
```

### Go install (Go 1.26+)

```sh
go install github.com/kairxa/segel/cmd/segel@v0.4.0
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

If you installed Segel above, skip the build step. To build from a source checkout with Go 1.26+, run these commands at the Segel repository root.

```sh
mkdir -p dist
CGO_ENABLED=0 go build -o dist/segel ./cmd/segel
export PATH="$PWD/dist:$PATH"
```

Switch to the Git root of your application. Accept the hook prompt during initialization if you want Segel to check staged files before each commit. Start with dummy values in `.env.dev`. Choose your environments before running `init`. For a project with production secrets, use the [split setup](#separate-identities-for-dev-vs-prod-recommended) in step 2.

```sh
# 1. Generate your local hybrid PQ identity (~/.config/segel/identity.key + .pub)
segel keygen                # or: segel keygen --passphrase

# 2. For a development-only project, initialize at the Git root.
# If you need production, use the split setup below INSTEAD of this step.
segel init --envs dev

# 3. Seal the development file
segel seal .env.dev -e dev --rm

# 4. Run trusted development commands with the dev environment
segel run -e dev -- npm run dev
segel run -e dev -- go test ./...

# 5. Update a single key, edit, diff, sync .env.example, or export
segel set API_KEY -e dev                  # hidden double-prompt on /dev/tty
printf '%s' "$TOKEN" | segel set API_KEY -e dev --stdin
segel unset OLD_KEY -e dev
segel get API_KEY -e dev                  # prints the value to stdout
segel env sync-example -e dev             # updates .env.example (key names only)
segel env check-keys -e dev               # compare against .env.example
segel edit .env.dev.segel
segel diff .env.dev.segel
segel export -e dev --format dotenv -o .env.local
```

## Generate secrets in memory

Use an existing sealed `kind=env` file. If the environment has several, add `--file .env.dev.segel` to select one. Segel uses the system random source and prints a confirmation without the value.

```sh
segel set SESSION_SECRET -e dev --generate default
segel set DB_PASSWORD -e dev --generate alnum:32
```

| Spec | Random input | Stored value |
|---|---|---|
| `default` | 32 bytes | Same as `base64url:32` |
| `hex:N` | 16–1024 bytes | `2 × N` lowercase hexadecimal characters |
| `base64url:N` | 16–1024 bytes | URL-safe Base64 without padding |
| `base64:N` | 16–1024 bytes | Standard Base64 with padding |
| `alnum:N` | 22–1024 characters | Uniformly sampled ASCII letters and digits |
| `uuid` | 122 random bits | Lowercase UUID v4, an identifier exception to the 128-bit minimum |

Generation refuses to replace a key, even one with an empty value, unless you add `--overwrite`. Use it separately from `--stdin` and `--raw`.

**Regenerating a value in Segel does not rotate a credential at its upstream service.** Coordinate the change with the service and its clients. If a trusted provisioning tool accepts the new value on stdin, pipe `segel get KEY -e env --raw` directly to it. For example, with your own provisioning script, `--raw` avoids adding a newline.

```sh
segel get DB_PASSWORD -e dev --raw | ./scripts/provision-dev-db --password-stdin
```

## Check your setup

```sh
segel doctor
segel doctor --strict
```

The report uses the working copy of `.segel.toml`. It checks the selected identity file's permissions without reading the key, the effective Git pre-commit hook, and each environment's recipients. It flags keys shared between `prod` or `production` and other environments, including recovery and CI keys. If you use a different name for production, review `segel recipient list` yourself.

- **WARN** suggests an action. A custom hook needs manual review. Outside Git the hook check is skipped.
- **INFO** explains what remains to be verified. A registered recovery recipient still needs a [recovery drill](#test-recovery-before-you-need-it).
- Warnings return exit code 0 by default and 1 with `--strict`. A failed configuration load returns nonzero in either mode. A clean report does not certify that an identity can decrypt a file.

Use `segel check --staged` separately before committing. It checks the contents you actually staged.

## Give a command only the sealed values it needs

Pass one literal name per `--inject`. Names can appear in shell history and diagnostics. Never put values on the command line.

```sh
segel run -e dev --strict --inject DB_URL -- go test ./...
segel run -e dev --strict --inject DB_URL --inject API_KEY -- ./my-server
```

Segel still decrypts and checks every loaded file. Use `--file` to narrow the files first. Empty values count as present. Invalid or repeated names and names absent from the loaded files stop the command.

**Your shell's variables still pass through**, including unselected names. Segel strips its two identity variables. For selected names, an existing variable wins locally with a warning. Use `--strict` to stop on a collision (the CI default) or `--override` to use the sealed value instead.

Anyone with a usable key can still decrypt the entire file. Use separate environments with different recipients when two people or services need different access.

## Render config templates

Start with a reviewed `app.json.tmpl`. The `json` encoder supplies its own quotes.

```text
{"database": {{ segel.DB_URL | json }}}
```

Choose exactly one destination. Use `-o` for an atomic file (default `0600`) or `--stdout` for a pipe. A terminal receives a warning and still shows plaintext. Use `-` as the input filename to read a template from stdin.

```sh
(
  set -eu
  tmp_base=${XDG_RUNTIME_DIR:-/dev/shm}
  [ -d "$tmp_base" ] || tmp_base=${TMPDIR:-/tmp}
  config_dir=$(mktemp -d "${tmp_base%/}/segel-config.XXXXXXXX")
  trap 'rm -rf "$config_dir"' EXIT
  segel template app.json.tmpl -e dev --inject DB_URL -o "$config_dir/app.json"
  ./my-server --config "$config_dir/app.json"
)
segel template app.json.tmpl -e dev --inject DB_URL --stdout | ./my-server --config -
```

Repeat `--inject KEY` to allow only specific names. An unavailable or unselected placeholder fails the render before output. Without an allowlist, the template can request any key in the loaded environment files. Repeat `--file` to narrow those inputs. With `-o`, `--mode` sets octal permissions and `--force` overrides only the tracked or unignored Git path check. You own cleanup of rendered files.

A bare `{{ segel.KEY }}` inserts text verbatim but rejects control characters (C0, DEL, C1) and Unicode line and paragraph separators. Write `{{! segel.KEY }}` to emit the literal `{{ segel.KEY }}`. Choose an explicit encoder for the destination.

| Encoder | Output of `{{ segel.KEY \| encoder }}` |
|---|---|
| `raw` | Verbatim value, including newlines and controls |
| `json` | Quoted JSON string |
| `yaml` | Double-quoted YAML scalar |
| `toml` | Quoted TOML basic string |
| `url` | Percent-encoded URL component, leaving only RFC 3986 unreserved bytes |
| `shell` | Single-quoted POSIX shell word |
| `dotenv` | Quoted dotenv value, without a key or equals sign |
| `base64` | Standard padded Base64 |

**Trust the template and review the next parser.** Segel substitutes once. A second template engine can interpret delimiters inside a value as instructions, even in valid JSON. Avoid a second rendering pass. Docker Compose can interpolate `$` in double-quoted dotenv values. If a value contains `'` or `\r` alongside `$`, the `dotenv` encoder warns about that risk. Prefer passing the value directly with `run --inject` when possible.

## Mount ephemeral secret files

If an application expects a certificate path, seal the source once and give the child a path in `APP_CERT`. The application should read that file while it runs.

```sh
segel seal cert.pem -e dev --kind file --rm
segel run --file-env APP_CERT=cert.pem.segel -- ./my-server
segel run -e dev --no-env --file-env APP_CERT=cert.pem.segel -- ./my-server
segel run -e dev --inject DB_URL --file-env APP_CERT=cert.pem.segel -- ./my-server
```

The first two runs load **only the file**. Without `-e`, `--file` or `--inject`, file-only mode is implicit even when `SEGEL_ENV` is set. With `-e`, add `--no-env` to skip sealed environment variables. It cannot be combined with `--file` or `--inject`. The third run adds just `DB_URL` alongside the path. Ordinary inherited variables still pass through.

Repeat `--file-env VAR=path.segel` for more files in the same environment. A path variable cannot collide with any loaded sealed key. An inherited variable of that name stops the run even locally unless you explicitly use `--override`.

- Segel creates a private `0700` directory and read-only `0400` files. Use a different workflow for tools that rewrite their inputs. The file owner can still copy or change them. Review executable configuration such as `KUBECONFIG` and `AWS_CONFIG_FILE` as carefully as code.
- Linux verifies tmpfs or ramfs. Other storage triggers a warning and, in CI, requires `--allow-disk-temp`. This includes macOS, where temporary files typically live on APFS. Enable FileVault or equivalent disk encryption. Overwriting on copy-on-write storage is best effort.
- Segel supervises the direct child, which inherits `RLIMIT_CORE=0`. Keep it in the foreground. Segel wipes and removes the files when the child exits. A signal-killed child returns `128 + signal number` (for example, `143` for `SIGTERM`). If the supervisor itself receives `SIGKILL`, inspect stale directories reported by `segel doctor` and remove them manually.

### Docker and PID 1

For `--file-env`, Segel refuses to supervise as PID 1. Use `docker run --init` or put `tini --` before Segel in the entrypoint. This example assumes your application image contains Segel, the application, `.segel.toml` and a `prod`-sealed certificate in its working directory. For unattended containers, mount a dedicated unwrapped workload identity (for example, generated with `segel keygen --ci` and enrolled with `--role ci --env prod`) rather than a passphrase-protected human key, which requires `/dev/tty` (such as `docker run -it`). Keep the key `0600` and owned by the container user (or root when running as root).

```sh
docker run --rm --init --entrypoint segel \
  -v /etc/segel/app-prod.key:/run/secrets/segel.key:ro \
  -e SEGEL_IDENTITY_FILE=/run/secrets/segel.key my-app \
  run --file-env APP_CERT=cert.pem.segel -- ./my-server
```

## Team Onboarding & Offboarding

These are separate examples. The production commands assume the split identity below. Check each public key with its owner, then review and commit the changed configuration and sealed files before the next operation.

```sh
# Generate a CI key (writes 0600 temp file to avoid terminal scrollback)
segel keygen --ci

# Onboard a teammate or CI runner
segel recipient add bob age1pq1... --role human --env dev,staging
segel -i ~/.config/segel/prod.key recipient add ci-prod age1pq1... --role ci --env prod

# Rotate a compromised or periodic key repo-wide (auto-rotates env_token)
segel recipient rotate alice age1pq1...

# Offboard a teammate (rotates env_token, marks inaccessible envs PENDING REKEY,
# and prints a Git-history-aware upstream credential rotation checklist!)
segel recipient remove bob --all

# Finish pending rekey on prod as a prod keyholder (auto-rotates env_token)
segel -i ~/.config/segel/prod.key rekey -e prod
```

## Separate Identities for Dev vs. Prod (Recommended)

### New repository

On a trusted production machine, generate a dedicated key with `segel keygen --passphrase -o ~/.config/segel/prod.key`. Transfer only `prod.pub` to the person setting up the repository. Verify the public key with its owner through a separate trusted channel.

On the development machine with an existing development identity, run the following at the Git root. Replace the example public file path with yours.

```sh
segel init --name alice --envs dev,staging,prod --prod-public-key /path/to/prod.pub
segel recipient list
segel doctor
```

Only `alice-prod` gets production access. `alice` gets development and staging. If you declare both `prod` and `production`, they share the supplied production public key. The flag requires at least one non-production environment. It never generates keys. Without the flag, `init` enrolls the same key everywhere and warns if that includes production and non-production.

Review and commit the configuration and managed Git files. Use the production machine to seal production values. Add independent recovery recipients before relying on those keys.

### Existing repository

Start from a clean commit after initialization. Use `segel recipient list` to find your initial recipient name (shown here as `alice`). Add and verify the new production identity before removing the old one. Review and commit each change to the configuration and sealed files together.

```sh
segel keygen --passphrase -o ~/.config/segel/prod.key
segel recipient add alice-prod "$(cat ~/.config/segel/prod.pub)" --role human --env prod
git add .segel.toml
# If prod already has files, stage the re-sealed files as well.
git commit -m "Add a separate production identity"

# If prod has committed sealed files, verify them with the new key.
segel -i ~/.config/segel/prod.key check --all --decrypt -e prod
segel -i ~/.config/segel/prod.key recipient remove alice --env prod
segel recipient list
# Review and commit the removal and any re-sealed files before continuing.
```

Use `segel -i ~/.config/segel/prod.key seal .env.prod -e prod --rm` for the first production file. If the old key could read production secrets, replace those credentials at their source too.

### Automatic split-identity selection

After the split setup, keep `~/.config/segel/<env>.key` and its matching `<env>.pub` together on the appropriate machine. If set, `$XDG_CONFIG_HOME/segel` replaces `~/.config/segel`. For a single local environment such as `prod`, try the following from a trusted checkout.

```sh
segel status
segel doctor
segel check --all --decrypt -e prod
```

`status` shows a **configured recipient match** for a candidate. `doctor` checks split-key permissions without unlocking the key. Neither approves it. The first operation that needs the split key asks on `/dev/tty`. Compare the repository path, `repo_id`, environment, key filename and fingerprint before approving. `--yes` never bypasses this prompt. A protected key still asks for its passphrase on each use.

Explicit `-i`, `SEGEL_IDENTITY_FILE` and `SEGEL_KEY` take precedence, in that order. An existing `identity.key` wins if its sidecar is absent or matches any recipient. Otherwise only a matching `human` recipient (`RoleHuman`) qualifies for automatic selection. CI and `check --recovery` skip split-key selection. Supply the appropriate identity explicitly there.

Approvals live in `~/.config/segel/trusted-bindings.json` (`0600`), alongside the keys. With no Segel commands running, inspect the JSON array and remove obsolete objects with a trusted local editor. Keep valid JSON and mode `0600`. Use `[]` to forget all approvals. The next use requires approval again. Prune entries before reusing a checkout path because another repository can copy the public `repo_id` and recipient data.

```sh
bindings="${XDG_CONFIG_HOME:-$HOME/.config}/segel/trusted-bindings.json"
cat "$bindings"
```

## Test recovery before you need it

1. On a trusted recovery machine, run `segel keygen --passphrase -o /secure/recovery.key`. Keep the private file offline. Store its passphrase separately. Use distinct backups for production and development.
2. Give the production keyholder only the verified public file. From a clean checkout, have them run the following, then review and commit the new configuration and all re-sealed files.

   ```sh
   segel -i ~/.config/segel/prod.key recipient add recovery-prod "$(cat /path/to/recovery.pub)" --role recovery --env prod
   ```

3. On the recovery machine, restore the backup from storage and use a trusted checkout containing at least one committed production file. Check the expected commit and run the drill.

   ```sh
   git rev-parse HEAD
   segel -i /secure/recovery.key check --recovery -e prod
   ```

4. Compare the reported commit with the expected one. Record the date, environment, commit, file count and result in your team's operations log. Repeat after recipient changes and on a regular cadence, such as quarterly. Keep the backup out of CI.

The drill checks the committed configuration and every sealed file for that environment, including binary files. It ignores staged and local edits. It requires a registered `recovery` recipient and an explicit private file with restrictive permissions (use `0600`). A protected file needs a terminal. A successful run prints a receipt without values. A failed run exits nonzero. No result is stored in your repository.

A regular `check --all --decrypt -e prod` can use any authorized key, including the everyday production key. Use `--recovery` to prove the specific backup works. See [OWASP's recovery guidance](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html).

## Where to Run `segel run` (Local, CI, Docker & VPS)

Ordinary `segel run` replaces itself via `execve`. With `--file-env`, Segel stays to supervise and clean up. Both modes strip `SEGEL_KEY` and `SEGEL_IDENTITY_FILE` from the child environment. Give each workload a key scoped to its environment.

| Where | Key delivery | Example |
|---|---|---|
| **Local dev** | Automatic `~/.config/segel/identity.key` (no env vars needed) | `segel run -e dev -- npm run dev` |
| **GitLab CI (standard)** | CI Variable `SEGEL_KEY` (Protected, Masked, Hidden) | `segel run -e prod -- ./scripts/deploy.sh` |
| **GitLab CI (hardened)** | CI File Variable `SEGEL_IDENTITY_FILE` (Protected) | `segel run -e prod --consume-identity -- ./scripts/deploy.sh` |
| **Docker / Kubernetes** | Mounted secret file (`SEGEL_IDENTITY_FILE=/run/secrets/segel.key`), works **without `.git`** | `ENTRYPOINT ["segel", "run", "-e", "prod", "--"]`<br>`CMD ["./my-server"]` |
| **VPS / systemd** | Root/service-owned `0600` key file (`Environment=SEGEL_IDENTITY_FILE=/etc/segel/prod.key`) | `ExecStart=/usr/local/bin/segel run -e prod -- /srv/app/my-server` |

Use `--consume-identity` only with a disposable `SEGEL_IDENTITY_FILE`. Segel attempts to overwrite and unlink it before launching the program and stops if cleanup fails. After validating the identity source, Segel also attempts cleanup on errors such as a missing requested key. Earlier failures, including invalid flags, leave the file in place. Arrange runner cleanup regardless of the outcome. Other copies and the values given to the command remain sensitive.

## Using Segel with Coding Agents

Segel encrypts secrets at rest. Commands launched with `segel run` can read the plaintext variables and temporary files they receive.

- For untrusted code or agents, use a workspace without real credentials or access to private keys. Prefer synthetic data and keyless checks such as `segel check --staged` or `segel check --all`.
- Use real secrets only with trusted, reviewed commands. Commands and their dependencies can print, store or forward any values they receive. An agent with access to a usable identity can invoke Segel itself. Keep production keys outside that workspace.
- For trusted reviews, `segel diff` and `segel env check-keys` can show names without values. Avoid `diff --values`, `diff --text`, `get`, `decrypt`, `template --stdout` and `export` in shared logs.

## GitLab CI/CD Example

1. Create a Protected + Masked + Hidden CI variable `SEGEL_KEY` (Type: Variable) or a Protected File variable `SEGEL_IDENTITY_FILE` scoped to your environment (`prod`).
2. Protect the default branch. Keep merge request jobs keyless and reserve the production identity for a trusted deployment job. Review changes to CI, deployment scripts, recipients and encrypted files together. [GitLab's variable security guidance](https://docs.gitlab.com/ci/variables/#cicd-variable-security) explains the limits of masking.

The deploy example assumes a reviewed `app.json.tmpl` using `DB_URL` and a `kind=file` certificate in `prod`. The script receives the JSON path as its argument and the certificate path in `APP_CERT`. Use a Linux runner with tmpfs. The shell trap cleans up the rendered JSON independently of Segel's certificate cleanup. Configure runner cleanup too, in case the job is killed.

```yaml
variables:
  SEGEL_VERSION: "v0.4.0"
  # Copy exact hash from https://github.com/kairxa/segel/releases/download/v0.4.0/SHA256SUMS
  SEGEL_SHA256: "<sha256-of-segel_v0.4.0_linux_amd64>"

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
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_COMMIT_REF_PROTECTED == "true"'
  environment:
    name: prod
  script:
    - *install-segel
    - segel check --all --decrypt -e prod
    - segel env check-keys -e prod
    - |
      set -eu
      config_dir=$(mktemp -d "${XDG_RUNTIME_DIR:-/dev/shm}/segel-deploy.XXXXXXXX")
      trap 'rm -rf "$config_dir"' EXIT
      segel template app.json.tmpl -e prod --inject DB_URL -o "$config_dir/app.json"
      # With a disposable File variable, add --consume-identity before --.
      segel run -e prod --no-env --file-env APP_CERT=cert.pem.segel \
        -- ./scripts/deploy.sh "$config_dir/app.json"
```

## License

MIT — see [LICENSE](LICENSE) and [THIRD_PARTY_LICENSES](THIRD_PARTY_LICENSES).
