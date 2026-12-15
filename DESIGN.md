# Segel — Design & Threat Model (v0.4.0)

> **Status:** Segel v0.4.0 incorporates the approved design v3.1. The `SEGEL-V1` format and configuration schema are unchanged.
> **License:** MIT (clean-room Go implementation; zero code borrowed from GPL projects; ship third-party licenses including `filippo.io/age` BSD-3-Clause)
> **Language:** Go 1.26+ (pure Go, `CGO_ENABLED=0`, single static binary, zero runtime dependencies)
> **Target Audience:** Small, lean Unix/Linux engineering teams (<10 developers) using Git + GitLab CI/CD.

---

## 1. Problem Statement & Design Goals

Lean teams often get stuck between:
1. **Manual chaos:** Passing `.env` files over chat and maintaining dozens of unversioned GitLab CI/CD variables in a web UI (causing drift between branches, local dev, staging, and prod).
2. **Tooling overkill:** Operating external secret managers (Vault/Infisical/Doppler) or wrestling with multi-tool setups (`sops` + `age` + `.sops.yaml` regexes) or fail-open Git clean/smudge filters (`git-crypt`).

**Segel** seals secret files directly in Git with **post-quantum hybrid multi-recipient encryption**, **fail-closed Git/CI leak checks**, and **framework-agnostic secret consumption** — in one static binary with zero runtime dependencies.

### Core Design Principles
1. **Quantum-safe only (v1 hardcoded):** Hybrid post-quantum `ML-KEM-768 + X25519` (`filippo.io/age` `age1pq1...`) is mandatory in v1. There is **no** `.segel.toml` knob to downgrade to classical `age1...` or SSH (`ssh-ed25519`/`ecdsa`/`rsa`) keys.
   - *Explicit trade-off:* PQ-only rules out current classical hardware tokens (`age-plugin-yubikey`). We document this trade-off honestly and provide optional scrypt passphrase protection + offline break-glass recovery keys.
2. **Reliability over diffability:** Every secret file (`.env`, PEM certs, JSON service accounts, YAML, arbitrary binaries) is encrypted **atomically as a whole file**. Byte-for-byte lossless round-trips, zero `.env` parser corruption, and minimal metadata leakage in Git (individual variable names, comments, key counts, and per-variable value lengths are hidden; only total ciphertext size is visible).
3. **Flexible environment scoping:** Teams choose either **single-key per repo** (one `default` environment) or **per-environment isolation** (`dev`, `staging`, `prod` with distinct recipient sets and CI keys).
4. **Tool- and framework-agnostic:** Ciphertext-at-rest in Git, consumed via `segel run` (in-memory variables or supervised temporary files), `segel template` (explicit plaintext output), `segel export` (for IDEs/Docker Compose via gitignored files), `segel decrypt` (raw files), `segel edit` (hardened `$EDITOR` workflow), and `segel merge` (explicit 3-way conflict resolution).
5. **Fail-closed Git & CI safety:** No `git-crypt` clean/smudge filters. Plaintext secrets, stale rekeys, symlinks, and config tampering are blocked by `segel check` in pre-commit hooks (reading the Git index) and GitLab CI pipelines (scanning full MR commit ranges).
6. **Emergency recovery:** The standard `filippo.io/age` binary format wraps a single header line and the raw payload. For emergency recovery with a compatible `age` CLI, use a private directory outside the checkout, treat the header as secret and discard all output if decryption fails. Only remove the first line after successful decryption. Raw recovery skips Segel's context checks.

### Explicit Non-Goals (v1)
- No remote server, daemon, or centralized secret store.
- No value-level diffable encryption inside `.env`/YAML/JSON (local diffing uses `segel diff`, defaulting to key-names-only).
- No Windows native support in v1 (targets Unix/Linux/macOS; WSL works as Linux).
- No Git clean/smudge filters or silent Git merge drivers.
- No passphrase agent daemon (passphrase-protected identities prompt on each invocation in v1).
- No automated upstream cloud secret rotation (Segel rotates encryption keys + `env_token` and prints an upstream rotation checklist spanning Git history).

---

## 2. Cryptographic Architecture

### 2.1 Primitives & Dependencies
- **Key Wrapping & Authenticated Encryption:** [`filippo.io/age`](https://pkg.go.dev/filippo.io/age) (v1.3+/v1.4+, BSD-3-Clause, pure Go) backed by Go stdlib `crypto/mlkem`. *(Before implementation starts, a small Go spike will pin the exact module version and verify: (a) exact stanza type string `mlkem768x25519` and whether `age.Encrypt` emits GREASE stanzas on `HybridRecipient`; (b) recipient label rules & `scrypt` rejection; (c) interop of `age -d -i <scrypt-wrapped-identity.key>` with standard `age` CLI.)*
  - **Recipients:** `age.HybridRecipient` (`age1pq1...`, `ML-KEM-768 + X25519` via HPKE `age-encryption.org/mlkem768x25519`).
  - **Identities:** `age.HybridIdentity` (`AGE-SECRET-KEY-PQ-1...`).
  - **Optional passphrase-protected local identity:** `age.ScryptRecipient` / `age.ScryptIdentity` wrapping the raw `AGE-SECRET-KEY-PQ-1...` file on disk (default work factor `18`; decrypt caps `SetMaxWorkFactor(22)` to avoid DoS).
  - **Payload AEAD:** `age` v1 STREAM (`ChaCha20-Poly1305` with 64 KiB chunks, per-file random 128-bit file key + 128-bit HKDF salt expanding to a 256-bit payload key).
    - *PQ Security Posture (Honest Framing):* `ML-KEM-768` provides NIST Category 3 KEM strength, while `age`'s 128-bit file key caps symmetric strength at ~Category 1. Under NIST's PQC call-for-proposals `MAXDEPTH` serial circuit-depth limits (and Filippo Valsorda's *"KEMs and Post-Quantum age"* analysis), 128-bit per-file keys remain quantum-safe against Grover's algorithm while keeping 100% standard `age` interoperability. *(Note: strict checkbox CNSA 2.0 compliance regimes requiring 256-bit pre-KDF keys are outside v1's target audience.)*
- **Strict PQ enforcement:** Segel parses recipients strictly via `age.ParseHybridRecipient` and unlocked identities strictly via `age.ParseHybridIdentity`. Classical `age1...`, `ssh-*`, and `scrypt` stanzas in repo `.segel` files are unconditionally rejected.

### 2.2 Sealed File Format (`.segel`)
Every sealed file committed to Git ends with `.segel` (e.g., `.env.dev.segel`, `secrets/prod-tls.pem.segel`).

**Outer layer:** Standard binary `age` v1 format encrypted to all authorized `age1pq1...` recipients for that file's environment. Committed `.gitattributes` sets `*.segel binary` (which implies `-diff -merge -text`).

**Inner layer (decrypted plaintext of the `age` STREAM):**
A single UTF-8 line terminated by `0x0a` (`\n`), followed immediately by exact raw file bytes:
```
SEGEL-V1 <compact-utf8-json>\n<raw-file-payload>
```
- Because compact JSON escapes all control characters (`\n` → `\\n`), the first `0x0a` byte unambiguously terminates the header.
- Maximum header line length is capped at **64 KiB**.
- **Emergency escape hatch (byte-exact, even for binary payloads, preserving `age` exit status):**
  ```sh
  set -o pipefail
  age -d -i identity.key file.segel | tail -n +2 > out
  # Or without pipefail: age -d -i identity.key file.segel > out.tmp && tail -n +2 out.tmp > out && rm -f out.tmp
  ```
  *(Requires `age` CLI ≥ v1.3 with PQ support; teams should also keep a pinned `segel` binary in their offline recovery kit.)*

**Inner Header JSON Schema (`SEGEL-V1`):**
```json
{
  "repo_id": "9f86d081884c7d659a2feaa0c55ad015",
  "env": "prod",
  "path": ".env.prod.segel",
  "kind": "env",
  "env_token": "4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce",
  "rcpt": [
    "sha256:2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",
    "sha256:4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce"
  ]
}
```
- `repo_id`: 128-bit random hex string generated once by `segel init` and stored in `.segel.toml`.
- `env`: environment name from `.segel.toml` (e.g., `"dev"`, `"prod"`, `"default"`).
- `path`: canonical repo-relative POSIX path (cleaned, no leading `/` or `./`, no `..`, must end with `.segel`).
- `kind`: `"env"` or `"file"`.
- `env_token`: 32-byte random capability token (encoded as 64 lowercase hex chars in JSON) shared by all files in `env`; `.segel.toml` stores only its public commitment `token_id = "sha256:" || hex(SHA-256("segel-env-token:" || raw_32_byte_env_token))` (hashing the decoded 32 raw bytes, not the hex string).
- `rcpt`: sorted list of `"sha256:" || hex(SHA-256(canonical_lowercase_recipient_string))` fingerprints (computed from `recipient.String()` after `age.ParseHybridRecipient`, normalizing Bech32 case) for the exact recipients the file was encrypted to.
- *(Note: `mode` is deliberately omitted from the forgeable inner header. Decrypted files always default to `0600` on disk; users needing executable or readable permissions pass `--mode` explicitly.)*

### 2.3 Decrypt-to-EOF Rule, PQ Framing & Context Verification
Because `age` v1 STREAM authenticates chunks as they stream and verifies the final-chunk flag only at `io.EOF`:
1. **PQ-only framing & stanza-count parity on EVERY open (`Open` / `OpenToFile`):** Before attempting `age.Decrypt` or touching the filesystem, every decrypting code path validates the bounded binary `age` header prefix (≤ 512 KiB, 1..256 stanzas, strictly `mlkem768x25519` with 1120-byte enc and 32-byte body — rejecting classical `X25519`, `scrypt`, armored, or extra downgrade stanzas with `ErrInvalidPQEnvelope` / exit 3) and immediately verifies `outerStanzaCount == len(header.rcpt)` after parsing the authenticated inner `SEGEL-V1` header (rejecting added stealth PQ stanzas with `ErrContextMismatch` / exit 3).
2. **Never release unauthenticated partial output:** **Every** decrypting code path (`run`, `export`, `decrypt`, `edit`, `diff`, `merge`, `mv`, `env rename`, `rekey`, `recipient *`, `seal --rm` verify-read, `check --decrypt`) **MUST read the entire `age` stream to `io.EOF` with `err == nil`** before emitting a single byte to stdout, committing a file, or executing a child process.
3. **Memory cap & atomic disk writes:** `--max-size` is a hard payload cap (default **16 MiB**). Payloads ≤ 16 MiB buffer to EOF in memory before writing; for `-o <path>` when `--max-size > 16 MiB`, PQ framing, inner header, stanza parity, and context are authenticated BEFORE creating any destination directory or temp file, then post-`\n` payload bytes stream into a `0600` temp file in the destination directory, unlinking on any error or overflow, and `chmod` + `fsync` + `rename` only after verified `io.EOF`.
4. **Mandatory authenticated header checks (fail closed):**
   - Prefix is `SEGEL-V1 `, JSON parses strictly (reject unknown fields or trailing garbage), header line ≤ 64 KiB.
   - `header.repo_id == toml.repo_id` (blocks cross-repo replay when devs reuse keys across repos).
   - `header.env == expected_env` and `header.path == canonical_repo_path` (blocks cross-env and file-swap attacks).
   - `header.kind` matches the file's `.segel.toml` declaration (and `segel run`/`export` require `kind == "env"`).
   - `SHA-256("segel-env-token:" || hex.Decode(header.env_token)) == toml.environments[env].token_id`:
     - **Blocks blind forgery by non-keyholders:** A dev without `prod` decryption access cannot forge a valid `.env.prod.segel` without also changing `token_id` in plaintext `.segel.toml` (visible in MR diff and flagged by `segel check --base`).
     - **Previous tokens:** With a trusted current configuration, ordinary decryption rejects files sealed under a previous token. An old checkout with its matching configuration can still decrypt. Review the revision you deploy.
   - `header.rcpt` vs. `.segel.toml` recipient fingerprints (compared using full SHA-256 digests):
     - **On `run`/`decrypt`/`export`/`diff` locally:** emit a prominent warning to stderr (`"rekey needed: sealed recipients differ from .segel.toml"`).
     - **In CI or with `segel check --decrypt -e <env>`:** Fail on recipient drift. The `run --strict` flag controls variable collisions.
     - **On every re-seal (`edit`, `rekey`, `mv`, `env rename`, `recipient add/remove/rotate`):** if old `header.rcpt` differs from the target `.segel.toml` recipient set, display the exact added/removed recipient names + at least 16 hex chars of their SHA-256 fingerprints and require interactive TTY confirmation (or explicit `--yes`).

---

## 3. Configuration & Repository Layout

### 3.1 Repo-Root Discovery & Path Safety
- **Discovery:** Walk upward from CWD looking for `.segel.toml` (not `.git`), so `segel run` works from monorepo subdirectories and inside Docker/CI build contexts that omit `.git`.
- **Filesystem confinement:** All repository file reads and writes use Go 1.25+ **`os.Root`** for escape confinement, paired with explicit per-component no-follow checks (`unix.Openat` with `O_NOFOLLOW|O_DIRECTORY` + `root.Lstat` / `fstat` dev+ino verification) because `os.Root` follows in-root symlinks by design, plus Git symlink rejection (`mode 120000`).
- **Config invariants (enforced by loader & `segel check`):**
  - Every `file.path` is canonical relative POSIX, no `..`, no leading `/` or `.git/`, ends with `.segel`, and appears in **at most one** environment.
  - Every environment has ≥ 1 recipient, deduplicated recipient names, and a valid `token_id` **iff `len(files) > 0`** (empty environments created by `segel init` omit `token_id` until `segel seal` bootstraps the first file).
  - All `[recipients]` entries parse via `age.ParseHybridRecipient` (accepting either a shorthand `"age1pq1..."` string defaulting to `role = "human"`, or an inline table `{ key = "age1pq1...", role = "human" | "ci" | "recovery" }`), and **no two aliases may share the same canonical public key** (preserves stanza-count parity).
  - Canonical deterministic TOML output (sorted recipients, environments, and files) whenever Segel writes `.segel.toml` to minimize merge conflicts.

### 3.2 `.segel.toml` (Committed at Repo Root)
```toml
version = 1
repo_id = "9f86d081884c7d659a2feaa0c55ad015"

[recipients]
alice = "age1pq1..."
bob = "age1pq1..."
ci-prod = { key = "age1pq1...", role = "ci" }
ci-staging = { key = "age1pq1...", role = "ci" }
recovery = { key = "age1pq1...", role = "recovery" }

[environments.dev]
token_id = "sha256:..."
recipients = ["alice", "bob", "recovery"]
files = [
  { path = ".env.dev.segel", kind = "env" },
]

[environments.staging]
token_id = "sha256:..."
recipients = ["alice", "bob", "ci-staging", "recovery"]
files = [
  { path = ".env.staging.segel", kind = "env" },
  { path = "secrets/staging-sa.json.segel", kind = "file" },
]

[environments.prod]
token_id = "sha256:..."
recipients = ["alice", "ci-prod", "recovery"]
files = [
  { path = ".env.prod.segel", kind = "env" },
  { path = "secrets/prod-tls.pem.segel", kind = "file" },
]

[run]
# Optional explicit allowlist for dangerous env vars blocked by default (e.g. "PATH")
allow_dangerous_env = []

[check]
# Exact repo-relative paths ONLY (no globs). Never exempts managed .segel counterparts or private-key content markers.
allow_plaintext = [".env.example", ".env.sample", ".env.template"]
```

**Single-key (per-repo) mode:** Defines one environment (`[environments.default]`). When a repo has exactly one environment, `-e/--env` is optional. When a repo has multiple environments, `-e/--env` is **required** (never silently defaults to `dev`; in CI, may optionally read `SEGEL_ENV` or fall back to `$CI_ENVIRONMENT_NAME` if explicitly matching a declared env).

### 3.3 Managed Git Files (created/updated by `segel init`)
- `.gitattributes`: ensures `*.segel binary` is present.
- `.gitignore`: ensures safe local plaintext defaults are present:
  ```gitignore
  .env
  .env.*
  *.env
  !*.segel
  !.env.example
  !.env.sample
  !.env.template
  ```

---

## 4. Identity & Key Management

### 4.1 Local Developer Identity (Companion `.pub` Sidecar)
- Directory: `${XDG_CONFIG_HOME:-~/.config}/segel/` (`0700`).
- Private key: `identity.key` (`0600`, written atomically via temp file + `rename`).
- Public key sidecar: `identity.pub` (`0644`, single line `age1pq1...`).
- **Why a sidecar instead of inline comments:** Keeps `identity.key` 100% pure standard `age` format — either raw `AGE-SECRET-KEY-PQ-1...` OR pure `age.ScryptRecipient` binary/armored ciphertext — while allowing `segel pubkey` to read `identity.pub` without prompting for a passphrase.
- **User choice at rest:**
  - `segel keygen` → plain `0600` `identity.key` (zero-prompt `segel run`).
  - `segel keygen --passphrase` (or `segel key protect` / `segel key unprotect`) → wraps `identity.key` with `age.ScryptRecipient` (work factor 18; passphrase prompted from `/dev/tty`, never argv/stdin).
  - Note: Passphrase-protected keys prompt on each invocation in v1 (no key agent daemon).
- **Unlock verification:** After reading/unlocking `identity.key`, Segel strictly parses it via `age.ParseHybridIdentity` (rejecting classical keys hidden inside an scrypt wrapper) and cross-checks its derived public key against `identity.pub` if present.

### 4.2 Identity Resolution Precedence & File Permission Policy
1. `--identity <path>` flag
2. `SEGEL_IDENTITY_FILE` env var
3. `SEGEL_KEY` env var (raw single-line `AGE-SECRET-KEY-PQ-1...`)
4. Default `${XDG_CONFIG_HOME:-~/.config}/segel/identity.key`. When present it wins if `identity.pub` is absent or matches **any** target recipient. A sidecar read or parse error fails closed.
5. For one local target environment, consider `<env>.key` only if the default is absent or its valid public key is outside the recipient set. Skip this step in CI, for `CI_ENVIRONMENT_NAME` selection, for the environment named `identity` and for `check --recovery`.

Config discovery requires an absolute `XDG_CONFIG_HOME` or, when using the fallback, an absolute `HOME`. Segel checks and pins the directory before reading a split key. A symlink or group-writable directory disables automatic selection with a warning. Unsafe ownership, a non-directory or world write permission fails closed.

The `<env>.pub` fingerprint must match a `human` recipient. Approval on `/dev/tty` binds the canonical repository root, public `repo_id`, environment, fingerprint and key filename in local `trusted-bindings.json` (`0600`, locked atomic updates, 1 MiB limit). `--yes` cannot authorize a binding. Segel verifies the unlocked key against the sidecar and target recipient and does not try another key after failure. Mutations revalidate the binding and human role under the repository lock against the original environment.

**Accepted residual risk.** An attacker-controlled repository cloned into an already trusted path with the same public `repo_id` and matching environment and recipient data can reuse the binding. Verify checkout provenance and prune approvals before reusing a path.

**Security rules:**
- Private keys are **never** accepted as CLI flags (prevents `ps aux` / shell history leaks).
- At process startup, Segel sets **`RLIMIT_CORE = 0`** and (on Linux) **`prctl(PR_SET_DUMPABLE, 0)`** to prevent core dumps or unprivileged `ptrace` of key material. Ordinary `run` restores the original core limit immediately before `syscall.Exec`. A supervised `--file-env` child inherits `RLIMIT_CORE=0`.
- **Identity file permission checks** (for file-based identities):
  - Reject symlinks (`O_NOFOLLOW`) and non-regular files — **except** `/dev/fd/N` (which is a kernel symlink on Linux; special-case `/dev/fd/` paths without `O_NOFOLLOW`).
  - Require `st_uid == euid` (unless running as root in a container).
  - Always **refuse** group/world-writable files (`mode & 0022 != 0`).
  - **Refuse** group/world-readable files (`mode & 0044 != 0`) locally; when `CI=true` (where some GitLab runner executors create File variables with `0644`), emit a loud stderr warning rather than breaking jobs silently (unless `--strict-perms` is set).

---

## 5. CLI Surface & Operational Semantics

### 5.1 Setup & Keys
- `segel keygen [--passphrase] [-o <path>]` — generates hybrid PQ keypair (`identity.key` + `identity.pub`), prints public key.
- `segel keygen --ci` — generates a CI hybrid PQ keypair, writes the single-line `AGE-SECRET-KEY-PQ-1...` to a `0600` file inside a fresh `0700` temp directory (avoiding terminal scrollback / `tmux` logs; `--stdout` opt-in if explicitly piped), prints the `age1pq1...` public key and GitLab upload + `rm` instructions to stderr.
- `segel pubkey` — reads `identity.pub` (or derives from unencrypted `identity.key`).
- `segel init [--single | --envs dev,staging,prod]` — registers the caller's local public key (offering to run `keygen` if absent), generates `repo_id`, creates `.segel.toml` (with empty `files = []` and `token_id` omitted until the first `segel seal` bootstraps each env), updates `.gitattributes` and `.gitignore`, and offers to install the pre-commit hook.
- `segel init --prod-public-key FILE` assigns only the supplied hybrid public key to `prod` and `production` under the alias `<name>-prod`. It requires at least one other environment and an existing development public key. It refuses duplicate keys before repository writes. Verify the public file independently. The default remains a shared key with a warning for mixed use.
- `segel doctor [--strict]` reads the working configuration, checks active key file metadata in identity precedence order, and compares the effective executable hook with the managed script without running it. It warns for shared production recipients, missing recovery roles and fewer than two non-CI recipients. Without an explicit identity it also checks split-key metadata. It reports stale `segel-run-<pid>-*` directories without deleting them. The report neither unlocks keys nor tests decryption. Warnings fail only in strict mode. Custom production names require manual review.
- `segel status` — shows active identity, environments you can decrypt, hook installation status and pending rekey warnings. A split key appears as a `configured recipient match` based on public data and file metadata.

### 5.2 Team Onboarding, Offboarding & Key Rotation
*Recommended onboarding workflow:* New teammate runs `segel keygen` and opens an MR adding their `age1pq1...` key to `[recipients]` (tying public-key authenticity to their GitLab account); a keyholder reviews and runs `segel recipient add` / `segel rekey`.

- `segel recipient add <name> <age1pq1...> [--role human|ci|recovery] [--env <e1,e2> | --all]`
  - Validates `age1pq1...` and uniqueness, adds recipient, and atomically re-seals all target env files (aborting before any writes if the caller lacks decrypt access to a target env).
- `segel recipient rotate <name> <new-age1pq1...>`
  - Replaces `<name>`'s repo-wide public key across **all** environments where `<name>` appears (solving solo-maintainer / self-key rotation without lockout!).
  - **Always rotates `env_token` + fresh `age` file keys** across all affected environments (after rekeying, the current configuration rejects previous tokens), using the same partial-access pending-rekey behavior as `recipient remove`.
- `segel recipient remove <name> [--env <e1,e2> | --all] [--confirm-self-removal]`
  - **Zero-recipient guard:** Refuses to leave any environment with 0 recipients.
  - **Self-removal guard:** Refuses to remove the caller's own active identity without `--confirm-self-removal`.
  - Each completed rekey rotates the environment token and generates fresh file keys.
  - **Partial-access handling (`--all` without `prod` key):** Updates `.segel.toml` to remove `<name>` from `prod` as well, re-seals all accessible envs, and clearly reports `prod` as **pending rekey** (CI `segel check` fails closed on stanza count mismatch until a `prod` keyholder runs `segel rekey -e prod`). If an inaccessible environment contains a tampered/non-PQ blob, `Open` fails closed (exit 3) rather than silently skipping it — restore the file from a known-good commit via `git checkout <rev> -- <path>` before retrying.
  - **Upstream Rotation Checklist (History-Aware):** Scans both current and historical Git commits of affected `.env` files (verifying each historical commit against `<rev>:.segel.toml`) to print the full set of variable names (keys only, never values) and non-env filenames `<name>` could ever have read, reminding the team to rotate those upstream credentials. Any file that fails envelope/context verification (anything other than `age.ErrIncorrectIdentity`) is explicitly surfaced as unverifiable ("rotate all keys in this file") rather than silently omitted.
- `segel recipient list` — prints recipients × environments matrix with explicit `role` (`human` / `ci` / `recovery`).
- `segel rekey [-e <env> | --all] [--force] [--rotate-token] [--recover-token-mismatch] [--confirm-token-recovery] [--yes]`
  - **No spurious re-seals:** Skips any file whose `header.rcpt` already matches `.segel.toml` (unless `--force` or `--rotate-token`), avoiding unnecessary binary Git conflicts.
  - **Automatic `env_token` rotation on removal/change:** Whenever any previously authorized fingerprint in `header.rcpt` is no longer present in `.segel.toml` (e.g., completing a partial-access `remove` or `rotate`), `rekey` **automatically rotates `env_token`** and re-seals all files in that environment so operators never forget `--rotate-token`.
  - **History-verified mixed-token recovery (`--recover-token-mismatch`):** Recovers legitimate auto-merged token skew by verifying every skewed file's `token_id` existed on `HEAD`'s `--first-parent` `.segel.toml` Git history (unconditionally refusing never-committed or side-branch-only tokens, paired with `segel check --range` rejecting transient commit-then-revert `token_id`s), requiring interactive TTY confirmation or explicit `--confirm-token-recovery` (**never** plain `--yes`) before rotating `env_token`.
  - Displays added/removed recipient diff (full-hash comparison, ≥ 16 hex chars shown) and requires TTY confirmation (or `--yes`) whenever recipients change.
- `segel env rename <old> <new>` — cleanly migrates a single-env repo (`default` → `dev`) or renames an environment, re-binding `header.env` across all files atomically.

#### Multi-File Transactional Re-Seal Protocol (All Multi-File Mutations)
1. **Clean-tree precondition:** Refuse if `.segel.toml` or any target `.segel` file has uncommitted Git modifications (`--allow-dirty` to override, with a loud warning that rollback via `git restore` is no longer guaranteed).
2. **Phase 1 (Read & Verify — zero writes):** Validate `.segel.toml`, decrypt **all** target `.segel` files to EOF in memory, verify inner headers + `token_id`, show recipient diff & obtain confirmation. Abort untouched on any error.
3. **Phase 2 (Stage & Verify):** Re-encrypt every target file with a fresh random `age` file key into `<same-dir>/.segel-tmp-<rand>` (`O_CREATE|O_EXCL|O_NOFOLLOW`, `0644`), `fsync`, verify PQC stanzas (and full decrypt-verify if caller remains a recipient); write canonical `.segel.toml.tmp-<rand>` and `fsync`.
4. **Phase 3 (Commit):** Rename all staged `.segel` files into place, rename `.segel.toml.tmp` last, and `fsync` parent directories. Clean up leftover temp files on error. If an I/O error interrupts Phase 3 mid-commit, `segel check` detects the partial state and **`git restore .segel.toml <affected-files>`** followed by re-running the command is the clean, guaranteed rollback path.

### 5.3 Sealing, Editing & Moving Files
- `segel seal <src-path> [-e <env>] [--kind env|file] [--out <path.segel>] [--rm]`
  - Refuses inputs already ending in `.segel` or starting with `age-encryption.org/v1\n` (prevents accidental double-sealing).
  - Auto-infers `--kind`: `env` for `.env`, `.env.*`, `*.env`, else `file` (prints inferred kind).
  - Encrypts using the environment's current `env_token` (requiring decrypt access to an existing env file OR generating a fresh `env_token` if this is the first file in the env — note: **write-only sealing without knowing `env_token` is impossible by design**, which enforces the T6 capability boundary!).
  - `--rm` deletes `<src-path>` only after atomic write + verify-read (refuses `--rm` if caller cannot decrypt the sealed output to verify it).
- `segel edit <file.segel>`
  - Records SHA-256 of `<file.segel>` at decrypt time (**optimistic concurrency**).
  - Creates a private `0700` temp directory (`os.MkdirTemp`) preferring `/dev/shm` → `$XDG_RUNTIME_DIR` → `$TMPDIR` (on macOS, clearly uses per-user `$TMPDIR` backed by FileVault).
  - Writes plaintext to a `0600` file inside that `0700` dir using the original basename (preventing world-readable sibling swap files in `/dev/shm`; note that Vim/Neovim intentionally run with `filetype detection:OFF` under `-u NONE --noplugin` so user ftplugin/syntax/AI-completion scripts never execute on secrets).
  - Parses `$VISUAL`/`$EDITOR` safely into argv (never `sh -c`).
  - **Editor hardening:**
    - For `vim` / `vim.*` / `gvim` / `mvim` / `nvim` / `lvim` / `view` / `vimdiff` / `rvim` / `ex` / `vimx` (and `vi` when symlinked to vim/nvim via `LookPath` + `EvalSymlinks`): injects `-u NONE --noplugin -n -i NONE` (plus `-f` and `-U NONE` for `gvim`/`mvim`, and `-U NONE` for `vim -g`), skipping user `vimrc`/`init.lua` and all plugins (AI autocomplete like Copilot/Codeium/Supermaven, LSPs, session/history plugins), followed by split `--cmd 'silent! set nocompatible backspace=indent,eol,start | silent! set nobackup nowritebackup noswapfile nomodeline | silent! set noundofile | silent! autocmd BufReadPre * setlocal nomodeline'` and `-c 'silent! setlocal nobackup nowritebackup noswapfile nomodeline | silent! setlocal noundofile'` (`nocompatible` runs in its own first segment so switching from Vi-compatible mode never re-enables global `modeline`; `noundofile` sits in its own segment so stripped `vim.tiny` builds cannot abort security options via `E518`; rejects `--` in user editor args; never touches BusyBox `vi` or BSD `nvi`). Operators who intentionally want custom non-plugin keybindings can point `$EDITOR` at a wrapper script (whose basename is outside the Vim family).
    - For GUI / AI IDE / backup-caching editors (`code`, `code-insiders`, `code-oss`, `codium`, `vscodium`, `cursor`, `windsurf`, `positron`, `kiro`, `trae`, `subl`, `sublime_text`, `idea`, `goland`, `webstorm`, `pycharm`, `phpstorm`, `rubymine`, `clion`, `rider`, `rustrover`, `fleet`, `zed`, `atom`, `nvim-qt`, `gedit`, `gnome-text-editor`, `kate`, `emacs`, `emacsclient`, `micro`): warns about local history/hot-exit/backup caches; detects if the editor exits immediately (<500ms, e.g. missing `--wait`) without changes and preserves/prompts rather than silently discarding edits.
  - On exit: re-opens the temp file by path (`O_NOFOLLOW`, supporting atomic-save-by-rename editors). If bytes changed:
    - Validates `.env` grammar if `kind == "env"` (offering re-edit on syntax error).
    - Checks `<file.segel>` SHA-256 on disk has not changed concurrently (if changed by e.g. `git pull`, aborts overwrite, skips deleting the edit buffer, and prints the preserved `0600` buffer path for manual recovery!).
    - Checks for recipient drift vs. `.segel.toml` (confirming before re-sealing if changed).
    - Re-seals atomically.
  - On normal completion, no-op exit, or `SIGINT`/`SIGTERM` (except when explicitly preserved for concurrency recovery above): best-effort zero-overwrites all files inside the `0700` temp dir and removes the directory.
- `segel rm <file.segel>`
  - Cleanly removes a managed `.segel` file from `.segel.toml` and deletes it atomically (clearing `token_id` when removing the last file in an environment).
- `segel mv <old.segel> <new.segel>`
  - Optimistically checks `<old.segel>` hash, decrypts, re-binds `header.path`, stages `<new.segel>` + `.segel.toml`, commits atomically, and removes `<old.segel>`. *(If a user accidentally runs raw `git mv`, decryption fails with an actionable error suggesting `segel mv`.)*
- `segel set <KEY> [-e <env>] [--file <path.segel>] [--stdin [--raw] | --generate <spec> [--overwrite]]` / `segel unset <KEY> [-e <env>] [--file <path.segel>]` / `segel get <KEY> [-e <env>] [--file <path.segel>] [--raw]` *(added in v0.2.0)*
  - `--generate` accepts one spec. `default` means `base64url:32`. `hex:N`, `base64url:N` and `base64:N` use 16–1024 random bytes. `alnum:N` produces 22–1024 uniformly sampled characters. UUID v4 is a 122-bit identifier exception. Segel checks for existing keys (including empty values) before and under lock, then generates in memory using `crypto/rand`. `--overwrite` permits replacement only with generation. It preserves duplicate, drift and pending rekey checks. The confirmation omits the value.
  - **Zero CLI-argument secrets:** Rejects `KEY=VALUE`, extra positional args, or unknown dash-prefixed flags/values on `set` (and invalid keys on `unset`/`get`) without ever echoing the rejected input to stdout/stderr.
  - **Hardened TTY prompt vs `--stdin`:** By default, `set` opens `/dev/tty` directly with `ECHO` disabled for a double-prompt confirmation, detects multi-line pastes via a 30 ms post-`\n` poll, rejects canonical line-buffer truncation (`>= 4095` bytes on Linux, `>= 1023` bytes on BSD/macOS), and unconditionally flushes the kernel TTY input queue (`TCFLSH`/`TIOCFLUSH`) before restoring `ECHO`. `--stdin` refuses TTY stdin (before prompting for key passphrases), trims at most one trailing `\r\n`/`\n` (`--raw` preserves exact bytes), and enforces `--max-size` on both input and combined rewritten payload before sealing.
  - **Layout-preserving & fail-closed:** Preserves comments, blank lines, ordering, BOM, and `export ` prefixes; enforces a built-in `dotenv.Diff` single-change `Op` invariant; refuses `PENDING REKEY` environments and cross-file sibling duplicates; ignores `CI_ENVIRONMENT_NAME` on writes; allows `unset` to remove an accidentally sealed dangerous variable; `get` enforces full AEAD + `CI=true` recipient-drift checks.

### 5.4 Agnostic Consumption (Local Dev & CI)
- **Strict, Zero-Interpolation `.env` Grammar** (shared by `run`, `template`, `export`, `edit`, `diff`, `merge`):
  - UTF-8 (strips optional BOM), handles LF and CRLF, **rejects NUL (`\x00`) bytes**.
  - Lines: blank lines, `#` full-line comments, or `[export ]KEY=VALUE`.
  - Keys: strict `^[A-Za-z_][A-Za-z0-9_]*$`.
  - Values:
    - Single-quoted `'...'`: 100% literal (may span lines; no escapes).
    - Double-quoted `"..."`: supports `\n`, `\r`, `\t`, `\"`, `\\` escapes only (may span lines).
    - Unquoted: trimmed; `#` starts an inline comment only when preceded by whitespace.
  - **Zero interpolation, zero command substitution:** `$FOO`, `${FOO}`, and `$(...)` are treated as literal characters so passwords/bcrypt hashes never silently corrupt and no shell execution can occur.
  - **Rejects duplicate keys** within a single file and across files of the same environment.
  - **Dangerous env-var denylist (best-effort anti-RCE & TLS-trust defense-in-depth):** Enforced on `run` (including `--file-env` names), `template`, `export` and `set` (while read-only `get`, `env check-keys`, `env sync-example`, and `unset` remain usable for inspection/remediation on existing files). Policy: block env vars that execute code or weaken TLS/crypto trust without a reviewable plaintext artifact in the repo — covering shell/interactive/askpass hooks (`BASH_ENV`, `BASHOPTS`, `ENV`, `FPATH`, `HOME`, `IFS`, `PATH`, `PROMPT_COMMAND`, `PS0`/`PS1`/`PS4`, `SHELLOPTS`, `XDG_CONFIG_HOME`, `ZDOTDIR`, `EDITOR`, `VISUAL`, `PAGER`, `MANPAGER`, `LESSOPEN`, `LESSCLOSE`, `BROWSER`, `SUDO_ASKPASS`, `SUDO_EDITOR`, `SYSTEMD_EDITOR`, `SYSTEMD_PAGER`), dynamic linker/glibc/OpenSSL/TLS-trust/resolver overrides (`LD_*`, `DYLD_*`, `GCONV_PATH`, `GLIBC_TUNABLES`, `HOSTALIASES`, `OPENSSL_CONF`, `OPENSSL_ENGINES`, `OPENSSL_MODULES`, `SSLKEYLOGFILE`, `SSL_CERT_FILE`, `SSL_CERT_DIR`, `CURL_CA_BUNDLE`, `CURL_HOME`, `REQUESTS_CA_BUNDLE`, `AWS_CA_BUNDLE`, `PIP_CERT`, `PIP_TRUSTED_HOST`, `PIP_CONFIG_FILE`, `DENO_CERT`, `NODE_EXTRA_CA_CERTS`, `NODE_TLS_REJECT_UNAUTHORIZED`, `PYTHONHTTPSVERIFY`), language runtime & build-tool hooks (`NODE_OPTIONS`, `NODE_PATH`, `npm_config_*` case-insensitive, `PYTHONSTARTUP`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONINSPECT`, `PYTHONUSERBASE`, `PYTHONWARNINGS`, `PYTHONBREAKPOINT`, `PERL5OPT`, `PERL5LIB`, `PERLLIB`, `PERL5DB`, `PHPRC`, `PHP_INI_SCAN_DIR`, `RUBYOPT`, `RUBYLIB`, `LUA_INIT`/`LUA_INIT_*`, `LUA_PATH`/`LUA_PATH_*`, `LUA_CPATH`/`LUA_CPATH_*`, `TCLLIBPATH`, `R_PROFILE_USER`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `CLASSPATH`, `MAVEN_OPTS`, `GRADLE_OPTS`, `SBT_OPTS`, `MAKEFILES`, `MAKEFLAGS`, `GNUMAKEFLAGS`, `CC`, `CXX`, `PKG_CONFIG`, `CGO_CFLAGS`, `CGO_CPPFLAGS`, `CGO_CXXFLAGS`, `CGO_LDFLAGS`, `GOFLAGS`, `GOENV`, `GOTOOLCHAIN`, `GOSUMDB`, `GONOSUMDB`, `GONOSUMCHECK`, `GOINSECURE`, `GOROOT`, `RUSTC`, `RUSTDOC`, `RUSTC_WRAPPER`, `RUSTC_WORKSPACE_WRAPPER`, `RUSTFLAGS`, `CARGO_ENCODED_RUSTFLAGS`, `CARGO_BUILD_RUSTC`, `CARGO_BUILD_RUSTFLAGS`, `CARGO_BUILD_RUSTC_WRAPPER`, `CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER`, `CARGO_TARGET_*_LINKER`, `CARGO_TARGET_*_RUNNER`, `DOTNET_STARTUP_HOOKS`, `CORECLR_*`), Git/SSH hooks (`GIT_CONFIG`, `GIT_CONFIG_*`, `GIT_DIR`, `GIT_WORK_TREE`, `GIT_COMMON_DIR`, `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`, `GIT_EXTERNAL_DIFF`, `GIT_TEMPLATE_DIR`, `GIT_ASKPASS`, `SSH_ASKPASS`, `GIT_PROXY_COMMAND`, `GIT_PAGER`, `GIT_EDITOR`, `GIT_SEQUENCE_EDITOR`, `GIT_SSL_NO_VERIFY`, `GIT_SSL_CAINFO`, `GIT_SSL_CAPATH`), and `SEGEL_*` — unless explicitly allowlisted under `[run] allow_dangerous_env` in reviewable plaintext `.segel.toml`. *(Deliberately not blocked by default: `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY` — they do not execute code, HTTPS proxies see only `CONNECT host:port` while TLS-trust vars are blocked, and authenticated proxy URLs are legitimately stored in CI/corporate `.env` files; likewise `PIP_INDEX_URL`/`UV_INDEX_URL`, `CARGO_TARGET_DIR`, `KUBECONFIG`, and `AWS_CONFIG_FILE` stay allowed.)*
- **Reserved identity variables.** `SEGEL_KEY` and `SEGEL_IDENTITY_FILE` are always prohibited by `set`, `export`, `template` and `run`, including file path variables. `[run].allow_dangerous_env` cannot grant an exception. Use `get` and `unset` to inspect and remove old entries.
- `segel template <template-file|-> [-e <env>] [--file <path.segel>]... [--inject KEY]... (-o <path> [--mode <octal>] [--force] | --stdout)`
  - Parse once and render only after verifying the sealed inputs. `--max-size` bounds the template, aggregate decrypted inputs and rendered output independently. All loaded keys are checked before applying the allowlist. Missing placeholders fail before output. Zero placeholders trigger a warning.
  - `{{ segel.KEY }}` rejects C0, DEL, C1, U+2028 and U+2029. `{{ segel.KEY | encoder }}` accepts `raw`, `json`, `yaml`, `toml`, `url`, `shell`, `dotenv` or `base64`. `{{! segel.KEY }}` emits a literal placeholder. A downstream interpreter can still act on data inserted in a previous pass.
  - Choose one output. `--stdout` warns on a terminal. `-o` authorizes and atomically writes through the same pinned parent directory descriptor (default `0600`). `--force` only bypasses Git tracking and ignore checks. The template itself, managed files, Git metadata, the Segel config directory, active key and sidecar, symlinks and non-regular files remain protected.
- `segel run [-e <env>] [--file <path.segel>...] [--inject KEY]... [--file-env VAR=<path.segel>]... [--no-env] [--allow-disk-temp] [--override] [--strict] [--consume-identity] -- <cmd> [args...]`
  - Decrypts to EOF and validates the selected `kind=env` files in memory. Ordinary `run -e` defaults to all such files in the environment.
  - Checks all loaded entries before selection, including duplicate keys and the dangerous-variable policy. For `run`, sealed entries named `SEGEL_KEY` or `SEGEL_IDENTITY_FILE` are always rejected, including allowlisted entries. Both names are stripped from the inherited environment.
  - Without `--inject`, all sealed keys participate in the merge. Each repeated `--inject KEY` selects one exact, case-sensitive name. Invalid, reserved or duplicate names fail before identity loading (exit 2). Missing names fail before shadow checks (exit 1), even if inherited. Empty values are present. Only selected keys participate in shadow checks and overrides. Unselected inherited variables remain in the child environment.
  - Precedence: existing process env (`os.LookupEnv`, including empty `""`) wins unless `--override` is passed. Prints shadowed key names (never values) to stderr; under `--strict` (**default when `CI=true` or `CI=1`**, disabled if `--override` is explicitly passed), fails closed on shadowed keys so stale GitLab CI dashboard variables cannot silently override sealed secrets.
  - `--consume-identity` requires a disposable regular `SEGEL_IDENTITY_FILE`. Pure flag-syntax errors occur before identity validation and can leave it intact. After validation, Segel attempts cleanup on errors and requires successful overwrite and unlink before launching either kind of child. Arrange independent runner cleanup.
  - Without `--file-env`, restore the original `RLIMIT_CORE` after wiping key buffers and replace Segel via `syscall.Exec`.
  - `--file-env` requires managed `kind=file` inputs in one environment. With no `-e`, `--file` or `--inject`, this skips sealed variables even if `SEGEL_ENV` is set. `--no-env` makes that choice explicit with `-e` and conflicts with `--file` and `--inject`. Reject collisions with all loaded sealed names and require `--override` for inherited path variables. The aggregate input budget covers both kinds.
  - Supervision requires successful startup hardening and PID other than 1 (use `docker run --init` or `tini`). Resolve the command before materializing plaintext. Use a private `0700` directory outside the checkout, with `0400` files. Linux verifies tmpfs or ramfs by descriptor. Unverified storage warns and requires `--allow-disk-temp` in CI, including macOS.
  - Without a controlling terminal, Segel forwards signals to the child's process group. With a shared foreground terminal it absorbs `SIGINT` and `SIGQUIT` to avoid duplicate delivery, including when sent directly to Segel. Initially ignored signals stay ignored. A child killed by a signal yields `128 + signal number` after cleanup.
  - Cleanup uses retained descriptors to overwrite the bytes written, truncate and sync, then verifies device and inode before unlinking each file and its directory. Cleanup failures or anomalies turn success into exit 1. Otherwise preserve the child's nonzero status and warn.
- `segel export [-e <env>] [--format dotenv|shell|json] [-o <path>] [--force]`
  - `--format dotenv`: single-quotes values (`'...'`) when no `'` or `\r` is present (preventing Docker Compose `$` interpolation bugs!); if a value contains `'` or `\r`, falls back to double-quoting with `\"`/`\\`/`\n`/`\r` escapes (and warns to stderr if `$` is also present, since Docker Compose interpolates `$` in double-quoted `.env` values).
  - `--format shell`: emits `export KEY='...'` with strict POSIX `'` → `'\''` escaping.
  - `--format json`: emits flat JSON object.
  - With `-o <path>`: writes atomically (`0600`); **refuses any path inside the Git repo that is tracked OR not matched by `.gitignore`** (`git check-ignore -q`), unless `--force`.
- `segel decrypt <file.segel> [-o <path>] [--mode <octal>] [--force]`
  - Decrypts to EOF and validates inner header before writing a single byte.
  - With `-o <path>`: atomic write (`0600` default; `--mode` clamped to non-setuid/non-world-writable bits); refuses any path inside the Git repo that is tracked OR not gitignored unless `--force`.
- `segel diff <file.segel> [rev1 [rev2]] [--values] [--text]`
  - Defaults to `HEAD` vs. working tree (supports MR review via `segel diff .env.prod.segel origin/main`). Each historical revision `<rev>` verifies `header.env_token` against `<rev>:.segel.toml` so diffs work cleanly across offboarding/token-rotation MRs.
  - **Safe by default:** For `kind == "env"`, prints **key names only** (added/removed/modified variable names — never secret values!) unless `--values` is explicitly passed. For `kind == "file"`, prints SHA-256 + byte-size delta unless `--text` is passed.
- `segel merge <file.segel>`
  - Explicit conflict resolver (no silent Git merge drivers).
  - **Precondition:** Requires `.segel.toml` itself to be conflict-free and resolved first, and fails closed if more than one Git conflict head file (`MERGE_HEAD`, `REBASE_HEAD`, `CHERRY_PICK_HEAD`, `REVERT_HEAD`) exists simultaneously.
  - Reads Git conflict stages `:1:` (base), `:2:` (ours), `:3:` (theirs) directly from the Git index into memory, decrypts to EOF, and verifies each stage's `header.env_token` against its respective commit's `.segel.toml` (`merge-base`/`HEAD`/`MERGE_HEAD` for merges, `<pick>^1`/`HEAD`/`<pick>` for rebase/cherry-pick, `REVERT_HEAD`/`HEAD`/`REVERT_HEAD^1` for revert) so merges work cleanly across token rotations.
  - For `kind == "env"`: performs a **structured key-value 3-way merge** — auto-merges disjoint key edits cleanly; on true same-key collisions, opens conflict markers inside the hardened `segel edit` tmpfs editor and refuses to seal until `.env` validation passes (conflict markers can never be sealed).
  - For `kind == "file"`: offers `--ours`, `--theirs`, or hardened tmpfs 3-way text merge (which likewise rejects unresolved `<<<<<<<`/`=======`/`>>>>>>>` conflict markers before sealing).
  - Re-seals atomically with the resolved `.segel.toml`'s current `env_token` and recipients, and stages the resolved file (`git add`).
- `segel env check-keys [-e <env> | --all] [--against <path>] [--strict]` *(added in v0.2.0)*
  - Compares declared key names in `<repoRoot>/.env.example` (read via no-follow regular-file I/O) against sealed `kind=env` files without ever printing secret values. Missing keys exit 1; extra keys warn (exit 0) or fail under `--strict` (exit 1). `--all` determines accessible environments upfront by fingerprint intersection against `.segel.toml`, prints skipped environments to stderr, and fails closed (exit 3) if an accessible environment is tampered or if 0 environments are accessible.
- `segel env sync-example [-e <env>] [-o <path>]` *(added in v0.2.0)*
  - Updates `<repoRoot>/.env.example` (mode `0644`, atomic `os.Root` write) using **key names only** — never copies comments or values from encrypted `.segel` files. Enforces an inverse safety contract: `-o` must be listed in `[check].allow_plaintext` (default `[".env.example"]`), cannot target `.git/`, `*.segel`, config files, managed counterparts, symlinks, or non-regular files, and refuses to proceed if either the existing or resulting example file contains private key markers.
- `segel completion bash|zsh|fish` *(added in v0.2.0)*
  - Emits 100% static shell completion scripts with zero dynamic `__complete` hooks or `compgen -W "$(...)"` command substitutions (eliminating TAB-completion command injection in untrusted repositories).

### 5.5 Fail-Closed Git Hook & CI Verification (`segel check`)

**Recovery drills.** `segel -i FILE check --recovery -e ENV` pins the commit resolved from HEAD for the tree, attributes, configuration, sealed blobs and success receipt. It requires an explicit regular identity file, strict permissions even in CI, and the recovery role for the matching recipient in that environment. It rejects empty environments, staged/range checks and base comparisons. All snapshot checks and full decryption checks must pass, including exact recipient matching for every file. The receipt identifies the environment, commit and number of files. It proves access to those files at that revision. Backup custody, freshness of the checkout and recording the drill remain operational responsibilities.
- `segel hook install` — installs pre-commit hook (respecting `core.hooksPath`, never silently clobbering existing hooks) running `segel check --staged`.
- `segel check [--staged | --all | --range <base>..HEAD] [--base <sha>] [--decrypt -e <env>]`
  - **Index/Git-object accuracy (zero TOCTOU):**
    - `--staged`: reads `.segel.toml`, `.gitattributes`, and every staged/tracked blob strictly from the **Git index** (`git ls-files --stage` / `git cat-file --batch`), never from working-tree files.
    - `--all`: scans the full tree at `HEAD` (fails cleanly with an actionable error on an unborn `HEAD`).
    - `--range <base>..HEAD`: scans **every blob introduced in every commit** in the range, catching plaintext secrets added in commit 1 and deleted in commit 2 before a non-squash merge. **Fails hard** if `<base>` is missing from the local Git graph (e.g., shallow clone without `GIT_DEPTH: 0`).
  - **Enforced checks (all fail-closed):**
    1. **Config & policy invariants:** Valid `.segel.toml`, valid `repo_id`, valid `token_id` iff `len(files) > 0`, all recipients valid `age1pq1...` with no duplicate canonical public keys, non-empty env recipient lists, valid unique paths, exact-path-only `allow_plaintext`.
    2. **Keyless sealed-file PQC structure check:** Using `age.ExtractHeader` + a stub `age.Identity` passed to `age.DecryptHeader` (recording stanzas and returning `age.ErrIncorrectIdentity`, zero `internal/format` imports), verifies every declared `.segel` file parses cleanly, has **ONLY** `mlkem768x25519` stanzas (`1..256` stanzas, `len(Args) == 1`, strict base64 decoded `enc` == 1120 bytes, `len(Body) == 32` bytes, zero `scrypt`/classical/GREASE stanzas), has stanza count matching declared env recipient count, and has post-header STREAM payload ≥ 100 bytes.
    3. **No orphan `*.segel` files:** Fails if any tracked/staged `*.segel` file is not declared in `.segel.toml`.
    4. **No Git symlinks:** Fails if `.segel.toml`, `.gitattributes`, any managed `.segel` file, or any ancestor path component has Git mode `120000`.
    5. **Unsealed counterpart block (non-exemptible):** Fails if the plaintext twin of any managed file (e.g., `.env.prod` for `.env.prod.segel`) is staged/tracked/introduced.
    6. **Plaintext secret denylist & content scan:**
       - Denylisted filenames (unless exact-matched in `allow_plaintext`): `.env`, `.env.*`, `*.env` (excluding `*.segel`), `*.key`, `*.p12`, `*.pfx`, `id_ed25519`, `id_rsa`; for `*.pem`, fails unless the file consists *solely* of public `CERTIFICATE` / `PUBLIC KEY` PEM blocks.
       - Content markers (non-exemptible, even in `allow_plaintext`): `-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY( BLOCK)?-----` (matches PKCS#8, RSA, EC, OPENSSH, DSA, PGP) and `AGE-SECRET-KEY-` tokens validated via `filippo.io/age`'s own `ParseHybridIdentity` / `ParseX25519Identity` (zero false positives on docs referencing prefix examples).
    7. **Git safety config & bus-factor warning:** Requires `*.segel binary` in `.gitattributes`. Emits a non-fatal warning if any environment has **fewer than 2 non-CI recipients** (`role != "ci"`, counting both `human` and offline `recovery` keys).
    8. **Config security-diff notice (`--base <sha>`):** Prints a clear summary of any changes to `[recipients]`, `[environments.*.recipients]`, `[environments.*.files]`, `token_id`, `allow_plaintext`, or `allow_dangerous_env` since `<base>` for MR visibility.
    9. **Key-bearing full integrity check (`--decrypt -e <env>`):** Used in deploy CI jobs that hold an env key to cryptographically verify `age` AEAD EOF, `repo_id`, `env`, `path`, `token_id`, and exact `rcpt` fingerprint match against `.segel.toml`.

---

## 6. GitLab CI/CD Integration

### Choosing CI Key Delivery Mode
1. **Standard Default — `SEGEL_KEY` (Type: Variable, Protected: Yes, Masked: Yes, Hidden: Yes, Environment scope: `prod`):**
   - Convenient for multiple commands. Restrict the entire job to trusted code. Masking can reduce accidental exposure in logs, and the job environment still contains the key.
2. **Hardened Single-Command Mode — `SEGEL_IDENTITY_FILE` (Type: File, Protected: Yes, Environment scope: `prod`) + `segel run --consume-identity`:**
   - Use a disposable key file for a trusted deploy. After validating the identity source, Segel attempts cleanup on pre-execution errors and requires successful cleanup before launching the command. Earlier errors can leave the file in place. Arrange independent cleanup of the runner workspace and any other copies.

### `.gitlab-ci.yml` Template
```yaml
variables:
  SEGEL_VERSION: "v0.4.0"
  SEGEL_SHA256: "<pinned-sha256-of-linux-amd64-binary>"

.install-segel: &install-segel
  - curl -fsSL -o /usr/local/bin/segel "https://github.com/kairxa/segel/releases/download/${SEGEL_VERSION}/segel_${SEGEL_VERSION}_linux_amd64"
  - echo "${SEGEL_SHA256}  /usr/local/bin/segel" | sha256sum -c -
  - chmod 0755 /usr/local/bin/segel

secret-guard:
  stage: test
  variables:
    GIT_DEPTH: 0 # Required so --range has full MR commit history
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    - *install-segel
    - segel check --all
    - |
      if [ -n "${CI_MERGE_REQUEST_DIFF_BASE_SHA:-}" ]; then
        segel check --range "${CI_MERGE_REQUEST_DIFF_BASE_SHA}..HEAD" --base "${CI_MERGE_REQUEST_DIFF_BASE_SHA}"
      fi

deploy-prod:
  stage: deploy
  environment:
    name: prod
  rules:
    - if: '$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH && $CI_COMMIT_REF_PROTECTED == "true"'
  script:
    - *install-segel
    - segel check --all --decrypt -e prod
    - segel run -e prod --file-env APP_CERT=secrets/prod-tls.pem.segel -- ./scripts/deploy.sh
```

*(Recommended GitLab repo hygiene: protect `main`, require pipeline success before merge, and protect `.segel.toml`, `.gitlab-ci.yml`, and `*prod*.segel` with `CODEOWNERS`. Note: mandatory Code Owner approvals and enforced pipeline execution policies are GitLab Premium/Ultimate features; on GitLab Free, rely on protected branches + MR review discipline + `segel diff .env.prod.segel origin/main` before approving prod changes.)*

---

## 7. Threat Model & Honest Security Boundaries

Trace a secret from its author to the process that uses it. A Git reader sees encrypted files and public metadata. A recipient can read every value sealed to their key. A command gets the selected values plus its inherited environment, and can log or forward them. Deploy only reviewed revisions on trusted machines. The environment token cannot prove who authored a change or whether a checkout is the latest one.

For example, a test suite that needs only `DB_URL` can use `segel run -e dev --strict --inject DB_URL -- go test ./...`. Verify this with synthetic values, including an unrelated key that should stay out of the child environment. For stronger separation, use different keys and execution environments. See [OWASP's threat modelling overview](https://owasp.org/www-community/Threat_Modeling) and [secrets management guidance](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html).

| # | Threat / Failure Mode | Mitigation in Segel | Residual Risk / Boundary |
|---|---|---|---|
| T1 | **Harvest-now, decrypt-later (quantum computer)** on leaked Git repo/backups | Hybrid `ML-KEM-768 + X25519` (`age1pq1...`) hardcoded in v1; both `segel check` and every local `crypto.Open`/`OpenToFile` decrypt path reject all non-`mlkem768x25519` stanzas, classical keys, and outer/inner stanza-count mismatches. | Relies on ML-KEM-768 or X25519 holding and `age`'s 128-bit file key resistance under NIST `MAXDEPTH` (~Category 1 overall). |
| T2 | **Accidental plaintext commit** (`.env`, private key, unsealed export, commit-then-delete) | Ciphertext-at-rest; `.gitignore` blocks `.env.*` (`!*.segel`); `export -o`/`decrypt -o`/`template -o` refuse untracked-unignored repo paths; `segel check --staged` reads Git index; CI `segel check --range` scans every commit blob in MR history. | Bypassing local hook (`--no-verify`) still pushes plaintext objects to remote MR branch until CI rejects it; any pushed plaintext must be rotated upstream. |
| T3 | **Offboarded developer retains access** | `segel recipient remove` rotates file keys and the environment token for environments it can rekey and prints a Git-history-aware upstream rotation checklist. | Removed dev can still decrypt **historical Git commits** they previously had access to; rotating upstream credentials (DB/API keys) is mandatory. |
| T4 | **Cross-repo / cross-env / file-swap replay** | Inner authenticated `SEGEL-V1` header binds `repo_id`, `env`, `path`, and `kind`; decrypt-to-EOF fails closed on any mismatch. | Requires `segel` (not raw `age -d`) to verify context binding. |
| T5 | **Silent recipient swap / sneaky `.segel.toml` edit** | Inner authenticated `rcpt` fingerprints verified on every re-seal (interactive diff confirmation) and checked in CI with `segel check --all --decrypt -e <env>`; `segel check --base` flags config diffs. | Relies on keyholders reviewing the re-seal diff prompt rather than passing `--yes` blindly. |
| T6 | **Non-keyholder forges `.env.prod.segel` or injects RCE env vars** | `env_token` / `token_id` commitment prevents anyone without `prod` read access from forging a valid `.env.prod.segel` without visibly mutating `token_id` in `.segel.toml` (and `segel check --range` rejects transient commit-then-revert `token_id`s); every decrypt path enforces PQ-only stanzas and outer/inner `rcpt` stanza-count parity (blocking added stealth stanzas); `segel run`/`export`/`set`/`template` block RCE and TLS-trust env vars (`LD_PRELOAD`, `NODE_OPTIONS`, `OPENSSL_MODULES`, `MAKEFLAGS`, `CURL_CA_BUNDLE`, etc.) unless allowlisted in `.segel.toml`; reviewers run `segel diff .env.prod.segel origin/main` before approving MRs. | Review executable configuration such as `KUBECONFIG` and `AWS_CONFIG_FILE` as code. These allowed path variables may point to files that instruct a consumer to run other programs. A rogue *existing* `prod` keyholder with branch write access can still modify `prod` secrets or substitute a recipient stanza (`N−1` legitimate + 1 attacker while keeping `len(rcpt) == N`, detected when the displaced recipient gets `NoIdentityMatchError`; addressed via MR reviews, GitLab branch protection, and optional Git commit signing; sender signatures deferred to v2). Additionally, a *recently removed* keyholder still knows the pre-rotation `env_token` and could craft a skewed file that triggers a loud warning during `--recover-token-mismatch` (mitigated by author/commit verification during TTY recovery review and branch protection). |
| T7 | **Application or test logs credentials** | `run` strips its identity variables. `--inject` limits which sealed variables are merged or made available to a trusted template. `--no-env` skips sealed variables with temporary files. `--consume-identity` removes a disposable file before launch. | A command can copy its files or disclose its environment. A downstream parser may interpret substituted values as instructions (second-stage template injection). Rendered output requires independent cleanup. Isolate untrusted code from credentials. The parent job can still hold the identity in `SEGEL_KEY`. Other key copies and crash reports remain sensitive. |
| T8 | **Temporary plaintext during `edit` or `run --file-env`** | Private `0700` temp dir in `/dev/shm` → `$XDG_RUNTIME_DIR` → `$TMPDIR`; `vim`/`nvim` run with `-u NONE --noplugin -n -i NONE` (plus `-U NONE` on `gvim`/`mvim`/`vim -g`), blocking init scripts, AI autocomplete plugins, LSPs, swap, undo, shada, and modelines; expanded GUI/IDE/Emacs warnings + immediate-exit detection; best-effort overwrite & unlink on exit/signals. Supervised files use retained descriptors and synchronous cleanup. | Linux tmpfs pages may reach swap. Overwriting is best effort on copy-on-write filesystems such as APFS and btrfs. Use FileVault or equivalent encryption. Abrupt supervisor `SIGKILL` can leave plaintext behind. `doctor` flags owned directories with dead supervisor PIDs for manual cleanup. |
| T9 | **Bus factor = 1 (lost laptop locks out `prod`)** | `segel check` warns when any environment has < 2 non-CI recipients; docs prescribe an offline `recovery` PQ key in a team password vault/safe. | Operational discipline to generate and safely store the offline recovery key. |
| T10 | **Local developer laptop theft** | Optional `--passphrase` (`age` scrypt work factor 18) encrypts `identity.key` at rest, paired with OS full-disk encryption; split identities (unencrypted default `identity.key` for `dev`/`staging` + passphrase-protected `-i ~/.config/segel/prod.key` scoped to `prod`) isolate high-value environments without sacrificing daily dev ergonomics. | Unencrypted `0600` keyfile trades at-rest passphrase protection for zero-prompt ergonomics (explicit user choice). |
| T11 | **CLI/TTY secret leaks (`set`, paste overflow, shell completion RCE)** | `segel set` rejects `KEY=VAL`/extra/flag secrets without echoing them, flushes `/dev/tty` input before restoring `ECHO`, guards against silent `ICANON` truncation (`4095` Linux / `1023` BSD), and refuses `--stdin` on a TTY; `--generate` never prints its value. `segel completion` uses static candidates without command substitution. Split-key trust requires explicit terminal approval even with `--yes`. `ghcr.io/kairxa/segel` ships a minimal `FROM scratch` (`USER 65532:65532`) image built from attested static binaries with post-push multi-arch SHA-256 smoke tests and OCI digest provenance attestation. | Pasting a secret into a shell *command line* before invoking `segel` is outside `segel`'s control; use the hidden TTY prompt, `--stdin` or `--generate`. Local approval binds public metadata and a path. An attacker who clones a repository with matching `repo_id` and recipient metadata into that trusted path may reuse the approval. |
