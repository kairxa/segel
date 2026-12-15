# Segel — Implementation Plan (v2.2)

> **Status:** Approved Implementation Plan (Segel Council Mode 2 written sign-off: Opus 9.2/10, Neon 9.5/10 — `ready to build`)
> **Design Spec:** [DESIGN.md](DESIGN.md) (synced with Go 1.26 / `os.Root` / `age.ExtractHeader` findings)
> **License:** MIT (clean-room Go; `THIRD_PARTY_LICENSES` generated from `go list -m all` / `go version -m` including `filippo.io/age`, `hpke`, `edwards25519`, `nistec`, `x/*`, `toml`, `pflag`)
> **Go Toolchain:** Go 1.26.1 installed; **`go 1.25.0` minimum** (`filippo.io/age v1.4.0` requires `go 1.25.0`, and `os.Root.Rename`/`MkdirAll`/`Link`/`RemoveAll` were added in Go 1.25), pure Go, `CGO_ENABLED=0`

---

## 1. Verified Pre-Implementation Spike Results (`filippo.io/age v1.4.0` & Go 1.26.1 stdlib)

| Assumption | Verified Empirical Behavior | Implementation Consequence |
|---|---|---|
| Exact PQ module & Go floor | `filippo.io/age v1.4.0` requires `go 1.25.0`, pulls `filippo.io/hpke v0.4.0`, `filippo.io/edwards25519 v1.2.0`, `filippo.io/nistec v0.0.4`, `golang.org/x/crypto v0.55.0`, `golang.org/x/sys v0.47.0`. | Pin `go 1.25.0` and `filippo.io/age v1.4.0`; generate `THIRD_PARTY_LICENSES` from `go list -m all`. |
| PQ key formats & sizes | `HybridIdentity.String()`: `AGE-SECRET-KEY-PQ-1...` (77 chars, single-line uppercase Bech32). `HybridRecipient.String()`: `age1pq1...` (**1,959 chars**, lowercase only; uppercase rejected). | Single-line secret key fits GitLab Masked variables cleanly. Never dump raw 1,959-char pubkeys into CLI tables/diffs — display canonical `sha256:` fingerprints (≥16 hex chars). |
| Stanza format & GREASE | Encrypting to `N` `HybridRecipient`s emits **exact `N` stanzas** (zero GREASE stanzas). Every stanza: `Type == "mlkem768x25519"`, `len(Args) == 1`, `base64.RawStdEncoding.Strict().DecodeString(Args[0])` == `1120` bytes, `len(Body) == 32`. | Stub `age.Identity` + strict base64 enforces exact stanza count == env recipient count with zero false positives. |
| Header extraction API | `filippo.io/age v1.4.0` exports `age.ExtractHeader(io.Reader)` (`age.go:405`). | Use `age.ExtractHeader` + `bytes.Equal(data[:len(hdr)], hdr)` instead of a hand-rolled line walker. |
| Empty STREAM payload & floor | 0-byte payload produces `32` post-header bytes (16B nonce + 16B Poly1305 tag). Minimum valid `SEGEL-V1` header + STREAM overhead is ~282 bytes. | Enforce `len(data) - len(extractedHeader) >= 100` (deliberately tightened over early draft's 45-byte floor, with wide margin below 282). |
| `age` CLI scrypt interop | Verified in `age@v1.4.0/cmd/age/parse.go:191-218`: `age -d -i` natively unwraps binary and armored scrypt-encrypted identities. `age.Decrypt` itself does NOT unarmor — callers must wrap armored input in `filippo.io/age/armor.NewReader`. | `identity.go` wraps `-----BEGIN AGE ENCRYPTED FILE-----` inputs in `armor.NewReader`; `identity.key` + `identity.pub` sidecar is 100% `age v1.4.0` CLI compatible. |
| `os.Root` symlink behavior | Verified in Go stdlib `os/root_unix.go`: `os.Root` prevents escaping root, **but follows in-root symlinks even if `O_NOFOLLOW` is passed** (except `O_CREATE|O_EXCL`). | Use `os.Root` for escape-confinement (`Rename`/`MkdirAll`/`Link`/`Remove`) AND `unix.Openat` per-component `O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC` + `root.Lstat`/fd `fstat` for true no-follow guarantees. |

### Direct Go Dependencies (5 total, all MIT / BSD-3-Clause, zero CGO)
1. `filippo.io/age v1.4.0` (BSD-3-Clause)
2. `golang.org/x/sys` (BSD-3-Clause) — `unix.Openat`, `Flock`, `Getrlimit`/`Setrlimit`, `Prctl`, `F_FULLFSYNC`
3. `golang.org/x/term` (BSD-3-Clause) — `/dev/tty` passphrase prompt + echo restore on `SIGINT`
4. `github.com/BurntSushi/toml` (MIT, zero transitive deps) — `.segel.toml` decoding with `len(md.Undecoded()) == 0`
5. `github.com/spf13/pflag` (BSD-3-Clause, zero transitive deps) — POSIX flags per subcommand + `SetInterspersed(false)` on `segel run`

**Minimum Git Version:** Git ≥ 2.24 (`--end-of-options`; `check-attr --source` uses Git ≥ 2.40 with automatic last-match-wins fallback on older Git).

---

## 2. Repository & Package Architecture

```text
segel/
├── cmd/segel/
│   └── main.go                  # Entry point, HardenProcess(), stable exit codes (0/1/2/3)
├── internal/
│   ├── proc/
│   │   ├── harden_linux.go      # Lower soft RLIMIT_CORE=0 (preserve Max) + PR_SET_DUMPABLE=0; RestoreCoreLimit()
│   │   ├── harden_other.go      # Lower soft RLIMIT_CORE=0 (preserve Max) on macOS/BSD; RestoreCoreLimit()
│   │   └── exec_unix.go         # exec.LookPath + syscall.Exec (with ErrDot & 126/127 exit-code handling)
│   ├── crypto/
│   │   ├── envelope.go          # SEGEL-V1 strict canonical JSON framing, Seal, Open (io.Reader, 16MiB), OpenToFile (io.Reader), VerifyContext
│   │   ├── inspect.go           # age.ExtractHeader + stub age.Identity strict-base64 PQC stanza inspection
│   │   ├── identity.go          # Keygen, PubPathForKey, scrypt wrap/unwrap (wf 18, max 22, armor.NewReader), /dev/fd/ regex, perms
│   │   └── leakscan.go          # Case-insensitive AGE-SECRET-KEY- validated via age.Parse*Identity + PEM private-key regex
│   ├── config/
│   │   ├── schema.go            # Config, RecipientEntry (strict UnmarshalTOML), EnvConfig, RunConfig, CheckConfig
│   │   ├── validate.go          # All invariants: repo_id, token_id iff len(files)>0, unique canonical pubkeys/paths, UTF-8, allow_dangerous_env regex
│   │   ├── serialize.go         # Deterministic sorted canonical TOML writer
│   │   ├── diff.go              # SecurityDiff for `segel check --base <sha>`
│   │   └── root.go              # FindRepoRoot (walk up for .segel.toml) + VerifyGitToplevelMatch
│   ├── dotenv/
│   │   ├── parser.go            # Strict zero-interpolation UTF-8 parser (BOM, CRLF, NUL-reject, dup-reject, value-redacted errors)
│   │   ├── denylist.go          # Dangerous env-var exact + prefix denylist (LD_*, DYLD_*, GIT_CONFIG_*, etc.)
│   │   ├── format.go            # FormatDotenv (round-trip safe single/double-quote + $ warning), FormatShell, FormatJSON
│   │   ├── diff.go              # Key-level & value-level diffs
│   │   └── merge.go             # Layout-preserving 3-way key-value merge (preserves comments/order from ours) + conflict rendering
│   ├── fsutil/
│   │   ├── root.go              # Go 1.25 os.Root + per-component unix.Openat(O_NOFOLLOW) reads/writes, WriteAtomicRoot, MoveNoClobberRoot, SyncDir
│   │   ├── lock.go              # Advisory flock on stable `<git-common-dir>/segel.lock` (never renamed/unlinked; fstat-vs-stat fallback outside Git)
│   │   ├── atomic.go            # WriteAtomicExternal (O_CREATE|O_EXCL|O_NOFOLLOW + fsync + rename + dir fsync)
│   │   ├── sync_darwin.go       # F_FULLFSYNC helper on macOS
│   │   ├── sync_other.go        # Standard fsync on Linux/other Unix
│   │   └── tempdir.go           # SecureTempDir (/dev/shm -> XDG_RUNTIME_DIR -> TMPDIR, 0700), WipeAndRemoveDir (clear() best-effort)
│   ├── git/
│   │   ├── git.go               # Zero-shell git runner: preserves GIT_INDEX_FILE/GIT_DIR/GIT_WORK_TREE; sets LC_ALL=C, GIT_TERMINAL_PROMPT=0, GIT_OPTIONAL_LOCKS=0, GIT_NO_REPLACE_OBJECTS=1, -c core.fsmonitor=false; always uses --end-of-options / --
│   │   ├── index.go             # IndexEntries (`ls-files --stage -z`, detects stage!=0 & skips 160000), TreeEntries (`ls-tree -r -z`), ReadBlobsBatch (`cat-file --batch` w/ writer goroutine + bufio.Reader + SHA-1/SHA-256 OIDs)
│   │   ├── history.go           # RangeCommits (`rev-parse --is-shallow-repository`, single-process `git log --raw -z --no-renames -m --root`), FileCommitHistory, ReadFileAtRev
│   │   ├── merge.go             # ResolveMergeState (MERGE_HEAD / REBASE_HEAD / CHERRY_PICK_HEAD / REVERT_HEAD; fail closed if >1 head file exists, octopus/criss-cross/missing-head; 2-stage conflicts)
│   │   ├── attr.go              # `.gitattributes` check via `git check-attr -z --cached` / `--source=HEAD` (with last-match-wins fallback for Git < 2.40)
│   │   └── safety.go            # IsTrackedOrUnignored (EvalSymlinks on both repoRoot & dest ancestor; outside repo skips git; check-ignore exit 128 fails), DirtyPaths (handles unborn HEAD), HooksDir
│   ├── check/
│   │   ├── check.go             # BlobSource (Index / Tree / Range) + streaming bounded-memory scanner + all 9 fail-closed checks
│   │   └── pem.go               # encoding/pem public-only validator (>=1 block, explicit public types, only whitespace/# comments outside)
│   ├── tx/
│   │   └── reseal.go            # Repo lock + 3-phase staged commit, partial-access pending-rekey, auto-env_token rotation, --recover-token-mismatch
│   ├── editor/
│   │   └── editor.go            # Quote-aware argv split, vim/nvim/gvim/mvim hardening (never plain vi), injectable clock for <500ms guard, signal cleanup
│   └── cli/
│       ├── app.go               # Subcommand router, shared global flags before/after subcommand (--identity, --max-size, --yes, --strict-perms), CI env parser (true/1), exit code contract
│       ├── cmd_keys.go          # keygen (--passphrase, --ci, --stdout), pubkey, key protect/unprotect
│       ├── cmd_init.go          # init (--single, --envs), status, hook install
│       ├── cmd_recipient.go     # recipient add/remove/rotate/list, rekey (--force, --rotate-token, --recover-token-mismatch, --confirm-token-recovery), env rename
│       ├── cmd_files.go         # seal (--rm), rm, edit, mv, decrypt (--mode), diff, merge (--ours, --theirs)
│       ├── cmd_run.go           # run (--file StringArrayVar, --override, --strict, --consume-identity), export (--format, -o)
│       └── cmd_check.go         # check (--staged, --all, --range, --base, --decrypt -e)
├── go.mod
├── go.sum
├── LICENSE                      # MIT
├── THIRD_PARTY_LICENSES         # Generated from `go list -m all`
├── README.md
├── DESIGN.md
└── PLAN.md
```

### Stable Exit-Code Contract
- `0`: success
- `1`: operational / `segel check` failure / validation failure
- `2`: CLI usage / flag syntax error
- `3`: cryptographic / authentication / context-verification / identity-permission failure
- `126` / `127`: `segel run` target command not executable / not found (POSIX standard)

---

## 3. Concrete Data Structures, Syscall/Git Rules & Edge Cases

### 3.1 `internal/crypto`
- **Inner Envelope (`SEGEL-V1`) & Strict Canonical JSON Check:**
  ```go
  type Header struct {
      RepoID   string   `json:"repo_id"`
      Env      string   `json:"env"`
      Path     string   `json:"path"`
      Kind     Kind     `json:"kind"`
      EnvToken string   `json:"env_token"` // 64 lowercase hex chars (32 random bytes)
      Rcpt     []string `json:"rcpt"`      // sorted, unique "sha256:<64-hex>" of canonical lowercase age1pq1...
  }
  ```
  - On `Open` / `OpenToFile`, parse `SEGEL-V1 <rawJSON>\n` with `DisallowUnknownFields()`, assert a second `dec.Decode` returns `io.EOF`, validate exact field formats (`repo_id` 32 lowercase hex, `env_token` 64 lowercase hex, sorted unique `rcpt`, valid UTF-8), AND assert **`bytes.Equal(canonicalMarshal(hdr), rawJSON)`** — rejecting case-variant JSON keys, duplicate JSON keys, extra whitespace, or unsorted `rcpt` in one stroke!
- **Universal Decrypt-to-EOF & Bounded Streaming (`DefaultMaxPayloadBytes = 16 MiB` everywhere):**
  - `Open(r io.Reader, id *age.HybridIdentity, maxPayloadBytes int64) (*SealedFile, error)`:
    - Streams `r` directly into `age.Decrypt(r, id)` (caller passes `*os.File` or bounded reader, never unbounded `ReadFile`).
    - Reads the header line strictly capped at `MaxHeaderBytes` (64 KiB) via a dedicated `bufio.Reader` / `LimitReader`.
    - Reads the post-`\n` payload strictly capped at `maxPayloadBytes` (`io.LimitReader(br, maxPayloadBytes+1)` — overflow-safe) until **`io.EOF` with `err == nil`**! Fails closed if `len(payload) > maxPayloadBytes` or any STREAM error occurs.
  - `OpenToFile(r io.Reader, id *age.HybridIdentity, expected ExpectedContext, destPath string, perm os.FileMode, maxPayloadBytes int64) (*Header, RcptDiff, error)`:
    - If `maxPayloadBytes <= DefaultMaxPayloadBytes` (16 MiB): uses `Open`, verifies header/context, then writes via `WriteAtomicExternal`.
    - If `maxPayloadBytes > DefaultMaxPayloadBytes`: reads & verifies the `SEGEL-V1` header line in memory first, creates a `0600` temp file (`O_CREATE|O_EXCL|O_NOFOLLOW`) in `filepath.Dir(destPath)`, streams **only post-`\n` payload bytes** via `io.LimitReader(br, maxPayloadBytes+1)` into the temp file, requires verified `io.EOF` AND `written <= maxPayloadBytes` (unlinking temp file on ANY error or overflow!), then calls `f.Chmod(perm)`, `f.Sync()`, `f.Close()`, `os.Rename`, and `SyncDir`.
  - **Every** decrypting code path — including `seal`'s non-first-file `env_token` lookup — calls `Open` or `OpenToFile`.
- **Keyless Header Inspection (`InspectCiphertext(r io.Reader, totalSize int64)` — Bounded Memory):**
  1. Reads only a bounded prefix (`MaxAgeHeaderBytes = 512 KiB`, sufficient for >300 PQ recipients; rejects headers > 512 KiB so a 2 GiB `.segel` blob never OOMs CI!). Require binary prefix `"age-encryption.org/v1\n"` (reject armored/non-age).
  2. Call `extracted, err := age.ExtractHeader(bytes.NewReader(prefix))`; verify `err == nil`, `bytes.HasPrefix(prefix, extracted)`, and `totalSize - int64(len(extracted)) >= 100`.
  3. Call `_, err = age.Decrypt(bytes.NewReader(prefix), probe)`; require `errors.As(err, &noMatchErr)` (so header parse/MAC-syntax errors are never swallowed!).
  4. Require `len(probe.stanzas) > 0`; for EVERY stanza require `Type == "mlkem768x25519"`, `len(Args) == 1`, `base64.RawStdEncoding.Strict().DecodeString(Args[0])` == 1120 bytes, `len(Body) == 32`.
- **Identity Resolution, Scrypt & `/dev/fd/` Safety:**
  - Order: `--identity` > `SEGEL_IDENTITY_FILE` > `SEGEL_KEY` (`strings.TrimSpace`) > `${XDG_CONFIG_HOME:-~/.config}/segel/identity.key`.
  - Single shared `PubPathForKey(keyPath)` helper (`foo.key` → `foo.pub`, otherwise `keyPath + ".pub"`).
  - `/dev/fd/` special-case: match **`^(/dev/fd|/proc/self/fd)/[0-9]+$`** on the **uncleaned** path string (blocks `/dev/fd/../../evil` traversal!). For matched fd paths: open without `O_NOFOLLOW`, read with `io.LimitReader(..., 64*1024)`, skip `.pub` sidecar cross-check, and **refuse** `--consume-identity`.
  - All other file paths: open with `O_RDONLY|O_NOFOLLOW|O_CLOEXEC`, `fstat` regular file, `uid == euid` (unless root), refuse `mode & 0022 != 0` always, refuse `mode & 0044 != 0` locally (warn when `CI=true|1`, unless `--strict-perms`), cap read at 64 KiB.
  - Scrypt-wrapped detection: binary prefix `"age-encryption.org/v1\n"` OR trimmed `"-----BEGIN AGE ENCRYPTED FILE-----"` (wrapped in `filippo.io/age/armor.NewReader` before `age.Decrypt`). Prompt via `/dev/tty` (`term.ReadPassword`, restoring terminal echo on `SIGINT` via `term.Restore`), decrypt to EOF with `age.NewScryptIdentity` + `SetMaxWorkFactor(22)` (size-capped at 64 KiB).
  - Plaintext identity line parser: strips blank lines and `#` comment lines (compatible with `age-keygen -pq` files!), rejects any classical `AGE-SECRET-KEY-1...`, requires **strictly one** `AGE-SECRET-KEY-PQ-1...` parsed by `age.ParseHybridIdentity`. Cross-checks derived pubkey against `PubPathForKey(path)` if present.
  - `clear(buf)` best-effort zeroing for raw `[]byte` buffers (honestly noting Go strings cannot be deterministically wiped).
- **Leak Scanner (`leakscan.go`):**
  - Case-insensitive bounded regex `(?i)AGE-SECRET-KEY-(?:PQ-)?1[0-9a-zA-Z]{50,120}` → `strings.ToUpper` → validate via `age.ParseHybridIdentity` OR `age.ParseX25519Identity`. If a greedy match fails to parse (e.g., key directly followed by alphanumeric chars), ALSO retry exact canonical prefix slices (`len == 77` for `AGE-SECRET-KEY-PQ-1...`, `len == 74` for `AGE-SECRET-KEY-1...`) before concluding non-key!
  - Private key PEM regex: `-----BEGIN ([A-Z0-9 ]+ )?PRIVATE KEY( BLOCK)?-----`.

### 3.2 `internal/fsutil` & `internal/proc`
- **No-Follow Inside `os.Root`:**
  - `os.Root` guarantees escape confinement (`Root.MkdirAll`, `Root.Rename`, `Root.Link`, `Root.Remove`, `Root.Lstat`).
  - Because `os.Root` follows in-root symlinks, **`fsutil.OpenFileNoFollow(root, repoRootAbs, relPath, flags, perm)`** walks every path component top-down using `unix.Openat(dirfd, comp, O_NOFOLLOW|O_DIRECTORY|O_CLOEXEC, 0)` (opening the leaf with `O_NOFOLLOW|O_CLOEXEC`), verifying `fstat` is a regular file on reads, and `CheckNoSymlinkPath(root, relPath)` verifies every prefix with `root.Lstat` before `MkdirAll`/`Rename`/`Link`/`Remove`!
  - `MoveNoClobberRoot`: uses `root.Link(old, new)` + `root.Remove(old)` (so `segel mv` never silently overwrites an existing target!).
  - Directory sync via `root.Open(dir)` + `Sync()` (passing `"."` for repo root; using `unix.FcntlInt(fd, unix.F_FULLFSYNC, 0)` on darwin via `sync_darwin.go`).
  - Repo lock: advisory exclusive `unix.Flock` on a **stable, never-renamed** lock file: `$(git rev-parse --git-common-dir)/segel.lock` inside Git repos (or `.segel.lock` with a post-`flock` `fstat`-vs-`stat` dev+ino verification retry loop if outside Git), preventing lost mutual exclusion across atomic `.segel.toml` renames.
- **Process Hardening & `segel run` (`internal/proc`):**
  - `HardenProcess()` reads `unix.Getrlimit(unix.RLIMIT_CORE, &orig)`, sets **only `rlim.Cur = 0` while preserving `rlim.Max`**, saves `orig.Cur` for `RestoreCoreLimit()`, and calls `unix.Prctl(unix.PR_SET_DUMPABLE, 0, ...)` on Linux (`execve` resets dumpable automatically for non-setuid targets).
  - `segel run`:
    1. Resolves target executable via `exec.LookPath(cmd)` using the host's `PATH` (or child's `PATH` only if `PATH` was explicitly allowlisted in `[run] allow_dangerous_env`), handling `exec.ErrDot` cleanly and exiting `127` (not found) / `126` (permission/non-executable).
    2. Sanitizes `os.Environ()` (drops malformed `=`-less entries, deduplicates keeping last), strips `SEGEL_KEY` and `SEGEL_IDENTITY_FILE`, merges decrypted env files in `.segel.toml` order (rejecting duplicates across files in the same env).
    3. Precedence: existing env (`os.LookupEnv`) wins unless `--override` (`Flags().Changed("override")`); under `--strict` (default when `CI=true|1`, disabled if `--override` is explicitly set), fails closed on shadowed keys.
    4. If `--consume-identity`: fails closed unless identity `Source == SourceEnvFile` and regular file (never `/dev/fd/`, never `~/.config/segel/identity.key`); best-effort overwrites and unlinks file BEFORE `execve`.
    5. Ensures no signal dispositions are set to `SIG_IGN`, calls `RestoreCoreLimit()`, and executes `syscall.Exec(resolvedPath, argv, childEnv)`.

### 3.3 `internal/config` & `internal/tx`
- **Strict TOML Decoding:**
  - Use `md, err := toml.Decode(...)` and fail closed if `len(md.Undecoded()) > 0`!
  - Inside `RecipientEntry.UnmarshalTOML`, reject any unknown keys (only `"key"` and optional `"role"`) and wrong types.
  - Validate `[run] allow_dangerous_env` entries against `^[A-Za-z_][A-Za-z0-9_]*$` (no wildcards!).
  - Validate valid UTF-8 on all config strings and paths.
  - **Settled `token_id` invariant:** `token_id` MUST be present and valid (`^sha256:[0-9a-f]{64}$`) when `len(files) > 0`, and MUST be empty/omitted when `len(files) == 0`. Add **`segel rm <file.segel>`** to cleanly remove a managed file from `.segel.toml` (and clear `token_id` when removing the last file in an env, deleting the `.segel` file atomically).
- **Managed `.gitignore`:** `segel init` ensures `.env`, `.env.*`, `*.env`, `.segel-tmp-*`, `.segel.toml.tmp-*`, `!*.segel`, `!.env.example`, `!.env.sample`, `!.env.template` are present.
- **Transactional Re-Seal (`internal/tx`):**
  - Acquires advisory `flock` on the stable repo lock file (`<git-common-dir>/segel.lock`).
  - Allows `recipient add`/`remove`/`rotate` on empty environments (`len(env.Files) == 0`) without requiring decrypt access (updates `.segel.toml` directly).
  - Clean-tree precondition handles unborn `HEAD` gracefully (allows fresh `git init` → `segel init` → `segel seal` → `segel recipient add` before first commit; checks `git status --porcelain -z` for unstaged modifications on tracked files; warns on `--allow-dirty`).
  - Environment-level `rotateToken`: in `rekey`, if ANY file in `env` has a removed fingerprint in `header.rcpt`, rotates `env_token` and re-seals **all** files in `env`!
  - Partial-access `recipient remove`/`rotate`: accessible envs rotate `env_token` + re-seal; inaccessible envs update recipient list/key in `.segel.toml` while **preserving their existing `token_id`** and printing `PENDING REKEY` (`segel rekey -e <env>`).
  - **History-Verified Mixed-Token Recovery (`segel rekey --rotate-token --recover-token-mismatch [-e <env>]`):**
    - Solves the B6 deadlock when MR1 rotates `token_id` (`T→T1`) and MR2 adds a new file under `T` and `.segel.toml` auto-merges cleanly — **WITHOUT allowing forgery laundering (T6)**:
    - Requires decrypt access to all files in `env`; verifies AEAD-to-EOF + `repo_id` + `env` + `path` + `kind`.
    - For EVERY file whose `env_token` does not match `HEAD`'s `token_id`: computes its `token_id` commitment and searches **ONLY `HEAD`'s `--first-parent` chain** (`git log --first-parent --format=%H -- .segel.toml` → `<rev>:.segel.toml` for that exact `env`).
    - **Unconditionally refuses (no override flag!) any `token_id` not present on `HEAD`'s `--first-parent` `.segel.toml` history** — paired with `segel check --range` rejecting transient commit-then-revert `token_id`s, this prevents non-keyholders from planting and laundering fabricated tokens via side-branch or reverted commits.
    - Displays the exact commit SHA + author that committed each historical `token_id` AND the commit SHA + author that introduced each skewed blob; warns loudly if the matching historical `token_id` predates a recipient-removal rotation (an honest residual boundary: a recently removed dev still knew the pre-rotation token); requires interactive TTY confirmation (or explicit `--confirm-token-recovery`, never plain `--yes`), then rotates to a fresh `env_token` and atomically re-seals all files in `env`.

### 3.4 `internal/git` & `internal/check`
- **Segel Root ↔ Git Toplevel Contract:**
  - Git-integrated commands (`check`, `hook install`, `merge`, `diff`, `tx` clean-tree check, offboarding history scan) require `EvalSymlinks(segelRoot) == EvalSymlinks(git rev-parse --show-toplevel)` (fail closed with clear message if `.segel.toml` is nested in a Git subdir in v1).
  - Consumption commands (`run`, `export`, `decrypt`) require ONLY `.segel.toml` (work from any subdir and inside Docker containers without `.git`).
  - `IsTrackedOrUnignored(segelRoot, destPath)`: calls `EvalSymlinks` on BOTH `segelRoot` AND `destPath`'s nearest existing ancestor dir (handling macOS `/tmp` → `/private/tmp` and non-existent targets) + `os.Lstat` on target itself. If resolved target is strictly outside `segelRoot`, **returns safe without calling `git`** (Docker-friendly!). If inside `segelRoot`, runs `git ls-files --error-unmatch -- <rel>` and `git check-ignore -q -- <rel>` (treating exit 128 as an error, never "not ignored"!).
- **Git Runner Hygiene:**
  - Always preserves `GIT_INDEX_FILE`, `GIT_DIR`, `GIT_WORK_TREE` (critical for `git commit -a`, `git commit <paths>`, `--amend`, and worktrees!).
  - Sets `LC_ALL=C`, `GIT_TERMINAL_PROMPT=0`, `GIT_OPTIONAL_LOCKS=0`, `GIT_NO_REPLACE_OBJECTS=1`, passes `-c core.fsmonitor=false`, validates user-supplied revs with `git rev-parse --verify --end-of-options <rev>^{commit}`, and uses `--end-of-options` / `--` everywhere.
  - `ReadBlobsBatch`: writes OIDs (40-hex SHA-1 or 64-hex SHA-256) from a separate goroutine to avoid pipe deadlock; reads `<oid> <type> <size>\n` with `bufio.Reader` (never `bufio.Scanner`); skips gitlinks (`mode == 160000`).
- **`segel check` Exact Semantics (`--staged`, `--all`, `--range`):**
  - `--staged`: reads Git index (`git ls-files --stage -z`); fails closed if ANY entry has `stage != 0` (unmerged index) or if `.segel.toml` is staged for deletion!
  - `--all`: scans `HEAD` (`git ls-tree -r -z HEAD`); returns an actionable error on unborn `HEAD` (suggesting `--staged` before first commit).
  - `--range <base>..HEAD`:
    1. Rejects all-zero base SHA cleanly (e.g., new branch push in CI — advises `--all` or explicit base) and fails closed if `git rev-parse --is-shallow-repository` returns `true` (prevents shallow-boundary under-scan even when `<base>` is present!).
    2. Runs full tree/config/stanza-count/orphan/`.gitattributes` checks on `HEAD`.
    3. Walks every commit in `<base>..HEAD` in a **single Git process**: `git log --raw -z --no-renames -m --root --format=%x00COMMIT:%H --end-of-options <base>..HEAD` (omitting `--diff-filter=d` so `D` entries are visible in Go: catches `.segel.toml` deletions directly, catches root commits, evil merge commits, symlink→file type changes `T`, and renames as `D`+`A` with simple single-path `-z` parsing; skips content scans on non-`.segel.toml` `D` entries).
    4. Fails closed if `.segel.toml` is deleted (`D`) in any commit, OR if any intermediate commit's `.segel.toml` introduces, for any environment, a `token_id` value equal to **neither `<base>:.segel.toml`'s nor `HEAD:.segel.toml`'s `token_id` for that same environment** (blocks C1-plant / C2-revert transient token laundering across all merge strategies including fast-forward and rebase merges; note: legitimate MRs containing >1 rotation for the same env should be squashed or rotated once per MR).
    5. Deduplicates scans by blob OID: streams non-`.segel` blobs through a bounded sliding-window scanner (64 KiB chunks, 256-byte overlap, NUL-byte binary check in first 8 KiB) and streams `.segel` blobs through bounded-prefix `InspectCiphertext(r, blobSize)` (≤ 512 KiB read) so neither huge plaintext/binary blobs nor huge `.segel` blobs can OOM CI!
    6. Enforces per-commit: PQ-only `InspectCiphertext` on `.segel` blobs (WITHOUT stanza-count parity on intermediate commits so multi-commit partial-access `remove`→`rekey` MRs pass — count parity is enforced at `HEAD`!), `120000` symlink rejection, non-exemptible private-key/`AGE-SECRET-KEY-` content scans, non-exemptible unsealed counterparts (against managed paths in BOTH `HEAD` and `<commit>`), and case-insensitive filename denylist (`.ENV.prod` on APFS!) honoring **ONLY `HEAD:.segel.toml`'s `allow_plaintext`** (blocks C1-allowlist/C2-delete sneak attacks!).
  - **`.gitattributes` verification:** Uses `git check-attr -z --cached binary -- dummy.segel` (for `--staged`) and `git check-attr -z --source=HEAD binary -- dummy.segel` (for `--all`/`--range`, falling back to a last-match-wins parser if Git < 2.40), verifying the effective value is `"set"` (catches `-binary`, `!binary`, `text` overrides!).
  - **`pem.IsPublicOnly`:** Requires `>= 1` decoded PEM block, allows ONLY `CERTIFICATE`, `PUBLIC KEY`, `RSA PUBLIC KEY`, `EC PUBLIC KEY`, and requires all bytes outside PEM blocks to be whitespace or `#` comment lines.
- **`segel merge` Exact Semantics:**
  - Resolves conflict mode via `git rev-parse --git-path` (**fails closed if more than one of `MERGE_HEAD`, `REBASE_HEAD`, `CHERRY_PICK_HEAD`, `REVERT_HEAD` exists simultaneously**):
    - `MERGE_HEAD`: requires single line (fails closed on octopus merge); base = single `git merge-base --all HEAD MERGE_HEAD` (fails closed on criss-cross `len != 1`), `:2:` = `HEAD`, `:3:` = `MERGE_HEAD`.
    - `REBASE_HEAD` or `CHERRY_PICK_HEAD`: `:1:` = `<pick>^1` (when `:1:` exists; NO `merge-base` check!), `:2:` = `HEAD`, `:3:` = `<pick>`.
    - `REVERT_HEAD`: `:1:` = `REVERT_HEAD`, `:2:` = `HEAD`, `:3:` = `REVERT_HEAD^1`.
    - No head file (`stash pop`, `am -3`, `checkout -m`): fails closed with explicit message.
  - Requires `.segel.toml` to have zero unmerged index stages (`stage > 0`).
  - Handles 2-stage conflicts cleanly (add/add without `:1:`; modify/delete missing `:2:` or `:3:` via `--ours`/`--theirs`).
  - Labels `--ours`/`:2:` and `--theirs`/`:3:` with their exact commit SHAs/refs (critical during `rebase` where `:2:` is upstream!).
  - For `kind == "env"`: runs layout-preserving `dotenv.Merge3Way` (preserves comments, ordering, and quoting from `ours`, patching key-level hunks cleanly; never prints secret values in errors!).
  - For `kind == "file"`: runs `git merge-file -p` using files inside our `0700` `SecureTempDir` (NEVER `--object-id`, so plaintext never enters `.git/objects`!), rejects unresolved `^(<{7}|={7}|>{7})( |$)` markers before sealing, and wipes temp dir on exit.
  - After sealing & staging, checks sibling `.segel` files in the same env against the resolved `.segel.toml`'s `token_id`; if mixed-token skew (B6) is detected, checks each skewed file's `token_id` against `HEAD`'s `--first-parent` `.segel.toml` history and **only prints the `segel rekey --rotate-token --recover-token-mismatch -e <env>` recovery hint when every skewed token matches a `--first-parent` committed historical `token_id`** (otherwise emits a hard forgery alert)!

### 3.5 `internal/dotenv`, `internal/editor` & `internal/cli`
- **`internal/dotenv`:**
  - `utf8.Valid` check + BOM strip + CRLF normalize + NUL rejection; `KEY=#val` → value `#val`, `KEY= #comment` → empty value; reject trailing non-comment text after closing quotes; `export` prefix only when followed by space/tab; reject unknown double-quote escapes (printing a hint when `\$` is seen — NEVER printing the secret value!).
  - `FormatDotenv`: guarantees `Parse(FormatDotenv(kv)) == kv` round-trip (single-quotes when safe; double-quotes with `\n`, `\r`, `\t`, `\"`, `\\` when `'` or `\r` is present, warning to stderr if `$` is also present).
- **`internal/editor`:**
  - Quote-aware argv splitter (supports paths with spaces, never `sh -c`).
  - Hardening flags (`-n -i NONE --cmd 'set nobackup nowritebackup noundofile noswapfile' -c 'setlocal nobackup nowritebackup noundofile noswapfile'`) applied ONLY when basename matches `vim`, `vim.*`, `nvim`, `gvim`, or `mvim` (adding `-f` for `gvim`/`mvim` so they don't fork; **NEVER** touching generic `vi`, which may be BSD `nvi` or BusyBox `vi`), always passing `-- <file>`.
  - Injectable clock interface (`now func() time.Time`) so `<500ms` immediate-exit guard tests are 100% deterministic.
- **`internal/cli`:**
  - Each subcommand builds its own `pflag.FlagSet` with global flags (`--identity`, `--max-size`, `--yes`, `--strict-perms`) accepted both before and after the subcommand name.
  - `--max-size`: custom `pflag.Value` supporting bytes, `K`/`KiB`, `M`/`MiB`, `G`/`GiB` (default `16MiB`).
  - `run`: `SetInterspersed(false)` + `StringArrayVar` for `--file` + `Flags().Changed("override")`; resolves env from `-e` → `SEGEL_ENV` → `$CI_ENVIRONMENT_NAME` (when matching a declared env) → sole env in single-env repos (errors in multi-env repos without explicit env).
  - `decrypt`: `--mode <octal>` clamped/validated (refuses setuid/setgid/sticky/group-write/world-write bits).
  - `CI` env helper treats `"true"` and `"1"` as CI mode.

---

## 4. Phased Build Sequence

Each phase ends with `go test -race -count=1 ./...` green before starting the next:

- **Phase 1 — Scaffold, Crypto, FS & Config (`go.mod`, `proc`, `fsutil`, `crypto`, `config`):**
  - Initialize `go.mod` (`go 1.25.0`, 5 direct deps), `LICENSE` (MIT), `THIRD_PARTY_LICENSES`.
  - Implement `internal/proc`, `internal/fsutil`, `internal/crypto`, `internal/config` + unit, adversarial crypto, symlink/no-follow, and fuzz tests.
- **Phase 2 — Strict `.env`, Git Plumbing & Hardened Editor (`dotenv`, `git`, `editor`):**
  - Implement `internal/dotenv` (parser, denylist, formatters, diff, layout-preserving 3-way merge) + 40+ conformance vectors & fuzzers.
  - Implement `internal/git` (index, `cat-file --batch`, single-process range walk, merge-state resolver, `check-attr`, safety) + real-Git-repo integration tests (including SHA-256 repo, worktrees, submodules, `commit -a`).
  - Implement `internal/editor` + deterministic fake-editor tests.
- **Phase 3 — Fail-Closed Checker & Transactional Engine (`check`, `tx`):**
  - Implement `internal/check` (Index/Tree/Range sources, bounded sliding-window scanner, `pem.IsPublicOnly`, all 9 checks) + TOCTOU, evil-merge, shallow-clone, symlink, and sneak-allowlist tests.
  - Implement `internal/tx` (`flock`, 3-phase staged commit, partial-access pending-rekey, auto-`env_token` rotation, `--recover-token-mismatch`).
- **Phase 4 — Full CLI Surface & Docs (`cmd/segel`, `internal/cli`, `README.md`):**
  - Wire all subcommands (`keygen`, `pubkey`, `key protect/unprotect`, `init`, `status`, `recipient add/remove/rotate/list`, `rekey`, `env rename`, `seal`, `rm`, `edit`, `mv`, `run`, `export`, `decrypt`, `diff`, `merge`, `hook install`, `check`, `version`).
  - Full compiled-binary E2E lifecycle suite with **global plaintext canary grep** across `.git/` (objects, packs, index, logs), temp roots, and stderr.
- **Phase 5 — Battle-Hardened Release Gate & Segel Council Mode 3 Audit:**
  - `go test -race -count=1 ./...`, `go vet ./...`, fuzz suite (`-fuzztime=30s` across all fuzz targets), static `CGO_ENABLED=0` build (`ldd` verified) + cross-compile checks (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`), noting macOS runtime testing (`F_FULLFSYNC`, `/dev/fd` fdesc, missing `/dev/shm`, APFS case-insensitivity) should be executed on a darwin CI runner before tagging a macOS release.
  - Run Segel Council Mode 3 (Opus high + Neon high read-only adversarial code & security review) until both return **`land now`** with zero blockers.

---

## 5. Battle-Hardened Release Test Matrix

| Category | Concrete Release-Blocking Test Cases |
|---|---|
| **Crypto & Envelope Adversarial** | 0-byte, 1-byte, 64 KiB boundary (`65536±16`), 130 KiB multi-chunk binary payloads; truncation at `-1`, `-16`, `-32`, header-only (assert 0 bytes emitted); trailing bytes after final chunk & two concatenated `age` files; 1-bit flip in header/body/MAC; header exactly `64 KiB` vs `64 KiB+1`; payload exactly `max` vs `max+1` with tiny header; streaming `OpenToFile` (>16 MiB) truncated at final chunk (assert dest absent + zero temp files); wrong `repo_id`/`env`/`path`/`kind`/`env_token`; non-canonical JSON (case-variant keys, duplicate keys, whitespace, unsorted/duplicate `rcpt`, uppercase `env_token`, trailing JSON token, missing `\n`, `SEGEL-V2`); `InspectCiphertext` rejecting X25519, scrypt, non-strict base64 padding bits, wrong `enc`/body len, armored input, `<100`-byte post-header; scrypt work-factor >22 rejected; uppercase Bech32 rejected; lowercase `age-secret-key-pq-1...` caught by leak scanner while doc prefix examples pass. |
| **Emergency Escape Hatch E2E** | Decrypt binary `.segel` payload (containing `\x00` & `\n`) via raw `age.Decrypt` + `tail -n +2` (both plain and scrypt-wrapped `identity.key`, binary and armored) and assert exact byte-for-byte match. |
| **Identity & Syscall Hardening** | `--identity <(cat key)` FIFO via `/dev/fd/N` under `RLIMIT_CORE=0` + `PR_SET_DUMPABLE=0`; `/dev/fd/../../evil` traversal rejected; `age-keygen -pq` `#` comment lines accepted; trailing `\n` in `SEGEL_KEY`; classical X25519 key hidden inside scrypt wrapper rejected; wrong passphrase; no TTY in CI; mismatched `identity.pub` sidecar rejected; `0644` perms rejected locally & warned in CI. |
| **Filesystem & In-Root Symlinks** | In-repo relative symlink (`.env.prod.segel -> .env.dev.segel`) and parent-dir symlink rejected by `fsutil` across `seal`/`edit`/`decrypt`/`run`/`rekey`/`mv`; `mv` refuses to clobber existing target; concurrent `flock` contention across atomic `.segel.toml` renames (verifying stable `<git-common-dir>/segel.lock` serializes concurrent writers); `export -o` / `decrypt -o` into tracked, untracked-unignored, or symlink-into-repo target refused, while outside-repo path works without `.git`; `decrypt --mode` unsafe-bit rejection. |
| **`.env` Conformance & Anti-RCE** | 40+ parser vectors (BOM, CRLF, invalid UTF-8, NUL, multiline single/double quotes, `KEY=#val` vs `KEY= #comment`, literal `$VAR`/`${VAR}`/`$(cmd)`, `export ` spacing, trailing junk after closing quote, unknown escape w/ value-redacted error, duplicate keys within & across files); full dangerous env-var denylist (`LD_*`, `DYLD_*`, `NODE_OPTIONS`, `BASH_ENV`, `GIT_CONFIG_*`, `_JAVA_OPTIONS`, `SEGEL_*`) + exact-name allowlist override; `Parse(FormatDotenv(kv)) == kv` round-trip + `$` warning; `FormatShell` single-quote injection resistance; layout-preserving `Merge3Way` preserving comments/order. |
| **`segel run` Process Isolation** | Compiled child inspecting `os.Environ()`, `RLIMIT_CORE`, `RLIMIT_NOFILE`, and exit code: `exec.LookPath` via `PATH`, `exec.ErrDot`, flags after child command, `--file`, global `--identity` before & after subcommand, no command after `--` (exit 2), exit 126/127 on bad command, duplicate env entries sanitized, `SEGEL_KEY` & `SEGEL_IDENTITY_FILE` stripped, `--consume-identity` unlinks `SEGEL_IDENTITY_FILE` before child starts and refuses `~/.config/segel/identity.key` or `/dev/fd/N`, `--strict`/`CI=true` fails on shadowed vars while `--override` succeeds, soft `RLIMIT_CORE` restored for child. |
| **Git Fail-Closed, TOCTOU & `--range`** | Real `git` repos: `commit -a`, `commit <path>`, `commit --amend` (preserving `GIT_INDEX_FILE`), linked worktree, `core.hooksPath`, `hook install` non-clobber, SHA-256 object-format repo, submodule (`mode 160000`), unmerged index (`stage != 0`), unborn `HEAD` (`init`→`seal`→`recipient add` before first commit, and `--all` error); stage plaintext + clean worktree → `--staged` FAILS; root commit + evil merge commit + symlink→regular-file type change (`T`) + C1-add/C2-delete + C1-allowlist-sneak → `--range` FAILS; shallow clone with base present → `--range` FAILS CLOSED; `--range=--output=x` option injection blocked; deleting `.segel.toml` blocked; multi-commit partial-access `remove`→`rekey` MR PASSES `--range`; `.gitattributes` override (`*.segel binary` then `-binary`) FAILS; large binary blob bounded-memory scan; case-insensitive `.ENV.prod` blocked; public-only `ca-bundle.pem` PASSES while cert+key or trailing-text `.pem` FAILS; filenames with `\n`. |
| **Team Lifecycle, Merge & Recovery** | Replay/swap/forgery/rollback suite (cross-repo, cross-env, file-swap, blind non-keyholder forgery, pre-`remove` & pre-`rotate` rollback, 1-for-1 pubkey swap); `rm` last file clearing `token_id`; `recipient remove`/`rotate` partial-access (preserving inaccessible `token_id`, `rekey` auto-rotating `env_token`, history-aware checklist catching deleted historical keys); B6 mixed-token recovery: **fabricated never-committed `env_token` forgery MUST BE REFUSED by `--recover-token-mismatch` (and `merge` emits forgery alert)**, **transient `token_id` planted in C1 and reverted in C2 within an MR MUST FAIL `segel check --range` AND BE REFUSED by `--first-parent` recovery**, while legitimate auto-merged `--first-parent` historical token recovers cleanly; `merge` across `MERGE_HEAD`, `REBASE_HEAD` (`C^1` base + inverted ref labels), `CHERRY_PICK_HEAD` (`C^1` base), `REVERT_HEAD`, simultaneous multiple head files / octopus / criss-cross / missing-head fail-closed, add/add & modify/delete 2-stage conflicts, `kind=file` conflict-marker block; `edit` (atomic-save rename, concurrent SHA-256 preservation, invalid `.env` retry, `vim`/`nvim`/`gvim`/`mvim` vs plain `vi` flags, deterministic `<500ms` fake clock, `SIGTERM` cleanup); Phase 3 failure + `git restore` recovery; **global plaintext canary grep** across `.git/` (objects, packs, index, logs), temp roots, and stderr after every E2E test; greedy `leakscan` alphanumeric suffix test (`AGE-SECRET-KEY-PQ-1...extra`). |
| **Fuzzing (`go test -fuzz`)** | `FuzzDotenvParse`, `FuzzDotenvRoundTrip`, `FuzzMerge3Way`, `FuzzInspectCiphertext`, `FuzzEnvelopeHeaderParse`, `FuzzConfigDecode`, `FuzzGitParsers` (`ls-files`, `cat-file`, `log --raw -z`). |
| **Build & Release Gates** | `go test -race -count=1 ./...`, `go vet ./...`, `CGO_ENABLED=0` static binary verified via `ldd`/`file`, cross-compile checks (`linux/amd64`, `linux/arm64`, `darwin/amd64`, `darwin/arm64`). |

---

## 6. v0.2.0 Hardened Plan & Implementation Matrix

Prioritized after Round 1 Segel Council plan grill (Opus `7.3/10`, Neon `7.2/10`): every Round 1 blocker and high-value finding is folded into the spec below.

### 6.1 Feature 1 — `segel set` / `segel unset` / `segel get` (Highest Daily Value)

- **CLI Surface:**
  - `segel set <KEY> [-e <env>] [--file <path.segel>] [--stdin [--raw]]`
  - `segel unset <KEY> [-e <env>] [--file <path.segel>]`
  - `segel get <KEY> [-e <env>] [--file <path.segel>] [--raw]`
- **Hard Security & UX Invariants (Opus B1–B3, A2; Neon B1–B4):**
  1. **Zero CLI-argument secrets:** Reject `KEY=VALUE`, extra positional args, or unknown `-flag` values (exit 2) **without ever echoing the rejected arg** to stdout/stderr (including sanitized `pflag` errors in `set` and redacted invalid key errors in `unset`/`get`).
  2. **Dedicated TTY secret prompt (`crypto.ReadSecretValueTTY`):** Never reuse passphrase error strings; echo-off `/dev/tty` with double-prompt confirmation; reject empty on TTY (point to `printf '' | segel set <KEY> --stdin --raw`); detect multi-line paste via `unix.Poll(fd, 30ms)` after `\n` and flush queued input (`TCFLSH`/`TCIFLUSH` on Linux, `TIOCFLUSH` on Darwin/BSD) on every error path **before** restoring termios echo so pasted secret lines never hit the shell prompt; reject canonical-mode lines `>= maxTTYLineLen` (`4095` on Linux / `1023` on BSD/macOS) so silent kernel `ICANON` truncation is impossible.
  3. **`--stdin` semantics:** Refuse `--stdin` when fd 0 is a TTY; read bounded to `MaxSize+2` (or `MaxSize` with `--raw`); strip at most ONE trailing `\r\n` or `\n` by default (preserving trailing spaces & internal newlines); `--raw` preserves exact bytes (valid only with `--stdin`); reject NUL bytes and invalid UTF-8 without echoing values.
  4. **Ordering & lock discipline:** Validate key & `IsDangerousKey` -> resolve env/file -> load identity (passphrase prompt happens BEFORE value prompt and BEFORE acquiring `flock`) -> pre-flight decrypt & `VerifyContext` + reject `PENDING REKEY` BEFORE asking the user to type/paste -> read secret value -> acquire `tx.LockRepo` -> reload `.segel.toml` -> decrypt/verify all `kind=env` files in env -> check sibling duplicate keys -> mutate -> enforce `len(updated) <= MaxSize` BEFORE sealing -> `confirmRecipientDrift` -> `crypto.Seal` + `InspectCiphertext` stanza count check -> post-hash TOCTOU check -> `fsutil.WriteAtomicRoot`.
  5. **Layout-preserving `.env` mutation (`dotenv.SetKey`, `dotenv.UnsetKey`):** Preserves comments, blank lines, ordering, BOM (normalizing CRLF to LF), and leading `export ` / `export\t` prefix; handles multiline `Line..EndLine` spans; unchanged value is a no-op (when no recipient drift); enforces built-in `dotenv.Diff(old, new)` single-change `Op` (`DiffAdded`/`DiffModified`/`DiffRemoved`) semantic invariant (fail-closed on any layout bug).
  6. **Write env resolution:** Ignores `CI_ENVIRONMENT_NAME` for writes; prints explicit stderr notice when using `SEGEL_ENV`; multi-file envs require `--file` on `set`, auto-discover on `unset` (failing closed naming both files if a duplicate exists).
  7. **`unset` allows dangerous keys:** Operators can remove an accidentally sealed `PATH` / `LD_PRELOAD`; missing key fails exit 1.
  8. **`get` parity:** Uses `decryptAndParseEnvEntries` (full AEAD + context + `CI=true` recipient-drift fail-closed), distinguishes `EMPTY=` (exit 0) from missing key (exit 1, key name only), supports `--raw` for exact round-tripping with `set --stdin --raw`.

### 6.2 Feature 2 — `segel env check-keys` & `segel env sync-example`

- **`segel env check-keys [-e <env> | --all] [--against <path>] [--strict]`:**
  - Defaults `--against` to `<repoRoot>/.env.example`, read via `readExternalRegularNoFollow` (no symlinks/FIFOs, bounded size).
  - Never prints secret values (key names only). Missing keys exit 1; extra keys warn + exit 0 by default, exit 1 under `--strict`.
  - `--all` computes expected decryptable envs upfront via fingerprint intersection against `.segel.toml` (printing skipped envs to stderr, failing closed exit 3 if 0 accessible envs) — never fails open by silently skipping a tampered env. Mode B (`--all` without `--against`) intentionally dropped.
- **`segel env sync-example [-e <env>] [-o <path>]`:**
  - Defaults `-o` to `<repoRoot>/.env.example`, written `0644` atomically via `os.Root` + `CheckNoSymlinkPath` + regular-file `Lstat` check.
  - **Inverse safety contract:** Refuses `.git/`, `*.segel`, `.segel.toml`, `.gitattributes`, `.gitignore`, managed counterparts, and any path not explicitly in `[check].allow_plaintext` (default `[".env.example"]`). Refuses writing if existing/resulting file contains private key PEM or `AGE-SECRET-KEY-PQ-1` markers.
  - **Zero encrypted leakage (`dotenv.SyncExample`):** Accepts ONLY `sourceKeys []string` (never encrypted comments or values); preserves existing comments & safe placeholders in `.env.example`, removes deleted multiline keys, appends new keys as `KEY=` deterministically. Redundant `--check` flag intentionally dropped (use `check-keys --strict`).

### 6.3 Feature 3 — `ghcr.io/kairxa/segel` Multi-Arch `FROM scratch` OCI Image

- **`deploy/Dockerfile.scratch`:** `FROM scratch`, `COPY --chmod=0555 dist/segel_${TAG}_linux_${TARGETARCH} /segel`, `LICENSE`, `THIRD_PARTY_LICENSES`, `USER 65532:65532`, `ENTRYPOINT ["/segel"]`, OCI source/description/license labels.
- **`.github/workflows/release.yml` (least-privilege 3-job split):**
  - Top-level `permissions: {}`.
  - `test` (`contents: read`): `go vet ./...`, `GOOS=darwin GOARCH=arm64 go vet ./...`, `go test -race -count=1 ./...`.
  - `release` (`needs: test`; `contents: write`, `id-token: write`, `attestations: write`): builds all 4 static targets + raw Linux binaries + `SHA256SUMS`, runs `actions/attest-build-provenance@v2`, uploads `release-dist` artifact (`retention-days: 1`), publishes GitHub Release (with `--prerelease` when tag contains `-`).
  - `image` (`needs: release`; `contents: read`, `packages: write`, `id-token: write`, `attestations: write`): downloads `release-dist`, verifies exact Linux binary checksums against `SHA256SUMS` (exact `awk` match == 2 lines), builds & pushes `linux/amd64,linux/arm64` **by digest only**, runs `docker run --platform` version smoke test + extracts `/segel` to verify exact SHA-256 against `SHA256SUMS` on BOTH arches, THEN applies `:vX.Y.Z` (and `:latest` ONLY on non-prerelease tags) via `docker buildx imagetools create`, and attests the pushed OCI index digest (`actions/attest-build-provenance@v2` with `push-to-registry: true`). All checkouts use `persist-credentials: false`.

### 6.4 Feature 4 — Static-Only `segel completion bash|zsh|fish`

- **Zero dynamic `__complete` hooks (Opus B5, Neon B7):** Drops dynamic `.segel.toml` completion completely to eliminate bash `compgen -W "$(...)"` command-injection risk when TAB-completing in untrusted repos.
- Outputs 100% static completion scripts for `bash`, `zsh`, and `fish` covering all subcommands, nested `env` and `recipient` subcommands, flags, and native shell `*.segel` file globbing.

### 6.5 Built vs Missing Status (Pre-Council Snapshot)

| Item | Plan Requirement | Implementation & Tests | Status |
|---|---|---|---|
| TTY secret prompt & paste flush | `ReadSecretValueTTY` + `unix.Poll` + `TCFLSH`/`TIOCFLUSH` before echo restore | `internal/crypto/identity.go`, `termios_linux.go`, `termios_bsd.go`, `pty_linux_test.go`, `crypto_test.go` | Built & verified |
| Layout-preserving `.env` CRUD | `SetKey`, `UnsetKey`, `SyncExample` + `Diff` invariant + fuzzers | `internal/dotenv/parser.go`, `mutate.go`, `mutate_test.go` (`FuzzSetKey`, `FuzzUnsetKey`) | Built & verified |
| `set` / `unset` / `get` CLI | All Opus/Neon invariants (no CLI val echo, preflight, lock order, `--max-size`, drift/PENDING REKEY, multi-file, concurrency) | `internal/cli/cmd_kv.go`, `tty_linux.go`, `tty_bsd.go`, `app.go`, `kv_tty_test.go`, `v02_pty_linux_test.go`, `v02_test.go` | Built & verified |
| `env check-keys` & `sync-example` | Key-only parity, `--all` upfront FP intersection, `--strict`, inverse safety contract, `0644`, zero encrypted comment/value copy | `internal/cli/cmd_env_keys.go`, `cmd_recipient.go`, `internal/check/check.go`, `v02_test.go` | Built & verified |
| Static `completion` | `bash`/`zsh`/`fish`, zero `__complete` / `compgen -W "$("`, `bash -n` check | `internal/cli/cmd_completion.go`, `v02_test.go` | Built & verified |
| Multi-arch `scratch` OCI + release CI | `deploy/Dockerfile.scratch`, `.dockerignore`, 3-job least-privilege `release.yml`, push-by-digest -> sha256 + `docker run` smoke test -> `imagetools create` -> OCI attestation | `deploy/Dockerfile.scratch`, `.dockerignore`, `.github/workflows/release.yml`, `README.md` | Live on `v0.2.0` (`ghcr.io/kairxa/segel:v0.2.0` & `:latest`, public, attested) |
| Dual-model Council sign-off (`>= 8.5/10`) | Written `>= 8.5/10` + `land now` from Opus 5.5 high + Neon high | Opus 5.5 high: `9.0 / 10` (`land now`, R2); Neon high: `9.6 / 10` (`land now`, R3) | Signed off |

---

## 7. v0.4.0 implementation and Council sign-offs

Design v3.1 and implementation plan v2.1 preserve `SEGEL-V1`, the configuration schema and the pure-Go build. Five batches cover the release.

| Batch | Scope |
|---|---|
| [1a](https://github.com/kairxa/segel/commit/e5ac730) | Reserve identity variables consistently and generate secrets in memory with guarded replacement. |
| [1b](https://github.com/kairxa/segel/commit/40a0dc5) | Select split human identities using local trust bindings and revalidate mutations under lock. |
| [2](https://github.com/kairxa/segel/commit/30f24c2) | Render trusted templates with bounded encoders, key selection and protected output paths. |
| [3](https://github.com/kairxa/segel/commit/54dd1d7) | Supervise `run --file-env` with verified temporary storage, signal handling and file cleanup. |
| 4 | Update CLI help, version, guides, demo and static completions. Extract GitHub release notes from the changelog. |

| Council review | Neon 4 | Astra 6.3 | Opus 5.5 | Unanimous decision |
|---|---|---|---|---|
| Mode 2 plan | 9.3/10 | 9.3/10 | 8.7/10 | `ready to build` |
| Mode 3 Batch 1a | 9.6/10 | 9.4/10 | 9.0/10 | `land now` |
| Mode 3 Batch 1b | 9.8/10 | 9.3/10 | 8.5/10 | `land now` |
| Mode 3 Batch 2 | 9.5/10 | 9.5/10 | 9.0/10 | `land now` |
| Mode 3 Batch 3 | 9.0/10 | 9.5/10 | 9.0/10 | `land now` |
| Mode 3 Batch 4 | 9.5/10 | 9.5/10 | 9.0/10 | `land now` |
