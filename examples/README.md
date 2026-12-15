# Try Segel with fictional data

A tiny app needs a greeting and an API token. Its test only needs the greeting. Run the demo from the Segel source root with Go 1.26+, Git and a Unix shell.

```sh
./examples/demo.sh
```

You should see `Hello from Segel!` followed by a recovery confirmation with a commit ID. The recovery receipt should cover two sealed files. The script stops if the token reaches the greeting test, the template can read it, or a temporary certificate or its directory survives the child.

## What you can inspect

| File | What it shows |
|---|---|
| [`.env.example`](.env.example) | The two variable names with empty values |
| [`.env.dev.segel`](.env.dev.segel) | Real Segel ciphertext containing only fictional data |
| [`.segel.toml`](.segel.toml) | Public keys for `demo` and `demo-backup`, the environment and its file path |
| [`.gitattributes`](.gitattributes) and [`.gitignore`](.gitignore) | Git treats ciphertext as binary and ignores local plaintext and key files |

The original demo private keys were discarded after verification. You can inspect the public recipients with `segel recipient list` from this directory. Never use these demo recipients for your own secrets.

## How the demo works

Segel runs Git checks from a project root. The [script](demo.sh) copies the sample into a temporary Git repository so it can run `segel check --staged` without touching your checkout. This checks the staged layout and encrypted file structure. It cannot verify the plaintext without a key.

In a second temporary repository the script creates fresh development and recovery keys, seals the fictional values, and checks the variable names against the published example. It uses `--inject DEMO_GREETING` to pass just the greeting to a child process. The remaining steps use that same disposable repository.

1. `segel set DEMO_GENERATED -e dev --generate hex:16` creates a random value. A child checks its length without printing it.
2. `segel template` renders a JSON greeting outside Git. The script compares the whole output with the expected JSON, then tries a token placeholder with `--inject DEMO_GREETING` and checks that it fails without output.
3. `segel run --file-env DEMO_CERT=demo-cert.pem.segel` passes a file path to a child. The child reads the fictional certificate and records the path. As soon as Segel returns, the script checks that both the file and its private directory are gone.
4. The script syncs the example key names, checks and commits the staged changes in the disposable repository, then runs `check --recovery` with the backup key against both sealed files.

Both private keys stay outside the temporary Git repositories. The script removes the temporary directory on exit. You can run the demo without a cloud account or an existing Segel identity.
