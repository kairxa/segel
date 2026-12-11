# Segel — Research Seed

## Problem Statement
Challenge the need for external secret managers / manual GitLab CI/CD variable dashboards for teams by encrypting `.env` and secret files as part of the Git workflow — safely, ergonomically, and fail-closed.

## Core Questions to Explore With the User
1. **Team & environment constraints:** OSes (Linux/macOS/Windows/WSL), CI platform (GitLab CI/CD), secret file formats (`.env`, YAML, JSON, TOML, raw certs/keys), team size, and onboarding/offboarding frequency.
2. **Adopt vs. wrap vs. build:** Honest comparison against **SOPS + `age`**, **`dotenvx`**, and **`git-crypt`** — what concrete pain points remain that justify building Segel vs. adopting/wrapping?
3. **Encryption model:**
   - Single shared key vs. multi-recipient key wrapping (developer SSH/`age` keys + CI deploy key).
   - Value-only encryption (diff-friendly `KEY=ENC[...]`) vs. whole-file encryption (for binary/raw secret files).
   - What (if anything) to reuse from `/home/kairxa/PROJEKT/kairxa/kalem/crates/kalem-sync-crypto/` (sans-IO `XChaCha20-Poly1305` STREAM + `Argon2id` + `zeroize`) vs. standard `age`/X25519 recipient wrapping.
4. **Git pipeline safety:** Clean/smudge filters vs. explicit ciphertext-at-rest + fail-closed pre-commit hook + GitLab CI plaintext-leak check.
5. **Licensing:** Choose license upfront (MIT / Apache-2.0 / GPL) before borrowing code from Kalem.
