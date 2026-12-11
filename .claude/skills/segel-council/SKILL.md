---
name: segel-council
description: Dual-model independent grill and review loop (Claude Opus high + Gemini Neon high in parallel read-only contexts). Use for architecture/UX grills, technical implementation plan grills, and pre-merge code reviews before building or landing changes.
---

# Segel Council (Dual-Model Grill & Review)

Run two fresh, independent, read-only reviewers from **two distinct frontier model families** in parallel to catch false premises, security/crypto flaws, hidden traps, and subtle regressions before building or landing.

## Setup & Invocation

- **Two fresh independent reviewers in parallel** (`delegate_task`, `isolation: "shared"`, `role: "review"`, `mode: "async"`):
  - **Preferred (two distinct frontier model families):**
    - **Reviewer A:** `claudeAgent` (`claude-opus-5-5`, `options: { effort: "high" }`)
    - **Reviewer B:** `antigravity` (`gemini-4-neon`, `options: { thought_level: "high" }`)
    - *(If model IDs advance, pick the two strongest distinct frontier families available in `orchestrator_capabilities`.)*
  - **Single-provider fallback (for contributors with one active model/subscription):** run two fresh, independent read-only contexts on your strongest available model with distinct review lenses (e.g. Reviewer A: architecture, contracts & edge cases; Reviewer B: adversarial, security & silent regressions). Both independent reviewers still return written sign-off.
- **Strictly read-only:** Every reviewer prompt must forbid editing repository files and running heavy builds.
- **No polling:** Launch both in one turn and wait reactively for completion notifications.
- **Evidence tagging:** Require reviewers to tag claims `[read]` (verified in live files), `[inferred]`, or `unchecked`, and to return a numeric score (`/10`) plus an explicit verdict.

## Modes & Exit Criteria

### 1. Design / Threat-Model & UX Grill (before writing a build spec)
- Review CLI ergonomics, key-management UX, team onboarding/offboarding, Git workflow safety (fail-closed against accidental plaintext commits), and CI integration.
- **Exit:** Both models **>= 8.5 / 10** (`ready to build`) with zero blocking defects.

### 2. Implementation Plan Grill (before coding)
- Write the full plan to a scratchpad or doc first, grounded in concrete file formats, cryptographic constructions, failure modes, and tests.
- **Round 1:** Full audit. Fold all verified blockers and high-value catches from both models into v2.
- **Round 2 (scoped sign-off):** Re-send ONLY the checklist of fixed R1 items to both models.
- **Exit:** Both models **>= 8.5 / 10** (`ready to build`) with zero open blockers.

### 3. Pre-Merge Code & Crypto/Security Review
- Score findings by severity x likelihood; any data-loss, plaintext-leak, key-handling, or crypto flaw blocks.
- For cryptographic formats, key wrapping, KDFs, secret zeroization, Git hooks/filters, or CI credential paths, run a dedicated adversarial read-only review in a fresh independent reviewer context before landing.
- Every reviewer MUST return an explicit numeric score (`/10`) plus an explicit verdict (`land now` or `fix first`).
- **Round 1 -> Fix -> Round 2 scoped re-check:** Fix every blocker and cheap high-value finding, add targeted regression tests, then run a fast scoped R2 check on the fixed items only.
- **Exit:** Both models **>= 8.5 / 10** AND return **`land now`** with zero blockers.

## Guardrails

- **Written sign-off is mandatory:** Never file a locked plan/issue, start building from a grilled plan, or claim Council approval until **both** reviewers have returned explicit written sign-off (`>= 8.5 / 10` + `ready to build` for design/plan grills; `land now` with zero blockers for code reviews) on the current revision. Record both models' scores and verdicts (with thread links where available) in the plan/issue or handoff summary — never extrapolate sign-off from one reviewer or a `revise plan first` round.
- **Stop patching if R2 finds a new design blocker:** Rethink the architecture cleanly instead of stacking band-aids.
- **Synthesize, don't blindly copy:** When the two reviewers disagree on a trade-off, verify directly and keep the simpler, safer option (citing why).
- **Never skip verification:** Council sign-off is a pre-flight check, never a replacement for tests, security audits, or real Git/CI smoke tests.
