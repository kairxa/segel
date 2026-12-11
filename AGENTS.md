# Segel agent notes

- Use [segel-council](.claude/skills/segel-council/SKILL.md) for dual-model (Claude Opus high + Gemini Neon high) threat-model/architecture grills, implementation plan grills, and pre-merge code/security reviews.
- Run `go vet ./...` and `go test -race -count=1 ./...` before committing changes.
- Keep machine-local or personal workflow notes in a gitignored `AGENTS.local.md` or `CLAUDE.local.md`, never in tracked files.
