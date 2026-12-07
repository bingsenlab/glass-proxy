# GlassProxy Agent Guidelines

## Documentation Boundary (Public Allowlist)

Public tracked documentation follows a strict **allowlist** and documents **shipped behavior only**:

- Root: `README.md`, `README.zh-CN.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `AGENTS.md`
- `docs/`: `docs/architecture.md` and `docs/assets/**` only
- `skills/`: `skills/*/SKILL.md`

Put all other documents—roadmaps, version design specs, RFCs, trade-off notes, research, and retrospectives—in `docs/private/` (gitignored).

- Ask the user for confirmation before creating any new tracked document outside the allowlist.
- Keep unshipped future plans and references to `docs/private/` out of tracked public docs and commit messages.
