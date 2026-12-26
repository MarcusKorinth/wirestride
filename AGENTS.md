# Repository Instructions

These instructions apply to the entire repository.

## Project Priorities

- Keep WireStride focused on reliable SSH remote execution and packet capture.
- Preserve explicit route semantics; multi-hop uses Paramiko channels, not remote ssh.
- Preserve detached job semantics: remote workdir, reconnectable handles, predictable start/stop/wait/collect/cleanup.
- Preserve security defaults: strict host key checking, no hidden host-key bypasses, no silent credential fallbacks, no hardcoded machine assumptions.
- Keep caller-specific inventory, XML, and CSV parsing out of the core package.
- Do not leak secrets in commits, logs, serialized handles, or generated payloads.

## Change Discipline

- Keep changes small and focused.
- Add or update tests for behavior changes.
- Update docs for user-visible behavior and guarantees.
- Use Conventional Commits: `<type>(<scope>): <summary>`, imperative mood, no more than 72 characters.
- Include a commit body for `feat`, `fix`, `refactor`, or any change affecting public APIs, lifecycle behavior, authentication, host-key handling, privilege behavior, or artifact behavior.
- Do not commit directly to `main`; a `codex/<short-description>` branch is acceptable.

## Quality Gate

- Before PRs or review updates that change behavior or review-critical scaffolding, run `python tools/quality_gate.py`.
- Run every required local check printed by the helper.
- When Docker integration is required, run `WIRESTRIDE_RUN_INTEGRATION=1 python -m pytest tests/integration -vv`.
- In PowerShell, restore the previous environment value after temporarily setting `WIRESTRIDE_RUN_INTEGRATION`.
- Use `--fast` only for iteration, not as CI-parity evidence.
- Docs-only or text-only changes may use self-review unless they alter API promises, examples, security guidance, CI instructions, process guidance, or release notes; those require the relevant Docs/Examples, Compat/API, or Harness/CI review.

## Review Expectations

- Behavior changes require Lifecycle, Security, and Test Gap review.
- Compat/API review is required when changes touch models, public facade modules, serialization, executable examples, release notes/`CHANGELOG.md`, or README/API/architecture docs with semantic API, lifecycle, capture, or security claims.
- Harness/CI review is required for integration tests, Docker-lab assets, CI workflows, quality-gate tooling, or process guidance such as `AGENTS.md`, `CONTRIBUTING.md`, and `docs/quality_gate.md`.
- Fix or explicitly rebut every P1/P2 finding before pushing.
- Accepted P1/P2 findings must include a regression test, harness improvement, or checklist rule.
