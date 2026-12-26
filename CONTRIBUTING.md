# Contributing to wirestride

Thanks for contributing.

WireStride is a focused library for remote execution and packet capture over
SSH jump chains. The project is niche on purpose: reliability, explicit
security behavior, and reviewable lifecycle code matter more here than raw
feature count.

## Start Here

1. Read [README.md](README.md) for scope, API shape, and current limitations.
2. Skim `src/wirestride` before making assumptions about route, runner, and
   adapter boundaries.
3. Keep changes small, explicit, and easy to review.

## Project-Specific Expectations

These rules are important and should be preserved unless there is a very good
reason to change them.

- Preserve explicit route semantics:
  - the route is an ordered list of hops
  - multi-hop behavior is built with Paramiko channels, not remote `ssh`
- Preserve detached job semantics:
  - jobs have a remote workdir
  - jobs return reconnectable handles
  - `start`, `stop`, `wait`, `collect`, and cleanup behavior must stay
    predictable
- Preserve security-oriented defaults:
  - strict host-key checking should remain the default
  - no hidden host-key bypasses
  - no silent credential fallbacks
  - no hardcoded machine-specific assumptions
- Keep the core library independent from caller-specific inventories and
  file formats:
  - XML, CSV, database, or device-inventory parsing belongs in project glue,
    not in the core package
- Do not leak secrets:
  - never commit real credentials, keys, or known-host files
  - avoid writing passwords into serialized handles, logs, or generated
    payload files when a runtime-only path is possible
- Add or update tests when behavior changes.
- Update documentation when user-visible behavior or guarantees change.

## Development Workflow

### Branching Strategy

- `main` should stay releasable.
- Do not commit directly to `main`.
- Use pull requests for all non-trivial changes.

### Branch Naming

Preferred branch names use:

```text
<type>/<short-description>
```

Examples:

```text
feat/sudo-password-support
fix/route-host-key-alias
refactor/capture-staging-helper
docs/readme-api-usage
test/batch-resume-coverage
ci/docker-integration-workflow
```

If you are working through Codex or another local coding agent, a
`codex/<short-description>` branch is also acceptable for topic work.

### Working Process

1. Branch from `main`.
2. Implement one focused concern at a time.
3. Add or update tests alongside the change.
4. Run the quality gate helper and every required local check.
5. Open or update a pull request with a clear summary.

## Commit Message Policy

This repository uses Conventional Commits.

### Format

```text
<type>(<scope>): <summary>

[optional body]

[optional footer]
```

### Header Rules

- Use imperative mood, for example `add`, not `added`.
- Do not end the header with a period.
- Keep the header at or below 72 characters.
- Keep it concise and specific.
- Scope is recommended but optional.

Examples:

```text
feat(runner): add password-backed sudo execution
fix(route): preserve alias host keys on stale target entries
refactor(tools): extract shared sudo helper
docs(contributing): clarify integration test expectations
```

### Allowed Types

```text
feat      new functionality
fix       bug fix
refactor  internal restructuring without intended behavior change
docs      documentation changes
test      tests
build     build system or dependencies
ci        CI or automation changes
perf      performance improvements
chore     maintenance tasks
revert    revert previous commit
```

### Commit Body Guidance

The commit body should explain context, not restate the diff.

It should answer:

- Why was this change necessary?
- What changed conceptually?
- Were any invariants, tradeoffs, or security constraints involved?

A body is expected for:

- `feat`
- `fix`
- `refactor`
- any change that affects API behavior, lifecycle behavior, auth, host keys,
  remote execution, privilege escalation, or artifact collection

## Pull Requests

### General Rules

- Keep pull requests focused on one concern.
- Avoid mixing docs-only work with behavior-heavy refactors when possible.
- Prefer small to medium-sized PRs over giant batches of unrelated fixes.
- Call out user-visible behavior changes explicitly.

### PR Title

PR titles should follow Conventional Commits:

```text
<type>(<scope>): <summary>
```

### PR Expectations

Before opening or updating a PR:

- `python tools/quality_gate.py` was run for non-docs/text updates
- required local checks pass
- when the gate prints advisory test coverage, integration focus, or suggested
  scenario commands, those expectations were covered or intentional gaps are
  explained in the PR
- suggested scenario commands may be used for focused local confidence, but they
  do not replace any required local check printed by the gate
- use `python tools/quality_gate.py --run-suggested --paths <changed-file>` when
  you want the gate to run its focused advisory scenarios for a narrow path set
- new behavior has tests
- user-visible changes are documented
- security-sensitive changes are described clearly

A good PR explains:

- what changed
- why it changed
- what was verified locally
- what could not be verified locally, if anything

## Quality Gate v1

For behavior-changing PR updates, run the local quality gate before every PR
update, not before every local intermediate push.

Primary command:

```bash
python tools/quality_gate.py
```

The helper compares your current checkout against `origin/main` and prints:

- changed files
- inferred primary risk classes
- advisory expected test coverage, integration focus, and suggested integration
  scenarios or commands
- required local checks
- required agent reviews
- whether Docker-backed integration checks are required

The detailed playbook, agent prompts, and finding catalog live in
[docs/quality_gate.md](docs/quality_gate.md).

Focused scenario runner:

```bash
python tools/quality_gate.py --list-scenarios
python tools/quality_gate.py --run-suggested --paths src/wirestride/route.py
```

Focused scenario runner commands do not replace required full Docker integration
checks when the gate prints them.
If pytest reports selected scenarios as skipped, treat them as unverified and
call that out in PR notes.

### Required Agent Reviews

For behavior-changing PRs, all three are mandatory:

- `Lifecycle Reviewer`
- `Security Reviewer`
- `Test Gap Reviewer`

Additionally required when the helper says so:

- `Compat/API Reviewer`
- `Harness/CI Reviewer`

Every accepted P1/P2 finding in a PR must produce one of the following in the
same PR:

- a regression test
- a harness improvement
- a new checklist rule

### Risk-Class Rule

PRs should stay within one primary risk class unless the cross-cut is
technically unavoidable:

- `Lifecycle/Runtime`
- `Connection/Security`
- `Tool/Capture`
- `Integration/Harness/CI`
- `Docs/Examples`

Cross-cutting public API, serialization, or external-adapter changes should
stay narrow and be called out explicitly in the PR.

## Test Expectations

WireStride has a lot of lifecycle and failure-path logic. Tests should be
chosen by behavior, not just by touched file.

For changes in `route`, `session`, `runner`, `batch`, or tool adapters:

- no PR without at least one happy-path test
- no PR without at least one failure, rollback, or error-path test
- no PR touching handles, serialization, or batch resume behavior without a
  resume or deserialization test

### Standard Local Checks

Run this before every PR update and then run every local check printed by the
helper:

```bash
python tools/quality_gate.py
```

If the change touches routing, real SSH execution, privilege escalation, or
capture lifecycle and Docker is available, also run:

```bash
WIRESTRIDE_RUN_INTEGRATION=1 python -m pytest tests/integration -vv
```

On PowerShell:

```powershell
$old=$env:WIRESTRIDE_RUN_INTEGRATION
$code=0
try {
  $env:WIRESTRIDE_RUN_INTEGRATION="1"
  python -m pytest tests/integration -vv
  $step=$LASTEXITCODE
  if ($null -eq $step) { $step=1 }
  if ($step -ne 0 -and $code -eq 0) { $code=$step }
} catch {
  if ($code -eq 0) { $code=1 }
} finally {
  if ($null -eq $old) {
    Remove-Item Env:WIRESTRIDE_RUN_INTEGRATION -ErrorAction SilentlyContinue
  } else {
    $env:WIRESTRIDE_RUN_INTEGRATION=$old
  }
}
exit $code
```

If Docker is not available, say so in the PR and be explicit that only unit
and scaffold coverage were verified locally.

### Behavior Matrix

Use this matrix as a minimum guide:

| Area | Minimum coverage to add or update |
| --- | --- |
| `RouteConnector` | direct route, multi-hop chain, host-key behavior, hop-specific failure |
| `RemoteSession` | command execution, glob resolution, optional artifacts, download failures |
| `JobRunner` | start/collect happy path, timeout or signal path, failed exit behavior |
| `BatchRunner` | grouped-route happy path, partial-start rollback, resume or serialized-handle path |
| Tool adapters | preflight, command rendering, staging behavior, artifact parsing |
| Integration | direct SSH, 1-hop and N-hop, key or passphrase auth, remote capture lifecycle |

## Required Self-Review

Before pushing, ask:

- What happens if some jobs start and a later one fails?
- What happens after serialization or reconnect without in-memory state?
- Can labels, filenames, paths, or artifact names collide?
- Are optional artifacts handled differently from required ones where needed?
- Do timeout, stop, cleanup, and signal paths actually take effect?
- Do auth, host-key, and sudo paths still behave correctly with default
  settings?
- Are any secrets exposed in logs, handles, payload files, or command text?

## Documentation

Update documentation when:

- APIs change
- behavior changes
- examples change
- guarantees or defaults change
- limitations or prerequisites change

For WireStride that usually means some combination of:

- [README.md](README.md)
- examples under `examples/`
- integration notes in test or workflow files

## Final Notes

- Prefer clarity over cleverness.
- Prefer explicit data flow over hidden fallback behavior.
- Prefer one well-covered happy path over three partially-working abstractions.
- Keep the project useful for its niche: reliable remote command and capture
  orchestration over SSH.
