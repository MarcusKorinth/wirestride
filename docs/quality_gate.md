# WireStride Quality Gate v1

This playbook exists to stop recurring PR findings before they hit GitHub
review. The gate is intentionally stricter than the normal project workflow
because WireStride has a lot of stateful SSH, lifecycle, and privilege
behavior where small misses create follow-up review churn.

## When To Run It

Run the gate before every PR update that changes behavior or review-critical
scaffolding.

That means:

- before pushing a new behavior-changing commit to an open PR
- before pushing a review-fix update to an open PR
- before pushing integration-harness or CI changes that affect verification

Do not run the full gate before every local intermediate push. Docs-only or
text-only changes do not require the 3-5 agent workflow.

For docs-only PRs, mark runtime, security, and integration checks as not
applicable in the PR template and run a spelling/link-oriented self-review
instead. If a docs change alters public API promises, examples, security
guidance, CI instructions, process guidance, or release notes, treat it as
`Docs/Examples` plus the relevant `Compat/API Reviewer` or
`Harness/CI Reviewer`.

## Quick Start

From the repository root:

```bash
python tools/quality_gate.py
```

The helper compares the current checkout against `origin/main`, including
committed, staged, unstaged, and untracked files. It prints:

- changed files
- inferred primary risk classes
- cross-cutting surfaces such as public API or serialization
- advisory expected test coverage for the affected risk classes
- advisory integration focus areas when realism checks may matter
- advisory suggested integration scenarios and focused pytest commands
- required local checks
- required agent reviews
- whether Docker integration checks are required

If you need to inspect an explicit file set or a different base ref:

```bash
python tools/quality_gate.py --base-ref origin/main
python tools/quality_gate.py --paths src/wirestride/runner.py tests/unit/test_runner.py
python tools/quality_gate.py --fast --paths src/wirestride/runner.py
```

## Mandatory Gate Before PR Updates

For behavior-changing PR updates:

1. Run `python tools/quality_gate.py`.
2. Run every local check the helper marks as required.
3. Run every required agent review from this playbook.
4. Fix or explicitly rebut every P1/P2 finding before pushing.
5. For every accepted P1/P2 finding, add one of:
   - a regression test
   - a harness improvement
   - a new checklist rule
6. After the final behavior or review-fix commit, rerun every required check on
   the current HEAD and name that exact validated commit in the PR description.
   Do not carry CI-parity claims forward from an older head.

## Required Local Checks

By default the helper prints the full CI-parity gate, including the complete
Linux supervision suite as an unprivileged container user and a separate
root-capable Docker check for the watchdog ownership boundary. The registered
`root_watchdog` pytest marker is the sole selection source for that check, so
`tests/unit -m root_watchdog` automatically includes every marked unit test,
including test-class methods, without synchronizing node IDs across the helper
and CI. The local container asserts UID 0 before collection. CI performs the
same assertion through non-interactive `sudo` and runs pytest through that
verified interpreter, so it fails before pytest when UID 0 is unavailable. A
root-only pytest plugin converts any selected skip into a failure; ordinary
unprivileged unit runs may still report the expected root skips.
Base checks for behavior-changing PRs are shown below in POSIX shell form for
reference.
Always run the exact commands printed by `python tools/quality_gate.py` for
the current platform. On Windows, the helper emits PowerShell-native build,
twine, wheel, sdist, and integration commands that use
`.quality-wheel\Scripts\python.exe`, `.quality-sdist\Scripts\python.exe`, and
PowerShell glob expansion instead of the POSIX paths and globs shown here.
For both Docker checks it also renders the read-only bind mount with
PowerShell's `${PWD}` syntax. The containers disable Python bytecode and pytest
cache writes. The Linux supervision and guardian-identity run executes as `nobody`;
it covers real pidfd stop/restart and handoff behavior. The focused root run
covers the ownership cases that are otherwise skipped as an unprivileged user
or on Windows.

Mark a root-dependent parameter with `pytest.param(..., marks=pytest.mark.root_watchdog)`
when its sibling cases can run without root. Do not skip root-required cases via
inline UID-dependent `pytest.skip()` calls: the discovery regression rejects those
just like per-test UID skip decorators, because the separate root run selects only
marked cases. Permission tests that must run as a non-root user remain separate.

```bash
python -m pytest tests/unit -vv --cov=wirestride --cov-report=term-missing --cov-fail-under=90
docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -v "$PWD:/workspace:ro" -w /workspace python:3.12-slim sh -lc "python -m pip install --no-cache-dir -q '/workspace[test]' && runuser -u nobody -- env HOME=/tmp PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider tests/unit/test_supervision.py tests/unit/test_guardian_identity.py -vv"
docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -v "$PWD:/workspace:ro" -w /workspace python:3.12-slim sh -lc "python -m pip install --no-cache-dir -q '/workspace[test]' && python -c 'import os; assert os.geteuid() == 0' && python -m pytest -p no:cacheprovider tests/unit -m root_watchdog -p tests.root_watchdog_plugin -vv"
python -m ruff check src tests examples tools scripts
python -m mypy
python -m compileall src tests examples tools scripts
python -c "from pathlib import Path; import shutil; p=Path('.quality-dist'); shutil.rmtree(p) if p.exists() else None; assert not p.exists()" && python -m build --outdir .quality-dist
python -m twine check .quality-dist/*
python -c "from pathlib import Path; import shutil; p=Path('.quality-wheel'); shutil.rmtree(p) if p.exists() else None; assert not p.exists()" && python -m venv .quality-wheel
.quality-wheel/bin/python -m pip install --upgrade pip
.quality-wheel/bin/python -m pip install .quality-dist/*.whl
.quality-wheel/bin/python -c "import importlib.resources; import wirestride; print(wirestride.__all__[0]); from wirestride.supervision import RemoteWatchdog; assert importlib.resources.files(wirestride).joinpath('_assets').joinpath('remote_watchdog.sh').is_file(); assert '__WIRESTRIDE_' not in RemoteWatchdog.WATCHDOG_SCRIPT; assert 'watchdog_protocol_version=5' in RemoteWatchdog.WATCHDOG_SCRIPT"
python -c "from pathlib import Path; import shutil; p=Path('.quality-sdist'); shutil.rmtree(p) if p.exists() else None; assert not p.exists()" && python -m venv .quality-sdist
.quality-sdist/bin/python -m pip install --upgrade pip
.quality-sdist/bin/python -m pip install .quality-dist/*.tar.gz
.quality-sdist/bin/python -c "import importlib.resources; import wirestride; assert importlib.resources.files(wirestride).joinpath('py.typed').is_file(); from wirestride.supervision import RemoteWatchdog; assert importlib.resources.files(wirestride).joinpath('_assets').joinpath('remote_watchdog.sh').is_file(); assert '__WIRESTRIDE_' not in RemoteWatchdog.WATCHDOG_SCRIPT; assert 'watchdog_protocol_version=5' in RemoteWatchdog.WATCHDOG_SCRIPT"
```

Both installed-distribution smokes require the packaged remote-watchdog asset,
a fully rendered script without `__WIRESTRIDE_` placeholders, and watchdog
protocol 5. The wheel smoke retains the public import check, while the sdist
smoke also retains the `py.typed` resource check.

CI also runs the unit suite with the same 90% coverage threshold from the unpacked sdist,
using the package installed in a separate virtual environment.

Use `python tools/quality_gate.py --fast` only while iterating locally; it keeps
the short unit/lint/type loop visible without claiming CI parity.

If the helper says integration checks are required:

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
  $code=$LASTEXITCODE
  if ($null -eq $code) {
    $code=1
  }
} catch {
  $code=1
} finally {
  if ($null -eq $old) {
    Remove-Item Env:WIRESTRIDE_RUN_INTEGRATION -ErrorAction SilentlyContinue
  } else {
    $env:WIRESTRIDE_RUN_INTEGRATION=$old
  }
}
exit $code
```

If Docker is unavailable locally, the PR must say that only unit/scaffold
verification ran locally.

Docs-only exception:

- README, docs, changelog, PR-template wording, and process docs such as
  `AGENTS.md` or `CONTRIBUTING.md` may skip unit, integration, lint, type,
  and build checks only when no source, test, workflow, packaging, or
  executable example files changed.
- The PR must state that the change is docs-only and list any unchecked API,
  process, or release claims.

## Primary Risk Classes

Each PR should stay within one primary risk class unless the cross-cut is
technically unavoidable.

- `Lifecycle/Runtime`
  - `session`, `runner`, `batch`, `interactive`, attached execution,
    route planning, shared runtime helpers
- `Connection/Security`
  - route construction, host-key behavior, auth defaults, hop-specific errors
- `Tool/Capture`
  - adapters, capture planning, capture staging, privileged tool behavior
- `Integration/Harness/CI`
  - Docker lab, integration tests, CI workflows, verification realism
- `Docs/Examples`
  - README, examples, process docs, PR templates, helper docs

Cross-cutting surfaces such as `models.py`, tracked public model/facade modules,
serialization, or external-adapter glue do not get their own primary class.
They should stay narrow and must trigger the `Compat/API Reviewer`.
When `models.py` changes capture-facing specs or validation, the helper may
also assign the `Tool/Capture` primary class so adapter and artifact behavior
expectations remain visible.

## Advisory Test Contracts

The quality gate prints expected test coverage and integration focus sections.
These sections are advisory in v1: they do not change the process exit code and
they do not prove that the tests exist. Treat them as the minimum coverage
conversation for the PR description, author self-review, and reviewer prompts.

| Risk or surface | Expected test coverage |
| --- | --- |
| `Lifecycle/Runtime` | Happy path, failure or rollback, cleanup/idempotency, touched timeout/stop/wait/collect transitions, and resume or handle-safety behavior when handles or retained contexts are affected |
| `Connection/Security` | Direct and multi-hop route behavior, host-key behavior, hop-specific failures, auth defaults or credential fallback decisions, and secret/path injection guards |
| `Tool/Capture` | Adapter preflight, rendered command behavior, privilege staging, artifact parsing, cleanup, and rotated or multi-file capture behavior when capture output shape changes |
| `Tool/Script` | Script rendering, upload staging, artifact collection, and archive output behavior |
| `Public API/serialization` | Dataclass/default compatibility, serialized handle roundtrips, forged or untrusted handle rejection when trust boundaries change, and README/example/API/architecture-doc consistency |
| `Integration/Harness/CI` | Docker gate behavior, environment restoration, skip semantics, CI-parity command output, and harness realism for changed infrastructure |
| API docs/examples | Semantic API claims, snippets, and executable examples stay aligned with actual behavior |

Advisory highlights from typical outputs:

- A `src/wirestride/runner.py` change should point reviewers at lifecycle happy
  path, rollback, cleanup/idempotency, timeout/stop/wait/collect, and
  resume/handle-safety coverage, plus Docker lifecycle and capture
  stop/collect, transfer-limit, and final artifact integration focus.
- A `src/wirestride/session.py` change should pair Docker lifecycle focus with
  capture artifact download, transfer-limit, skip-filtering, and path-handling
  focus when it suggests `capture_lifecycle`.
- A `src/wirestride/tools/tcpdump.py` change should point reviewers at adapter
  preflight, rendered command behavior, privilege staging, artifact parsing,
  cleanup, capture-output shape coverage, and privileged capture integration
  focus.
- A `docs/api.md` or `docs/architecture.md` change should not require runtime
  checks by itself, but it should call out API-claim consistency when semantic
  API, lifecycle, capture, or security behavior is described.
- Documentation or behavior changes that describe incremental tcpdump harvest
  disk bounds must cross-check both controller-side `ArtifactLimits` and
  sensor-side removal guarantees across `docs/api.md` and `docs/architecture.md`.

Every accepted P1/P2 finding must still add a regression test, harness
improvement, or checklist rule as required by this gate. For repeated lower
severity patterns, consider updating these advisory contracts so future PRs see
the gap before review, but those updates are not a new blocking rule.

## Advisory Integration Scenario Catalog

The quality gate also prints suggested integration scenarios and focused
platform-native pytest commands for path sets that map to existing Docker
integration coverage. These suggestions are advisory in the default report:
they are useful local confidence checks, but they are not new pytest markers,
they do not change the default report exit code, and they do not replace the
full integration command when that command is listed under required local
checks.

Scenario commands use existing markers such as `integration_ssh` and
`integration_capture` plus a focused `-k` expression against
`tests/integration/test_end_to_end.py`.

To inspect or run the catalog directly:

```bash
python tools/quality_gate.py --list-scenarios
python tools/quality_gate.py --run-scenario ssh_multihop script_adapter
python tools/quality_gate.py --run-suggested --paths src/wirestride/route.py
```

The runner sets `WIRESTRIDE_RUN_INTEGRATION=1` only for the child pytest process.
If Docker is unavailable, the existing integration skip logic applies.
Runner modes are executable helpers: successful or empty runs exit `0`, failing
scenario subprocesses return `1` after all requested scenarios run, and unknown
scenario names return `2` without launching pytest.
A `0` exit can still include pytest skips when Docker is unavailable; skipped
scenarios are not Docker-backed verification and should be called out as
unverified in PR notes.
The list and runner modes print any scenario scope notes, including the warning
that `download_transfer_limits` is representative rather than exhaustive.
Changes to `tests/unit/test_integration_lab.py` are treated as Harness/CI changes
and require full Docker integration because that unit harness controls Docker-lab
realism.

| Scenario | Focus | Typical triggers |
| --- | --- | --- |
| `ssh_multihop` | Direct, one-hop, and prefix-route SSH realism | `src/wirestride/route.py`, `tests/integration/`, `.github/workflows/` |
| `ssh_auth_keys` | Passphrase and distinct-key route auth | `src/wirestride/route.py`, `tests/integration/` |
| `runtime_lifecycle` | Detached command start, stop, wait, collect, and cleanup behavior | `src/wirestride/session.py`, `src/wirestride/runner.py`, `src/wirestride/batch.py`, `src/wirestride/_handle_validation.py`, `src/wirestride/utils.py`, `tests/integration/` |
| `download_transfer_limits` | WireStride-managed download pacing through real SFTP artifact transfer | `src/wirestride/session.py`, `src/wirestride/runner.py`, `src/wirestride/interactive.py`, `src/wirestride/batch.py`, `src/wirestride/attached.py`, `src/wirestride/models.py`, `src/wirestride/supervision.py`, `src/wirestride/tools/tcpdump.py`, `tests/integration/` |
| `interactive_prompts` | PTY prompt sequencing and timeout realism | `src/wirestride/interactive.py`, `tests/integration/` |
| `capture_lifecycle` | tcpdump/dumpcap collection and batch capture behavior | `src/wirestride/session.py`, `src/wirestride/runner.py`, `src/wirestride/tools/` except `src/wirestride/tools/script.py`; plus `src/wirestride/models.py`, `src/wirestride/utils.py`, `src/wirestride/batch.py`, `src/wirestride/capture.py`, `src/wirestride/plan.py`, `tests/integration/`, `.github/workflows/` |
| `privileged_capture` | sudo, su, and attached capture staging behavior | `src/wirestride/tools/` except `src/wirestride/tools/script.py`; plus `src/wirestride/models.py`, `src/wirestride/utils.py`, `src/wirestride/attached.py`, `tests/integration/` |
| `supervision_recovery` | watchdog and guardian recovery behavior | `src/wirestride/supervision.py`, `src/wirestride/guardian.py`, `src/wirestride/batch.py`, `src/wirestride/tools/tcpdump.py`, `tests/integration/` |
| `script_adapter` | Script upload and artifact collection behavior | `src/wirestride/tools/script.py`, `tests/integration/` |

`download_transfer_limits` is a representative real-SFTP pacing smoke for
shared artifact download throttling. For Models, Interactive, Batch, Attached,
Supervision, or tcpdump changes, pair it with the surface-specific unit
tests and the relevant lifecycle or recovery scenario; it does not by itself
prove each surface's transfer-limit plumbing.

Advisory highlights from scenario output:

- A `src/wirestride/route.py` change should suggest `ssh_multihop` and
  `ssh_auth_keys` commands using `integration_ssh`.
- A `src/wirestride/tools/tcpdump.py` change should suggest
  `capture_lifecycle`, `privileged_capture`, `supervision_recovery`, and
  `download_transfer_limits` commands.
- A `src/wirestride/tools/script.py` change should suggest `script_adapter`
  commands using `integration_ssh`.
- A docs-only API, architecture, or security-claim change should keep the
  compatibility/test-contract conversation visible, but it should not emit
  integration scenarios by itself.

## Required Agent Reviews

### Always Required For Behavior Changes

Run all three:

- `Lifecycle Reviewer`
- `Security Reviewer`
- `Test Gap Reviewer`

### Conditionally Required

- `Compat/API Reviewer`
  - required when `models`, tracked public facade modules (`capture.py`,
    `plan.py`, `attached.py`, `interactive.py`, `runner.py`, `batch.py`, `session.py`,
    `supervision.py`, `guardian.py`, `src/wirestride/tools/`,
    or `src/wirestride/__init__.py`),
    serialization, adapter hook contracts, executable
    examples, release notes/`CHANGELOG.md`, or README/API/architecture docs
    with semantic API, lifecycle, capture, or security claims change
  - `supervision.py`, `guardian.py`, and the supervision unit surface are
    tracked because guardian identity and journal payloads are serialized
    recovery state.
- `Harness/CI Reviewer`
  - required when integration tests, Docker-lab assets, CI workflows,
    quality-gate tooling, or process guidance such as `AGENTS.md`,
    `CONTRIBUTING.md`, and `docs/quality_gate.md` change

## Agent Prompt Templates

Use these prompts as the starting point for local Codex sub-agent reviews.
Keep them narrow. Ask for findings only, not style commentary.

### Lifecycle Reviewer

```text
Review this WireStride diff only for lifecycle and state-machine risks.
Ignore style, naming, and formatting.

Focus on:
- start/stop/wait/collect behavior
- timeout handling
- cleanup and rollback
- EOF / half-close behavior
- serialization / resume / reconnect
- partial failure after partial success

Return only concrete P1/P2 findings with file references and missing
regression tests.
```

### Security Reviewer

```text
Review this WireStride diff only for security-sensitive behavior.
Ignore style and non-security refactors.

Focus on:
- auth and host-key handling
- sudo and secret transport
- leaked secrets in logs, payloads, handles, or generated files
- env, path, glob, and filename injection
- reserved asset names and path collisions

Return only concrete P1/P2 findings with file references and missing
regression tests.
```

### Test Gap Reviewer

```text
Review this WireStride diff only for missing test coverage.
Do not suggest implementation changes unless they are needed to explain the
missing coverage.

Focus on:
- missing happy-path tests
- missing failure / rollback tests
- missing regression tests for the actual bug class
- missing integration or harness coverage when local unit coverage is not
  enough

Return only concrete P1/P2 test gaps with file references.
```

### Compat/API Reviewer

```text
Review this WireStride diff only for compatibility and public API issues.
Ignore style and internal implementation preferences.

Focus on:
- serialization / deserialization contracts
- handle compatibility
- public dataclass fields
- __init__ exports
- README and examples matching actual API behavior

Return only concrete P1/P2 findings with file references.
```

### Harness/CI Reviewer

```text
Review this WireStride diff only for integration realism and verification
quality.
Ignore style and non-test implementation details.

Focus on:
- Docker lab realism
- CI blind spots
- chunk splitting, EOF, prompt suffixes, and other SSH realism cases
- missing integration cases for multi-hop, sudo, or capture behavior

Return only concrete P1/P2 findings with file references.
```

## Review-Finding Catalog

Each recurring finding class should map to a specific test or harness pattern.

| Finding class | Typical cause | Subsystems | Minimum countermeasure |
| --- | --- | --- | --- |
| Prompt/state drift | stale transcript reuse, premature step advance | `session`, `interactive` | add or update PTY prompt sequencing regression |
| EOF / half-close miss | stdin never closes after final step | `session`, `interactive` | add EOF or no-step interactive regression |
| Partial-start leak | later failure after earlier success | `runner`, `batch` | add rollback or cleanup regression |
| Resume mismatch | serialized handle loses data or adapter behavior | `batch`, `models`, `runner` | add serialization / rehydrate regression |
| Unsafe handle path | restored handle points outside runner workdir | `runner`, `models` | add path-containment regression before status/stop/collect/cleanup |
| Artifact budget miss | broad glob or large capture bypasses caps | `session`, `runner`, `tools` | add count, per-file, and aggregate limit regression |
| Secret leakage | password or key material reaches logs/payloads | `runner`, `interactive`, `tools` | add regression plus checklist note if needed |
| Path / filename collision | unsafe path segment or reserved filename | `runner`, `session`, `tools`, `utils` | add regression for collision or sanitization |
| Host-key drift | alias or default host-key behavior diverges | `route` | add host-key / alias regression |
| Optional artifact mismatch | missing artifact handled like required one | `session`, `runner`, `batch`, adapters | add failure-path regression |

## Harness Expansion Targets

The following areas should keep growing as recurring bug classes appear.

### `session` / `interactive`

- chunk splitting
- prompt suffixes
- stale transcript handling
- EOF / half-close behavior
- no-step vs final-step behavior

### `runner` / `batch`

- partial start
- rollback
- timeout
- signal forwarding
- serialization / resume

### `route` / security

- strict host-key behavior
- host-key aliases
- hop-specific failures
- secret, path, and filename collisions

## Success Criteria

For the next five behavior-changing PRs:

- no repeated finding class without a new countermeasure
- every accepted P1/P2 finding adds a test, harness improvement, or process
  rule
- follow-up findings trend downward
- target average: at most two real follow-up findings per PR update

The playbook is good enough when another engineer can run the gate and know:

- which checks are required
- which agents to run
- how to write the agent prompts
- what test or harness response is expected for a repeated finding
