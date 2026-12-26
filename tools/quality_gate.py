from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

_BASE_CHECK_PATHS = ("src", "tests", "examples", "tools", "scripts")
DOCKER_CHECK_TIMEOUT_SECONDS = 10.0
DOCKER_CHECK_ATTEMPTS = 3
DOCKER_CHECK_RETRY_DELAY_SECONDS = 0.25
_sleep = time.sleep
INTEGRATION_ENV_VAR = "WIRESTRIDE_RUN_INTEGRATION"
SCENARIO_SKIP_NOTE = (
    "Note: if pytest reports selected integration tests as skipped, those skipped scenarios were not "
    "Docker-verified."
)
_REPO_ROOT = Path(__file__).resolve().parents[1]


_CHECK_PATHS = " ".join(_BASE_CHECK_PATHS)


def _powershell_native_command(command: str) -> str:
    return f"{command}; if (-not $?) {{ exit 1 }}; if ($LASTEXITCODE -ne 0) {{ exit $LASTEXITCODE }}"


def _strict_remove_command(path: str) -> str:
    return (
        'python -c "from pathlib import Path; import shutil; '
        f"p=Path('{path}'); shutil.rmtree(p) if p.exists() else None; assert not p.exists()\""
    )


def _powershell_remove_path_command(path: str) -> str:
    return (
        f"for ($i=0; $i -lt 3 -and (Test-Path -LiteralPath '{path}'); $i++) {{ try {{ "
        f"Remove-Item -LiteralPath '{path}' -Recurse -Force -ErrorAction Stop "
        f"}} catch {{ if ($i -eq 2) {{ Write-Error $_; exit 1 }}; Start-Sleep -Milliseconds 250 }} }}; "
        f"if (Test-Path -LiteralPath '{path}') {{ Write-Error 'Failed to remove {path}'; exit 1 }}"
    )


_CLEAN_QUALITY_DIST_COMMAND = _strict_remove_command(".quality-dist")
_CLEAN_QUALITY_WHEEL_COMMAND = _strict_remove_command(".quality-wheel")
_CLEAN_QUALITY_SDIST_COMMAND = _strict_remove_command(".quality-sdist")
_WINDOWS_CLEAN_QUALITY_DIST_COMMAND = _powershell_remove_path_command(".quality-dist")
_WINDOWS_CLEAN_QUALITY_WHEEL_COMMAND = _powershell_remove_path_command(".quality-wheel")
_WINDOWS_CLEAN_QUALITY_SDIST_COMMAND = _powershell_remove_path_command(".quality-sdist")
_POSIX_BUILD_CHECK = f"{_CLEAN_QUALITY_DIST_COMMAND} && python -m build --outdir .quality-dist"
_WINDOWS_BUILD_CHECK = (
    _WINDOWS_CLEAN_QUALITY_DIST_COMMAND
    + "; "
    + _powershell_native_command("python -m build --outdir .quality-dist")
)
_PACKAGE_WATCHDOG_SMOKE = (
    "from wirestride.supervision import RemoteWatchdog; "
    "assert importlib.resources.files(wirestride).joinpath('_assets').joinpath('remote_watchdog.sh').is_file(); "
    "assert '__WIRESTRIDE_' not in RemoteWatchdog.WATCHDOG_SCRIPT; "
    "assert 'watchdog_protocol_version=5' in RemoteWatchdog.WATCHDOG_SCRIPT"
)
ROOT_WATCHDOG_MARKER = "root_watchdog"
ROOT_WATCHDOG_PLUGIN = "tests.root_watchdog_plugin"
_ROOT_WATCHDOG_SELECTION = (
    f"tests/unit -m {ROOT_WATCHDOG_MARKER} -p {ROOT_WATCHDOG_PLUGIN}"
)
_ROOT_UID_CHECK = "python -c 'import os; assert os.geteuid() == 0'"
_POSIX_LINUX_WATCHDOG_CHECK = (
    'docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -v "$PWD:/workspace:ro" '
    "-w /workspace python:3.12-slim sh -lc "
    "\"python -m pip install --no-cache-dir -q '/workspace[test]' && "
    "runuser -u nobody -- env HOME=/tmp PYTHONDONTWRITEBYTECODE=1 "
    "python -m pytest -p no:cacheprovider tests/unit/test_supervision.py tests/unit/test_guardian_identity.py -vv\""
)
_WINDOWS_LINUX_WATCHDOG_CHECK = (
    'docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -v "${PWD}:/workspace:ro" '
    "-w /workspace python:3.12-slim sh -lc "
    "\"python -m pip install --no-cache-dir -q '/workspace[test]' && "
    "runuser -u nobody -- env HOME=/tmp PYTHONDONTWRITEBYTECODE=1 "
    "python -m pytest -p no:cacheprovider tests/unit/test_supervision.py tests/unit/test_guardian_identity.py -vv\""
)
_POSIX_ROOT_WATCHDOG_CHECK = (
    'docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -v "$PWD:/workspace:ro" '
    "-w /workspace python:3.12-slim sh -lc "
    f"\"python -m pip install --no-cache-dir -q '/workspace[test]' && "
    f"{_ROOT_UID_CHECK} && "
    f"python -m pytest -p no:cacheprovider {_ROOT_WATCHDOG_SELECTION} -vv\""
)
_WINDOWS_ROOT_WATCHDOG_CHECK = (
    'docker run --rm -e PYTHONDONTWRITEBYTECODE=1 -v "${PWD}:/workspace:ro" '
    "-w /workspace python:3.12-slim sh -lc "
    f"\"python -m pip install --no-cache-dir -q '/workspace[test]' && "
    f"{_ROOT_UID_CHECK} && "
    f"python -m pytest -p no:cacheprovider {_ROOT_WATCHDOG_SELECTION} -vv\""
)
FAST_LOCAL_CHECKS = (
    "python -m pytest tests/unit -q",
    f"python -m ruff check {_CHECK_PATHS}",
    "python -m mypy",
)
_POSIX_FULL_LOCAL_CHECKS = (
    "python -m pytest tests/unit -vv --cov=wirestride --cov-report=term-missing --cov-fail-under=90",
    _POSIX_LINUX_WATCHDOG_CHECK,
    _POSIX_ROOT_WATCHDOG_CHECK,
    f"python -m ruff check {_CHECK_PATHS}",
    "python -m mypy",
    f"python -m compileall {_CHECK_PATHS}",
    _POSIX_BUILD_CHECK,
    "python -m twine check .quality-dist/*",
    f"{_CLEAN_QUALITY_WHEEL_COMMAND} && python -m venv .quality-wheel && "
    ".quality-wheel/bin/python -m pip install --upgrade pip && "
    ".quality-wheel/bin/python -m pip install .quality-dist/*.whl && "
    '.quality-wheel/bin/python -c "import importlib.resources; import wirestride; '
    "print(wirestride.__all__[0]); "
    f'{_PACKAGE_WATCHDOG_SMOKE}"',
    f"{_CLEAN_QUALITY_SDIST_COMMAND} && python -m venv .quality-sdist && "
    ".quality-sdist/bin/python -m pip install --upgrade pip && "
    ".quality-sdist/bin/python -m pip install .quality-dist/*.tar.gz && "
    '.quality-sdist/bin/python -c "import importlib.resources; import wirestride; '
    "assert importlib.resources.files(wirestride).joinpath('py.typed').is_file(); "
    f'{_PACKAGE_WATCHDOG_SMOKE}"',
)
_WINDOWS_FULL_LOCAL_CHECKS = (
    "python -m pytest tests/unit -vv --cov=wirestride --cov-report=term-missing --cov-fail-under=90",
    _WINDOWS_LINUX_WATCHDOG_CHECK,
    _WINDOWS_ROOT_WATCHDOG_CHECK,
    f"python -m ruff check {_CHECK_PATHS}",
    "python -m mypy",
    f"python -m compileall {_CHECK_PATHS}",
    _WINDOWS_BUILD_CHECK,
    "$dists=(Get-ChildItem .quality-dist -File | ForEach-Object { $_.FullName }); "
    "if (-not $dists) { Write-Error 'No distributions found'; exit 1 }; "
    + _powershell_native_command("python -m twine check $dists"),
    (
        _WINDOWS_CLEAN_QUALITY_WHEEL_COMMAND
        + "; "
        + _powershell_native_command("python -m venv .quality-wheel")
        + "; "
        + _powershell_native_command(".quality-wheel\\Scripts\\python.exe -m pip install --upgrade pip")
        + "; "
        + "$wheel=(Get-ChildItem .quality-dist -Filter *.whl | Select-Object -First 1).FullName; "
        + "if (-not $wheel) { Write-Error 'No wheel found'; exit 1 }; "
        + _powershell_native_command(".quality-wheel\\Scripts\\python.exe -m pip install $wheel")
        + "; "
        + _powershell_native_command(
            '.quality-wheel\\Scripts\\python.exe -c "import importlib.resources; import wirestride; '
            "print(wirestride.__all__[0]); "
            f'{_PACKAGE_WATCHDOG_SMOKE}"'
        )
    ),
    (
        _WINDOWS_CLEAN_QUALITY_SDIST_COMMAND
        + "; "
        + _powershell_native_command("python -m venv .quality-sdist")
        + "; "
        + _powershell_native_command(".quality-sdist\\Scripts\\python.exe -m pip install --upgrade pip")
        + "; "
        + "$sdist=(Get-ChildItem .quality-dist -Filter *.tar.gz | Select-Object -First 1).FullName; "
        + "if (-not $sdist) { Write-Error 'No sdist found'; exit 1 }; "
        + _powershell_native_command(".quality-sdist\\Scripts\\python.exe -m pip install $sdist")
        + "; "
        + _powershell_native_command(
            '.quality-sdist\\Scripts\\python.exe -c "import importlib.resources; import wirestride; '
            "assert importlib.resources.files(wirestride).joinpath('py.typed').is_file(); "
            f'{_PACKAGE_WATCHDOG_SMOKE}"'
        )
    ),
)
FULL_LOCAL_CHECKS = _WINDOWS_FULL_LOCAL_CHECKS if os.name == "nt" else _POSIX_FULL_LOCAL_CHECKS
LINUX_WATCHDOG_CHECK = (
    _WINDOWS_LINUX_WATCHDOG_CHECK if os.name == "nt" else _POSIX_LINUX_WATCHDOG_CHECK
)
ROOT_WATCHDOG_CHECK = _WINDOWS_ROOT_WATCHDOG_CHECK if os.name == "nt" else _POSIX_ROOT_WATCHDOG_CHECK
WINDOWS_INTEGRATION_CHECK = (
    "$old=$env:WIRESTRIDE_RUN_INTEGRATION; $code=0; try { $env:WIRESTRIDE_RUN_INTEGRATION='1'; "
    "python -m pytest tests/integration -vv; $code=$LASTEXITCODE; "
    "if ($null -eq $code) { $code=1 } } catch { $code=1 } finally { if ($null -eq $old) { "
    "Remove-Item Env:WIRESTRIDE_RUN_INTEGRATION -ErrorAction SilentlyContinue } "
    "else { $env:WIRESTRIDE_RUN_INTEGRATION=$old } }; exit $code"
)
POSIX_INTEGRATION_CHECK = "WIRESTRIDE_RUN_INTEGRATION=1 python -m pytest tests/integration -vv"
INTEGRATION_CHECK = WINDOWS_INTEGRATION_CHECK if os.name == "nt" else POSIX_INTEGRATION_CHECK
INTEGRATION_SCENARIO_TEST_PATH = "tests/integration/test_end_to_end.py"


@dataclass(frozen=True)
class IntegrationScenario:
    marker: str
    expression: str


INTEGRATION_SCENARIOS: dict[str, IntegrationScenario] = {
    "ssh_multihop": IntegrationScenario(
        marker="integration_ssh",
        expression=(
            "direct_route_reaches_jump_host or route_reaches_target_over_one_hop "
            "or prefix_routes_reach_intermediate_hops_and_target "
            "or lab_topology_does_not_allow_jump1_to_resolve_three_hop_target_alias"
        ),
    ),
    "ssh_auth_keys": IntegrationScenario(
        marker="integration_ssh",
        expression=(
            "route_supports_passphrase_protected_key or "
            "route_supports_distinct_key_per_hop or "
            "later_hop_does_not_use_account_password_as_key_passphrase"
        ),
    ),
    "runtime_lifecycle": IntegrationScenario(
        marker="integration_ssh",
        expression=(
            "job_runner_executes_generic_command or "
            "stop_and_collect_refuses_to_collect_when_child_ignores_term"
        ),
    ),
    "download_transfer_limits": IntegrationScenario(
        marker="integration_ssh",
        expression="script_adapter_collects_artifacts_with_transfer_limits",
    ),
    "interactive_prompts": IntegrationScenario(
        marker="integration_ssh",
        expression=(
            "interactive_runner_waits_for_explicit_prompt_patterns or "
            "interactive_runner_times_out_when_answers_run_out"
        ),
    ),
    "capture_lifecycle": IntegrationScenario(
        marker="integration_capture",
        expression=(
            "(tcpdump_job_captures_loopback_traffic and not password_backed) or "
            "tcpdump_job_captures_with_common_capture_options or "
            "tcpdump_job_captures_with_nano_timestamp_precision or "
            "tcpdump_size_rotation_sudo_lifecycle_stages_archive or "
            "tcpdump_timed_rotation_without_file_count_collects_archive or "
            "tcpdump_timed_rotation_without_sudo_downloads_direct_files or "
            "tcpdump_size_rotation_without_sudo_downloads_direct_files or "
            "tcpdump_hardened_sudoers_least_privilege_capture_and_harvest or "
            "tcpdump_busybox_host_records_without_gnu_stat or "
            "dumpcap_job_captures_loopback_traffic_with_password_backed_sudo or "
            "restored_dumpcap_verifies_remote_payload_before_collect or "
            "restored_batch_tcpdump_verifies_remote_payload_before_stop_and_collect or "
            "restored_batch_tcpdump_collect_uses_harvest_state_base_dir or "
            "restored_batch_tcpdump_harvest_downloads_slices_after_restart or "
            "capture_plan_starts_prefix_capture_jobs_and_collects_in_reverse"
        ),
    ),
    "privileged_capture": IntegrationScenario(
        marker="integration_capture",
        expression=(
            "attached_tcpdump_sudo_command_only_stops_with_ctrl_c or "
            "attached_tcpdump_timed_rotation_sudo_lifecycle_stages_archive or "
            "tcpdump_size_rotation_sudo_lifecycle_stages_archive or "
            "tcpdump_timed_rotation_sudo_lifecycle_stages_archive or "
            "tcpdump_timed_rotation_with_password_backed_sudo_stages_archive or "
            "tcpdump_timed_rotation_with_password_backed_su_stages_archive or "
            "tcpdump_hardened_sudoers_least_privilege_capture_and_harvest or "
            "tcpdump_busybox_host_records_without_gnu_stat or "
            "tcpdump_job_captures_loopback_traffic_with_password_backed_sudo or "
            "tcpdump_job_captures_loopback_traffic_with_password_backed_su"
        ),
    ),
    "supervision_recovery": IntegrationScenario(
        marker="integration_capture",
        expression=(
            "remote_watchdog_stops_after_lease_expiry_and_recovery_collects_later or "
            "supervision_recovers_planned_start_lost_before_confirmation or "
            "supervised_tcpdump_owner_sigkill_guardian_collects or "
            "supervised_tcpdump_owner_sigkill_guardian_enforces_artifact_file_limit or "
            "supervised_rotated_tcpdump_owner_sigkill_guardian_collects_archive or "
            "supervised_least_privilege_rotated_owner_sigkill_guardian_collects_slices or "
            "supervised_least_privilege_recovery_in_linux_container or "
            "remote_watchdog_escalates_ignored_signal_and_verifies_process_tree_exit or "
            "supervision_best_effort_remote_watchdog_unavailable_runs_local_only"
        ),
    ),
    "script_adapter": IntegrationScenario(
        marker="integration_ssh",
        expression=(
            "script_adapter_uploads_and_collects_artifacts or "
            "script_adapter_collects_artifacts_with_transfer_limits or "
            "script_adapter_archives_output_directory"
        ),
    ),
}
INTEGRATION_SCENARIO_SCOPE_NOTES = {
    "download_transfer_limits": (
        "`download_transfer_limits` is a representative real-SFTP pacing smoke for shared artifact "
        "download throttling; pair it with surface-specific unit coverage and lifecycle/recovery scenarios "
        "for Models, Interactive, Batch, Attached, Supervision, or tcpdump."
    ),
}


def _integration_scenario_pytest_args(marker: str, expression: str) -> list[str]:
    return [
        INTEGRATION_SCENARIO_TEST_PATH,
        "-m",
        marker,
        "-k",
        expression,
        "-vv",
    ]


def _posix_integration_scenario_command(marker: str, expression: str) -> str:
    path, marker_flag, marker_name, keyword_flag, keyword_expression, verbose_flag = _integration_scenario_pytest_args(
        marker,
        expression,
    )
    return (
        f"WIRESTRIDE_RUN_INTEGRATION=1 python -m pytest {path} "
        f'{marker_flag} {marker_name} {keyword_flag} "{keyword_expression}" {verbose_flag}'
    )


def _windows_integration_scenario_command(marker: str, expression: str) -> str:
    path, marker_flag, marker_name, keyword_flag, keyword_expression, verbose_flag = _integration_scenario_pytest_args(
        marker,
        expression,
    )
    return (
        "$old=$env:WIRESTRIDE_RUN_INTEGRATION; $code=0; try { $env:WIRESTRIDE_RUN_INTEGRATION='1'; "
        f'python -m pytest {path} {marker_flag} {marker_name} {keyword_flag} "{keyword_expression}" {verbose_flag}; '
        "$code=$LASTEXITCODE; if ($null -eq $code) { $code=1 } } catch { $code=1 } finally { "
        "if ($null -eq $old) { Remove-Item Env:WIRESTRIDE_RUN_INTEGRATION -ErrorAction SilentlyContinue } "
        "else { $env:WIRESTRIDE_RUN_INTEGRATION=$old } }; exit $code"
    )


def integration_scenario_command(name: str) -> str:
    scenario = INTEGRATION_SCENARIOS[name]
    if os.name == "nt":
        return _windows_integration_scenario_command(scenario.marker, scenario.expression)
    return _posix_integration_scenario_command(scenario.marker, scenario.expression)


def _integration_scenario_pytest_command(scenario: IntegrationScenario) -> list[str]:
    return [
        sys.executable,
        "-m",
        "pytest",
        *_integration_scenario_pytest_args(scenario.marker, scenario.expression),
    ]


def _integration_scenario_env() -> dict[str, str]:
    env = dict(os.environ)
    env[INTEGRATION_ENV_VAR] = "1"
    return env


def integration_scenario_scope_notes(names: Iterable[str]) -> tuple[str, ...]:
    return _dedupe_keep_order(
        INTEGRATION_SCENARIO_SCOPE_NOTES[name]
        for name in names
        if name in INTEGRATION_SCENARIO_SCOPE_NOTES
    )


def _format_integration_scenario_scope_notes(names: Iterable[str]) -> tuple[str, ...]:
    notes = integration_scenario_scope_notes(names)
    if not notes:
        return ()
    return ("Scenario scope notes:", *(f"- {note}" for note in notes))


def format_integration_scenarios() -> str:
    lines = ["Available integration scenarios:"]
    lines.extend(
        f'- {name}: -m {scenario.marker} -k "{scenario.expression}"'
        for name, scenario in INTEGRATION_SCENARIOS.items()
    )
    scope_note_lines = _format_integration_scenario_scope_notes(INTEGRATION_SCENARIOS)
    if scope_note_lines:
        lines.append("")
        lines.extend(scope_note_lines)
    return "\n".join(lines)


def run_integration_scenarios(names: Iterable[str]) -> int:
    requested = _dedupe_keep_order(names)
    unknown = tuple(name for name in requested if name not in INTEGRATION_SCENARIOS)
    if unknown:
        for name in unknown:
            print(f"Unknown integration scenario: {name}", file=sys.stderr)
        print(format_integration_scenarios(), file=sys.stderr)
        return 2

    env = _integration_scenario_env()
    exit_code = 0
    print(SCENARIO_SKIP_NOTE, flush=True)
    scope_note_lines = _format_integration_scenario_scope_notes(requested)
    if scope_note_lines:
        print("\n".join(scope_note_lines), flush=True)
    for name in requested:
        scenario = INTEGRATION_SCENARIOS[name]
        command = _integration_scenario_pytest_command(scenario)
        print(f"\n==> integration scenario: {name}", flush=True)
        print(integration_scenario_command(name), flush=True)
        try:
            completed = subprocess.run(command, cwd=_REPO_ROOT, env=env)
        except (OSError, subprocess.SubprocessError) as error:
            print(f"failed to run integration scenario {name}: {error}", file=sys.stderr)
            exit_code = 1
            continue
        if completed.returncode != 0:
            exit_code = 1
    return exit_code

CORE_AGENTS = (
    "Lifecycle Reviewer",
    "Security Reviewer",
    "Test Gap Reviewer",
)
COMPAT_AGENT = "Compat/API Reviewer"
HARNESS_AGENT = "Harness/CI Reviewer"

TEXT_ONLY_EXACT = {
    "AGENTS.md",
    "README.md",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "docs/api.md",
    ".github/pull_request_template.md",
}
TEXT_ONLY_PREFIXES = (
    "docs/",
)

DOCS_EXAMPLES_EXACT = TEXT_ONLY_EXACT
DOCS_EXAMPLES_PREFIXES = TEXT_ONLY_PREFIXES + (
    "examples/",
)

LIFECYCLE_PATHS = {
    "src/wirestride/plan.py",
    "src/wirestride/attached.py",
    "src/wirestride/session.py",
    "src/wirestride/runner.py",
    "src/wirestride/batch.py",
    "src/wirestride/interactive.py",
    "src/wirestride/supervision.py",
    "src/wirestride/_assets/remote_watchdog.sh",
    "src/wirestride/guardian.py",
    "src/wirestride/_artifact_limits.py",
    "src/wirestride/_handle_validation.py",
    "src/wirestride/errors.py",
    "src/wirestride/utils.py",
    "tests/unit/test_session.py",
    "tests/unit/test_runner.py",
    "tests/unit/test_batch.py",
    "tests/unit/test_plan.py",
    "tests/unit/test_attached.py",
    "tests/unit/test_interactive.py",
    "tests/unit/test_supervision.py",
    "tests/unit/test_guardian_identity.py",
}
CONNECTION_PATHS = {
    "src/wirestride/route.py",
    "tests/unit/test_route.py",
}
TOOL_PREFIXES = (
    "src/wirestride/tools/",
)
TOOL_PATHS = {
    "src/wirestride/capture.py",
    "src/wirestride/plan.py",
    "src/wirestride/attached.py",
    "src/wirestride/models.py",
    "tests/unit/test_capture.py",
    "tests/unit/test_plan.py",
    "tests/unit/test_attached.py",
    "tests/unit/test_tools.py",
}
HARNESS_PREFIXES = (
    "tests/integration/",
    ".github/workflows/",
)
HARNESS_PATHS = {
    ".gitattributes",
    "pyproject.toml",
    "scripts/pre_pr_check.py",
    "tools/quality_gate.py",
    "tests/conftest.py",
    "tests/root_watchdog_plugin.py",
    "tests/unit/test_integration_lab.py",
    "tests/unit/test_quality_gate.py",
}
COMPAT_PATHS = {
    "src/wirestride/capture.py",
    "src/wirestride/plan.py",
    "src/wirestride/attached.py",
    "src/wirestride/runner.py",
    "src/wirestride/batch.py",
    "src/wirestride/interactive.py",
    "src/wirestride/session.py",
    "src/wirestride/supervision.py",
    "src/wirestride/_assets/remote_watchdog.sh",
    "src/wirestride/guardian.py",
    "src/wirestride/tools/base.py",
    "tests/unit/test_capture.py",
    "tests/unit/test_plan.py",
    "tests/unit/test_attached.py",
    "tests/unit/test_runner.py",
    "tests/unit/test_batch.py",
    "tests/unit/test_interactive.py",
    "tests/unit/test_session.py",
    "tests/unit/test_supervision.py",
    "tests/unit/test_guardian_identity.py",
    "src/wirestride/models.py",
    "src/wirestride/__init__.py",
    "tests/unit/test_models.py",
}
COMPAT_PREFIXES = (
    "examples/",
    "src/wirestride/tools/",
)
DOCS_COMPAT_REVIEW_PATHS = {
    "README.md",
    "CHANGELOG.md",
    "docs/api.md",
    "docs/architecture.md",
}
DOCS_HARNESS_REVIEW_PATHS = {
    "AGENTS.md",
    "CONTRIBUTING.md",
    ".github/pull_request_template.md",
    "docs/quality_gate.md",
}
INTEGRATION_REQUIRED_PATHS = {
    ".gitattributes",
    "src/wirestride/route.py",
    "src/wirestride/session.py",
    "src/wirestride/runner.py",
    "src/wirestride/batch.py",
    "src/wirestride/capture.py",
    "src/wirestride/plan.py",
    "src/wirestride/models.py",
    "src/wirestride/attached.py",
    "src/wirestride/interactive.py",
    "src/wirestride/supervision.py",
    "src/wirestride/_assets/remote_watchdog.sh",
    "src/wirestride/guardian.py",
    "src/wirestride/_artifact_limits.py",
    "src/wirestride/_handle_validation.py",
    "src/wirestride/utils.py",
    "src/wirestride/errors.py",
    "scripts/pre_pr_check.py",
    "tools/quality_gate.py",
    "tests/conftest.py",
    "tests/root_watchdog_plugin.py",
    "tests/unit/test_integration_lab.py",
    "tests/unit/test_quality_gate.py",
    "pyproject.toml",
}
INTEGRATION_REQUIRED_PREFIXES = (
    "src/wirestride/tools/",
    "tests/integration/",
    ".github/workflows/",
)
BEHAVIOR_PREFIXES = (
    "src/wirestride/",
)
API_CLAIM_DOC_PATHS = {
    "README.md",
    "docs/api.md",
    "docs/architecture.md",
}
HANDLE_TRUST_PATHS = {
    "src/wirestride/_handle_validation.py",
}

TEST_EXPECTATIONS_BY_RISK_CLASS = {
    "Lifecycle/Runtime": (
        "Lifecycle/Runtime: cover the changed happy path.",
        "Lifecycle/Runtime: cover failure, rollback, and cleanup/idempotency paths.",
        "Lifecycle/Runtime: cover touched timeout, stop, wait, or collect transitions.",
        "Lifecycle/Runtime: cover resume or handle-safety behavior when handles or retained contexts are affected.",
    ),
    "Connection/Security": (
        "Connection/Security: cover direct and multi-hop route behavior affected by the change.",
        "Connection/Security: cover host-key behavior and hop-specific failures.",
        "Connection/Security: cover auth defaults, credential fallback decisions, and secret/path injection guards.",
    ),
    "Tool/Capture": (
        "Tool/Capture: cover adapter preflight and rendered command behavior.",
        "Tool/Capture: cover privilege staging, artifact parsing, and cleanup behavior.",
        "Tool/Capture: cover rotated or multi-file capture behavior when capture output shape changes.",
    ),
    "Integration/Harness/CI": (
        "Integration/Harness/CI: cover Docker gate behavior, environment restoration, and skip semantics.",
        "Integration/Harness/CI: cover CI-parity command output and harness realism for changed infrastructure.",
    ),
}
PUBLIC_API_TEST_EXPECTATIONS = (
    "Public API/serialization: cover dataclass/default compatibility and serialized handle roundtrips.",
    "Public API/serialization: cover forged or untrusted handle rejection when handle trust boundaries change.",
    "Public API/serialization: verify README, examples, API docs, and architecture docs match actual behavior.",
)
HANDLE_TRUST_TEST_EXPECTATIONS = (
    "Public API/serialization: cover forged or untrusted handle rejection when handle trust boundaries change.",
)
API_DOC_TEST_EXPECTATIONS = (
    "Docs/Examples: verify semantic API, architecture, and example claims stay aligned with actual behavior.",
)
SCRIPT_ADAPTER_TEST_EXPECTATIONS = (
    "Tool/Script: cover script rendering, upload staging, artifact collection, and archive output behavior.",
)

INTEGRATION_FOCUS_BY_RISK_CLASS = {
    "Lifecycle/Runtime": (
        "Docker integration: exercise SSH lifecycle when remote start, stop, wait, collect, "
        "reconnect, or cleanup changes.",
    ),
    "Connection/Security": (
        "Docker integration: exercise direct and multi-hop SSH, host-key, and auth behavior when route/auth changes.",
    ),
    "Tool/Capture": (
        "Docker integration: exercise privileged capture lifecycle and artifact collection when adapters "
        "or staging change.",
    ),
    "Integration/Harness/CI": (
        "Docker integration: validate gate skip/run behavior and CI parity when harness or workflow changes.",
    ),
}
PUBLIC_API_INTEGRATION_FOCUS = (
    "Release smoke: run executable examples or package install checks when public API or examples change.",
)
SCRIPT_ADAPTER_INTEGRATION_FOCUS = (
    "Docker integration: exercise script upload, execution, artifact collection, and archive behavior.",
)
INTEGRATION_FOCUS_BY_PATH = {
    "src/wirestride/runner.py": (
        "Docker integration: exercise capture stop/collect paths through JobRunner payload verification, "
        "harvest state, final artifact filtering, and transfer limits when runner lifecycle changes.",
    ),
    "src/wirestride/session.py": (
        "Docker integration: exercise capture artifact download, transfer limits, skip filtering, and path "
        "handling through RemoteSession when session behavior changes.",
    ),
}
INTEGRATION_SCENARIOS_BY_PATH = {
    "src/wirestride/route.py": ("ssh_multihop", "ssh_auth_keys"),
    "src/wirestride/session.py": ("runtime_lifecycle", "capture_lifecycle", "download_transfer_limits"),
    "src/wirestride/runner.py": ("runtime_lifecycle", "capture_lifecycle", "download_transfer_limits"),
    "src/wirestride/batch.py": (
        "runtime_lifecycle",
        "capture_lifecycle",
        "supervision_recovery",
        "download_transfer_limits",
    ),
    "src/wirestride/models.py": ("capture_lifecycle", "privileged_capture", "download_transfer_limits"),
    "src/wirestride/utils.py": ("runtime_lifecycle", "capture_lifecycle", "privileged_capture"),
    "src/wirestride/capture.py": ("capture_lifecycle",),
    "src/wirestride/plan.py": ("capture_lifecycle",),
    "src/wirestride/attached.py": ("privileged_capture", "download_transfer_limits"),
    "src/wirestride/_handle_validation.py": ("runtime_lifecycle",),
    "src/wirestride/interactive.py": ("interactive_prompts", "download_transfer_limits"),
    "src/wirestride/supervision.py": ("supervision_recovery", "download_transfer_limits"),
    "src/wirestride/_assets/remote_watchdog.sh": ("supervision_recovery",),
    "src/wirestride/guardian.py": ("supervision_recovery",),
    "src/wirestride/tools/tcpdump.py": (
        "capture_lifecycle",
        "privileged_capture",
        "supervision_recovery",
        "download_transfer_limits",
    ),
    "src/wirestride/tools/script.py": ("script_adapter",),
    "tests/unit/test_integration_lab.py": (
        "ssh_multihop",
        "ssh_auth_keys",
        "runtime_lifecycle",
        "download_transfer_limits",
        "interactive_prompts",
        "script_adapter",
        "capture_lifecycle",
        "privileged_capture",
        "supervision_recovery",
    ),
}
INTEGRATION_SCENARIOS_BY_PREFIX = {
    "src/wirestride/tools/": ("capture_lifecycle", "privileged_capture"),
    "tests/integration/": (
        "ssh_multihop",
        "ssh_auth_keys",
        "runtime_lifecycle",
        "download_transfer_limits",
        "interactive_prompts",
        "script_adapter",
        "capture_lifecycle",
        "privileged_capture",
        "supervision_recovery",
    ),
    ".github/workflows/": ("ssh_multihop", "capture_lifecycle"),
}


@dataclass(frozen=True)
class QualityGateReport:
    base_ref: str
    changed_files: tuple[str, ...]
    primary_risk_classes: tuple[str, ...]
    cross_cutting_surfaces: tuple[str, ...]
    required_checks: tuple[str, ...]
    required_agents: tuple[str, ...]
    notes: tuple[str, ...]
    docs_only: bool
    behavior_change: bool
    integration_required: bool
    docker_available: bool | None
    test_expectations: tuple[str, ...] = ()
    integration_focus: tuple[str, ...] = ()
    integration_scenarios: tuple[str, ...] = ()
    integration_commands: tuple[str, ...] = ()
    integration_scenario_notes: tuple[str, ...] = ()
    docker_required: bool = False


def _normalize_path(path: str) -> str:
    normalized = path.replace("\\", "/")
    if normalized.startswith("./"):
        return normalized[2:]
    return normalized


def _matches(path: str, *, exact: set[str] | None = None, prefixes: tuple[str, ...] = ()) -> bool:
    exact = exact or set()
    return path in exact or any(path.startswith(prefix) for prefix in prefixes)


def _dedupe_keep_order(values: Iterable[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    ordered: list[str] = []
    for value in values:
        if value in seen:
            continue
        seen.add(value)
        ordered.append(value)
    return tuple(ordered)


def _run_git(args: list[str], *, cwd: Path) -> str:
    completed = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def collect_changed_files(*, base_ref: str = "origin/main", cwd: Path | None = None) -> tuple[str, ...]:
    repo_root = cwd or _REPO_ROOT
    merge_base = _run_git(["merge-base", base_ref, "HEAD"], cwd=repo_root)
    diff_output = _run_git(
        ["diff", "--name-only", "--diff-filter=ACMRD", merge_base, "--"],
        cwd=repo_root,
    )
    staged_output = _run_git(
        ["diff", "--name-only", "--diff-filter=ACMRD", "--cached", "--"],
        cwd=repo_root,
    )
    unstaged_output = _run_git(
        ["diff", "--name-only", "--diff-filter=ACMRD", "--"],
        cwd=repo_root,
    )
    untracked_output = _run_git(
        ["ls-files", "--others", "--exclude-standard"],
        cwd=repo_root,
    )
    changed = {
        _normalize_path(path)
        for path in (
            *diff_output.splitlines(),
            *staged_output.splitlines(),
            *unstaged_output.splitlines(),
            *untracked_output.splitlines(),
        )
        if path.strip()
    }
    return tuple(sorted(changed))


def _primary_risk_classes_for_path(path: str) -> tuple[str, ...]:
    classes: list[str] = []
    if _matches(path, exact=LIFECYCLE_PATHS):
        classes.append("Lifecycle/Runtime")
    if _matches(path, exact=CONNECTION_PATHS):
        classes.append("Connection/Security")
    if _matches(path, exact=TOOL_PATHS, prefixes=TOOL_PREFIXES):
        classes.append("Tool/Capture")
    if _matches(path, exact=HARNESS_PATHS, prefixes=HARNESS_PREFIXES):
        classes.append("Integration/Harness/CI")
    if _matches(path, exact=DOCS_EXAMPLES_EXACT, prefixes=DOCS_EXAMPLES_PREFIXES):
        classes.append("Docs/Examples")
    return tuple(classes)


def _cross_cutting_surfaces_for_path(path: str) -> tuple[str, ...]:
    surfaces: list[str] = []
    if _matches(path, exact=COMPAT_PATHS, prefixes=COMPAT_PREFIXES):
        surfaces.append("Public API/serialization")
    if path == "tools/quality_gate.py":
        surfaces.append("Repo quality tooling")
    return tuple(surfaces)


def _is_docs_only_path(path: str) -> bool:
    return _matches(path, exact=TEXT_ONLY_EXACT, prefixes=TEXT_ONLY_PREFIXES)


def _requires_compat_review(path: str) -> bool:
    return _matches(path, exact=COMPAT_PATHS | DOCS_COMPAT_REVIEW_PATHS, prefixes=COMPAT_PREFIXES)


def _requires_harness_review(path: str) -> bool:
    return _matches(path, exact=HARNESS_PATHS | DOCS_HARNESS_REVIEW_PATHS, prefixes=HARNESS_PREFIXES)


def _requires_integration(path: str) -> bool:
    return _matches(
        path,
        exact=INTEGRATION_REQUIRED_PATHS,
        prefixes=INTEGRATION_REQUIRED_PREFIXES,
    )


def _is_behavior_change(path: str) -> bool:
    return _matches(path, prefixes=BEHAVIOR_PREFIXES)


def _test_expectations_for_path(path: str) -> tuple[str, ...]:
    expectations: list[str] = []
    if path == "src/wirestride/tools/script.py":
        expectations.extend(SCRIPT_ADAPTER_TEST_EXPECTATIONS)
    else:
        for risk_class in _primary_risk_classes_for_path(path):
            expectations.extend(TEST_EXPECTATIONS_BY_RISK_CLASS.get(risk_class, ()))
    if _matches(path, exact=COMPAT_PATHS, prefixes=COMPAT_PREFIXES):
        expectations.extend(PUBLIC_API_TEST_EXPECTATIONS)
    elif _matches(path, exact=HANDLE_TRUST_PATHS):
        expectations.extend(HANDLE_TRUST_TEST_EXPECTATIONS)
    elif path in API_CLAIM_DOC_PATHS:
        expectations.extend(API_DOC_TEST_EXPECTATIONS)
    return tuple(expectations)


def _integration_focus_for_path(path: str) -> tuple[str, ...]:
    focus: list[str] = []
    if path == "src/wirestride/tools/script.py":
        focus.extend(SCRIPT_ADAPTER_INTEGRATION_FOCUS)
    else:
        for risk_class in _primary_risk_classes_for_path(path):
            focus.extend(INTEGRATION_FOCUS_BY_RISK_CLASS.get(risk_class, ()))
    focus.extend(INTEGRATION_FOCUS_BY_PATH.get(path, ()))
    if _matches(path, exact=COMPAT_PATHS, prefixes=COMPAT_PREFIXES):
        focus.extend(PUBLIC_API_INTEGRATION_FOCUS)
    return tuple(focus)


def _integration_scenarios_for_path(path: str) -> tuple[str, ...]:
    if path in INTEGRATION_SCENARIOS_BY_PATH:
        return INTEGRATION_SCENARIOS_BY_PATH[path]
    scenarios: list[str] = []
    for prefix, prefix_scenarios in INTEGRATION_SCENARIOS_BY_PREFIX.items():
        if path.startswith(prefix):
            scenarios.extend(prefix_scenarios)
    return tuple(scenarios)


def suggested_integration_scenarios(paths: Iterable[str]) -> tuple[str, ...]:
    normalized = tuple(sorted({_normalize_path(path) for path in paths if path.strip()}))
    return _dedupe_keep_order(
        scenario
        for path in normalized
        for scenario in _integration_scenarios_for_path(path)
    )


def _docker_is_available(
    *,
    attempts: int = DOCKER_CHECK_ATTEMPTS,
    timeout_seconds: float = DOCKER_CHECK_TIMEOUT_SECONDS,
    retry_delay_seconds: float = DOCKER_CHECK_RETRY_DELAY_SECONDS,
) -> bool:
    # Keep retry defaults aligned with scripts/pre_pr_check.py and tests/integration/_gate.py.
    # The gate owns its subprocess options so it can remain usable without importing test helpers.
    if shutil.which("docker") is None:
        return False
    total_attempts = max(1, attempts)
    for attempt in range(total_attempts):
        try:
            subprocess.run(
                ["docker", "version"],
                check=True,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
        except (FileNotFoundError, OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
            if attempt < total_attempts - 1:
                _sleep(retry_delay_seconds)
            continue
        return True
    return False


def analyze_paths(
    paths: Iterable[str],
    *,
    base_ref: str = "origin/main",
    docker_available: bool | None = None,
    check_mode: str = "full",
) -> QualityGateReport:
    if check_mode not in {"fast", "full"}:
        raise ValueError("check_mode must be 'fast' or 'full'")
    normalized = tuple(sorted({_normalize_path(path) for path in paths if path.strip()}))
    primary_risk_classes = _dedupe_keep_order(
        risk_class
        for path in normalized
        for risk_class in _primary_risk_classes_for_path(path)
    )
    cross_cutting_surfaces = _dedupe_keep_order(
        surface
        for path in normalized
        for surface in _cross_cutting_surfaces_for_path(path)
    )
    test_expectations = _dedupe_keep_order(
        expectation
        for path in normalized
        for expectation in _test_expectations_for_path(path)
    )
    integration_focus = _dedupe_keep_order(
        focus
        for path in normalized
        for focus in _integration_focus_for_path(path)
    )
    integration_scenarios = suggested_integration_scenarios(normalized)
    integration_commands = tuple(integration_scenario_command(scenario) for scenario in integration_scenarios)
    integration_scenario_notes = integration_scenario_scope_notes(integration_scenarios)
    docs_only = bool(normalized) and all(_is_docs_only_path(path) for path in normalized)
    behavior_change = any(_is_behavior_change(path) for path in normalized)
    integration_required = any(_requires_integration(path) for path in normalized)

    required_checks: tuple[str, ...]
    if not normalized:
        required_checks = ()
    elif docs_only:
        required_checks = ()
    else:
        checks = list(FAST_LOCAL_CHECKS if check_mode == "fast" else FULL_LOCAL_CHECKS)
        if integration_required:
            checks.append(INTEGRATION_CHECK)
        required_checks = tuple(checks)

    docker_required = bool(required_checks) and (check_mode == "full" or integration_required)
    if docker_available is None and docker_required:
        docker_available = _docker_is_available()

    required_agents: list[str]
    if docs_only:
        required_agents = []
        if any(_requires_compat_review(path) for path in normalized):
            required_agents.append(COMPAT_AGENT)
        if any(_requires_harness_review(path) for path in normalized):
            required_agents.append(HARNESS_AGENT)
        required_agents = list(_dedupe_keep_order(required_agents))
    else:
        required_agents = list(CORE_AGENTS if behavior_change else ())
        if any(_requires_compat_review(path) for path in normalized):
            required_agents.append(COMPAT_AGENT)
        if any(_requires_harness_review(path) for path in normalized):
            required_agents.append(HARNESS_AGENT)
        required_agents = list(_dedupe_keep_order(required_agents))

    notes: list[str] = []
    if not normalized:
        notes.append(
            "No changed files detected against the selected base ref."
        )
    elif docs_only:
        if required_agents:
            notes.append(
                "Docs/text-only change detected with review-sensitive process, API, or release claims. "
                "Run the required agent review listed above."
            )
        else:
            notes.append(
                "Docs/text-only change detected. The 3-5 agent gate is not required; normal self-review is enough."
            )
    else:
        notes.append(
            "Run this gate before every PR update, not before every local intermediate push."
        )
        notes.append(
            "Every accepted P1/P2 finding must add a regression test, "
            "a harness improvement, or a new checklist rule in the same PR."
        )
        if docker_required and not docker_available:
            notes.append(
                "Docker was not available locally. The PR must state that only unit/scaffold verification ran locally."
            )
        if len(primary_risk_classes) > 1:
            notes.append(
                "More than one primary risk class is touched. Split the PR unless "
                "the cross-cut is technically unavoidable."
            )
        if behavior_change and not primary_risk_classes:
            notes.append(
                "This diff changes behavior through cross-cutting API or integration surfaces. "
                "Keep the PR narrow and explain the cross-cut explicitly."
            )

    return QualityGateReport(
        base_ref=base_ref,
        changed_files=normalized,
        primary_risk_classes=primary_risk_classes,
        cross_cutting_surfaces=cross_cutting_surfaces,
        test_expectations=test_expectations,
        integration_focus=integration_focus,
        integration_scenarios=integration_scenarios,
        integration_commands=integration_commands,
        integration_scenario_notes=integration_scenario_notes,
        required_checks=required_checks,
        required_agents=tuple(required_agents),
        notes=tuple(notes),
        docs_only=docs_only,
        behavior_change=behavior_change,
        integration_required=integration_required,
        docker_available=docker_available if docker_required else None,
        docker_required=docker_required,
    )


def render_report(report: QualityGateReport) -> str:
    lines = [
        "WireStride Quality Gate v1",
        f"Base ref: {report.base_ref}",
        "",
    ]

    if report.changed_files:
        lines.append("Changed files:")
        lines.extend(f"- {path}" for path in report.changed_files)
    else:
        lines.append("Changed files:")
        lines.append("- <none>")

    lines.append("")
    lines.append("Primary risk classes:")
    if report.primary_risk_classes:
        lines.extend(f"- {risk_class}" for risk_class in report.primary_risk_classes)
    else:
        lines.append("- <none inferred>")

    lines.append("")
    lines.append("Additional cross-cutting surfaces:")
    if report.cross_cutting_surfaces:
        lines.extend(f"- {surface}" for surface in report.cross_cutting_surfaces)
    else:
        lines.append("- <none>")

    lines.append("")
    lines.append("Expected test coverage:")
    if report.test_expectations:
        lines.extend(f"- {expectation}" for expectation in report.test_expectations)
    else:
        lines.append("- <none>")

    lines.append("")
    lines.append("Integration focus:")
    if report.integration_focus:
        lines.extend(f"- {focus}" for focus in report.integration_focus)
    else:
        lines.append("- <none>")

    lines.append("")
    lines.append("Suggested integration scenarios:")
    if report.integration_scenarios:
        lines.extend(f"- {scenario}" for scenario in report.integration_scenarios)
    else:
        lines.append("- <none>")

    if report.integration_scenario_notes:
        lines.append("")
        lines.append("Suggested scenario scope notes:")
        lines.extend(f"- {note}" for note in report.integration_scenario_notes)

    if report.integration_commands or report.required_checks:
        lines.append("")
        lines.append("Command context:")
        lines.append(f"- Run commands from repository root: {_REPO_ROOT}")

    lines.append("")
    lines.append("Suggested integration commands:")
    if report.integration_commands:
        lines.extend(f"- {command}" for command in report.integration_commands)
    else:
        lines.append("- <none>")

    lines.append("")
    lines.append("Required local checks:")
    if report.required_checks:
        lines.extend(f"- {check}" for check in report.required_checks)
    else:
        lines.append("- Normal self-review only")

    lines.append("")
    lines.append("Required agent reviews:")
    if report.required_agents:
        lines.extend(f"- {agent}" for agent in report.required_agents)
        lines.append("- Use the prompt templates in docs/quality_gate.md")
    else:
        lines.append("- <none>")

    lines.append("")
    lines.append("Integration status:")
    if report.integration_required:
        lines.append("- Integration checks are required")
    else:
        lines.append("- No additional Docker integration check is required")

    if report.docker_required or report.integration_required:
        availability = "yes" if report.docker_available else "no"
        lines.append(f"- Docker available locally: {availability}")

    if report.integration_required:
        if report.integration_scenarios:
            lines.append(
                "- Suggested scenario commands are optional focused checks; they do not replace the required full "
                "Docker integration command for this diff."
            )
    else:
        if report.integration_scenarios:
            lines.append(
                "- Suggested scenario commands are optional focused checks; the full Docker integration suite "
                "is not required for this diff."
            )

    lines.append("")
    lines.append("Gate reminders:")
    lines.extend(f"- {note}" for note in report.notes)
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Print the local WireStride quality gate for the current diff."
    )
    runner_modes = parser.add_mutually_exclusive_group()
    runner_modes.add_argument(
        "--list-scenarios",
        action="store_true",
        help="List advisory integration scenario names and their pytest selectors.",
    )
    runner_modes.add_argument(
        "--run-scenario",
        nargs="+",
        metavar="NAME",
        help="Run one or more advisory integration scenarios by name.",
    )
    runner_modes.add_argument(
        "--run-suggested",
        action="store_true",
        help="Run advisory integration scenarios inferred from the current diff or --paths.",
    )
    parser.add_argument(
        "--base-ref",
        default=None,
        help="Git ref used as the comparison base (default: origin/main).",
    )
    parser.add_argument(
        "--paths",
        nargs="*",
        help="Explicit paths to classify instead of reading git diff state.",
    )
    parser.add_argument(
        "--fast",
        action="store_true",
        help="Show the fast local behavior gate instead of the full CI-parity gate.",
    )
    return parser


def _changed_files_from_args(args: argparse.Namespace, parser: argparse.ArgumentParser) -> tuple[str, ...]:
    base_ref = args.base_ref or "origin/main"
    try:
        return tuple(args.paths) if args.paths is not None else collect_changed_files(base_ref=base_ref)
    except subprocess.CalledProcessError as error:
        parser.exit(
            2,
            f"quality_gate.py: failed to inspect git state for base ref {base_ref!r}: {error.stderr or error}\n",
        )
    except FileNotFoundError:
        parser.exit(2, "quality_gate.py: git is required to inspect the current diff.\n")


def _validate_runner_options(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    explicit_runner_mode = args.list_scenarios or args.run_scenario is not None
    if explicit_runner_mode:
        if args.paths is not None:
            parser.error("--paths can only be used with the default report or --run-suggested.")
        if args.base_ref is not None:
            parser.error("--base-ref can only be used with the default report or --run-suggested.")
    if args.run_suggested and args.paths is not None and args.base_ref is not None:
        parser.error("--base-ref can only be used with --run-suggested when --paths is omitted.")
    if args.run_suggested and args.paths is not None:
        if args.paths == []:
            parser.error("--paths for --run-suggested requires at least one path.")
        if any(not path.strip() for path in args.paths):
            parser.error("--paths for --run-suggested requires non-empty path values.")
    if explicit_runner_mode or args.run_suggested:
        if args.fast:
            parser.error("--fast can only be used with the default report.")


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    _validate_runner_options(args, parser)

    if args.list_scenarios:
        print(format_integration_scenarios())
        return 0

    if args.run_scenario is not None:
        return run_integration_scenarios(args.run_scenario)

    changed_files = _changed_files_from_args(args, parser)

    if args.run_suggested:
        scenarios = suggested_integration_scenarios(changed_files)
        if not scenarios:
            print("No suggested integration scenarios.")
            return 0
        return run_integration_scenarios(scenarios)

    report = analyze_paths(
        changed_files,
        base_ref=args.base_ref or "origin/main",
        check_mode="fast" if args.fast else "full",
    )
    print(render_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
