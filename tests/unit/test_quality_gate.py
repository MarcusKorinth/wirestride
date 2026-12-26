from __future__ import annotations

import ast
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import cast

import pytest

from tests import conftest as root_test_conftest
from tests.integration import _gate as integration_gate


def load_quality_gate_module():
    module_path = Path(__file__).resolve().parents[2] / "tools" / "quality_gate.py"
    spec = importlib.util.spec_from_file_location("quality_gate", module_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def load_pre_pr_check_module():
    module_path = Path(__file__).resolve().parents[2] / "scripts" / "pre_pr_check.py"
    spec = importlib.util.spec_from_file_location("pre_pr_check", module_path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


quality_gate = load_quality_gate_module()
pre_pr_check = load_pre_pr_check_module()


def _has_root_uid_skip(source: str) -> bool:
    module = ast.parse(source)
    def scope_symbols(
        statements: list[ast.stmt],
        imported_symbols: dict[str, str] | None = None,
        assignments: dict[str, ast.expr] | None = None,
    ) -> tuple[dict[str, str], dict[str, ast.expr]]:
        imported_symbols = dict(imported_symbols or {})
        assignments = dict(assignments or {})
        for statement in statements:
            if isinstance(statement, ast.Import):
                for alias in statement.names:
                    local_name = alias.asname or alias.name.split(".", maxsplit=1)[0]
                    imported_symbols[local_name] = alias.name
                    assignments.pop(local_name, None)
            elif isinstance(statement, ast.ImportFrom) and statement.module is not None:
                for alias in statement.names:
                    local_name = alias.asname or alias.name
                    imported_symbols[local_name] = f"{statement.module}.{alias.name}"
                    assignments.pop(local_name, None)
            elif isinstance(statement, ast.Assign):
                for target in statement.targets:
                    if isinstance(target, ast.Name):
                        assignments[target.id] = statement.value
            elif isinstance(statement, ast.AnnAssign) and isinstance(statement.target, ast.Name):
                if statement.value is not None:
                    assignments[statement.target.id] = statement.value
        return imported_symbols, assignments

    module_imports, module_assignments = scope_symbols(module.body)

    def resolve_symbol(
        expression: ast.expr,
        imported_symbols: dict[str, str] = module_imports,
        assignments: dict[str, ast.expr] = module_assignments,
        seen_names: frozenset[str] = frozenset(),
    ) -> str | None:
        if isinstance(expression, ast.Name):
            if expression.id in seen_names:
                return None
            assigned = assignments.get(expression.id)
            if assigned is not None:
                return resolve_symbol(
                    assigned, imported_symbols, assignments, seen_names | {expression.id}
                )
            return imported_symbols.get(expression.id, expression.id)
        if isinstance(expression, ast.Attribute):
            base = resolve_symbol(expression.value, imported_symbols, assignments, seen_names)
            return f"{base}.{expression.attr}" if base is not None else None
        return None

    def dereference(
        expression: ast.expr,
        assignments: dict[str, ast.expr] = module_assignments,
        seen_names: frozenset[str] = frozenset(),
    ) -> ast.expr:
        if isinstance(expression, ast.Name) and expression.id not in seen_names:
            assigned = assignments.get(expression.id)
            if assigned is not None:
                return dereference(assigned, assignments, seen_names | {expression.id})
        return expression

    def contains_geteuid(
        expression: ast.AST,
        imported_symbols: dict[str, str] = module_imports,
        assignments: dict[str, ast.expr] = module_assignments,
        seen_names: frozenset[str] = frozenset(),
    ) -> bool:
        if isinstance(expression, ast.Name) and expression.id not in seen_names:
            assigned = assignments.get(expression.id)
            if assigned is not None:
                return contains_geteuid(
                    assigned, imported_symbols, assignments, seen_names | {expression.id}
                )
        if isinstance(expression, ast.Call) and (
            resolve_symbol(expression.func, imported_symbols, assignments) == "os.geteuid"
        ):
            return True
        return any(
            contains_geteuid(child, imported_symbols, assignments, seen_names)
            for child in ast.iter_child_nodes(expression)
        )

    def is_root_equality(
        expression: ast.expr,
        imported_symbols: dict[str, str] = module_imports,
        assignments: dict[str, ast.expr] = module_assignments,
    ) -> bool:
        expression = dereference(expression, assignments)
        if not isinstance(expression, ast.Compare) or len(expression.ops) != 1:
            return False
        if not isinstance(expression.ops[0], ast.Eq):
            return False
        left, right = expression.left, expression.comparators[0]
        return any(
            isinstance(uid, ast.Call)
            and resolve_symbol(uid.func, imported_symbols, assignments) == "os.geteuid"
            and isinstance(zero, ast.Constant) and zero.value == 0
            for uid, zero in ((left, right), (right, left))
        )

    def requires_root(decorator: ast.expr) -> bool:
        resolved = dereference(decorator)
        if not isinstance(resolved, ast.Call):
            return False
        if resolve_symbol(resolved.func) != "pytest.mark.skipif":
            return False
        conditions = [*resolved.args]
        conditions.extend(
            keyword.value for keyword in resolved.keywords if keyword.arg == "condition"
        )
        return any(
            contains_geteuid(condition) and not is_root_equality(condition)
            for condition in conditions
        )

    decorated_nodes = (
        node
        for node in ast.walk(module)
        if isinstance(node, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
    )
    decorated_skip = any(
        requires_root(decorator)
        for node in decorated_nodes
        for decorator in node.decorator_list
    )
    def inline_skip_in_scope(
        statements: list[ast.stmt],
        imported_symbols: dict[str, str],
        assignments: dict[str, ast.expr],
    ) -> bool:
        for statement in statements:
            if isinstance(statement, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            for node in ast.walk(statement):
                if not isinstance(node, ast.If) or not contains_geteuid(
                    node.test, imported_symbols, assignments
                ):
                    continue
                skip_statements = (
                    node.orelse
                    if is_root_equality(node.test, imported_symbols, assignments)
                    else (*node.body, *node.orelse)
                )
                if any(
                    isinstance(child, ast.Call)
                    and resolve_symbol(child.func, imported_symbols, assignments) == "pytest.skip"
                    # UID == 0 skips protect genuinely non-root permission tests;
                    # those already run in the unprivileged Linux gate.
                    for branch in skip_statements
                    for child in ast.walk(branch)
                ):
                    return True
        return False

    inline_skip = inline_skip_in_scope(module.body, module_imports, module_assignments)
    for scope in ast.walk(module):
        if not isinstance(scope, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        scope_imports, scope_assignments = scope_symbols(
            scope.body, module_imports, module_assignments
        )
        if inline_skip_in_scope(scope.body, scope_imports, scope_assignments):
            inline_skip = True
            break
    return decorated_skip or inline_skip


def _keyword_expression_matches_node(expression: str, node_id: str) -> bool:
    parsed = ast.parse(expression, mode="eval")
    searchable = node_id.casefold()

    def evaluate(node: ast.AST) -> bool:
        if isinstance(node, ast.Expression):
            return evaluate(node.body)
        if isinstance(node, ast.Name):
            return node.id.casefold() in searchable
        if isinstance(node, ast.BoolOp):
            values = (evaluate(value) for value in node.values)
            if isinstance(node.op, ast.And):
                return all(values)
            if isinstance(node.op, ast.Or):
                return any(values)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            return not evaluate(node.operand)
        raise AssertionError(f"unsupported integration scenario keyword expression: {ast.dump(node)}")

    return evaluate(parsed)


def test_docker_probe_retry_defaults_stay_aligned() -> None:
    assert pre_pr_check.DOCKER_CHECK_ATTEMPTS == quality_gate.DOCKER_CHECK_ATTEMPTS
    assert integration_gate.DOCKER_CHECK_ATTEMPTS == quality_gate.DOCKER_CHECK_ATTEMPTS
    assert pre_pr_check.DOCKER_CHECK_TIMEOUT_SECONDS == quality_gate.DOCKER_CHECK_TIMEOUT_SECONDS
    assert integration_gate.DOCKER_CHECK_TIMEOUT_SECONDS == quality_gate.DOCKER_CHECK_TIMEOUT_SECONDS
    assert pre_pr_check.DOCKER_CHECK_RETRY_DELAY_SECONDS == quality_gate.DOCKER_CHECK_RETRY_DELAY_SECONDS
    assert integration_gate.DOCKER_CHECK_RETRY_DELAY_SECONDS == quality_gate.DOCKER_CHECK_RETRY_DELAY_SECONDS


def _docker_probe(probe_module):
    return probe_module._docker_is_available if probe_module is quality_gate else probe_module.docker_available


def _exercise_docker_probe(monkeypatch: pytest.MonkeyPatch, probe_module, outcomes: tuple[str, ...]):
    monkeypatch.setattr(probe_module.shutil, "which", lambda name: "docker")
    sleeps = []
    calls = []
    monkeypatch.setattr(probe_module, "_sleep", sleeps.append)

    def fake_run(command, **kwargs):
        calls.append(command)
        assert kwargs["timeout"] == probe_module.DOCKER_CHECK_TIMEOUT_SECONDS
        outcome = outcomes[min(len(calls) - 1, len(outcomes) - 1)]
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(cmd=command, timeout=kwargs["timeout"])
        if outcome == "nonzero":
            if kwargs.get("check"):
                raise subprocess.CalledProcessError(returncode=1, cmd=command)
            return subprocess.CompletedProcess(args=command, returncode=1)
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(probe_module.subprocess, "run", fake_run)
    return _docker_probe(probe_module)(), calls, sleeps


@pytest.mark.parametrize(
    "probe_module",
    (pre_pr_check, quality_gate, integration_gate),
    ids=("pre_pr_check", "quality_gate", "integration_gate"),
)
@pytest.mark.parametrize(
    ("outcomes", "expected_result", "expected_calls", "expected_sleeps"),
    (
        (("timeout", "timeout", "timeout"), False, 3, 2),
        (("timeout", "success"), True, 2, 1),
        (("nonzero", "success"), True, 2, 1),
    ),
)
def test_docker_probe_retry_behavior_stays_aligned(
    monkeypatch: pytest.MonkeyPatch,
    probe_module,
    outcomes: tuple[str, ...],
    expected_result: bool,
    expected_calls: int,
    expected_sleeps: int,
) -> None:
    result, calls, sleeps = _exercise_docker_probe(monkeypatch, probe_module, outcomes)

    assert result is expected_result
    assert len(calls) == expected_calls
    assert len(sleeps) == expected_sleeps


def test_runtime_change_requires_core_agents_and_integration_check() -> None:
    report = quality_gate.analyze_paths(
        ["src/wirestride/runner.py", "tests/unit/test_runner.py"],
        docker_available=False,
    )

    assert report.primary_risk_classes == ("Lifecycle/Runtime",)
    assert report.required_checks == (
        *quality_gate.FULL_LOCAL_CHECKS,
        quality_gate.INTEGRATION_CHECK,
    )
    assert report.required_agents == (
        "Lifecycle Reviewer",
        "Security Reviewer",
        "Test Gap Reviewer",
        "Compat/API Reviewer",
    )
    assert any("Docker was not available locally" in note for note in report.notes)


def test_runtime_change_reports_advisory_lifecycle_test_contract() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/runner.py"], docker_available=True)
    rendered = quality_gate.render_report(report)

    assert report.test_expectations == (
        "Lifecycle/Runtime: cover the changed happy path.",
        "Lifecycle/Runtime: cover failure, rollback, and cleanup/idempotency paths.",
        "Lifecycle/Runtime: cover touched timeout, stop, wait, or collect transitions.",
        "Lifecycle/Runtime: cover resume or handle-safety behavior when handles or retained contexts are affected.",
        "Public API/serialization: cover dataclass/default compatibility and serialized handle roundtrips.",
        "Public API/serialization: cover forged or untrusted handle rejection when handle trust boundaries change.",
        "Public API/serialization: verify README, examples, API docs, and architecture docs match actual behavior.",
    )
    assert report.integration_focus == (
        "Docker integration: exercise SSH lifecycle when remote start, stop, wait, collect, "
        "reconnect, or cleanup changes.",
        "Docker integration: exercise capture stop/collect paths through JobRunner payload verification, "
        "harvest state, final artifact filtering, and transfer limits when runner lifecycle changes.",
        "Release smoke: run executable examples or package install checks when public API or examples change.",
    )
    assert "Expected test coverage:" in rendered
    assert "Integration focus:" in rendered
    assert "cover failure, rollback, and cleanup/idempotency paths" in rendered
    assert "Required local checks:" in rendered
    assert quality_gate.INTEGRATION_CHECK in report.required_checks
    assert report.integration_scenarios == ("runtime_lifecycle", "capture_lifecycle", "download_transfer_limits")
    assert quality_gate.integration_scenario_command("runtime_lifecycle") in report.integration_commands
    assert quality_gate.integration_scenario_command("capture_lifecycle") in report.integration_commands
    assert quality_gate.integration_scenario_command("download_transfer_limits") in report.integration_commands


@pytest.mark.parametrize(
    ("path", "expected_focus"),
    (
        ("src/wirestride/runner.py", "transfer limits when runner lifecycle changes"),
        (
            "src/wirestride/session.py",
            "capture artifact download, transfer limits, skip filtering, and path",
        ),
    ),
)
def test_runtime_capture_scenarios_explain_path_specific_focus(path: str, expected_focus: str) -> None:
    report = quality_gate.analyze_paths([path], docker_available=True)

    assert report.integration_scenarios == ("runtime_lifecycle", "capture_lifecycle", "download_transfer_limits")
    assert any(expected_focus in focus for focus in report.integration_focus)


def test_route_change_reports_connection_security_test_contract() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/route.py"], docker_available=True)

    assert report.test_expectations == (
        "Connection/Security: cover direct and multi-hop route behavior affected by the change.",
        "Connection/Security: cover host-key behavior and hop-specific failures.",
        "Connection/Security: cover auth defaults, credential fallback decisions, and secret/path injection guards.",
    )
    assert report.integration_focus == (
        "Docker integration: exercise direct and multi-hop SSH, host-key, and auth behavior when route/auth changes.",
    )
    assert report.integration_scenarios == ("ssh_multihop", "ssh_auth_keys")
    assert len(report.integration_commands) == 2
    assert all("integration_ssh" in command for command in report.integration_commands)
    assert any("route_reaches_target_over_one_hop" in command for command in report.integration_commands)
    assert any("route_supports_passphrase_protected_key" in command for command in report.integration_commands)


def test_tool_change_reports_capture_privilege_test_contract() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/tools/tcpdump.py"], docker_available=True)

    assert report.test_expectations == (
        "Tool/Capture: cover adapter preflight and rendered command behavior.",
        "Tool/Capture: cover privilege staging, artifact parsing, and cleanup behavior.",
        "Tool/Capture: cover rotated or multi-file capture behavior when capture output shape changes.",
        "Public API/serialization: cover dataclass/default compatibility and serialized handle roundtrips.",
        "Public API/serialization: cover forged or untrusted handle rejection when handle trust boundaries change.",
        "Public API/serialization: verify README, examples, API docs, and architecture docs match actual behavior.",
    )
    assert report.integration_focus == (
        "Docker integration: exercise privileged capture lifecycle and artifact collection when adapters "
        "or staging change.",
        "Release smoke: run executable examples or package install checks when public API or examples change.",
    )
    assert report.integration_scenarios == (
        "capture_lifecycle",
        "privileged_capture",
        "supervision_recovery",
        "download_transfer_limits",
    )
    assert len(report.integration_commands) == 4
    assert all("integration_capture" in command for command in report.integration_commands[:3])
    assert "integration_ssh" in report.integration_commands[3]
    assert any("tcpdump_job_captures_loopback_traffic" in command for command in report.integration_commands)
    assert any("password_backed_sudo" in command for command in report.integration_commands)
    assert any(
        "supervised_least_privilege_recovery_in_linux_container" in command
        for command in report.integration_commands
    )
    assert "script_adapter_collects_artifacts_with_transfer_limits" in report.integration_commands[3]


@pytest.mark.parametrize(
    ("path", "expected_scenarios", "expected_risk_classes"),
    (
        ("src/wirestride/capture.py", ("capture_lifecycle",), ("Tool/Capture",)),
        ("src/wirestride/plan.py", ("capture_lifecycle",), ("Lifecycle/Runtime", "Tool/Capture")),
        (
            "src/wirestride/attached.py",
            ("privileged_capture", "download_transfer_limits"),
            ("Lifecycle/Runtime", "Tool/Capture"),
        ),
    ),
)
def test_public_integration_surfaces_report_existing_scenarios(
    path: str,
    expected_scenarios: tuple[str, ...],
    expected_risk_classes: tuple[str, ...],
) -> None:
    report = quality_gate.analyze_paths([path], docker_available=False)

    assert report.primary_risk_classes == expected_risk_classes
    assert "Tool/Capture: cover adapter preflight and rendered command behavior." in report.test_expectations
    assert "Tool/Capture: cover privilege staging, artifact parsing, and cleanup behavior." in report.test_expectations
    assert (
        "Tool/Capture: cover rotated or multi-file capture behavior when capture output shape changes."
        in report.test_expectations
    )
    assert (
        "Docker integration: exercise privileged capture lifecycle and artifact collection when adapters "
        "or staging change."
    ) in report.integration_focus
    assert report.integration_scenarios == expected_scenarios
    assert report.integration_commands == tuple(
        quality_gate.integration_scenario_command(scenario) for scenario in expected_scenarios
    )
    assert quality_gate.INTEGRATION_CHECK in report.required_checks
    assert any("Docker was not available locally" in note for note in report.notes)
    assert "Compat/API Reviewer" in report.required_agents
    assert any(expectation.startswith("Public API/serialization:") for expectation in report.test_expectations)


@pytest.mark.parametrize("path", ("src/wirestride/plan.py", "src/wirestride/attached.py"))
def test_public_lifecycle_surfaces_report_lifecycle_contracts(path: str) -> None:
    report = quality_gate.analyze_paths([path], docker_available=True)

    assert "Lifecycle/Runtime" in report.primary_risk_classes
    assert any(expectation.startswith("Lifecycle/Runtime:") for expectation in report.test_expectations)
    assert any(focus.startswith("Docker integration: exercise SSH lifecycle") for focus in report.integration_focus)


@pytest.mark.parametrize(
    ("path", "expected_risk_classes"),
    (
        ("tests/unit/test_capture.py", ("Tool/Capture",)),
        ("tests/unit/test_plan.py", ("Lifecycle/Runtime", "Tool/Capture")),
        ("tests/unit/test_attached.py", ("Lifecycle/Runtime", "Tool/Capture")),
    ),
)
def test_public_surface_unit_tests_report_matching_contracts(
    path: str,
    expected_risk_classes: tuple[str, ...],
) -> None:
    report = quality_gate.analyze_paths([path], docker_available=True)

    assert report.primary_risk_classes == expected_risk_classes
    assert "Tool/Capture: cover adapter preflight and rendered command behavior." in report.test_expectations
    assert "Compat/API Reviewer" in report.required_agents
    assert any(expectation.startswith("Public API/serialization:") for expectation in report.test_expectations)


def test_script_adapter_change_reports_script_scenario_without_capture_scenarios() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/tools/script.py"], docker_available=True)

    assert report.primary_risk_classes == ("Tool/Capture",)
    assert report.test_expectations[:1] == (
        "Tool/Script: cover script rendering, upload staging, artifact collection, and archive output behavior.",
    )
    assert any(expectation.startswith("Public API/serialization:") for expectation in report.test_expectations)
    assert report.integration_focus[:1] == (
        "Docker integration: exercise script upload, execution, artifact collection, and archive behavior.",
    )
    assert any(focus.startswith("Release smoke:") for focus in report.integration_focus)
    assert report.integration_scenarios == ("script_adapter",)
    assert report.integration_commands == (
        quality_gate.integration_scenario_command("script_adapter"),
    )
    assert "integration_ssh" in report.integration_commands[0]
    assert "script_adapter_uploads_and_collects_artifacts" in report.integration_commands[0]
    assert "script_adapter_archives_output_directory" in report.integration_commands[0]
    assert "integration_capture" not in report.integration_commands[0]
    assert not any("rotated or multi-file capture" in expectation for expectation in report.test_expectations)
    assert not any("privileged capture lifecycle" in focus for focus in report.integration_focus)


def test_interactive_change_reports_prompt_scenario() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/interactive.py"], docker_available=True)

    assert report.cross_cutting_surfaces == ("Public API/serialization",)
    assert "Compat/API Reviewer" in report.required_agents
    assert any(expectation.startswith("Public API/serialization:") for expectation in report.test_expectations)
    assert any(focus.startswith("Release smoke:") for focus in report.integration_focus)
    assert report.integration_scenarios == ("interactive_prompts", "download_transfer_limits")
    assert report.integration_commands == (
        quality_gate.integration_scenario_command("interactive_prompts"),
        quality_gate.integration_scenario_command("download_transfer_limits"),
    )
    assert "interactive_runner_waits_for_explicit_prompt_patterns" in report.integration_commands[0]
    assert "script_adapter_collects_artifacts_with_transfer_limits" in report.integration_commands[1]


def test_interactive_unit_surface_requires_compat_review() -> None:
    report = quality_gate.analyze_paths(["tests/unit/test_interactive.py"], docker_available=True)

    assert report.cross_cutting_surfaces == ("Public API/serialization",)
    assert "Compat/API Reviewer" in report.required_agents
    assert any(expectation.startswith("Public API/serialization:") for expectation in report.test_expectations)


def test_supervision_change_reports_recovery_scenario() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/supervision.py"], docker_available=False)

    assert report.primary_risk_classes == ("Lifecycle/Runtime",)
    assert report.cross_cutting_surfaces == ("Public API/serialization",)
    assert any(expectation.startswith("Lifecycle/Runtime:") for expectation in report.test_expectations)
    assert any(expectation.startswith("Public API/serialization:") for expectation in report.test_expectations)
    assert any(focus.startswith("Docker integration: exercise SSH lifecycle") for focus in report.integration_focus)
    assert any(focus.startswith("Release smoke:") for focus in report.integration_focus)
    assert report.integration_scenarios == ("supervision_recovery", "download_transfer_limits")
    assert report.integration_commands == (
        quality_gate.integration_scenario_command("supervision_recovery"),
        quality_gate.integration_scenario_command("download_transfer_limits"),
    )
    assert quality_gate.INTEGRATION_CHECK in report.required_checks
    assert any("Docker was not available locally" in note for note in report.notes)
    assert "Compat/API Reviewer" in report.required_agents
    assert "remote_watchdog_stops_after_lease_expiry" in report.integration_commands[0]


def test_remote_watchdog_asset_change_requires_full_supervision_gate() -> None:
    report = quality_gate.analyze_paths(
        ["src/wirestride/_assets/remote_watchdog.sh"],
        docker_available=False,
    )

    assert report.primary_risk_classes == ("Lifecycle/Runtime",)
    assert report.cross_cutting_surfaces == ("Public API/serialization",)
    assert report.behavior_change is True
    assert report.integration_required is True
    assert report.required_agents == (
        "Lifecycle Reviewer",
        "Security Reviewer",
        "Test Gap Reviewer",
        "Compat/API Reviewer",
    )
    assert report.test_expectations == (
        *quality_gate.TEST_EXPECTATIONS_BY_RISK_CLASS["Lifecycle/Runtime"],
        *quality_gate.PUBLIC_API_TEST_EXPECTATIONS,
    )
    assert report.integration_focus == (
        *quality_gate.INTEGRATION_FOCUS_BY_RISK_CLASS["Lifecycle/Runtime"],
        *quality_gate.PUBLIC_API_INTEGRATION_FOCUS,
    )
    assert report.integration_scenarios == ("supervision_recovery",)
    assert report.integration_commands == (
        quality_gate.integration_scenario_command("supervision_recovery"),
    )
    assert quality_gate.INTEGRATION_CHECK in report.required_checks


def test_supervision_unit_surface_requires_compat_review() -> None:
    report = quality_gate.analyze_paths(["tests/unit/test_supervision.py"], docker_available=True)

    assert report.cross_cutting_surfaces == ("Public API/serialization",)
    assert "Compat/API Reviewer" in report.required_agents
    assert any(expectation.startswith("Public API/serialization:") for expectation in report.test_expectations)


def test_batch_change_reports_supervision_recovery_scenario() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/batch.py"], docker_available=True)

    assert report.primary_risk_classes == ("Lifecycle/Runtime",)
    assert report.integration_scenarios == (
        "runtime_lifecycle",
        "capture_lifecycle",
        "supervision_recovery",
        "download_transfer_limits",
    )
    assert quality_gate.integration_scenario_command("supervision_recovery") in report.integration_commands
    assert "supervised_rotated_tcpdump_owner_sigkill_guardian_collects_archive" in report.integration_commands[2]


@pytest.mark.parametrize(
    ("path", "integration_required"),
    (
        ("src/wirestride/guardian.py", True),
        ("tests/unit/test_supervision.py", False),
    ),
)
def test_guardian_surfaces_report_lifecycle_contracts(path: str, integration_required: bool) -> None:
    report = quality_gate.analyze_paths([path], docker_available=False)

    assert report.primary_risk_classes == ("Lifecycle/Runtime",)
    assert report.cross_cutting_surfaces == ("Public API/serialization",)
    assert "Compat/API Reviewer" in report.required_agents
    assert any(expectation.startswith("Lifecycle/Runtime:") for expectation in report.test_expectations)
    assert any(expectation.startswith("Public API/serialization:") for expectation in report.test_expectations)
    assert any(focus.startswith("Docker integration: exercise SSH lifecycle") for focus in report.integration_focus)
    assert any(focus.startswith("Release smoke:") for focus in report.integration_focus)
    if integration_required:
        assert quality_gate.INTEGRATION_CHECK in report.required_checks
        assert any("Docker was not available locally" in note for note in report.notes)
    else:
        assert quality_gate.INTEGRATION_CHECK not in report.required_checks


def test_public_api_change_reports_serialization_test_contract() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/models.py"], docker_available=True)

    assert report.primary_risk_classes == ("Tool/Capture",)
    assert report.integration_required is True
    assert quality_gate.INTEGRATION_CHECK in report.required_checks
    assert report.test_expectations == (
        "Tool/Capture: cover adapter preflight and rendered command behavior.",
        "Tool/Capture: cover privilege staging, artifact parsing, and cleanup behavior.",
        "Tool/Capture: cover rotated or multi-file capture behavior when capture output shape changes.",
        "Public API/serialization: cover dataclass/default compatibility and serialized handle roundtrips.",
        "Public API/serialization: cover forged or untrusted handle rejection when handle trust boundaries change.",
        "Public API/serialization: verify README, examples, API docs, and architecture docs match actual behavior.",
    )
    assert report.integration_focus == (
        "Docker integration: exercise privileged capture lifecycle and artifact collection when adapters "
        "or staging change.",
        "Release smoke: run executable examples or package install checks when public API or examples change.",
    )
    assert report.integration_scenarios == (
        "capture_lifecycle",
        "privileged_capture",
        "download_transfer_limits",
    )


def test_shared_helper_change_reports_runtime_and_capture_scenarios() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/utils.py"], docker_available=True)

    assert report.integration_scenarios == ("runtime_lifecycle", "capture_lifecycle", "privileged_capture")
    assert quality_gate.integration_scenario_command("capture_lifecycle") in report.integration_commands
    assert quality_gate.integration_scenario_command("privileged_capture") in report.integration_commands


def test_harness_change_reports_harness_test_contract_without_core_agents() -> None:
    report = quality_gate.analyze_paths(["tests/integration/test_end_to_end.py"], docker_available=True)

    assert report.required_agents == ("Harness/CI Reviewer",)
    assert report.test_expectations == (
        "Integration/Harness/CI: cover Docker gate behavior, environment restoration, and skip semantics.",
        "Integration/Harness/CI: cover CI-parity command output and harness realism for changed infrastructure.",
    )
    assert report.integration_focus == (
        "Docker integration: validate gate skip/run behavior and CI parity when harness or workflow changes.",
    )
    assert report.integration_scenarios == (
        "ssh_multihop",
        "ssh_auth_keys",
        "runtime_lifecycle",
        "download_transfer_limits",
        "interactive_prompts",
        "script_adapter",
        "capture_lifecycle",
        "privileged_capture",
        "supervision_recovery",
    )


def test_handle_validation_change_reports_untrusted_handle_test_contract() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/_handle_validation.py"], docker_available=True)

    assert report.test_expectations == (
        "Lifecycle/Runtime: cover the changed happy path.",
        "Lifecycle/Runtime: cover failure, rollback, and cleanup/idempotency paths.",
        "Lifecycle/Runtime: cover touched timeout, stop, wait, or collect transitions.",
        "Lifecycle/Runtime: cover resume or handle-safety behavior when handles or retained contexts are affected.",
        "Public API/serialization: cover forged or untrusted handle rejection when handle trust boundaries change.",
    )


@pytest.mark.parametrize("path", ["README.md", "docs/api.md", "docs/architecture.md"])
def test_api_docs_change_reports_api_consistency_expectation_without_runtime_checks(path: str) -> None:
    report = quality_gate.analyze_paths([path], docker_available=False)

    assert report.docs_only is True
    assert report.required_checks == ()
    assert report.required_agents == ("Compat/API Reviewer",)
    assert report.test_expectations == (
        "Docs/Examples: verify semantic API, architecture, and example claims stay aligned with actual behavior.",
    )
    assert report.integration_focus == ()
    assert report.integration_scenarios == ()
    assert report.integration_commands == ()


def test_plain_docs_change_has_no_runtime_test_contract() -> None:
    report = quality_gate.analyze_paths(["docs/glossary.md"], docker_available=False)

    assert report.docs_only is True
    assert report.required_checks == ()
    assert report.required_agents == ()
    assert report.test_expectations == ()
    assert report.integration_focus == ()
    assert report.integration_scenarios == ()
    assert report.integration_commands == ()
    assert report.integration_scenario_notes == ()


def test_docs_only_change_is_exempt_from_agent_gate() -> None:
    report = quality_gate.analyze_paths(
        ["docs/glossary.md"],
        docker_available=False,
    )

    assert report.docs_only is True
    assert report.primary_risk_classes == ("Docs/Examples",)
    assert report.required_checks == ()
    assert report.required_agents == ()
    assert any("normal self-review is enough" in note for note in report.notes)


@pytest.mark.parametrize("path", ["README.md", "docs/api.md", "docs/architecture.md"])
def test_api_docs_change_requires_compat_review_without_runtime_checks(path: str) -> None:
    report = quality_gate.analyze_paths([path], docker_available=False)

    assert report.docs_only is True
    assert report.primary_risk_classes == ("Docs/Examples",)
    assert report.required_checks == ()
    assert report.required_agents == ("Compat/API Reviewer",)
    assert any("Run the required agent review" in note for note in report.notes)


@pytest.mark.parametrize("path", ["AGENTS.md", "CONTRIBUTING.md", "docs/quality_gate.md"])
def test_process_docs_change_requires_harness_review_without_runtime_checks(path: str) -> None:
    report = quality_gate.analyze_paths([path], docker_available=False)

    assert report.docs_only is True
    assert report.primary_risk_classes == ("Docs/Examples",)
    assert report.required_checks == ()
    assert report.required_agents == ("Harness/CI Reviewer",)
    assert any("Run the required agent review" in note for note in report.notes)
    assert any("process, API, or release claims" in note for note in report.notes)


def test_changelog_change_requires_compat_review_without_runtime_checks() -> None:
    report = quality_gate.analyze_paths(
        ["CHANGELOG.md"],
        docker_available=False,
    )

    assert report.docs_only is True
    assert report.primary_risk_classes == ("Docs/Examples",)
    assert report.required_checks == ()
    assert report.required_agents == ("Compat/API Reviewer",)


def test_fast_mode_uses_short_local_check_set() -> None:
    report = quality_gate.analyze_paths(
        ["src/wirestride/session.py"],
        docker_available=False,
        check_mode="fast",
    )

    assert report.required_checks == (
        *quality_gate.FAST_LOCAL_CHECKS,
        quality_gate.INTEGRATION_CHECK,
    )


def test_full_mode_reports_docker_requirement_without_full_integration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    probe_calls = []

    def unavailable_docker() -> bool:
        probe_calls.append(True)
        return False

    monkeypatch.setattr(quality_gate, "_docker_is_available", unavailable_docker)

    report = quality_gate.analyze_paths(["tests/unit/test_tools.py"])

    rendered = quality_gate.render_report(report)

    assert report.integration_required is False
    assert report.docker_required is True
    assert report.docker_available is False
    assert probe_calls == [True]
    assert any("Docker was not available locally" in note for note in report.notes)
    assert "- No additional Docker integration check is required" in rendered
    assert "- Docker available locally: no" in rendered


def test_fast_mode_omits_docker_probe_without_full_integration(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fail_if_probed() -> bool:  # pragma: no cover - assertion helper
        raise AssertionError("fast non-integration checks must not probe Docker")

    monkeypatch.setattr(quality_gate, "_docker_is_available", fail_if_probed)

    report = quality_gate.analyze_paths(
        ["tests/unit/test_tools.py"],
        docker_available=None,
        check_mode="fast",
    )

    rendered = quality_gate.render_report(report)

    assert report.integration_required is False
    assert report.docker_required is False
    assert report.docker_available is None
    assert not any("Docker was not available locally" in note for note in report.notes)
    assert "- No additional Docker integration check is required" in rendered
    assert "Docker available locally" not in rendered


def test_public_api_surface_requires_compat_review() -> None:
    report = quality_gate.analyze_paths(
        [
            "src/wirestride/models.py",
            "tests/unit/test_models.py",
            "examples/06_interactive_script.py",
        ],
        docker_available=True,
    )

    assert report.behavior_change is True
    assert "Public API/serialization" in report.cross_cutting_surfaces
    assert report.required_agents == (
        "Lifecycle Reviewer",
        "Security Reviewer",
        "Test Gap Reviewer",
        "Compat/API Reviewer",
    )
    assert report.integration_required is True
    assert quality_gate.INTEGRATION_CHECK in report.required_checks


@pytest.mark.parametrize(
    "path",
    [
        "src/wirestride/runner.py",
        "src/wirestride/batch.py",
        "src/wirestride/session.py",
        "src/wirestride/tools/base.py",
    ],
)
def test_public_runtime_api_modules_require_compat_review(path: str) -> None:
    report = quality_gate.analyze_paths([path], docker_available=True)

    assert "Compat/API Reviewer" in report.required_agents
    assert "Public API/serialization" in report.cross_cutting_surfaces


@pytest.mark.parametrize(
    "path",
    [
        "src/wirestride/tools/tcpdump.py",
        "src/wirestride/tools/dumpcap.py",
    ],
)
def test_adapter_implementation_hooks_require_compat_review(path: str) -> None:
    report = quality_gate.analyze_paths([path], docker_available=True)

    assert "Compat/API Reviewer" in report.required_agents
    assert "Public API/serialization" in report.cross_cutting_surfaces


def test_harness_change_requires_harness_review_without_core_agents() -> None:
    report = quality_gate.analyze_paths(
        [
            "tests/integration/test_end_to_end.py",
            ".github/workflows/ci.yml",
        ],
        docker_available=True,
    )

    assert report.behavior_change is False
    assert report.primary_risk_classes == ("Integration/Harness/CI",)
    assert report.required_agents == ("Harness/CI Reviewer",)
    assert report.integration_required is True


def test_gitattributes_change_requires_harness_review() -> None:
    report = quality_gate.analyze_paths(
        [".gitattributes"],
        docker_available=True,
    )

    assert report.primary_risk_classes == ("Integration/Harness/CI",)
    assert report.required_agents == ("Harness/CI Reviewer",)
    assert report.integration_required is True


def test_quality_gate_test_change_requires_harness_review_and_integration() -> None:
    report = quality_gate.analyze_paths(["tests/unit/test_quality_gate.py"], docker_available=True)

    assert report.primary_risk_classes == ("Integration/Harness/CI",)
    assert report.required_agents == ("Harness/CI Reviewer",)
    assert report.integration_required is True
    assert quality_gate.INTEGRATION_CHECK in report.required_checks


def test_root_watchdog_plugin_change_requires_harness_review_and_integration() -> None:
    report = quality_gate.analyze_paths(["tests/root_watchdog_plugin.py"], docker_available=True)

    assert report.primary_risk_classes == ("Integration/Harness/CI",)
    assert report.required_agents == ("Harness/CI Reviewer",)
    assert report.integration_required is True
    assert quality_gate.INTEGRATION_CHECK in report.required_checks


def test_root_watchdog_conftest_change_requires_harness_review_and_integration() -> None:
    report = quality_gate.analyze_paths(["tests/conftest.py"], docker_available=True)

    assert report.primary_risk_classes == ("Integration/Harness/CI",)
    assert report.required_agents == ("Harness/CI Reviewer",)
    assert report.integration_required is True
    assert quality_gate.INTEGRATION_CHECK in report.required_checks


def test_integration_lab_unit_harness_change_requires_review_and_integration() -> None:
    report = quality_gate.analyze_paths(["tests/unit/test_integration_lab.py"], docker_available=True)

    assert report.primary_risk_classes == ("Integration/Harness/CI",)
    assert report.required_agents == ("Harness/CI Reviewer",)
    assert report.integration_required is True
    assert quality_gate.INTEGRATION_CHECK in report.required_checks
    assert report.integration_scenarios == (
        "ssh_multihop",
        "ssh_auth_keys",
        "runtime_lifecycle",
        "download_transfer_limits",
        "interactive_prompts",
        "script_adapter",
        "capture_lifecycle",
        "privileged_capture",
        "supervision_recovery",
    )


def test_pre_pr_check_change_requires_harness_review_and_integration() -> None:
    report = quality_gate.analyze_paths(["scripts/pre_pr_check.py"], docker_available=True)

    assert report.primary_risk_classes == ("Integration/Harness/CI",)
    assert report.required_agents == ("Harness/CI Reviewer",)
    assert report.integration_required is True
    assert quality_gate.INTEGRATION_CHECK in report.required_checks


def test_quality_gate_tooling_change_requires_harness_review_and_integration() -> None:
    report = quality_gate.analyze_paths(["tools/quality_gate.py"], docker_available=True)

    assert report.primary_risk_classes == ("Integration/Harness/CI",)
    assert report.cross_cutting_surfaces == ("Repo quality tooling",)
    assert report.required_agents == ("Harness/CI Reviewer",)
    assert report.integration_required is True
    assert quality_gate.INTEGRATION_CHECK in report.required_checks


def test_quality_gate_report_keeps_previous_keyword_construction_compatible() -> None:
    report = quality_gate.QualityGateReport(
        base_ref="origin/main",
        changed_files=("src/wirestride/runner.py",),
        primary_risk_classes=("Lifecycle/Runtime",),
        cross_cutting_surfaces=(),
        required_checks=(),
        required_agents=(),
        notes=(),
        docs_only=False,
        behavior_change=True,
        integration_required=False,
        docker_available=None,
    )

    assert report.test_expectations == ()
    assert report.integration_focus == ()
    assert report.integration_scenarios == ()
    assert report.integration_commands == ()
    assert report.integration_scenario_notes == ()


def test_windows_integration_scenario_command_restores_ambient_env() -> None:
    command = quality_gate._windows_integration_scenario_command("integration_ssh", "route_reaches_target")

    assert "$old=$env:WIRESTRIDE_RUN_INTEGRATION" in command
    assert "$env:WIRESTRIDE_RUN_INTEGRATION='1'" in command
    assert "python -m pytest tests/integration/test_end_to_end.py -m integration_ssh" in command
    assert '-k "route_reaches_target"' in command
    assert "} catch { $code=1 } finally {" in command
    assert "Remove-Item Env:WIRESTRIDE_RUN_INTEGRATION" in command
    assert "$env:WIRESTRIDE_RUN_INTEGRATION=$old" in command
    assert "exit $code" in command


def test_windows_capture_scenario_command_restores_ambient_env() -> None:
    command = quality_gate._windows_integration_scenario_command(
        "integration_capture",
        "attached_tcpdump_sudo_command_only_stops_with_ctrl_c",
    )

    assert "$old=$env:WIRESTRIDE_RUN_INTEGRATION" in command
    assert "$env:WIRESTRIDE_RUN_INTEGRATION='1'" in command
    assert "try {" in command
    assert "} catch { $code=1 } finally {" in command
    assert "Remove-Item Env:WIRESTRIDE_RUN_INTEGRATION" in command
    assert "$env:WIRESTRIDE_RUN_INTEGRATION=$old" in command
    assert "exit $code" in command
    assert "python -m pytest tests/integration/test_end_to_end.py -m integration_capture" in command
    assert '-k "attached_tcpdump_sudo_command_only_stops_with_ctrl_c"' in command


def test_integration_scenario_selectors_collect_existing_tests_with_declared_markers() -> None:
    expected_nodes = {
        "ssh_multihop": {
            "tests/integration/test_end_to_end.py::test_direct_route_reaches_jump_host",
            "tests/integration/test_end_to_end.py::test_route_reaches_target_over_one_hop",
            "tests/integration/test_end_to_end.py::test_prefix_routes_reach_intermediate_hops_and_target",
            "tests/integration/test_end_to_end.py::test_lab_topology_does_not_allow_jump1_to_resolve_three_hop_target_alias",
        },
        "ssh_auth_keys": {
            "tests/integration/test_end_to_end.py::test_route_supports_passphrase_protected_key",
            "tests/integration/test_end_to_end.py::test_route_supports_distinct_key_per_hop",
            "tests/integration/test_end_to_end.py::test_later_hop_does_not_use_account_password_as_key_passphrase",
        },
        "runtime_lifecycle": {
            "tests/integration/test_end_to_end.py::test_job_runner_executes_generic_command",
            "tests/integration/test_end_to_end.py::test_stop_and_collect_refuses_to_collect_when_child_ignores_term",
        },
        "download_transfer_limits": {
            "tests/integration/test_end_to_end.py::test_script_adapter_collects_artifacts_with_transfer_limits",
        },
        "interactive_prompts": {
            "tests/integration/test_end_to_end.py::test_interactive_runner_waits_for_explicit_prompt_patterns",
            "tests/integration/test_end_to_end.py::test_interactive_runner_times_out_when_answers_run_out",
        },
        "capture_lifecycle": {
            "tests/integration/test_end_to_end.py::test_tcpdump_job_captures_loopback_traffic",
            "tests/integration/test_end_to_end.py::test_tcpdump_job_captures_with_common_capture_options",
            "tests/integration/test_end_to_end.py::test_tcpdump_job_captures_with_nano_timestamp_precision",
            "tests/integration/test_end_to_end.py::test_tcpdump_size_rotation_sudo_lifecycle_stages_archive",
            "tests/integration/test_end_to_end.py::test_tcpdump_timed_rotation_without_file_count_collects_archive",
            "tests/integration/test_end_to_end.py::test_tcpdump_timed_rotation_without_sudo_downloads_direct_files",
            "tests/integration/test_end_to_end.py::test_tcpdump_size_rotation_without_sudo_downloads_direct_files",
            "tests/integration/test_end_to_end.py::test_tcpdump_hardened_sudoers_least_privilege_capture_and_harvest",
            "tests/integration/test_end_to_end.py::test_tcpdump_busybox_host_records_without_gnu_stat",
            "tests/integration/test_end_to_end.py::test_dumpcap_job_captures_loopback_traffic_with_password_backed_sudo"
            "[single-file]",
            "tests/integration/test_end_to_end.py::test_dumpcap_job_captures_loopback_traffic_with_password_backed_sudo"
            "[ring]",
            "tests/integration/test_end_to_end.py::test_restored_dumpcap_verifies_remote_payload_before_collect",
            "tests/integration/test_end_to_end.py::test_restored_batch_tcpdump_verifies_remote_payload_before_stop_and_collect",
            "tests/integration/test_end_to_end.py::test_restored_batch_tcpdump_collect_uses_harvest_state_base_dir",
            "tests/integration/test_end_to_end.py::test_restored_batch_tcpdump_harvest_downloads_slices_after_restart",
            "tests/integration/test_end_to_end.py::test_capture_plan_starts_prefix_capture_jobs_and_collects_in_reverse",
        },
        "privileged_capture": {
            "tests/integration/test_end_to_end.py::test_attached_tcpdump_sudo_command_only_stops_with_ctrl_c",
            "tests/integration/test_end_to_end.py::test_attached_tcpdump_timed_rotation_sudo_lifecycle_stages_archive",
            "tests/integration/test_end_to_end.py::test_tcpdump_size_rotation_sudo_lifecycle_stages_archive",
            "tests/integration/test_end_to_end.py::test_tcpdump_timed_rotation_sudo_lifecycle_stages_archive",
            "tests/integration/test_end_to_end.py::test_tcpdump_timed_rotation_with_password_backed_sudo_stages_archive",
            "tests/integration/test_end_to_end.py::test_tcpdump_timed_rotation_with_password_backed_su_stages_archive",
            "tests/integration/test_end_to_end.py::test_tcpdump_hardened_sudoers_least_privilege_capture_and_harvest",
            "tests/integration/test_end_to_end.py::test_tcpdump_busybox_host_records_without_gnu_stat",
            "tests/integration/test_end_to_end.py::test_tcpdump_job_captures_loopback_traffic_with_password_backed_sudo",
            "tests/integration/test_end_to_end.py::test_tcpdump_job_captures_loopback_traffic_with_password_backed_su",
        },
        "supervision_recovery": {
            "tests/integration/test_end_to_end.py::test_remote_watchdog_stops_after_lease_expiry_and_recovery_collects_later",
            "tests/integration/test_end_to_end.py::test_supervision_recovers_planned_start_lost_before_confirmation",
            "tests/integration/test_end_to_end.py::test_supervised_tcpdump_owner_sigkill_guardian_collects",
            "tests/integration/test_end_to_end.py::test_supervised_tcpdump_owner_sigkill_guardian_enforces_artifact_file_limit",
            "tests/integration/test_end_to_end.py::test_supervised_rotated_tcpdump_owner_sigkill_guardian_collects_archive",
            "tests/integration/test_end_to_end.py::test_supervised_least_privilege_rotated_owner_sigkill_guardian_collects_slices",
            "tests/integration/test_end_to_end.py::test_supervised_least_privilege_recovery_in_linux_container",
            "tests/integration/test_end_to_end.py::test_remote_watchdog_escalates_ignored_signal_and_verifies_process_tree_exit[none-False]",
            "tests/integration/test_end_to_end.py::test_remote_watchdog_escalates_ignored_signal_and_verifies_process_tree_exit[sudo_lifecycle-True]",
            "tests/integration/test_end_to_end.py::test_supervision_best_effort_remote_watchdog_unavailable_runs_local_only",
        },
        "script_adapter": {
            "tests/integration/test_end_to_end.py::test_script_adapter_uploads_and_collects_artifacts",
            "tests/integration/test_end_to_end.py::test_script_adapter_collects_artifacts_with_transfer_limits",
            "tests/integration/test_end_to_end.py::test_script_adapter_archives_output_directory",
        },
    }
    allowed_markers = {"integration_ssh", "integration_capture"}

    assert set(expected_nodes) == set(quality_gate.INTEGRATION_SCENARIOS)
    assert {scenario.marker for scenario in quality_gate.INTEGRATION_SCENARIOS.values()} <= allowed_markers
    collected_by_marker: dict[str, set[str]] = {}
    for marker in allowed_markers:
        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                quality_gate.INTEGRATION_SCENARIO_TEST_PATH,
                "--collect-only",
                "-q",
                "-m",
                marker,
            ],
            check=True,
            capture_output=True,
            text=True,
            timeout=180,
        )
        collected_by_marker[marker] = {
            line.strip()
            for line in completed.stdout.splitlines()
            if line.startswith(f"{quality_gate.INTEGRATION_SCENARIO_TEST_PATH}::")
        }

    for scenario_name, expected in expected_nodes.items():
        scenario = quality_gate.INTEGRATION_SCENARIOS[scenario_name]
        collected = {
            node_id
            for node_id in collected_by_marker[scenario.marker]
            if _keyword_expression_matches_node(scenario.expression, node_id)
        }

        assert collected == expected, scenario_name


def test_tools_are_included_in_release_sdist() -> None:
    pyproject = (Path(__file__).resolve().parents[2] / "pyproject.toml").read_text(encoding="utf-8")

    assert '"tools"' in pyproject


def test_quality_gate_required_commands_include_scripts_path() -> None:
    rendered = quality_gate.render_report(
        quality_gate.analyze_paths(["scripts/pre_pr_check.py"], docker_available=True)
    )

    assert "python -m ruff check src tests examples tools scripts" in rendered
    assert "python -m compileall src tests examples tools scripts" in rendered


def test_ci_and_pr_template_include_scripts_path() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    ci = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    template = (repo_root / ".github" / "pull_request_template.md").read_text(encoding="utf-8")
    agents = (repo_root / "AGENTS.md").read_text(encoding="utf-8")
    contributing = (repo_root / "CONTRIBUTING.md").read_text(encoding="utf-8")
    quality_docs = (repo_root / "docs" / "quality_gate.md").read_text(encoding="utf-8")
    normalized_quality_docs = " ".join(quality_docs.split())

    assert "sources=(src tests examples tools scripts)" in ci
    assert f"sources=({quality_gate._CHECK_PATHS})" in ci
    assert "unexpected source distribution member" in ci
    assert 'python -m ruff check "${sources[@]}"' in ci
    assert 'python -m compileall "${sources[@]}"' in ci
    assert "I ran every local check printed by `python tools/quality_gate.py`" in template
    assert "run every local check printed by the" in contributing
    assert "python -m ruff check src tests examples tools scripts" in quality_docs
    assert "python -m build --outdir .quality-dist" in quality_docs
    assert "python:3.12-slim" in quality_docs
    assert "-m root_watchdog" in quality_docs
    assert "automatically includes every marked unit test" in quality_docs
    assert "fails before pytest when UID 0 is unavailable" in quality_docs
    assert "process docs such as `AGENTS.md` or `CONTRIBUTING.md`" in normalized_quality_docs
    assert "process, or release claims" in quality_docs
    assert "README/API/architecture docs" in quality_docs
    assert "semantic API" in quality_docs
    assert "`Tool/Script`" in quality_docs
    assert "Script rendering, upload staging, artifact collection, and archive output behavior" in quality_docs
    assert "Compat/API Reviewer" in quality_docs
    assert "public facade modules" in quality_docs
    assert "release notes/`CHANGELOG.md`" in quality_docs
    assert "release notes/`CHANGELOG.md`" in agents
    assert "README/API/architecture docs" in agents
    assert "models.py` changes capture-facing specs or validation" in quality_docs
    assert "`Tool/Capture` primary class" in quality_docs
    assert "capture.py" in quality_docs
    assert "plan.py" in quality_docs
    assert "attached.py" in quality_docs
    assert "guardian.py" in quality_docs
    assert "src/wirestride/__init__.py" in quality_docs
    assert "$old=$env:WIRESTRIDE_RUN_INTEGRATION" in quality_docs
    assert "$env:WIRESTRIDE_RUN_INTEGRATION=$old" in quality_docs
    assert "exit $code" in quality_docs
    assert "python tools/quality_gate.py --list-scenarios" in quality_docs
    assert "python tools/quality_gate.py --run-scenario ssh_multihop script_adapter" in quality_docs
    assert "python tools/quality_gate.py --run-suggested --paths src/wirestride/route.py" in quality_docs
    assert "WIRESTRIDE_RUN_INTEGRATION=1" in quality_docs
    assert "pip install --upgrade pip" in quality_docs
    assert "existing integration skip logic" in quality_docs
    assert "successful or empty runs exit `0`" in normalized_quality_docs
    assert "failing scenario subprocesses return `1` after all requested scenarios run" in normalized_quality_docs
    assert "unknown scenario names return `2` without launching pytest" in normalized_quality_docs
    assert "A `0` exit can still include pytest skips" in quality_docs
    assert "skipped scenarios are not Docker-backed verification" in normalized_quality_docs
    assert "WIRESTRIDE_RUN_INTEGRATION=1 python -m pytest tests/integration -vv" in contributing
    assert "$old=$env:WIRESTRIDE_RUN_INTEGRATION" in contributing
    assert "$code=0" in contributing
    assert "$env:WIRESTRIDE_RUN_INTEGRATION=$old" in contributing
    assert "exit $code" in contributing
    assert "python tools/quality_gate.py --run-suggested --paths <changed-file>" in contributing
    assert (
        "Focused scenario runner commands do not replace required full Docker integration checks"
        in " ".join(contributing.split())
    )
    assert "If pytest reports selected scenarios as skipped, treat them as unverified" in contributing
    assert "python -m build && python -m twine check dist/*.whl dist/*.tar.gz" not in template
    assert "python -m pytest\npython -m compileall src tests examples" not in contributing
    assert "tests/integration/test_end_to_end.py" not in contributing


def test_ci_root_watchdog_step_matches_quality_gate_marker_and_requires_root() -> None:
    ci = (
        Path(__file__).resolve().parents[2] / ".github" / "workflows" / "ci.yml"
    ).read_text(encoding="utf-8")
    step_marker = "      - name: Run root ownership watchdog regression\n"
    _, step_and_rest = ci.split(step_marker, maxsplit=1)
    step_body, _ = step_and_rest.split("\n  quality:\n", maxsplit=1)
    normalized_step = " ".join(step_body.split())
    selection = (
        f"tests/unit -m {quality_gate.ROOT_WATCHDOG_MARKER} "
        f"-p {quality_gate.ROOT_WATCHDOG_PLUGIN}"
    )

    assert quality_gate._ROOT_WATCHDOG_SELECTION == selection
    assert selection in normalized_step
    assert selection in quality_gate.ROOT_WATCHDOG_CHECK
    assert "::test_" not in step_body
    assert "::test_" not in quality_gate.ROOT_WATCHDOG_CHECK
    assert step_body.count("sudo -n -E") == 2
    assert "os.geteuid() == 0" in step_body
    assert "os.geteuid() == 0" in quality_gate.ROOT_WATCHDOG_CHECK
    assert (
        "sudo -n -E env PYTHONDONTWRITEBYTECODE=1 "
        '"$python_path" -m pytest -p no:cacheprovider '
        f"{selection} -vv"
        in normalized_step
    )


@pytest.mark.parametrize(
    ("platform", "effective_uid", "expect_skip"),
    (("win32", 0, True), ("linux", 1000, True), ("linux", 0, False)),
)
def test_root_watchdog_collection_skip_is_centralized(
    monkeypatch: pytest.MonkeyPatch,
    platform: str,
    effective_uid: int,
    expect_skip: bool,
) -> None:
    class CollectionItem:
        def __init__(self, *, marked: bool) -> None:
            self.marked = marked
            self.added_markers: list[pytest.MarkDecorator] = []

        def get_closest_marker(self, marker_name: str) -> object | None:
            assert marker_name == quality_gate.ROOT_WATCHDOG_MARKER
            return object() if self.marked else None

        def add_marker(self, marker: pytest.MarkDecorator) -> None:
            self.added_markers.append(marker)

    monkeypatch.setattr(root_test_conftest.sys, "platform", platform)
    monkeypatch.setattr(root_test_conftest.os, "geteuid", lambda: effective_uid, raising=False)
    root_item = CollectionItem(marked=True)
    ordinary_item = CollectionItem(marked=False)

    root_test_conftest.pytest_collection_modifyitems(
        [cast(pytest.Item, root_item), cast(pytest.Item, ordinary_item)]
    )

    assert bool(root_item.added_markers) is expect_skip
    assert ordinary_item.added_markers == []
    if expect_skip:
        assert root_item.added_markers[0].name == "skip"
        assert root_item.added_markers[0].kwargs == {
            "reason": "root_watchdog tests require Linux UID 0"
        }


@pytest.mark.root_watchdog
class TestRootWatchdogDiscoveryProbe:
    def test_marker_discovers_class_method_outside_supervision(self) -> None:
        assert sys.platform == "linux"
        assert os.geteuid() == 0


@pytest.mark.parametrize(
    "source",
    (
        """
import os as host_os
import pytest as test_framework
requires_root = host_os.geteuid() != 0
root_only = test_framework.mark.skipif(requires_root, reason="root")
@root_only
def test_module_aliases(): pass
""",
        """
from os import geteuid as effective_uid
from pytest import mark as test_mark
skip_when = test_mark.skipif
@skip_when(effective_uid() != 0, reason="root")
def test_imported_aliases(): pass
""",
        """
import os
import pytest
def test_inline_owner():
    if not hasattr(os, 'geteuid') or os.geteuid() != 0:
        pytest.skip('wrong owner requires root')
""",
        """
from os import geteuid as effective_uid
from pytest import skip as skip_test
def test_inline_aliases():
    if effective_uid() != 0:
        skip_test('requires root')
""",
        """
import os
import pytest
def test_function_local_aliases():
    uid = os.geteuid
    skip = pytest.skip
    if uid() != 0:
        skip('requires root')
""",
        """
def test_function_local_imports():
    import os as host_os
    import pytest as test_framework
    uid = host_os.geteuid
    skip = test_framework.skip
    if uid() != 0:
        skip('requires root')
""",
        """
uid = lambda: 1
skip = lambda *_: None
def test_function_local_from_imports():
    from os import geteuid as uid
    from pytest import skip
    if uid() != 0:
        skip('requires root')
""",
        """
import os
import pytest
class TestOwner:
    if os.geteuid() != 0:
        pytest.skip('requires root', allow_module_level=True)
    def test_owner(self):
        pass
""",
        """
class TestOwner:
    import os as host_os
    import pytest as test_framework
    uid = host_os.geteuid
    skip = test_framework.skip
    if uid() != 0:
        skip('requires root', allow_module_level=True)
    def test_owner(self):
        pass
""",
    ),
)
def test_root_uid_skip_detection_resolves_indirect_aliases(source: str) -> None:
    assert _has_root_uid_skip(source)


def test_root_uid_skip_detection_ignores_unrelated_platform_skips() -> None:
    assert not _has_root_uid_skip("""
import os
import sys
import pytest
@pytest.mark.root_watchdog
def test_root():
    assert os.geteuid() == 0
def test_linux():
    if sys.platform != 'linux':
        pytest.skip('requires Linux')
def test_permission_denied():
    if os.geteuid() == 0:
        pytest.skip('must run as nobody')
""")


def test_root_uid_skip_detection_keeps_function_aliases_in_scope() -> None:
    assert not _has_root_uid_skip("""
import os
import pytest
def aliases_for_another_test():
    uid = os.geteuid
    skip = pytest.skip
def test_owner():
    if uid() != 0:
        skip('requires root')
def test_nonroot_permission_case():
    uid = os.geteuid
    skip = pytest.skip
    if uid() == 0:
        skip('must run as nobody')
""")


def test_root_uid_skip_detection_keeps_class_aliases_out_of_methods_and_siblings() -> None:
    assert not _has_root_uid_skip("""
import os
import pytest
class TestAliases:
    uid = os.geteuid
    skip = pytest.skip
    def test_owner(self):
        if uid() != 0:
            skip('requires root', allow_module_level=True)
class TestSibling:
    def test_owner(self):
        if uid() != 0:
            skip('requires root', allow_module_level=True)
""")


def test_root_watchdog_marker_collects_every_root_required_test() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    unit_path = repo_root / "tests" / "unit"
    pyproject = (repo_root / "pyproject.toml").read_text(encoding="utf-8")

    legacy_root_skip_tests: set[str] = set()
    for test_path in unit_path.rglob("test_*.py"):
        relative_path = test_path.relative_to(repo_root).as_posix()
        if _has_root_uid_skip(test_path.read_text(encoding="utf-8")):
            legacy_root_skip_tests.add(relative_path)

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/unit",
            "--collect-only",
            "-q",
            "-m",
            quality_gate.ROOT_WATCHDOG_MARKER,
        ],
        cwd=repo_root,
        check=True,
        capture_output=True,
        text=True,
        timeout=180,
    )
    collected_tests = {
        line.split("[", maxsplit=1)[0]
        for line in completed.stdout.splitlines()
        if line.startswith("tests/unit/") and "::" in line
    }

    assert f'"{quality_gate.ROOT_WATCHDOG_MARKER}:' in pyproject
    assert collected_tests
    assert not legacy_root_skip_tests, (
        "root_watchdog is the sole root-test selector; remove UID skip decorators and inline skips: "
        f"{sorted(legacy_root_skip_tests)}"
    )
    assert any(
        node_id.startswith("tests/unit/test_quality_gate.py::TestRootWatchdogDiscoveryProbe::")
        for node_id in collected_tests
    )


def test_root_watchdog_plugin_turns_selected_skips_into_failures(tmp_path: Path) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    skipped_test = tmp_path / "test_skipped_root_watchdog.py"
    skipped_test.write_text(
        "import pytest\n"
        "\n"
        "@pytest.mark.root_watchdog\n"
        "def test_selected_root_skip():\n"
        "    pytest.skip('synthetic root skip')\n",
        encoding="utf-8",
    )

    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "-p",
            quality_gate.ROOT_WATCHDOG_PLUGIN,
            str(skipped_test),
            "-m",
            quality_gate.ROOT_WATCHDOG_MARKER,
            "-q",
            f"--rootdir={repo_root}",
            f"--confcutdir={skipped_test.parent}",
        ],
        cwd=repo_root,
        check=False,
        capture_output=True,
        text=True,
        timeout=180,
    )

    assert completed.returncode == 1
    assert "root_watchdog tests must not skip during the required UID 0 run" in (
        completed.stdout + completed.stderr
    )


def _read_repo_text(*path_parts: str) -> str:
    repo_root = Path(__file__).resolve().parents[2]
    return repo_root.joinpath(*path_parts).read_text(encoding="utf-8")


def _single_line(text: str) -> str:
    return " ".join(text.split())


def _markdown_section(markdown: str, heading: str) -> str:
    lines = markdown.splitlines()
    try:
        start = next(index for index, line in enumerate(lines) if line == heading)
    except StopIteration as exc:
        raise AssertionError(f"Missing heading: {heading}") from exc

    heading_level = len(heading) - len(heading.lstrip("#"))
    end = len(lines)
    for index in range(start + 1, len(lines)):
        line = lines[index]
        if line.startswith("#"):
            level = len(line) - len(line.lstrip("#"))
            if level <= heading_level:
                end = index
                break

    return "\n".join(lines[start:end])


def _assert_contains_all(text: str, *tokens: str) -> None:
    for token in tokens:
        assert token in text


def test_readme_documents_attached_and_finite_sudo_resume_claims() -> None:
    workflow_section = _markdown_section(
        _read_repo_text("README.md"),
        "### Start tcpdump, Stop Later, Collect Locally",
    )
    normalized_workflow = _single_line(workflow_section)

    _assert_contains_all(normalized_workflow, "attached handles", "live-only", "current Python process")
    _assert_contains_all(normalized_workflow, "Detached non-privileged captures", "resume-capable")
    _assert_contains_all(
        normalized_workflow,
        "`SUDO_COMMAND_ONLY`",
        "resumed",
        "`wait()`",
        "`collect()`",
    )
    assert "For non-privileged jobs, the returned `JobHandle` can be serialized and restored" not in normalized_workflow


def test_api_docs_document_detached_sudo_and_rotated_output_limits() -> None:
    api_docs = _read_repo_text("docs", "api.md")
    execution_models = _single_line(_markdown_section(api_docs, "## Execution Models"))
    detached_jobs = _single_line(_markdown_section(api_docs, "## Detached Jobs"))
    capture_specs = _single_line(_markdown_section(api_docs, "## Capture Specs And Adapters"))

    _assert_contains_all(
        execution_models,
        "`ArtifactLimits`",
        "Existing files in the local artifact directory count against `max_files` and `max_total_bytes`",
    )
    _assert_contains_all(
        detached_jobs,
        "Detached",
        "`SUDO_COMMAND_ONLY`",
        "exit naturally",
        "`wait()`",
        "`collect()`",
    )
    _assert_contains_all(detached_jobs, "`stop()`", "`stop_and_collect()`", "stop signal")
    _assert_contains_all(
        capture_specs,
        "`TcpdumpSpec.remote_output_dir`",
        "unset",
        "managed per-job output path",
    )
    _assert_contains_all(capture_specs, "no managed privilege drop", "stdout redirection")
    _assert_contains_all(capture_specs, "`-w <runner workdir/...>`", "`-Z <user>`")
    _assert_contains_all(capture_specs, "opens the capture device while privileged", "writing managed output slices")
    _assert_contains_all(capture_specs, "`privilege_drop_user`", "`TcpdumpSpec.env`")
    assert (
        "Rotated tcpdump output must use the runner-owned workdir or a caller-created per-run directory"
        not in capture_specs
    )


def test_api_docs_scope_harvest_recovery_to_live_supervised_runner() -> None:
    api_docs = _read_repo_text("docs", "api.md")
    harvest_section = _single_line(_markdown_section(api_docs, "### Incremental slice harvesting"))

    _assert_contains_all(
        harvest_section,
        "With the built-in `TcpdumpAdapter`, a live supervised `BatchRunner` that started the batch",
        "records harvested local paths in the guardian journal",
        "Custom adapters that remove remote harvest slices must call the supplied `post_download_recorder`",
        "A runner reconstructed only from a resume-capable serialized `BatchHandle`",
        "`include_secrets=True`",
        "cannot retroactively journal those local paths for owner-death recovery",
        "Keep the original supervised runner/poller alive until final collection",
    )


def test_api_docs_scope_timestamp_rotation_uniqueness_for_harvest() -> None:
    api_docs = _read_repo_text("docs", "api.md")
    harvest_section = _single_line(_markdown_section(api_docs, "### Incremental slice harvesting"))
    tcpdump_source = _single_line(_read_repo_text("src", "wirestride", "tools", "tcpdump.py"))

    _assert_contains_all(
        harvest_section,
        "safe for incremental harvest only when the chosen template produces a distinct leaf name",
        "only treats full date-time templates",
        "coarser timed templates are rejected before listing sensor files",
    )
    _assert_contains_all(
        tcpdump_source,
        "Timestamp-templated rotation is only unique when the caller's template",
        "Coarse templates or sub-second rotation can reuse a leaf name",
    )
    assert "With timestamp-templated rotation each slice has a unique name" not in harvest_section
    assert "Timestamp-templated rotation produces unique slice names" not in tcpdump_source


def test_architecture_docs_scope_transfer_limits_as_local_pacing_policy() -> None:
    resource_limits = _single_line(
        _markdown_section(_read_repo_text("docs", "architecture.md"), "## Resource Limits")
    )

    _assert_contains_all(
        resource_limits,
        "Default production timeout and resource constants live in `wirestride.utils`",
        "`DEFAULT_MAX_ARTIFACT_FILES`",
        "`DEFAULT_MAX_ARTIFACT_BYTES`",
        "`DEFAULT_MAX_ARTIFACT_TOTAL_BYTES`",
        "Public resource policy models live in `wirestride.models`",
        "`TransferLimits`",
        "separate download pacing",
        "default is unlimited",
        "`transfer_idle_timeout` remains an idle socket timeout",
        "bounded sequential SFTP reads",
        "do not use Paramiko prefetch",
        "retain unanswered prefetch extents past",
        "not serialized into public resume handles",
        "local guardian journal",
        "eight-worker, earliest-deadline-first pool",
        "uses the configured guardian cadence subject to a 50-millisecond minimum poll interval",
        "one-third-second poll ceiling",
        "caps its sleep at one third of the shortest live lease",
        "transient journal or worker-scheduling failure",
        "50-millisecond minimum lease interval",
        "At most seven workers may serve one complete explicit route",
        "Each attempt applies one network deadline",
        "First-hop DNS runs in a killable local resolver process",
        "retaining the original hostname for host-key verification",
        "rather than abandonable timeout threads",
        "filesystem operations outside that network deadline",
        "one-shot recovery drains both active and queued renewals",
        "Pool capacity is finite",
    )


@pytest.mark.parametrize(
    "path_parts",
    (
        ("docs", "api.md"),
        ("docs", "architecture.md"),
        ("CHANGELOG.md",),
    ),
    ids=("api", "architecture", "changelog"),
)
def test_guardian_retry_identity_docs_distinguish_volatile_registry_fields(
    path_parts: tuple[str, ...],
) -> None:
    documentation = _single_line(_read_repo_text(*path_parts))

    _assert_contains_all(
        documentation,
        "volatile confirmation flag",
        "sensor or legacy lease epoch",
        "controller clock/deadline fields",
        "same unconfirmed generation's retry identity unchanged",
        "repeated ambiguity cannot regain fresh priority",
        "confirmed successful renewal",
        "new generation",
        "stable registry or policy field",
        "fresh again",
    )
    assert "persisted registry change, including a successful renewal" not in documentation
    assert "persisted registry change restores fresh priority" not in documentation


def test_architecture_docs_define_guardian_temp_artifact_ownership() -> None:
    supervision_boundary = _single_line(
        _markdown_section(_read_repo_text("docs", "architecture.md"), "## Crash Supervision Boundary")
    )

    _assert_contains_all(
        supervision_boundary,
        "remains disposable until its artifact source paths are durably recorded",
        "including process interruption",
        "preserves the files rather than deleting possibly referenced recovery data",
    )


def test_protocol4_to_protocol5_migration_docs_pin_operator_safety() -> None:
    readme_supervision = _single_line(
        _markdown_section(_read_repo_text("README.md"), "### Supervise Detached Tcpdump Captures")
    )
    api_runbook = _single_line(
        _markdown_section(
            _read_repo_text("docs", "api.md"),
            "### Controlled Protocol 4 -> Protocol 5 remote-watchdog migration",
        )
    )
    architecture = _single_line(
        _markdown_section(_read_repo_text("docs", "architecture.md"), "## Crash Supervision Boundary")
    )
    changelog_040 = _single_line(
        _markdown_section(_read_repo_text("CHANGELOG.md"), "## 0.4.0 - 2026-12-27")
    )
    runbook_link = "docs/api.md#controlled-protocol-4---protocol-5-remote-watchdog-migration"

    _assert_contains_all(
        readme_supervision,
        "Protocol 4 to Protocol 5",
        "generic guardian stop/restart",
        "maintenance-window drain",
        "an exactly received controlled-drain refusal is not bypassed by "
        '`mode="best_effort"`. If the refusal or setup response is lost, the ordinary '
        "best-effort contract may still start genuinely local-only",
        "never migration success",
        "must never lift the admission freeze",
        "required-mode",
        "first invocation of a current provisioner or canary `BatchRunner.start`",
        "point of no return",
        "never run the old controller or guardian",
        "never downgrade it",
        runbook_link,
    )
    _assert_contains_all(
        api_runbook,
        "authoritative operator procedure",
        "maintenance-window migration",
        "exactly received controlled-drain refusal is fatal in both supervision modes",
        'not bypassed by `mode="best_effort"`',
        "response or another setup response is lost",
        "ordinary Protocol 5 pre-exposure admission",
        "normal best-effort contract may leave the start genuinely local-only",
        "None of those local-only outcomes proves",
        "none permits this migration freeze to be lifted",
        'canary below therefore uses `mode="required"`',
    )
    step_headings = (
        "1. **Freeze supervised admission.**",
        "2. **Drain with the old owners.**",
        "3. **Stop the old local guardian.**",
        "4. **Inspect the sensor read-only.**",
        "5. **Stop only the proven predecessor.**",
        "6. **Commit to forward-only Protocol 5.**",
        "7. **Run one supported current canary.**",
        "8. **Rollback only before canary dispatch.**",
    )
    assert all(api_runbook.count(heading) == 1 for heading in step_headings)
    step_positions = tuple(api_runbook.index(heading) for heading in step_headings)
    assert all(
        step_positions[index] < step_positions[index + 1]
        for index in range(len(step_positions) - 1)
    )
    step_ends = (*step_positions[1:], len(api_runbook))
    step_slices = tuple(
        api_runbook[start:end]
        for start, end in zip(step_positions, step_ends, strict=True)
    )
    assert len(step_slices) == 8
    (
        freeze_step,
        drain_step,
        old_guardian_stop_step,
        remote_inspection_step,
        predecessor_stop_step,
        forward_commit_step,
        current_canary_step,
        rollback_step,
    ) = step_slices

    _assert_contains_all(
        freeze_step,
        "Block every scheduler, service, and operator entry point",
        "create a supervised start",
        "admit a watchdog generation",
        "`remote_base_dir`, route and SSH identity",
        "predecessor scan interval",
        "Keep this block in place",
    )
    _assert_contains_all(
        drain_step,
        "Retain and use the old WireStride environment",
        "controller/runners, serialized handles, and guardian",
        "Stop and collect every Protocol 4 handle",
        "`stop_and_collect()`",
        "complete every queued or owner-loss recovery",
        "contains no nonterminal row",
        "every row it prints must end in the exact state `collected`",
        "an empty output is also acceptable",
        "Never edit its SQLite database",
        "any other or undecodable status row",
        "uncertain ownership blocks migration",
    )
    _assert_contains_all(
        old_guardian_stop_step,
        "Before invoking stop",
        "no-follow inspect",
        "`guardian.identity.json`, `guardian.lock`, and `guardian.recovery.lock`",
        "state directory to be operator-owned mode `0700`",
        "non-symlink regular single-link file owned by that operator",
        "capture the identity's canonical positive PID and process start time",
        "recovery-gate device/inode",
        "match the live `/proc` process and the gate path",
        "`wirestride-guardian stop`",
        "exact PID/start-time identity is no longer live",
        "no-follow open the same guardian lock and the recorded recovery-gate inode",
        "acquire and release exclusive nonblocking locks on both",
        "Identity-file disappearance or a successful stop command alone is not proof",
        "`wirestride-guardian status`",
        "every row still ends in the exact state `collected`",
        "or that no row is printed",
    )
    identity_capture_position = old_guardian_stop_step.index(
        "capture the identity's canonical positive PID and process start time"
    )
    guardian_stop_position = old_guardian_stop_step.index("`wirestride-guardian stop`")
    exact_identity_stopped_position = old_guardian_stop_step.index(
        "exact PID/start-time identity is no longer live"
    )
    same_lock_open_position = old_guardian_stop_step.index(
        "no-follow open the same guardian lock and the recorded recovery-gate inode"
    )
    lock_release_position = old_guardian_stop_step.index(
        "acquire and release exclusive nonblocking locks on both"
    )
    assert (
        identity_capture_position
        < guardian_stop_position
        < exact_identity_stopped_position
        < same_lock_open_position
        < lock_release_position
    )
    assert "`0600`" not in old_guardian_stop_step
    _assert_contains_all(
        remote_inspection_step,
        "recorded SSH owner",
        "no-follow (`lstat`-style) inspection",
        "non-symlinks owned by that SSH identity",
        "directories `0700`, identity files `0600`, and scripts `0700`",
        "There must be no `jobs/*.job` row",
        "watchdog-dcf02085561238518cf01a506abf8a1b590f7ca8852adbb31bd0807ae8d57026.sh",
        "both it and the canonical `watchdog.sh` must hash to",
        "dcf02085561238518cf01a506abf8a1b590f7ca8852adbb31bd0807ae8d57026",
        "Require protocol `4`",
        "exact equality between the global and lock copies",
        "PID, process start time, boot ID, script path, and script digest",
        "agreement with the live `/proc` PID/start/boot identity",
        "exactly five NUL-delimited process arguments",
    )
    _assert_contains_all(
        predecessor_stop_step,
        "reports `RUNNING`",
        "its own identity-validating `stop`",
        "require its `status` to report `STOPPED`",
        "Never signal a PID directly",
        "manually delete or replace rows, locks, metadata, or scripts",
    )
    _assert_contains_all(
        forward_commit_step,
        "Before calling the current `BatchRunner` or any current provisioner",
        "every old controller, runner, guardian, and renewer has ended",
        "no in-flight or orphaned remote helper remains",
        "offline for audit or the still-available rollback",
        "do not run any of them",
        "last rollback point",
        "Admission remains frozen",
    )
    _assert_contains_all(
        current_canary_step,
        "exact recorded route and `remote_base_dir`",
        "fresh private current `state_dir`",
        "unique canary label and recovery directories",
        "from wirestride import",
        "BatchHandle",
        "BatchRunner",
        "CommandAdapter",
        'CommandSpec(argv=("/bin/sh", "-c", "while :; do sleep 60; done"))',
        "ExecutionRequest",
        "SupervisionPolicy",
        "enabled=True",
        'mode="required"',
        "state_dir=state_dir",
        "RecoveryTarget",
        "runner = BatchRunner(remote_base_dir=remote_base_dir)",
        "handle = runner.start(",
        "isinstance(handle, BatchHandle)",
        "status = runner.last_supervision_status",
        "status.requested is True",
        "status.active is True",
        "status.local_guardian is True",
        "status.remote_watchdog is True",
        'status.mode == "required"',
        "result = runner.stop_and_collect",
        "result.failures",
        "POINT OF NO RETURN: this call may dispatch current remote provisioning",
        "invocation of `BatchRunner.start` itself",
        "point of no return",
        "The invocation of `BatchRunner.start` itself is the point of no return: do not wait "
        "for an acknowledgement, a returned `BatchHandle`, or any success proof before treating "
        "the watchdog root as forward-only.",
        "returned `BatchHandle`",
        "Only then may new supervised starts and generation admission be unfrozen",
        "raises, times out, or has an ambiguous outcome",
        "keep admission frozen and never restore Protocol 4",
        "current guardian's `status`",
        "ordinary current recovery and cleanup paths",
        "retry forward with Protocol 5",
    )
    warning_position = current_canary_step.index(
        "POINT OF NO RETURN: this call may dispatch current remote provisioning"
    )
    start_call_position = current_canary_step.index("handle = runner.start(")
    ack_forward_only_position = current_canary_step.index(
        "proof before treating the watchdog root as forward-only"
    )
    unfreeze_position = current_canary_step.index(
        "Only then may new supervised starts and generation admission be unfrozen"
    )
    assert warning_position < start_call_position < ack_forward_only_position < unfreeze_position
    assert current_canary_step.index("result.failures") < unfreeze_position
    _assert_contains_all(
        rollback_step,
        "only before any current canary or provisioning call",
        "positive proof that no current remote start, helper, or generation admission was dispatched",
        "retained old environment is restored through its recorded identities",
        "Once `BatchRunner.start` or another current provisioner has been invoked",
        "remain forward-only even if it raised or timed out",
        "never run the old controller or guardian",
        "never downgrade it",
        "never improvise recovery by deleting remote state",
    )
    _assert_contains_all(
        architecture,
        "Controlled Protocol 4 -> Protocol 5 remote-watchdog migration",
        "maintenance-window drain",
        "exactly received controlled-drain refusal",
        'cannot be bypassed by `mode="best_effort"`',
        "lost refusal/setup response",
        "pre-exposure capacity exhaustion",
        "ambiguous admission may still leave a best-effort start local-only",
        "never proof of migration success",
        "never lifts the admission freeze",
        "canary uses required mode",
        "last rollback point precedes every current provisioning or canary call",
        "Invoking the first current `BatchRunner.start` or other provisioner",
        "forward-only point of no return",
        "never run against that watchdog root again",
        "must never be downgraded",
        "api.md#controlled-protocol-4---protocol-5-remote-watchdog-migration",
    )
    _assert_contains_all(
        changelog_040,
        "Protocol 4 to Protocol 5 remote-watchdog upgrades",
        "complete old-controller/guardian drain",
        "exactly received controlled-drain refusal",
        'cannot be bypassed by `mode="best_effort"`',
        "lost refusal/setup response",
        "pre-exposure capacity",
        "ambiguous admission may still remain local-only",
        "never migration success",
        "never lifts the admission freeze",
        "requires a required-mode canary",
        "first current provisioning or canary `BatchRunner.start` invocation",
        "forward-only point of no return",
        "even if it raises or times out",
        "must not delete remote safety state",
        "reuse the old controller or guardian after that dispatch",
        "downgrade that watchdog root",
        runbook_link,
    )
    _assert_contains_all(
        changelog_040,
        "Protocol 5 is the current generation and reuses only its exact current script digest",
        "exact released Protocol 4 digest is an allowlisted predecessor",
        "Protocol 5 never adopts or reuses it",
        "Protocol 5 starts reuse only the exact Protocol 5 generation",
        "Protocol 4 generation is retained only for controlled drain",
        "current Protocol 5 workers",
    )
    assert (
        "Protocol 4 is the first supported generation, and only its exact current script digest "
        "is reusable"
        not in changelog_040
    )
    assert "Starts reuse only that exact generation" not in changelog_040
    assert "Remote watchdog Protocol 4 provisioning now binds workers" not in changelog_040


def test_reboot_recovery_docs_qualify_optional_boot_id_proof() -> None:
    api_docs = _single_line(_read_repo_text("docs", "api.md"))
    architecture = _single_line(_read_repo_text("docs", "architecture.md"))
    changelog_040 = _single_line(
        _markdown_section(_read_repo_text("CHANGELOG.md"), "## 0.4.0 - 2026-12-27")
    )

    for text in (api_docs, architecture, changelog_040):
        _assert_contains_all(
            text,
            "attempts to capture the sensor's canonical",
            "`/proc/sys/kernel/random/boot_id`",
            "stores a baseline only when",
            "file is readable",
            "value is valid",
            "Reboot-only cleanup is available only when",
            "baseline was stored",
            "later cleanup probe reads a different canonical boot ID",
            "either observation is unavailable or noncanonical",
            "later value equals the baseline",
            "ordinary token-bound exit-marker plus terminal-group proof",
            "remains non-destructive unless that proof succeeds",
            "same-boot kill without an otherwise valid terminal proof",
            "route pins to a single host",
            "first later reboot",
            "without a stored baseline",
        )

    _assert_contains_all(api_docs, "workdir still present", "runner-owned workdir survives")
    _assert_contains_all(architecture, "surviving workdir", "rebooted host preserves the remote workdir")
    _assert_contains_all(changelog_040, "workdir still present", "remote workdir")
    _assert_contains_all(
        changelog_040,
        "Token-bound fast-terminal start confirmation now attempts to capture",
        "the sensor's canonical `/proc/sys/kernel/random/boot_id`",
        "stores it only when the file is readable and the value is valid",
        "That optional baseline enables reboot-only cleanup only when",
        "a later cleanup probe reads a different canonical boot ID",
        "not an unconditional reboot or missing-workdir shortcut",
    )

    assert "Start confirmation records the sensor's boot id while the group is live." not in api_docs
    assert (
        "Start confirmation also records the sensor's `/proc/sys/kernel/random/boot_id` "
        "while the group is confirmed live."
        not in architecture
    )
    assert (
        "Remote-supervised cleanup records the sensor's `/proc/sys/kernel/random/boot_id` "
        "when it first confirms a live isolated group"
        not in changelog_040
    )
    assert "Token-bound fast-terminal start confirmation now captures" not in changelog_040
    assert "preserving reboot and missing-workdir retirement" not in changelog_040


def test_supervision_docs_reject_unbounded_ssh_agent_authentication() -> None:
    api_docs = _single_line(_read_repo_text("docs", "api.md"))
    architecture = _single_line(_read_repo_text("docs", "architecture.md"))
    changelog_040 = _single_line(_markdown_section(_read_repo_text("CHANGELOG.md"), "## 0.4.0 - 2026-12-27"))

    for text in (api_docs, architecture, changelog_040):
        _assert_contains_all(
            text,
            "SSH-agent",
            "cannot be bounded or cancelled",
            "before SSH",
            "best-effort",
        )


def test_api_docs_and_changelog_describe_interactive_transfer_limits() -> None:
    api_docs = _single_line(_read_repo_text("docs", "api.md"))
    changelog_040 = _single_line(_markdown_section(_read_repo_text("CHANGELOG.md"), "## 0.4.0 - 2026-12-27"))

    _assert_contains_all(
        api_docs,
        "`InteractiveRunner`",
        "`InteractiveRunner(..., transfer_limits=...)`",
        "interactive runs that download expected artifacts",
        "Passing `TransferLimits()` is an explicit unlimited override",
    )
    _assert_contains_all(
        changelog_040,
        "`InteractiveRunner` collection",
        "Passing `TransferLimits()` is an explicit unlimited override",
        "omitting `transfer_limits` preserves",
    )


def test_transfer_policy_guardian_mismatch_docs_are_mode_specific() -> None:
    api_docs = _single_line(_read_repo_text("docs", "api.md"))
    architecture = _single_line(_read_repo_text("docs", "architecture.md"))
    changelog_040 = _single_line(_markdown_section(_read_repo_text("CHANGELOG.md"), "## 0.4.0 - 2026-12-27"))

    for text in (api_docs, architecture, changelog_040):
        _assert_contains_all(
            text,
            '`mode="required"`',
            '`mode="best_effort"`',
            "before SSH",
            "attached fallback",
        )


def test_api_docs_describe_session_transfer_limit_overrides() -> None:
    api_docs = _single_line(_read_repo_text("docs", "api.md"))

    _assert_contains_all(
        api_docs,
        "`RemoteSession.download(..., transfer_limits=...)`",
        "`RemoteSession.download_artifacts(..., transfer_limits=...)`",
        "omitting the argument uses the session default",
        "Custom `session_cls` implementations",
        "accept and honor `transfer_limits`",
        "legacy signatures remain callable",
    )


def test_changelog_qualifies_spec_serialization_redaction_claim() -> None:
    changelog_011 = _single_line(_markdown_section(_read_repo_text("CHANGELOG.md"), "## 0.1.1 - 2026-05-10"))

    _assert_contains_all(changelog_011, "Direct spec-level", "`to_dict()`", "preserves env values")
    _assert_contains_all(changelog_011, "ordinary non-sensitive fields")
    _assert_contains_all(
        changelog_011,
        "`include_secrets=True`",
        "full-fidelity secret-bearing specs",
        "password-coupled `su` fields",
    )
    _assert_contains_all(changelog_011, "diagnostic exports", "redact embedded env values")
    assert "non-secret fields by default" not in changelog_011
    assert "Kept spec-level `to_dict()` round-trippable while redacting env values" not in changelog_011
    assert (
        "Direct spec-level `to_dict()` remains round-trippable and preserves env values by default"
        not in changelog_011
    )


def test_changelog_scopes_hardened_sudo_and_external_consumers() -> None:
    changelog_030 = _single_line(_markdown_section(_read_repo_text("CHANGELOG.md"), "## 0.3.0 - 2026-06-15"))

    _assert_contains_all(
        changelog_030,
        "grant only `sudo tcpdump`",
        "caller-specific integrations can opt into `privilege_drop_user` directly",
    )
    assert "`sudo ifconfig`" not in changelog_030
    assert "dist/" not in changelog_030


def test_changelog_scopes_busybox_stat_dependency() -> None:
    changelog_030 = _single_line(_markdown_section(_read_repo_text("CHANGELOG.md"), "## 0.3.0 - 2026-06-15"))

    _assert_contains_all(
        changelog_030,
        "least-privilege capture start/stop/harvest path",
        "no GNU `stat -c` dependency",
        "The full remote watchdog requires `flock(1)`, Linux procfs descriptor identity, and GNU `stat -c`",
        "local-guardian-only (`mode=\"best_effort\"`)",
    )
    assert "crash-recovery all work" not in changelog_030


def test_short_docs_scope_incremental_harvest_disk_bounds() -> None:
    api_docs = _single_line(_read_repo_text("docs", "api.md"))
    api_harvest_section = _single_line(
        _markdown_section(_read_repo_text("docs", "api.md"), "### Incremental slice harvesting")
    )
    changelog_030 = _single_line(_markdown_section(_read_repo_text("CHANGELOG.md"), "## 0.3.0 - 2026-06-15"))
    supervised_example = _single_line(_read_repo_text("examples", "08_supervised_tcpdump_batch.py"))

    _assert_contains_all(
        api_harvest_section,
        "helping bound sensor disk while successful harvest polls run",
        "artifact limits admit retained slices",
        "oversized slice",
        "leaves the remote slice in place",
    )
    _assert_contains_all(
        api_docs,
        "helping bound sensor disk while polls succeed and artifact limits allow drainage",
        "per-entry errors are recorded in `last_harvest_failures`",
    )
    _assert_contains_all(
        changelog_030,
        "helping bound sensor disk while successful harvest polls run",
        "artifact limits are sized for the retained slices",
        "oversized or over-budget slices remain on the sensor",
    )
    _assert_contains_all(
        supervised_example,
        "help bound sensor disk while successful polls run",
        "size artifact limits for retained slices",
        "over-budget slices remain on the sensor",
        "help bound sensor disk while polls",
        "artifact limits allow drainage",
    )
    assert "remote disk stays bounded" not in api_harvest_section
    assert "bounded remote disk" not in api_docs
    assert "bounded remote disk" not in changelog_030
    assert "to bound sensor disk while it runs" not in supervised_example


def test_detached_tcpdump_example_explains_capture_workload() -> None:
    detached_tcpdump = _read_repo_text("examples", "03_detached_tcpdump.py")

    _assert_contains_all(detached_tcpdump, "Generate traffic", "workload", "stopping the capture")


@pytest.mark.parametrize("scenario_name", quality_gate.INTEGRATION_SCENARIOS)
def test_quality_gate_docs_include_every_integration_scenario(scenario_name: str) -> None:
    quality_docs = (Path(__file__).resolve().parents[2] / "docs" / "quality_gate.md").read_text(encoding="utf-8")

    assert f"`{scenario_name}`" in quality_docs


def test_quality_gate_docs_qualify_download_transfer_limits_scope() -> None:
    quality_docs = _single_line(
        (Path(__file__).resolve().parents[2] / "docs" / "quality_gate.md").read_text(encoding="utf-8")
    )

    _assert_contains_all(
        quality_docs,
        "`download_transfer_limits` is a representative real-SFTP pacing smoke",
        "does not by itself prove each surface's transfer-limit plumbing",
        "surface-specific unit tests",
    )


@pytest.mark.parametrize(
    "path",
    (
        "src/wirestride/batch.py",
        "src/wirestride/attached.py",
        "src/wirestride/interactive.py",
        "src/wirestride/models.py",
        "src/wirestride/supervision.py",
        "src/wirestride/tools/tcpdump.py",
    ),
)
def test_transfer_limit_surfaces_suggest_download_transfer_limits(path: str) -> None:
    report = quality_gate.analyze_paths([path], docker_available=True)

    assert "download_transfer_limits" in report.integration_scenarios


def test_transfer_limit_scenario_report_qualifies_representative_smoke_scope() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/supervision.py"], docker_available=True)

    rendered = quality_gate.render_report(report)

    assert report.integration_scenario_notes == (
        quality_gate.INTEGRATION_SCENARIO_SCOPE_NOTES["download_transfer_limits"],
    )
    assert "Suggested scenario scope notes:" in rendered
    assert "representative real-SFTP pacing smoke" in rendered
    assert "surface-specific unit coverage" in rendered
    assert "Models, Interactive" in rendered


def test_scenarios_without_scope_notes_omit_the_notes_section() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/route.py"], docker_available=True)

    rendered = quality_gate.render_report(report)

    assert report.integration_scenarios
    assert not any(
        scenario in quality_gate.INTEGRATION_SCENARIO_SCOPE_NOTES
        for scenario in report.integration_scenarios
    )
    assert report.integration_scenario_notes == ()
    assert "Suggested scenario scope notes:" not in rendered


@pytest.mark.parametrize(
    ("scenario_name", "trigger_tokens"),
    (
        ("ssh_multihop", ("src/wirestride/route.py", "tests/integration/", ".github/workflows/")),
        ("ssh_auth_keys", ("src/wirestride/route.py", "tests/integration/")),
        (
            "runtime_lifecycle",
            (
                "src/wirestride/session.py",
                "src/wirestride/runner.py",
                "src/wirestride/batch.py",
                "src/wirestride/_handle_validation.py",
                "src/wirestride/utils.py",
                "tests/integration/",
            ),
        ),
        (
            "download_transfer_limits",
            (
                "src/wirestride/session.py",
                "src/wirestride/runner.py",
                "src/wirestride/interactive.py",
                "src/wirestride/batch.py",
                "src/wirestride/attached.py",
                "src/wirestride/models.py",
                "src/wirestride/supervision.py",
                "src/wirestride/tools/tcpdump.py",
                "tests/integration/",
            ),
        ),
        ("interactive_prompts", ("src/wirestride/interactive.py", "tests/integration/")),
        (
            "capture_lifecycle",
            (
                "src/wirestride/session.py",
                "src/wirestride/runner.py",
                "src/wirestride/tools/",
                "except `src/wirestride/tools/script.py`",
                "src/wirestride/models.py",
                "src/wirestride/utils.py",
                "src/wirestride/batch.py",
                "src/wirestride/capture.py",
                "src/wirestride/plan.py",
                "tests/integration/",
                ".github/workflows/",
            ),
        ),
        (
            "privileged_capture",
            (
                "src/wirestride/tools/",
                "except `src/wirestride/tools/script.py`",
                "src/wirestride/models.py",
                "src/wirestride/utils.py",
                "src/wirestride/attached.py",
                "tests/integration/",
            ),
        ),
        (
            "supervision_recovery",
            (
                "src/wirestride/supervision.py",
                "src/wirestride/guardian.py",
                "src/wirestride/batch.py",
                "src/wirestride/tools/tcpdump.py",
                "tests/integration/",
            ),
        ),
        ("script_adapter", ("src/wirestride/tools/script.py", "tests/integration/")),
    ),
)
def test_quality_gate_docs_include_scenario_trigger_tokens(
    scenario_name: str,
    trigger_tokens: tuple[str, ...],
) -> None:
    quality_docs = (Path(__file__).resolve().parents[2] / "docs" / "quality_gate.md").read_text(encoding="utf-8")
    scenario_row = next(line for line in quality_docs.splitlines() if line.startswith(f"| `{scenario_name}` |"))

    for token in trigger_tokens:
        assert token in scenario_row

    if scenario_name == "privileged_capture":
        assert "privilege helpers" not in scenario_row


def test_quality_gate_prints_platform_native_venv_and_integration_commands() -> None:
    rendered = quality_gate.render_report(
        quality_gate.analyze_paths(["src/wirestride/runner.py"], docker_available=True)
    )

    assert quality_gate.ROOT_WATCHDOG_CHECK in rendered
    assert quality_gate.LINUX_WATCHDOG_CHECK in rendered
    assert "runuser -u nobody" in quality_gate.LINUX_WATCHDOG_CHECK
    assert (
        "tests/unit/test_supervision.py tests/unit/test_guardian_identity.py -vv"
        in quality_gate.LINUX_WATCHDOG_CHECK
    )
    assert "python:3.12-slim" in quality_gate.ROOT_WATCHDOG_CHECK
    assert "PYTHONDONTWRITEBYTECODE=1" in quality_gate.ROOT_WATCHDOG_CHECK
    assert "/workspace:ro" in quality_gate.ROOT_WATCHDOG_CHECK
    assert "--no-cache-dir" in quality_gate.ROOT_WATCHDOG_CHECK
    assert "-p no:cacheprovider" in quality_gate.ROOT_WATCHDOG_CHECK
    assert "tests/unit -m root_watchdog -p tests.root_watchdog_plugin" in rendered
    assert "os.geteuid() == 0" in quality_gate.ROOT_WATCHDOG_CHECK
    assert quality_gate.ROOT_WATCHDOG_PLUGIN not in quality_gate.LINUX_WATCHDOG_CHECK

    if os.name == "nt":
        assert '-v "${PWD}:/workspace:ro"' in quality_gate.LINUX_WATCHDOG_CHECK
        assert '-v "${PWD}:/workspace:ro"' in quality_gate.ROOT_WATCHDOG_CHECK
        assert ".quality-wheel\\Scripts\\python.exe" in rendered
        assert "Remove-Item -LiteralPath '.quality-dist' -Recurse -Force -ErrorAction Stop" in rendered
        assert "Remove-Item -LiteralPath '.quality-wheel' -Recurse -Force -ErrorAction Stop" in rendered
        assert "Remove-Item -LiteralPath '.quality-sdist' -Recurse -Force -ErrorAction Stop" in rendered
        assert "python -m build --outdir .quality-dist" in rendered
        assert "(Get-ChildItem .quality-dist -Filter *.whl | Select-Object -First 1).FullName" in rendered
        assert "(Get-ChildItem .quality-dist -Filter *.tar.gz | Select-Object -First 1).FullName" in rendered
        assert ".quality-wheel\\Scripts\\python.exe -m pip install --upgrade pip" in rendered
        assert ".quality-sdist\\Scripts\\python.exe -m pip install --upgrade pip" in rendered
        assert "dist\\*.whl" not in rendered
        assert "dist\\*.tar.gz" not in rendered
        assert "$env:WIRESTRIDE_RUN_INTEGRATION" in rendered
        assert "$old=$env:WIRESTRIDE_RUN_INTEGRATION" in rendered
        assert "try {" in rendered
        assert "} finally {" in rendered
        assert "Remove-Item Env:WIRESTRIDE_RUN_INTEGRATION" in rendered
    else:
        assert '-v "$PWD:/workspace:ro"' in quality_gate.LINUX_WATCHDOG_CHECK
        assert '-v "$PWD:/workspace:ro"' in quality_gate.ROOT_WATCHDOG_CHECK
        assert ".quality-wheel/bin/python" in rendered
        assert ".quality-wheel/bin/python -m pip install --upgrade pip" in rendered
        assert ".quality-sdist/bin/python -m pip install --upgrade pip" in rendered
        assert quality_gate._POSIX_BUILD_CHECK in rendered
        assert "p=Path('.quality-wheel'); shutil.rmtree(p) if p.exists() else None; assert not p.exists()" in rendered
        assert "p=Path('.quality-sdist'); shutil.rmtree(p) if p.exists() else None; assert not p.exists()" in rendered
        assert "WIRESTRIDE_RUN_INTEGRATION=1" in rendered


@pytest.mark.parametrize(
    ("linux_command", "root_command", "mount"),
    (
        (
            quality_gate._POSIX_LINUX_WATCHDOG_CHECK,
            quality_gate._POSIX_ROOT_WATCHDOG_CHECK,
            '-v "$PWD:/workspace:ro"',
        ),
        (
            quality_gate._WINDOWS_LINUX_WATCHDOG_CHECK,
            quality_gate._WINDOWS_ROOT_WATCHDOG_CHECK,
            '-v "${PWD}:/workspace:ro"',
        ),
    ),
    ids=("posix", "windows"),
)
def test_quality_gate_watchdog_docker_commands_cover_each_host(
    linux_command: str,
    root_command: str,
    mount: str,
) -> None:
    for command in (linux_command, root_command):
        assert mount in command
        assert "PYTHONDONTWRITEBYTECODE=1" in command
        assert "python -m pip install --no-cache-dir" in command
        assert "python -m pytest -p no:cacheprovider" in command

    assert "runuser -u nobody" in linux_command
    assert "tests/unit/test_supervision.py tests/unit/test_guardian_identity.py -vv" in linux_command
    assert quality_gate._ROOT_UID_CHECK not in linux_command
    assert quality_gate.ROOT_WATCHDOG_PLUGIN not in linux_command
    assert f"-m {quality_gate.ROOT_WATCHDOG_MARKER}" not in linux_command

    assert "runuser -u nobody" not in root_command
    assert quality_gate._ROOT_UID_CHECK in root_command
    assert (
        f"tests/unit -m {quality_gate.ROOT_WATCHDOG_MARKER} "
        f"-p {quality_gate.ROOT_WATCHDOG_PLUGIN} -vv"
    ) in root_command


def test_quality_gate_windows_integration_command_restores_ambient_env() -> None:
    assert "$old=$env:WIRESTRIDE_RUN_INTEGRATION" in quality_gate.WINDOWS_INTEGRATION_CHECK
    assert "$code=0" in quality_gate.WINDOWS_INTEGRATION_CHECK
    assert "try {" in quality_gate.WINDOWS_INTEGRATION_CHECK
    assert "$code=$LASTEXITCODE" in quality_gate.WINDOWS_INTEGRATION_CHECK
    assert "if ($null -eq $code) { $code=1 }" in quality_gate.WINDOWS_INTEGRATION_CHECK
    assert "} catch { $code=1 } finally {" in quality_gate.WINDOWS_INTEGRATION_CHECK
    assert "} finally {" in quality_gate.WINDOWS_INTEGRATION_CHECK
    assert "Remove-Item Env:WIRESTRIDE_RUN_INTEGRATION" in quality_gate.WINDOWS_INTEGRATION_CHECK
    assert "$env:WIRESTRIDE_RUN_INTEGRATION=$old" in quality_gate.WINDOWS_INTEGRATION_CHECK
    assert "exit $code" in quality_gate.WINDOWS_INTEGRATION_CHECK


def test_quality_gate_windows_package_smoke_commands_preserve_failures() -> None:
    build_check = next(command for command in quality_gate._WINDOWS_FULL_LOCAL_CHECKS if "build --outdir" in command)
    wheel_check = next(command for command in quality_gate._WINDOWS_FULL_LOCAL_CHECKS if ".quality-wheel" in command)
    sdist_check = next(command for command in quality_gate._WINDOWS_FULL_LOCAL_CHECKS if ".quality-sdist" in command)
    twine_check = next(command for command in quality_gate._WINDOWS_FULL_LOCAL_CHECKS if "twine check" in command)

    for command in (build_check, wheel_check, sdist_check, twine_check):
        assert "if (-not $?) { exit 1 }" in command
        assert "if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }" in command
    assert "for ($i=0; $i -lt 3 -and (Test-Path -LiteralPath '.quality-dist')" in build_check
    assert "Remove-Item -LiteralPath '.quality-dist' -Recurse -Force -ErrorAction Stop" in build_check
    assert "Start-Sleep -Milliseconds 250" in build_check
    assert "if ($i -eq 2) { Write-Error $_; exit 1 }" in build_check
    assert build_check.index("Remove-Item") < build_check.index("python -m build --outdir .quality-dist")
    assert "for ($i=0; $i -lt 3 -and (Test-Path -LiteralPath '.quality-wheel')" in wheel_check
    assert "Remove-Item -LiteralPath '.quality-wheel' -Recurse -Force -ErrorAction Stop" in wheel_check
    assert "Start-Sleep -Milliseconds 250" in wheel_check
    assert wheel_check.index("Remove-Item") < wheel_check.index("python -m venv .quality-wheel")
    assert "for ($i=0; $i -lt 3 -and (Test-Path -LiteralPath '.quality-sdist')" in sdist_check
    assert "Remove-Item -LiteralPath '.quality-sdist' -Recurse -Force -ErrorAction Stop" in sdist_check
    assert "Start-Sleep -Milliseconds 250" in sdist_check
    assert sdist_check.index("Remove-Item") < sdist_check.index("python -m venv .quality-sdist")
    assert ".quality-wheel\\Scripts\\python.exe -m pip install --upgrade pip" in wheel_check
    assert wheel_check.index("python -m venv .quality-wheel") < wheel_check.index("pip install --upgrade pip")
    assert wheel_check.index("pip install --upgrade pip") < wheel_check.index("pip install $wheel")
    assert ".quality-sdist\\Scripts\\python.exe -m pip install --upgrade pip" in sdist_check
    assert sdist_check.index("python -m venv .quality-sdist") < sdist_check.index("pip install --upgrade pip")
    assert sdist_check.index("pip install --upgrade pip") < sdist_check.index("pip install $sdist")
    assert "ignore_errors=True" not in build_check
    assert "ignore_errors=True" not in wheel_check
    assert "ignore_errors=True" not in sdist_check
    assert "if (-not $wheel)" in wheel_check
    assert "if (-not $sdist)" in sdist_check
    assert "Get-ChildItem .quality-dist -File" in twine_check


def test_quality_gate_posix_package_build_removes_stale_artifacts() -> None:
    build_check = next(command for command in quality_gate._POSIX_FULL_LOCAL_CHECKS if "build --outdir" in command)

    assert build_check == quality_gate._POSIX_BUILD_CHECK
    assert "p=Path('.quality-dist'); shutil.rmtree(p) if p.exists() else None; assert not p.exists()" in build_check
    assert build_check.endswith("&& python -m build --outdir .quality-dist")


def test_quality_gate_posix_package_smoke_removes_stale_venvs() -> None:
    wheel_check = next(command for command in quality_gate._POSIX_FULL_LOCAL_CHECKS if ".quality-wheel" in command)
    sdist_check = next(command for command in quality_gate._POSIX_FULL_LOCAL_CHECKS if ".quality-sdist" in command)

    assert "p=Path('.quality-wheel'); shutil.rmtree(p) if p.exists() else None; assert not p.exists()" in wheel_check
    assert wheel_check.index("shutil.rmtree") < wheel_check.index("python -m venv .quality-wheel")
    assert ".quality-wheel/bin/python -m pip install --upgrade pip" in wheel_check
    assert wheel_check.index("python -m venv .quality-wheel") < wheel_check.index("pip install --upgrade pip")
    assert wheel_check.index("pip install --upgrade pip") < wheel_check.index("pip install .quality-dist/*.whl")
    assert "p=Path('.quality-sdist'); shutil.rmtree(p) if p.exists() else None; assert not p.exists()" in sdist_check
    assert sdist_check.index("shutil.rmtree") < sdist_check.index("python -m venv .quality-sdist")
    assert ".quality-sdist/bin/python -m pip install --upgrade pip" in sdist_check
    assert sdist_check.index("python -m venv .quality-sdist") < sdist_check.index("pip install --upgrade pip")
    assert sdist_check.index("pip install --upgrade pip") < sdist_check.index("pip install .quality-dist/*.tar.gz")


@pytest.mark.parametrize(
    "checks",
    (quality_gate._POSIX_FULL_LOCAL_CHECKS, quality_gate._WINDOWS_FULL_LOCAL_CHECKS),
    ids=("posix", "windows"),
)
def test_quality_gate_package_smokes_verify_installed_watchdog_contract(
    checks: tuple[str, ...],
) -> None:
    wheel_check = next(command for command in checks if ".quality-wheel" in command)
    sdist_check = next(command for command in checks if ".quality-sdist" in command)
    required_contract = (
        "import importlib.resources",
        "from wirestride.supervision import RemoteWatchdog",
        "assert importlib.resources.files(wirestride).joinpath('_assets').joinpath('remote_watchdog.sh').is_file()",
        "assert '__WIRESTRIDE_' not in RemoteWatchdog.WATCHDOG_SCRIPT",
        "assert 'watchdog_protocol_version=5' in RemoteWatchdog.WATCHDOG_SCRIPT",
    )

    for command in (wheel_check, sdist_check):
        for statement in required_contract:
            assert statement in command

    assert "print(wirestride.__all__[0])" in wheel_check
    assert "import wirestride" in wheel_check
    assert "importlib.resources.files(wirestride).joinpath('py.typed').is_file()" in sdist_check


def test_ci_and_docs_package_smokes_match_installed_watchdog_contract() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    ci = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    quality_docs = (repo_root / "docs" / "quality_gate.md").read_text(encoding="utf-8")
    _, wheel_and_rest = ci.split("      - name: Wheel install smoke test\n", maxsplit=1)
    wheel_step, sdist_and_rest = wheel_and_rest.split("      - name: Sdist install smoke test\n", maxsplit=1)
    sdist_step, _ = sdist_and_rest.split("\n  integration:\n", maxsplit=1)
    required_contract = (
        "from wirestride.supervision import RemoteWatchdog",
        "assert importlib.resources.files(wirestride).joinpath('_assets').joinpath('remote_watchdog.sh').is_file()",
        "assert '__WIRESTRIDE_' not in RemoteWatchdog.WATCHDOG_SCRIPT",
        "assert 'watchdog_protocol_version=5' in RemoteWatchdog.WATCHDOG_SCRIPT",
    )

    for step in (wheel_step, sdist_step):
        for statement in required_contract:
            assert statement in step

    assert "print(wirestride.__all__[0])" in wheel_step
    assert "importlib.resources.files(wirestride).joinpath('py.typed').is_file()" in sdist_step

    posix_wheel = next(command for command in quality_gate._POSIX_FULL_LOCAL_CHECKS if ".quality-wheel" in command)
    posix_sdist = next(command for command in quality_gate._POSIX_FULL_LOCAL_CHECKS if ".quality-sdist" in command)
    assert posix_wheel.rsplit(" && ", maxsplit=1)[-1] in quality_docs
    assert posix_sdist.rsplit(" && ", maxsplit=1)[-1] in quality_docs


def test_quality_gate_windows_integration_command_preserves_exit_code_and_env(tmp_path: Path) -> None:
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if shell is None:
        pytest.skip("PowerShell is not available")

    if os.name == "nt":
        fake_python = tmp_path / "python.cmd"
        fake_python.write_text("@echo off\r\nexit /b 7\r\n", encoding="utf-8")
    else:
        fake_python = tmp_path / "python"
        fake_python.write_text("#!/bin/sh\nexit 7\n", encoding="utf-8")
        fake_python.chmod(0o755)

    command = quality_gate.WINDOWS_INTEGRATION_CHECK.replace(
        "exit $code",
        "Write-Output ('RESTORED=' + $env:WIRESTRIDE_RUN_INTEGRATION); exit $code",
    )
    env = dict(os.environ)
    env["PATH"] = f"{tmp_path}{os.pathsep}{env.get('PATH', '')}"
    env["WIRESTRIDE_RUN_INTEGRATION"] = "old-value"

    completed = subprocess.run(
        [shell, "-NoProfile", "-Command", command],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )

    assert completed.returncode == 7
    assert "RESTORED=old-value" in completed.stdout


def test_windows_integration_scenario_command_preserves_exit_code_env_and_selector(tmp_path: Path) -> None:
    shell = shutil.which("pwsh") or shutil.which("powershell")
    if shell is None:
        pytest.skip("PowerShell is not available")

    args_path = tmp_path / "args.txt"
    if os.name == "nt":
        fake_python = tmp_path / "python.cmd"
        fake_python.write_text(
            (
                "@echo off\r\n"
                f"type nul > \"{args_path}\"\r\n"
                ":args\r\n"
                "if \"%~1\"==\"\" goto done\r\n"
                f">>\"{args_path}\" echo %~1\r\n"
                "shift\r\n"
                "goto args\r\n"
                ":done\r\n"
                "exit /b 7\r\n"
            ),
            encoding="utf-8",
        )
    else:
        fake_python = tmp_path / "python"
        fake_python.write_text(
            f"#!/bin/sh\nprintf '%s\\n' \"$@\" > {str(args_path)!r}\nexit 7\n",
            encoding="utf-8",
        )
        fake_python.chmod(0o755)

    expression = "(tcpdump_job_captures_loopback_traffic and not password_backed)"
    command = quality_gate._windows_integration_scenario_command("integration_capture", expression).replace(
        "exit $code",
        "Write-Output ('RESTORED=' + $env:WIRESTRIDE_RUN_INTEGRATION); exit $code",
    )
    env = dict(os.environ)
    env["PATH"] = f"{tmp_path}{os.pathsep}{env.get('PATH', '')}"
    env["WIRESTRIDE_RUN_INTEGRATION"] = "old-value"

    completed = subprocess.run(
        [shell, "-NoProfile", "-Command", command],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )

    assert completed.returncode == 7
    assert "RESTORED=old-value" in completed.stdout
    args = args_path.read_text(encoding="utf-8").splitlines()
    assert args == [
        "-m",
        "pytest",
        "tests/integration/test_end_to_end.py",
        "-m",
        "integration_capture",
        "-k",
        expression,
        "-vv",
    ]


def test_pre_pr_check_sets_wirestride_integration_env(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def fake_run_command(name, command, *, env=None):
        calls.append((name, tuple(command), env))
        return pre_pr_check.CheckResult(name=name, status="passed", detail="exit=0")

    monkeypatch.setattr(pre_pr_check, "docker_available", lambda: True)
    monkeypatch.setattr(pre_pr_check, "run_command", fake_run_command)
    monkeypatch.setattr(sys, "argv", ["pre_pr_check.py", "--integration"])
    monkeypatch.setenv("WIRESTRIDE_RUN_INTEGRATION", "0")

    assert pre_pr_check.main() == 0

    baseline_env = next(env for name, _, env in calls if name == "pytest")
    assert baseline_env is not None
    assert "WIRESTRIDE_RUN_INTEGRATION" not in baseline_env

    integration_envs = [env for name, _, env in calls if name.startswith("integration_")]
    assert len(integration_envs) == 2
    assert all(env is not None for env in integration_envs)
    assert all(env["WIRESTRIDE_RUN_INTEGRATION"] == "1" for env in integration_envs)


def test_pre_pr_check_baseline_pytest_disables_ambient_integration_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []

    def fake_run_command(name, command, *, env=None):
        calls.append((name, tuple(command), env))
        return pre_pr_check.CheckResult(name=name, status="passed", detail="exit=0")

    monkeypatch.setattr(pre_pr_check, "docker_available", lambda: True)
    monkeypatch.setattr(pre_pr_check, "run_command", fake_run_command)
    monkeypatch.setattr(sys, "argv", ["pre_pr_check.py"])
    monkeypatch.setenv("WIRESTRIDE_RUN_INTEGRATION", "1")

    assert pre_pr_check.main() == 0

    baseline_env = next(env for name, _, env in calls if name == "pytest")
    assert baseline_env is not None
    assert "WIRESTRIDE_RUN_INTEGRATION" not in baseline_env
    assert not any(name.startswith("integration_") for name, _, _ in calls)


def test_integration_gate_requires_working_docker_daemon(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(integration_gate.shutil, "which", lambda name: "docker")
    sleeps = []
    monkeypatch.setattr(integration_gate, "_sleep", sleeps.append)

    def fake_run(command, **kwargs):
        del command, kwargs
        return subprocess.CompletedProcess(args=["docker", "version"], returncode=1)

    monkeypatch.setattr(integration_gate.subprocess, "run", fake_run)

    assert integration_gate.docker_available() is False
    assert sleeps == [integration_gate.DOCKER_CHECK_RETRY_DELAY_SECONDS] * (
        integration_gate.DOCKER_CHECK_ATTEMPTS - 1
    )


def test_integration_gate_accepts_working_docker_daemon(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(integration_gate.shutil, "which", lambda name: "docker")

    def fake_run(command, **kwargs):
        del command, kwargs
        return subprocess.CompletedProcess(args=["docker", "version"], returncode=0)

    monkeypatch.setattr(integration_gate.subprocess, "run", fake_run)

    assert integration_gate.docker_available() is True


class FakePytestItem:
    def __init__(self, *, integration: bool) -> None:
        self.integration = integration
        self.markers = []

    def get_closest_marker(self, name: str):
        if name == "integration" and self.integration:
            return object()
        return None

    def add_marker(self, marker) -> None:
        self.markers.append(marker)


def test_integration_hook_skips_when_docker_daemon_is_unavailable(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("WIRESTRIDE_RUN_INTEGRATION", "1")
    integration_item = FakePytestItem(integration=True)
    unit_item = FakePytestItem(integration=False)

    integration_gate.mark_integration_items_if_disabled(
        [integration_item, unit_item],
        object(),
        docker_available_fn=lambda: False,
    )

    assert len(integration_item.markers) == 1
    assert unit_item.markers == []


def test_integration_hook_uses_wirestride_env_when_docker_daemon_is_available(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("WIRESTRIDE_RUN_INTEGRATION", "1")
    integration_item = FakePytestItem(integration=True)

    integration_gate.mark_integration_items_if_disabled(
        [integration_item],
        object(),
        docker_available_fn=lambda: True,
    )

    assert integration_item.markers == []


def test_integration_conftest_hook_skips_when_docker_daemon_is_unavailable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests.integration import conftest as integration_conftest

    monkeypatch.setenv("WIRESTRIDE_RUN_INTEGRATION", "1")
    monkeypatch.setattr(integration_conftest, "docker_available", lambda: False)
    integration_item = FakePytestItem(integration=True)
    unit_item = FakePytestItem(integration=False)

    integration_conftest.pytest_collection_modifyitems(object(), [integration_item, unit_item])

    assert len(integration_item.markers) == 1
    assert unit_item.markers == []


def test_integration_conftest_hook_delegates_with_env_and_docker_probe(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests.integration import conftest as integration_conftest

    calls = []

    def fake_mark_items(items, skip_marker, *, env=None, docker_available_fn=None):
        calls.append((items, skip_marker, env, docker_available_fn))

    monkeypatch.setattr(integration_conftest, "mark_integration_items_if_disabled", fake_mark_items)

    integration_conftest.pytest_collection_modifyitems(object(), [])

    assert len(calls) == 1
    items, skip_marker, env, docker_available_fn = calls[0]
    assert items == []
    assert skip_marker is not None
    assert env is os.environ
    assert docker_available_fn is integration_conftest.docker_available


def test_multiple_primary_risk_classes_emit_split_note() -> None:
    report = quality_gate.analyze_paths(
        [
            "src/wirestride/route.py",
            "src/wirestride/tools/tcpdump.py",
            "tests/unit/test_route.py",
            "tests/unit/test_tools.py",
        ],
        docker_available=True,
    )

    assert report.primary_risk_classes == (
        "Connection/Security",
        "Tool/Capture",
    )
    assert report.test_expectations == (
        "Connection/Security: cover direct and multi-hop route behavior affected by the change.",
        "Connection/Security: cover host-key behavior and hop-specific failures.",
        "Connection/Security: cover auth defaults, credential fallback decisions, and secret/path injection guards.",
        "Tool/Capture: cover adapter preflight and rendered command behavior.",
        "Tool/Capture: cover privilege staging, artifact parsing, and cleanup behavior.",
        "Tool/Capture: cover rotated or multi-file capture behavior when capture output shape changes.",
        "Public API/serialization: cover dataclass/default compatibility and serialized handle roundtrips.",
        "Public API/serialization: cover forged or untrusted handle rejection when handle trust boundaries change.",
        "Public API/serialization: verify README, examples, API docs, and architecture docs match actual behavior.",
    )
    assert report.integration_focus == (
        "Docker integration: exercise direct and multi-hop SSH, host-key, and auth behavior when route/auth changes.",
        "Docker integration: exercise privileged capture lifecycle and artifact collection when adapters "
        "or staging change.",
        "Release smoke: run executable examples or package install checks when public API or examples change.",
    )
    assert report.integration_scenarios == (
        "ssh_multihop",
        "ssh_auth_keys",
        "capture_lifecycle",
        "privileged_capture",
        "supervision_recovery",
        "download_transfer_limits",
    )
    assert report.integration_commands == (
        quality_gate.integration_scenario_command("ssh_multihop"),
        quality_gate.integration_scenario_command("ssh_auth_keys"),
        quality_gate.integration_scenario_command("capture_lifecycle"),
        quality_gate.integration_scenario_command("privileged_capture"),
        quality_gate.integration_scenario_command("supervision_recovery"),
        quality_gate.integration_scenario_command("download_transfer_limits"),
    )
    assert any("More than one primary risk class is touched" in note for note in report.notes)


def test_overlapping_scenarios_are_deduplicated_in_order() -> None:
    report = quality_gate.analyze_paths(
        [
            "src/wirestride/batch.py",
            "src/wirestride/tools/tcpdump.py",
        ],
        docker_available=True,
    )

    assert report.integration_scenarios == (
        "runtime_lifecycle",
        "capture_lifecycle",
        "supervision_recovery",
        "download_transfer_limits",
        "privileged_capture",
    )
    assert report.integration_commands == (
        quality_gate.integration_scenario_command("runtime_lifecycle"),
        quality_gate.integration_scenario_command("capture_lifecycle"),
        quality_gate.integration_scenario_command("supervision_recovery"),
        quality_gate.integration_scenario_command("download_transfer_limits"),
        quality_gate.integration_scenario_command("privileged_capture"),
    )


def test_render_report_marks_models_scenarios_as_non_replacement_for_required_integration() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/models.py"], docker_available=True)

    rendered = quality_gate.render_report(report)

    assert report.integration_required is True
    assert "Suggested integration scenarios:" in rendered
    assert "- capture_lifecycle" in rendered
    assert "- privileged_capture" in rendered
    required_note = (
        "- Suggested scenario commands are optional focused checks; they do not replace the required full Docker "
        "integration command for this diff."
    )
    assert required_note in rendered


def test_render_report_marks_scenario_commands_as_non_replacement_when_integration_is_required() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/route.py"], docker_available=True)

    rendered = quality_gate.render_report(report)

    assert report.integration_required is True
    assert "- Integration checks are required" in rendered
    assert (
        "- Suggested scenario commands are optional focused checks; they do not replace the required full Docker "
        "integration command for this diff."
    ) in rendered


def test_render_report_marks_commands_as_repo_root_relative() -> None:
    report = quality_gate.analyze_paths(["src/wirestride/route.py"], docker_available=True)

    rendered = quality_gate.render_report(report)

    assert f"- Run commands from repository root: {Path(__file__).resolve().parents[2]}" in rendered


def test_render_report_mentions_prompt_templates_when_agents_are_required() -> None:
    report = quality_gate.analyze_paths(
        ["src/wirestride/session.py"],
        docker_available=True,
    )

    rendered = quality_gate.render_report(report)

    assert "Required agent reviews:" in rendered
    assert "- Use the prompt templates in docs/quality_gate.md" in rendered


def test_main_with_explicit_paths_prints_report(capsys, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(quality_gate, "_docker_is_available", lambda: False)

    exit_code = quality_gate.main(["--paths", "src/wirestride/runner.py"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "WireStride Quality Gate v1" in captured.out
    assert "Expected test coverage:" in captured.out
    assert "Integration focus:" in captured.out
    assert "Suggested integration scenarios:" in captured.out
    assert "Suggested integration commands:" in captured.out
    assert "Lifecycle/Runtime: cover the changed happy path." in captured.out
    assert "Docker integration: exercise SSH lifecycle" in captured.out
    assert "runtime_lifecycle" in captured.out
    assert "capture_lifecycle" in captured.out
    assert "python -m pytest tests/integration/test_end_to_end.py" in captured.out


def test_main_default_mode_collects_diff_and_prints_report(
    capsys,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    git_calls = []

    def fake_collect_changed_files(*, base_ref, cwd=None):
        git_calls.append((base_ref, cwd))
        return ("src/wirestride/runner.py",)

    def fail_if_scenario_subprocess_runs(*args, **kwargs):  # pragma: no cover - assertion helper
        raise AssertionError("default report mode must not launch scenario subprocesses")

    monkeypatch.setattr(quality_gate, "collect_changed_files", fake_collect_changed_files)
    monkeypatch.setattr(quality_gate, "_docker_is_available", lambda: False)
    monkeypatch.setattr(quality_gate.subprocess, "run", fail_if_scenario_subprocess_runs)

    exit_code = quality_gate.main([])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert git_calls == [("origin/main", None)]
    assert "WireStride Quality Gate v1" in captured.out
    assert "Suggested integration scenarios:" in captured.out
    assert "runtime_lifecycle" in captured.out
    assert "capture_lifecycle" in captured.out
    assert quality_gate.SCENARIO_SKIP_NOTE not in captured.out
    assert "==> integration scenario:" not in captured.out


def test_main_lists_integration_scenarios(capsys) -> None:
    exit_code = quality_gate.main(["--list-scenarios"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "Available integration scenarios:" in captured.out
    assert "ssh_multihop" in captured.out
    assert "capture_lifecycle" in captured.out
    assert "script_adapter" in captured.out
    assert "integration_ssh" in captured.out
    assert "-k" in captured.out
    assert "Scenario scope notes:" in captured.out
    assert "representative real-SFTP pacing smoke" in captured.out


def test_main_rejects_conflicting_runner_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    with pytest.raises(SystemExit) as error:
        quality_gate.main(["--list-scenarios", "--run-scenario", "ssh_multihop"])

    assert error.value.code == 2
    assert calls == []


def test_main_rejects_paths_for_explicit_runner_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    with pytest.raises(SystemExit) as error:
        quality_gate.main(["--run-scenario", "ssh_multihop", "--paths", "src/wirestride/route.py"])

    assert error.value.code == 2
    assert calls == []


def test_main_rejects_base_ref_for_explicit_runner_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    with pytest.raises(SystemExit) as error:
        quality_gate.main(["--run-scenario", "ssh_multihop", "--base-ref", "origin/feature-base"])

    assert error.value.code == 2
    assert calls == []


def test_main_rejects_default_base_ref_for_explicit_runner_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    with pytest.raises(SystemExit) as error:
        quality_gate.main(["--list-scenarios", "--base-ref", "origin/main"])

    assert error.value.code == 2
    assert calls == []


def test_main_rejects_base_ref_when_run_suggested_uses_explicit_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    with pytest.raises(SystemExit) as error:
        quality_gate.main(
            ["--run-suggested", "--paths", "src/wirestride/route.py", "--base-ref", "origin/feature-base"]
        )

    assert error.value.code == 2
    assert calls == []


def test_main_rejects_empty_paths_for_run_suggested(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    monkeypatch.setattr(quality_gate.subprocess, "run", lambda *args, **kwargs: calls.append((args, kwargs)))

    with pytest.raises(SystemExit) as error:
        quality_gate.main(["--run-suggested", "--paths"])

    assert error.value.code == 2
    assert calls == []


def test_main_rejects_blank_paths_for_run_suggested(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    monkeypatch.setattr(quality_gate.subprocess, "run", lambda *args, **kwargs: calls.append((args, kwargs)))

    with pytest.raises(SystemExit) as error:
        quality_gate.main(["--run-suggested", "--paths", " "])

    assert error.value.code == 2
    assert calls == []


def test_main_rejects_fast_for_runner_modes(monkeypatch: pytest.MonkeyPatch) -> None:
    git_calls = []

    def fake_collect_changed_files(*, base_ref, cwd=None):
        git_calls.append((base_ref, cwd))
        return ("src/wirestride/route.py",)

    monkeypatch.setattr(quality_gate, "collect_changed_files", fake_collect_changed_files)

    with pytest.raises(SystemExit) as list_error:
        quality_gate.main(["--list-scenarios", "--fast"])
    with pytest.raises(SystemExit) as suggested_error:
        quality_gate.main(["--run-suggested", "--fast"])

    assert list_error.value.code == 2
    assert suggested_error.value.code == 2
    assert git_calls == []


def test_main_runs_explicit_integration_scenarios(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    monkeypatch.setenv("WIRESTRIDE_RUN_INTEGRATION", "ambient")

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-scenario", "ssh_multihop", "script_adapter"])

    assert exit_code == 0
    assert len(calls) == 2
    first_command, first_kwargs = calls[0]
    second_command, second_kwargs = calls[1]
    assert first_command == [
        sys.executable,
        "-m",
        "pytest",
        quality_gate.INTEGRATION_SCENARIO_TEST_PATH,
        "-m",
        "integration_ssh",
        "-k",
        quality_gate.INTEGRATION_SCENARIOS["ssh_multihop"].expression,
        "-vv",
    ]
    assert "script_adapter_uploads_and_collects_artifacts" in " ".join(second_command)
    assert first_kwargs["cwd"] == Path(__file__).resolve().parents[2]
    assert first_kwargs["env"]["WIRESTRIDE_RUN_INTEGRATION"] == "1"
    assert second_kwargs["env"]["WIRESTRIDE_RUN_INTEGRATION"] == "1"
    assert os.environ["WIRESTRIDE_RUN_INTEGRATION"] == "ambient"


def test_main_runs_integration_scenarios_from_repo_root_when_invoked_from_subdirectory(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    invocation_dir = repo_root / "src"
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.Path, "cwd", classmethod(lambda cls: invocation_dir))
    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-scenario", "ssh_multihop"])

    assert exit_code == 0
    assert len(calls) == 1
    assert calls[0][1]["cwd"] == repo_root


def test_main_prints_quoted_scenario_command_before_running(
    capsys,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed_before_run = []

    def fake_run(command, **kwargs):
        del command, kwargs
        observed_before_run.append(capsys.readouterr().out)
        return subprocess.CompletedProcess(args=[], returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-scenario", "capture_lifecycle"])

    assert exit_code == 0
    assert len(observed_before_run) == 1
    assert "==> integration scenario: capture_lifecycle" in observed_before_run[0]
    scenario = quality_gate.INTEGRATION_SCENARIOS["capture_lifecycle"]
    assert f'-k "{scenario.expression}"' in observed_before_run[0]


def test_main_warns_that_skipped_scenarios_are_unverified(
    capsys,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def fake_run(command, **kwargs):
        del command, kwargs
        return subprocess.CompletedProcess(args=[], returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-scenario", "ssh_auth_keys"])

    captured = capsys.readouterr()
    assert exit_code == 0
    assert "skipped scenarios were not Docker-verified" in captured.out


def test_main_qualifies_transfer_limit_scope_before_direct_scenario_run(
    capsys,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed_before_run = []

    def fake_run(command, **kwargs):
        del kwargs
        observed_before_run.append(capsys.readouterr().out)
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-scenario", "download_transfer_limits"])

    assert exit_code == 0
    assert len(observed_before_run) == 1
    assert "Scenario scope notes:" in observed_before_run[0]
    assert "representative real-SFTP pacing smoke" in observed_before_run[0]
    assert "surface-specific unit coverage" in observed_before_run[0]


def test_main_qualifies_transfer_limit_scope_for_suggested_scenarios(
    capsys,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed_before_run = []

    def fake_run(command, **kwargs):
        del kwargs
        observed_before_run.append(capsys.readouterr().out)
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-suggested", "--paths", "src/wirestride/interactive.py"])

    all_output = "".join((*observed_before_run, capsys.readouterr().out))
    assert exit_code == 0
    assert observed_before_run
    assert "Scenario scope notes:" in observed_before_run[0]
    assert "representative real-SFTP pacing smoke" in observed_before_run[0]
    assert all_output.count("Scenario scope notes:") == 1


def test_main_rejects_unknown_integration_scenario_without_running(
    capsys,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []
    monkeypatch.setattr(quality_gate.subprocess, "run", lambda *args, **kwargs: calls.append((args, kwargs)))

    exit_code = quality_gate.main(["--run-scenario", "unknown"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert calls == []
    assert "Unknown integration scenario: unknown" in captured.err
    assert "Available integration scenarios:" in captured.err


def test_main_rejects_mixed_unknown_integration_scenario_without_running(
    capsys,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []
    monkeypatch.setattr(quality_gate.subprocess, "run", lambda *args, **kwargs: calls.append((args, kwargs)))

    exit_code = quality_gate.main(["--run-scenario", "ssh_multihop", "unknown"])

    captured = capsys.readouterr()
    assert exit_code == 2
    assert calls == []
    assert "Unknown integration scenario: unknown" in captured.err


def test_main_runs_suggested_integration_scenarios_from_explicit_paths(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-suggested", "--paths", "src/wirestride/route.py"])

    assert exit_code == 0
    assert [call[0][call[0].index("-k") + 1] for call in calls] == [
        quality_gate.INTEGRATION_SCENARIOS["ssh_multihop"].expression,
        quality_gate.INTEGRATION_SCENARIOS["ssh_auth_keys"].expression,
    ]


def test_main_run_suggested_runs_all_scenarios_and_returns_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    return_codes = iter((5, 0))
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=next(return_codes))

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-suggested", "--paths", "src/wirestride/route.py"])

    assert exit_code == 1
    assert [call[0][call[0].index("-k") + 1] for call in calls] == [
        quality_gate.INTEGRATION_SCENARIOS["ssh_multihop"].expression,
        quality_gate.INTEGRATION_SCENARIOS["ssh_auth_keys"].expression,
    ]


def test_main_run_suggested_collects_changed_files_when_paths_are_omitted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    git_calls = []
    run_calls = []

    def fake_collect_changed_files(*, base_ref, cwd=None):
        git_calls.append((base_ref, cwd))
        return ("src/wirestride/tools/script.py",)

    def fake_run(command, **kwargs):
        run_calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate, "collect_changed_files", fake_collect_changed_files)
    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-suggested", "--base-ref", "origin/feature-base"])

    assert exit_code == 0
    assert git_calls == [("origin/feature-base", None)]
    assert len(run_calls) == 1
    assert run_calls[0][0][run_calls[0][0].index("-k") + 1] == quality_gate.INTEGRATION_SCENARIOS[
        "script_adapter"
    ].expression


def test_main_run_suggested_exits_zero_without_suggestions(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []
    monkeypatch.setattr(quality_gate.subprocess, "run", lambda *args, **kwargs: calls.append((args, kwargs)))

    exit_code = quality_gate.main(["--run-suggested", "--paths", "docs/quality_gate.md"])

    assert exit_code == 0
    assert calls == []


def test_main_runs_all_requested_scenarios_and_returns_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    return_codes = iter((5, 0))
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=next(return_codes))

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-scenario", "ssh_multihop", "script_adapter"])

    assert exit_code == 1
    assert len(calls) == 2


def test_main_deduplicates_requested_scenarios_preserving_order(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-scenario", "ssh_multihop", "ssh_multihop", "script_adapter"])

    assert exit_code == 0
    assert [call[0][call[0].index("-k") + 1] for call in calls] == [
        quality_gate.INTEGRATION_SCENARIOS["ssh_multihop"].expression,
        quality_gate.INTEGRATION_SCENARIOS["script_adapter"].expression,
    ]


def test_main_continues_after_scenario_subprocess_error(
    capsys,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = []

    def fake_run(command, **kwargs):
        calls.append((command, kwargs))
        if len(calls) == 1:
            raise OSError("pytest launcher missing")
        return subprocess.CompletedProcess(args=command, returncode=0)

    monkeypatch.setattr(quality_gate.subprocess, "run", fake_run)

    exit_code = quality_gate.main(["--run-scenario", "ssh_multihop", "script_adapter"])

    captured = capsys.readouterr()
    assert exit_code == 1
    assert len(calls) == 2
    assert "failed to run integration scenario ssh_multihop: pytest launcher missing" in captured.err


def test_dot_prefixed_paths_are_preserved_during_normalization() -> None:
    report = quality_gate.analyze_paths(
        [".github/pull_request_template.md"],
        docker_available=False,
    )

    assert report.changed_files == (".github/pull_request_template.md",)
    assert report.docs_only is True


def test_collect_changed_files_includes_deleted_paths(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls = []

    def fake_run_git(args, *, cwd):
        calls.append((tuple(args), cwd))
        if args[:2] == ["merge-base", "origin/main"]:
            return "abc123"
        if args[:3] == ["diff", "--name-only", "--diff-filter=ACMRD"]:
            return "src/wirestride/session.py\nREADME.md"
        if args[:2] == ["ls-files", "--others"]:
            return ""
        raise AssertionError(f"unexpected git call: {args}")

    monkeypatch.setattr(quality_gate, "_run_git", fake_run_git)

    changed = quality_gate.collect_changed_files(cwd=tmp_path)

    assert changed == ("README.md", "src/wirestride/session.py")
    assert {cwd for _, cwd in calls} == {tmp_path}
    assert any("--diff-filter=ACMRD" in call[0] for call in calls)


def test_collect_changed_files_includes_staged_and_unstaged_tracked_paths(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls = []

    def fake_run_git(args, *, cwd):
        calls.append((tuple(args), cwd))
        if args[:2] == ["merge-base", "origin/main"]:
            return "base-sha"
        if args == ["diff", "--name-only", "--diff-filter=ACMRD", "base-sha", "--"]:
            return "src/wirestride/runner.py\nsrc/wirestride/models.py\n"
        if args == ["diff", "--name-only", "--diff-filter=ACMRD", "--cached", "--"]:
            return "docs/api.md\nsrc/wirestride/models.py\n"
        if args == ["diff", "--name-only", "--diff-filter=ACMRD", "--"]:
            return "tools/quality_gate.py\n"
        if args[:2] == ["ls-files", "--others"]:
            return "tests/unit/test_quality_gate.py\n"
        raise AssertionError(f"unexpected git call: {args}")

    monkeypatch.setattr(quality_gate, "_run_git", fake_run_git)

    changed = quality_gate.collect_changed_files(cwd=tmp_path)

    assert changed == (
        "docs/api.md",
        "src/wirestride/models.py",
        "src/wirestride/runner.py",
        "tests/unit/test_quality_gate.py",
        "tools/quality_gate.py",
    )
    assert {cwd for _, cwd in calls} == {tmp_path}


def test_collect_changed_files_defaults_to_repo_root(monkeypatch: pytest.MonkeyPatch) -> None:
    repo_root = Path(__file__).resolve().parents[2]
    outside_repo = repo_root.parent
    calls = []

    def fake_run_git(args, *, cwd):
        calls.append((tuple(args), cwd))
        if args[:2] == ["merge-base", "origin/main"]:
            return "abc123"
        if args[:3] == ["diff", "--name-only", "--diff-filter=ACMRD"]:
            return "src/wirestride/session.py"
        if args[:2] == ["ls-files", "--others"]:
            return ""
        raise AssertionError(f"unexpected git call: {args}")

    monkeypatch.setattr(quality_gate.Path, "cwd", classmethod(lambda cls: outside_repo))
    monkeypatch.setattr(quality_gate, "_run_git", fake_run_git)

    changed = quality_gate.collect_changed_files()

    assert changed == ("src/wirestride/session.py",)
    assert {cwd for _, cwd in calls} == {repo_root}
