import importlib
from importlib.metadata import distribution
from pathlib import Path
from types import SimpleNamespace

from wirestride import (
    ArchiveArtifactSpec,
    AttachedRunner,
    CommandSpec,
    ExecutionLifecycle,
    PrivilegeStrategy,
    RouteSpec,
    ScriptSpec,
    TcpdumpSpec,
)

direct_command = importlib.import_module("examples.01_direct_command")
script_artifacts = importlib.import_module("examples.02_script_artifacts")
detached_tcpdump = importlib.import_module("examples.03_detached_tcpdump")
multihop_path_capture = importlib.import_module("examples.04_multihop_path_capture")
batch_run = importlib.import_module("examples.05_batch_run")
interactive_script = importlib.import_module("examples.06_interactive_script")
attached_tcpdump = importlib.import_module("examples.07_attached_tcpdump")
supervised_tcpdump_batch = importlib.import_module("examples.08_supervised_tcpdump_batch")


def test_wirestride_public_api_and_guardian_entry_point() -> None:
    import wirestride

    assert "WireStrideError" in wirestride.__all__
    assert issubclass(wirestride.JobStateError, wirestride.WireStrideError)
    commands = {
        entry.name: entry.value
        for entry in distribution("wirestride").entry_points
        if entry.group == "console_scripts"
    }
    assert commands == {"wirestride-guardian": "wirestride.guardian:main"}


def test_direct_command_example_builds_detached_command() -> None:
    route = direct_command.build_route()
    spec = direct_command.build_command_spec()

    assert isinstance(route, RouteSpec)
    assert isinstance(spec, CommandSpec)
    assert route.target.auth.allow_agent is False


def test_batch_example_builds_finite_command_and_script_requests() -> None:
    route = batch_run.build_route()
    requests = batch_run.build_requests(route)

    assert len(requests) == 2
    assert isinstance(requests[0].spec, CommandSpec)
    assert isinstance(requests[1].spec, ScriptSpec)
    assert route.target.auth.allow_agent is False


def test_interactive_example_uses_explicit_non_agent_auth() -> None:
    route = interactive_script.build_route()

    assert all(hop.auth.allow_agent is False for hop in route.hops)


def test_detached_tcpdump_example_builds_target_capture() -> None:
    route = detached_tcpdump.build_route()
    spec = detached_tcpdump.build_capture_spec()

    assert route == route.prefix_to(0)
    assert spec.timeout == 300.0
    assert spec.allow_unbounded_capture is False
    assert spec.strategy is not None
    assert spec.strategy.lifecycle is ExecutionLifecycle.DETACHED
    assert spec.strategy.privilege is PrivilegeStrategy.SUDO_LIFECYCLE


def test_detached_tcpdump_example_handles_missing_capture_artifact(capsys) -> None:
    result = SimpleNamespace(downloaded_artifacts={}, exit_code=2)

    detached_tcpdump.print_capture_paths(result)

    captured = capsys.readouterr()
    assert "no capture artifact downloaded" in captured.out
    assert "exit_code=2" in captured.out


def test_detached_tcpdump_example_prints_saved_capture_paths(capsys, tmp_path: Path) -> None:
    capture_path = tmp_path / "capture.pcap"
    result = SimpleNamespace(downloaded_artifacts={"capture": (capture_path,)}, exit_code=0)

    detached_tcpdump.print_capture_paths(result)

    captured = capsys.readouterr()
    assert f"saved {capture_path.resolve()}" in captured.out


def test_attached_tcpdump_example_builds_target_capture() -> None:
    route = attached_tcpdump.build_route()
    spec = attached_tcpdump.build_capture_spec()

    assert route == route.prefix_to(0)
    assert spec.timeout == 300.0
    assert spec.sudo is True
    assert spec.strategy is not None
    assert spec.strategy.lifecycle is ExecutionLifecycle.ATTACHED_PTY
    assert spec.strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY
    assert attached_tcpdump.AttachedRunner is AttachedRunner
    assert not hasattr(attached_tcpdump, "JobRunner")


def test_attached_tcpdump_example_handles_missing_capture_artifact(capsys) -> None:
    result = SimpleNamespace(downloaded_artifacts={}, exit_code=2)

    attached_tcpdump.print_capture_paths(result)

    captured = capsys.readouterr()
    assert "no capture artifact downloaded" in captured.out
    assert "exit_code=2" in captured.out


def test_attached_tcpdump_example_prints_saved_capture_paths(capsys, tmp_path: Path) -> None:
    capture_path = tmp_path / "attached.pcap"
    result = SimpleNamespace(downloaded_artifacts={"capture": (capture_path,)}, exit_code=0)

    attached_tcpdump.print_capture_paths(result)

    captured = capsys.readouterr()
    assert f"saved {capture_path.resolve()}" in captured.out


def test_supervised_tcpdump_batch_example_builds_detached_lifecycle_capture() -> None:
    spec = supervised_tcpdump_batch.build_tcpdump("eth0", "port 443")

    assert isinstance(spec, TcpdumpSpec)
    assert spec.interface == "eth0"
    assert spec.capture_filter == "port 443"
    assert spec.sudo is True
    assert spec.allow_unbounded_capture is False
    assert spec.output_filename == "eth0-%Y%m%d-%H%M%S.pcap"
    assert spec.rotation_file_duration_seconds == 60
    assert spec.rotation_file_count == 10
    assert spec.strategy is not None
    assert spec.strategy.lifecycle is ExecutionLifecycle.DETACHED
    assert spec.strategy.privilege is PrivilegeStrategy.SUDO_LIFECYCLE


def test_supervised_tcpdump_batch_example_uses_least_privilege_requests() -> None:
    route = supervised_tcpdump_batch.build_route()
    (request,) = supervised_tcpdump_batch.build_requests(route)
    spec = request.spec

    assert isinstance(spec, TcpdumpSpec)
    assert request.route == route
    assert spec.interface == "eth0"
    assert spec.capture_filter == "port 443"
    assert spec.sudo is True
    assert spec.privilege_drop_user == "capture"
    assert spec.strategy is not None
    assert spec.strategy.lifecycle is ExecutionLifecycle.DETACHED
    assert spec.strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY


def test_multihop_path_capture_example_targets_all_prefixes() -> None:
    route = multihop_path_capture.build_route()
    requests = multihop_path_capture.build_capture_requests(route)

    assert tuple(request.route for request in requests) == route.prefixes()
    assert all(isinstance(request.spec, TcpdumpSpec) for request in requests)


def test_script_artifacts_example_builds_multi_hop_archive_spec() -> None:
    route = script_artifacts.build_route()
    spec = script_artifacts.build_script_spec()

    assert isinstance(route, RouteSpec)
    assert len(route.hops) == 2
    assert isinstance(spec.archive_artifacts[0], ArchiveArtifactSpec)
    assert spec.expected_artifacts[0].remote_path == "summary.txt"
