import hashlib
import json
import os
import subprocess
from dataclasses import replace
from fnmatch import fnmatchcase
from pathlib import Path

import paramiko
import pytest

from wirestride import (
    ArchiveArtifactSpec,
    ArtifactLimits,
    ArtifactSpec,
    AuthSpec,
    CommandResult,
    DumpcapAdapter,
    DumpcapSpec,
    ExecutionLifecycle,
    ExecutionStrategy,
    HopSpec,
    InteractionSpec,
    JobHandle,
    JobIdentityError,
    PrivilegeStrategy,
    RemoteCommandError,
    RemoteSession,
    ResourceLimitError,
    RouteSpec,
    RouteValidationError,
    ScriptAdapter,
    ScriptSpec,
    StopSignal,
    TcpdumpAdapter,
    TcpdumpSpec,
    ToolPreflightError,
    TransferLimits,
)
from wirestride.tools._capture_staging import stage_sudo_artifact_manifest, stage_sudo_capture_artifacts
from wirestride.utils import stable_remote_internal_name, su_sh_c


class FakeSession:
    def __init__(self, exit_codes: dict[str, int]) -> None:
        self.exit_codes = exit_codes
        self.commands = []
        self.command_kwargs = []
        self.uploads = {}
        self.target_user = "hopper"

    def exec(self, command: str, **kwargs) -> CommandResult:
        self.commands.append(command)
        self.command_kwargs.append(kwargs)
        exit_code = self.exit_codes.get(command, 0)
        return CommandResult(command=command, exit_code=exit_code, stdout="", stderr="")

    def upload_text(self, remote_path: str, content: str, *, mode=None) -> None:
        self.uploads[remote_path] = (content, mode)


def assert_no_unprivileged_tcpdump_lookup(session: FakeSession) -> None:
    assert all("command -v tcpdump" not in command for command in session.commands)
    assert all("which tcpdump" not in command for command in session.commands)


def assert_no_unprivileged_tcpdump_probe(session: FakeSession) -> None:
    assert_no_unprivileged_tcpdump_lookup(session)
    assert "tcpdump --version >/dev/null 2>&1" not in session.commands


def capture_output_dir(output_path: str) -> str:
    return output_path.rsplit("/", 1)[0]


def test_stable_remote_internal_name_truncates_long_values_with_digest() -> None:
    name = stable_remote_internal_name("/tmp/" + ("capture-" * 50), fallback="job")

    assert len(name) <= 120
    assert name.startswith("tmp_capture")
    assert len(name.rsplit("-", 1)[-1]) == 12


def test_stable_remote_internal_name_distinguishes_trailing_space_values() -> None:
    assert stable_remote_internal_name("/tmp/wirestride/job", fallback="job") != stable_remote_internal_name(
        "/tmp/wirestride/job ",
        fallback="job",
    )


class ArchiveFakeSession(FakeSession):
    def __init__(self, *, missing_paths: tuple[str, ...] = (), failed_paths: tuple[str, ...] = ()) -> None:
        super().__init__({})
        self.missing_paths = missing_paths
        self.failed_paths = failed_paths

    def exec(self, command: str, **kwargs) -> CommandResult:
        self.commands.append(command)
        self.command_kwargs.append(kwargs)
        if any(path in command for path in self.missing_paths):
            return CommandResult(command=command, exit_code=42, stdout="", stderr="missing")
        if any(path in command for path in self.failed_paths):
            return CommandResult(command=command, exit_code=7, stdout="", stderr="tar failed")
        return CommandResult(command=command, exit_code=0, stdout="", stderr="")


def make_script_handle() -> JobHandle:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    return JobHandle(
        job_id="job-1",
        route=route,
        tool="script",
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )


def test_tcpdump_adapter_builds_rotating_command() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        capture_filter="port 443",
        snaplen=128,
        packet_count=50,
        rotation_file_size_mb=10,
        rotation_file_count=3,
        promiscuous=False,
        packet_buffered=True,
        direction="in",
        sudo=False,
    )

    command = TcpdumpAdapter().build_command(spec, "/tmp/job")

    assert command.argv == (
        "tcpdump",
        "-i",
        "eth0",
        "-w",
        "/tmp/job/capture.pcap",
        "-s",
        "128",
        "-c",
        "50",
        "-p",
        "-Q",
        "in",
        "-U",
        "-C",
        "10",
        "-W",
        "3",
        "--",
        "port 443",
    )
    assert command.sudo is False
    assert command.expected_artifacts[0].remote_glob == "/tmp/job/capture.pcap*"


def test_tcpdump_adapter_builds_timed_rotation_command_with_common_options() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        capture_filter="port 443",
        snaplen=128,
        packet_count=50,
        rotation_file_duration_seconds=60,
        rotation_file_count=3,
        promiscuous=False,
        direction="in",
        buffer_size_kib=4096,
        timestamp_precision="nano",
        immediate_mode=True,
        packet_buffered=True,
        extra_args=("-v",),
        sudo=False,
    )

    command = TcpdumpAdapter().build_command(spec, "/tmp/job")

    assert command.argv == (
        "tcpdump",
        "-i",
        "eth0",
        "-w",
        "/tmp/job/capture.pcap",
        "-B",
        "4096",
        "--immediate-mode",
        "--time-stamp-precision=nano",
        "-s",
        "128",
        "-c",
        "50",
        "-p",
        "-Q",
        "in",
        "-U",
        "-G",
        "60",
        "-W",
        "3",
        "-v",
        "--",
        "port 443",
    )
    assert command.expected_artifacts[0].remote_glob == "/tmp/job/capture.pcap*"


def test_tcpdump_adapter_delimits_option_like_capture_filter() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        capture_filter="-Zroot",
        packet_count=1,
        sudo=False,
    )

    command = TcpdumpAdapter().build_command(spec, "/tmp/job")

    assert command.argv[-2:] == ("--", "-Zroot")


def test_tcpdump_adapter_uses_strftime_glob_for_timed_rotation() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture[1]-%Y%m%d-%H%M%S.pcap",
        sudo=False,
    )

    command = TcpdumpAdapter().build_command(spec, "/tmp/job")

    assert command.expected_artifacts[0].remote_glob == "/tmp/job/capture[[]1]-*-*.pcap"


def test_tcpdump_adapter_globs_escaped_percent_and_flagged_strftime_directives() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%%-%_d-%03H-%Om.pcap",
        sudo=False,
    )

    command = TcpdumpAdapter().build_command(spec, "/tmp/job")

    assert command.expected_artifacts[0].remote_glob == "/tmp/job/capture-%-*-*-*.pcap"


def test_tcpdump_adapter_keeps_default_filename_for_timed_rotation() -> None:
    spec = TcpdumpSpec(interface="eth0", rotation_file_duration_seconds=60, sudo=False)

    command = TcpdumpAdapter().build_command(spec, "/tmp/job")

    assert command.argv[command.argv.index("-w") + 1] == "/tmp/job/capture.pcap"
    assert "-G" in command.argv
    assert command.argv[command.argv.index("-G") + 1] == "60"
    assert "-W" not in command.argv
    assert command.expected_artifacts[0].remote_glob == "/tmp/job/capture.pcap*"


def test_tcpdump_adapter_preserves_literals_between_strftime_glob_directives() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y-fixed-%m.pcap",
        sudo=False,
    )

    command = TcpdumpAdapter().build_command(spec, "/tmp/job")

    assert command.expected_artifacts[0].remote_glob == "/tmp/job/capture-*-fixed-*.pcap"


def test_tcpdump_adapter_uses_suffix_only_strftime_glob_for_timed_rotation() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="%Y%m%d%H%M%S.pcap",
        sudo=False,
    )

    command = TcpdumpAdapter().build_command(spec, "/tmp/job")

    assert command.expected_artifacts[0].remote_glob == "/tmp/job/*.pcap"


def test_tcpdump_adapter_escapes_parent_path_in_strftime_glob() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y.pcap",
        sudo=False,
    )

    command = TcpdumpAdapter().build_command(spec, "/tmp/job[1]?")

    assert command.expected_artifacts[0].remote_glob == "/tmp/job[[]1][?]/capture-*.pcap"


def test_tcpdump_adapter_escapes_literal_metacharacters_in_rotated_output_glob() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        rotation_file_size_mb=10,
        output_filename="capture[1]?.pcap",
        sudo=False,
    )

    command = TcpdumpAdapter().build_command(spec, "/tmp/job")

    assert command.expected_artifacts[0].remote_glob == "/tmp/job/capture[[]1][?].pcap*"


def test_tcpdump_adapter_clears_unprivileged_rotated_outputs_before_start() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=False,
    )
    session = FakeSession({})

    TcpdumpAdapter().prepare_remote_assets(session, spec, "/tmp/job")

    assert len(session.commands) == 1
    command = session.commands[0]
    assert "gh_glob_pattern=" in command
    assert "/tmp/job/capture-*-*.pcap" in command
    assert 'case "$path" in' in command
    assert '"$workdir"/*) rm -f -- "$path" ;;' in command
    assert "refusing to remove rotated output outside workdir" in command
    assert session.command_kwargs == [{"check": True}]


def test_tcpdump_privileged_timed_rotation_uses_root_owned_capture_dir_and_stages() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/job",
        pid_path="/tmp/job/job.pid",
        child_pid_path="/tmp/job/child.pid",
        exit_path="/tmp/job/job.exit",
        stdout_path="/tmp/job/stdout.log",
        stderr_path="/tmp/job/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(),
    )
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
    )
    adapter = TcpdumpAdapter()
    session = FakeSession({})

    adapter.prepare_remote_assets(session, spec, handle.remote_workdir)
    command = adapter.build_command(spec, handle.remote_workdir)
    staged = adapter.stage_artifacts(session, spec, handle)

    assert command.sudo is True
    output_path = command.argv[command.argv.index("-w") + 1]
    output_dir = capture_output_dir(output_path)
    assert output_path.startswith("/tmp/wirestride-captures/tmp_job-")
    assert output_path.endswith("/tcpdump/capture-%Y%m%d-%H%M%S.pcap")
    assert command.argv[command.argv.index("-G") + 2 : command.argv.index("-G") + 4] == ("-Z", "root")
    assert command.expected_artifacts[0].remote_glob == f"{output_dir}/capture-*-*.pcap"
    assert staged is not None
    assert any(output_dir in command_text for command_text in session.commands)
    assert any('exec tar -czf - -- "$@"' in command_text for command_text in session.commands)


def test_tcpdump_privileged_rotated_staging_ignores_forged_handle_manifest() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/job",
        pid_path="/tmp/job/job.pid",
        child_pid_path="/tmp/job/child.pid",
        exit_path="/tmp/job/job.exit",
        stdout_path="/tmp/job/stdout.log",
        stderr_path="/tmp/job/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/etc/shadow"),),
    )
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
    )
    adapter = TcpdumpAdapter()
    session = FakeSession({})

    command = adapter.build_command(spec, handle.remote_workdir)
    staged = adapter.stage_artifacts(session, spec, handle)
    adapter.cleanup_artifacts(session, spec, handle, handle.artifact_manifest)

    output_path = command.argv[command.argv.index("-w") + 1]
    output_dir = capture_output_dir(output_path)
    expected_glob = f"{output_dir}/capture-*-*.pcap"
    joined_commands = "\n".join(session.commands)
    assert staged is not None
    assert expected_glob in joined_commands
    assert f"rm -rf -- {output_dir}" in joined_commands
    assert "/etc/shadow" not in joined_commands


def test_tcpdump_privileged_timed_rotation_distinguishes_space_alias_workdirs() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
    )
    adapter = TcpdumpAdapter()

    first = adapter.build_command(spec, "/tmp/wirestride/job")
    second = adapter.build_command(spec, "/tmp/wirestride/job ")

    first_output_path = first.argv[first.argv.index("-w") + 1]
    second_output_path = second.argv[second.argv.index("-w") + 1]
    assert first_output_path != second_output_path
    assert first_output_path.endswith("/tcpdump/capture-%Y%m%d-%H%M%S.pcap")
    assert second_output_path.endswith("/tcpdump/capture-%Y%m%d-%H%M%S.pcap")


def test_tcpdump_root_su_timed_rotation_uses_managed_dir_and_keeps_root() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/job",
        pid_path="/tmp/job/job.pid",
        child_pid_path="/tmp/job/child.pid",
        exit_path="/tmp/job/job.exit",
        stdout_path="/tmp/job/stdout.log",
        stderr_path="/tmp/job/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(),
    )
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=False,
        su_user="root",
        su_password="secret",
    )
    adapter = TcpdumpAdapter()
    session = FakeSession({})

    adapter.prepare_remote_assets(session, spec, handle.remote_workdir)
    command = adapter.build_command(spec, handle.remote_workdir)
    staged = adapter.stage_artifacts(session, spec, handle)

    assert command.sudo is False
    assert command.su_user == "root"
    output_path = command.argv[command.argv.index("-w") + 1]
    assert output_path.startswith("/tmp/wirestride-captures/tmp_job-")
    assert output_path.endswith("/tcpdump/capture-%Y%m%d-%H%M%S.pcap")
    assert command.argv[command.argv.index("-G") + 2 : command.argv.index("-G") + 4] == ("-Z", "root")
    assert staged is not None
    assert staged[0].remote_path is not None
    assert staged[0].remote_path.endswith("_0_capture/capture.tar.gz")
    assert any('exec su "$1" -c "$2"\' -- root' in command_text for command_text in session.commands)


def test_tcpdump_privileged_rotation_uses_root_owned_capture_dir_and_stages() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/job",
        pid_path="/tmp/job/job.pid",
        child_pid_path="/tmp/job/child.pid",
        exit_path="/tmp/job/job.exit",
        stdout_path="/tmp/job/stdout.log",
        stderr_path="/tmp/job/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(),
    )
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        rotation_file_size_mb=1,
        rotation_file_count=2,
        sudo=True,
    )
    adapter = TcpdumpAdapter()
    session = FakeSession({})

    adapter.prepare_remote_assets(session, spec, handle.remote_workdir)
    command = adapter.build_command(spec, handle.remote_workdir)
    staged = adapter.stage_artifacts(session, spec, handle)
    adapter.cleanup_artifacts(session, spec, handle, command.expected_artifacts)

    assert command.sudo is True
    output_path = command.argv[command.argv.index("-w") + 1]
    output_dir = capture_output_dir(output_path)
    job_dir = output_dir.rsplit("/", 1)[0]
    assert output_path.startswith("/tmp/wirestride-captures/tmp_job-")
    assert output_path.endswith("/tcpdump/capture.pcap")
    assert command.expected_artifacts[0].remote_glob == f"{output_dir}/capture.pcap*"
    assert command.argv[command.argv.index("-W") + 2 : command.argv.index("-W") + 4] == ("-Z", "root")
    assert staged is not None
    assert staged[0].remote_path is not None
    assert staged[0].remote_path.startswith("/tmp/job/staged_")
    assert staged[0].remote_path.endswith("_0_capture/capture.tar.gz")
    assert any(output_dir in command_text for command_text in session.commands)
    assert any('ensure_dir "$job_dir" 0700' in command_text for command_text in session.commands)
    assert any('exec tar -czf - -- "$@"' in command_text for command_text in session.commands)
    assert any(f"rm -rf -- {output_dir}" in command_text for command_text in session.commands)
    assert any(f"rmdir -- {job_dir} 2>/dev/null || true" in command_text for command_text in session.commands)


def test_privileged_capture_dirs_avoid_collisions_after_job_name_sanitizing() -> None:
    tcpdump_spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
    )
    dumpcap_spec = DumpcapSpec(
        interfaces=("eth0",),
        rotation_file_size_mb=1,
        rotation_file_count=2,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )

    tcpdump_first = TcpdumpAdapter().build_command(tcpdump_spec, "/tmp/a b")
    tcpdump_second = TcpdumpAdapter().build_command(tcpdump_spec, "/tmp/a?b")
    tcpdump_tmp_job = TcpdumpAdapter().build_command(tcpdump_spec, "/tmp/job")
    tcpdump_same_basename = TcpdumpAdapter().build_command(tcpdump_spec, "/var/tmp/job")
    dumpcap_first = DumpcapAdapter().build_command(dumpcap_spec, "/tmp/a b")
    dumpcap_second = DumpcapAdapter().build_command(dumpcap_spec, "/tmp/a?b")
    dumpcap_tmp_job = DumpcapAdapter().build_command(dumpcap_spec, "/tmp/job")
    dumpcap_same_basename = DumpcapAdapter().build_command(dumpcap_spec, "/var/tmp/job")

    tcpdump_first_path = tcpdump_first.argv[tcpdump_first.argv.index("-w") + 1]
    tcpdump_second_path = tcpdump_second.argv[tcpdump_second.argv.index("-w") + 1]
    tcpdump_tmp_job_path = tcpdump_tmp_job.argv[tcpdump_tmp_job.argv.index("-w") + 1]
    tcpdump_same_basename_path = tcpdump_same_basename.argv[tcpdump_same_basename.argv.index("-w") + 1]
    dumpcap_first_path = dumpcap_first.argv[dumpcap_first.argv.index("-w") + 1]
    dumpcap_second_path = dumpcap_second.argv[dumpcap_second.argv.index("-w") + 1]
    dumpcap_tmp_job_path = dumpcap_tmp_job.argv[dumpcap_tmp_job.argv.index("-w") + 1]
    dumpcap_same_basename_path = dumpcap_same_basename.argv[dumpcap_same_basename.argv.index("-w") + 1]
    assert tcpdump_first_path != tcpdump_second_path
    assert tcpdump_same_basename_path != tcpdump_tmp_job_path
    assert dumpcap_first_path != dumpcap_second_path
    assert dumpcap_same_basename_path != dumpcap_tmp_job_path
    assert tcpdump_first_path.startswith("/tmp/wirestride-captures/tmp_a_b-")
    assert tcpdump_second_path.startswith("/tmp/wirestride-captures/tmp_a_b-")
    assert dumpcap_first_path.startswith("/tmp/wirestride-captures/tmp_a_b-")
    assert dumpcap_second_path.startswith("/tmp/wirestride-captures/tmp_a_b-")
    assert tcpdump_tmp_job_path.startswith("/tmp/wirestride-captures/tmp_job-")


def test_tcpdump_adapter_uses_remote_output_dir_for_capture_path() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        output_filename="capture.pcap",
        remote_output_dir="/tmp/recording/RCD",
        sudo=False,
    )
    adapter = TcpdumpAdapter()
    session = FakeSession({})

    adapter.prepare_remote_assets(session, spec, "/tmp/job")
    command = adapter.build_command(spec, "/tmp/job")
    artifacts = adapter.artifact_manifest(spec, "/tmp/job")

    assert len(session.commands) == 1
    assert 'mkdir -p -- "$dir"' in session.commands[0]
    assert 'if [ -L "$current" ]; then' in session.commands[0]
    assert 'if [ -L "$output" ]; then' in session.commands[0]
    assert 'chmod 0700 -- "$dir"' not in session.commands[0]
    assert command.argv[command.argv.index("-w") + 1] == "/tmp/recording/RCD/capture.pcap"
    assert artifacts[0].remote_path == "/tmp/recording/RCD/capture.pcap"


def test_tcpdump_adapter_rechecks_remote_output_dir_components_after_mkdir() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        output_filename="capture.pcap",
        remote_output_dir="/tmp/recording/RCD",
        sudo=False,
    )
    session = FakeSession({})

    TcpdumpAdapter().prepare_remote_assets(session, spec, "/tmp/job")

    command = session.commands[0]
    assert command.count("check_remote_output_dir_components") == 3
    assert (
        'check_remote_output_dir_components\nmkdir -p -- "$dir"\ncheck_remote_output_dir_components\n'
        in command
    )


def test_tcpdump_adapter_privates_remote_output_dir_for_sudo_command_only() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        output_filename="capture.pcap",
        remote_output_dir="/tmp/recording/RCD",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )
    session = FakeSession({})

    TcpdumpAdapter().prepare_remote_assets(session, spec, "/tmp/job")

    assert len(session.commands) == 1
    assert 'mkdir -p -- "$dir"' in session.commands[0]
    assert 'if [ -L "$current" ]; then' in session.commands[0]
    assert 'if [ -L "$output" ]; then' in session.commands[0]
    assert 'chmod 0700 -- "$dir"' in session.commands[0]


def test_tcpdump_sudo_command_only_redirects_capture_as_target_user() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        capture_filter="port 443",
        packet_count=1,
        output_filename="capture.pcap",
        remote_output_dir="/tmp/recording/RCD",
        env={"TRACE_ID": "abc"},
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    command = TcpdumpAdapter().build_command(spec, "/tmp/job")

    assert command.sudo is False
    assert command.env == {}
    assert command.argv[:2] == ("sh", "-c")
    script = command.argv[2]
    assert script.startswith("set -e\nout=${1:?missing output path}")
    assert 'if [ -L "$out" ]; then' in script
    assert 'rm -f -- "$out"' in script
    assert "sudo -n -- env TRACE_ID=abc tcpdump -i eth0 -w - -c 1 -- 'port 443'" in script
    assert ' > "$out"' in script
    assert command.argv[-1] == "/tmp/recording/RCD/capture.pcap"
    assert command.expected_artifacts[0].remote_path == "/tmp/recording/RCD/capture.pcap"


def test_tcpdump_adapter_privates_workdir_for_sudo_command_only_default_output() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )
    session = FakeSession({})

    TcpdumpAdapter().prepare_remote_assets(session, spec, "/tmp/job")

    assert session.commands == ["chmod 0700 -- /tmp/job"]


def test_tcpdump_least_privilege_workdir_capture_builds_direct_drop_command() -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        capture_filter="port 443",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="specialist",
    )

    command = adapter.build_command(spec, "/tmp/wirestride/job")

    # Direct `sudo tcpdump` writing rotated slices into the user-owned workdir (no stdout wrapper,
    # no /tmp/wirestride-captures staging, no GNU `stat -c` provisioning).
    assert command.sudo is True
    assert command.argv[:5] == (
        "tcpdump",
        "-i",
        "eth0",
        "-w",
        "/tmp/wirestride/job/cap%Y%m%d_%H%M%S.pcap",
    )
    assert "-G" in command.argv
    drop_index = command.argv.index("-Z")
    assert command.argv[drop_index + 1] == "specialist"
    assert "root" not in command.argv  # never -Z root on the least-privilege path
    # No umask wrapper: tcpdump -Z already makes slices user-owned, and a umask would force
    # `sudo sh`, which a hardened "only sudo tcpdump" sudoers rejects.
    assert command.umask is None
    assert adapter._needs_privileged_output_dir(spec) is False
    glob = command.expected_artifacts[0].remote_glob
    assert glob is not None and glob.startswith("/tmp/wirestride/job/")
    assert "wirestride-captures" not in glob


def test_tcpdump_least_privilege_workdir_capture_supports_single_file() -> None:
    # privilege_drop_user is not limited to rotated output: a finite single-file capture takes the
    # same direct `sudo tcpdump -Z <user> -w <workdir>/<file>` path (tcpdump chowns the savefile to
    # the drop user), with no rotation flags and no privileged staging.
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        capture_filter="port 443",
        output_filename="single.pcap",
        timeout=30.0,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="specialist",
    )

    command = adapter.build_command(spec, "/tmp/wirestride/job")

    assert command.sudo is True
    assert command.argv[:5] == (
        "tcpdump",
        "-i",
        "eth0",
        "-w",
        "/tmp/wirestride/job/single.pcap",
    )
    # Single-file: no rotation flags, but the same unprivileged-stop drop applies.
    assert "-G" not in command.argv
    assert "-C" not in command.argv
    drop_index = command.argv.index("-Z")
    assert command.argv[drop_index + 1] == "specialist"
    assert command.umask is None
    assert adapter._needs_privileged_output_dir(spec) is False


def test_tcpdump_least_privilege_workdir_capture_prepares_workdir_only() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )
    session = FakeSession({})

    TcpdumpAdapter().prepare_remote_assets(session, spec, "/tmp/wirestride/job")

    # Only unprivileged workdir prep: clear stale rotated slices + keep the workdir private.
    # No privileged `sudo -n -- sh -c` provisioning, no root-owned /tmp staging dir.
    assert session.commands[-1] == "chmod 0700 -- /tmp/wirestride/job"
    joined = "\n".join(session.commands)
    assert "wirestride-captures" not in joined
    assert "sudo" not in joined
    assert "stat -c" not in joined


def test_tcpdump_prepare_rejects_drop_user_not_matching_ssh_user() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="someone-else",
    )
    session = FakeSession({})

    with pytest.raises(ToolPreflightError, match="must equal the SSH connection user"):
        TcpdumpAdapter().prepare_remote_assets(session, spec, "/tmp/wirestride/job")


class HarvestFakeSession(FakeSession):
    def __init__(self, listing_paths: tuple[str, ...] | list[str]) -> None:
        super().__init__({})
        self._listing = "".join(f"{path}\0" for path in listing_paths)
        self.downloads: list[str] = []
        self.download_kwargs: list[dict[str, object]] = []

    def exec(self, command: str, **kwargs) -> CommandResult:
        self.commands.append(command)
        self.command_kwargs.append(kwargs)
        stdout = self._listing if "keep_open=" in command else ""
        return CommandResult(command=command, exit_code=0, stdout=stdout, stderr="")

    def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
        local_path = Path(local_path)
        local_path.parent.mkdir(parents=True, exist_ok=True)
        local_path.write_bytes(b"pcap")
        self.downloads.append(remote_path)
        self.download_kwargs.append(kwargs)
        return local_path


def _least_privilege_rotated_spec() -> TcpdumpSpec:
    # privilege_drop_user matches FakeSession.target_user ("hopper") so preflight accepts it.
    return TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )


def _harvest_handle(adapter: TcpdumpAdapter, spec: TcpdumpSpec, workdir: str) -> JobHandle:
    route = RouteSpec(hops=(HopSpec(host="target", user="specialist", auth=AuthSpec()),))
    private = f"{workdir}/.wirestride-private"
    return JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir=workdir,
        pid_path=f"{private}/job.pid",
        child_pid_path=f"{private}/child.pid",
        exit_path=f"{private}/job.exit",
        stdout_path=f"{private}/stdout.log",
        stderr_path=f"{private}/stderr.log",
        identity_path=f"{private}/job.identity",
        job_token="tok",
        payload_path=f"{workdir}/payload.sh",
        stop_signal=StopSignal.INT,
        artifact_manifest=adapter.artifact_manifest(spec, workdir),
    )


def _pending_harvest_state(handle: JobHandle, paths: list[str]) -> dict[str, object]:
    token = handle.job_token or ""
    return {
        "job_id": handle.job_id,
        "remote_workdir": handle.remote_workdir,
        "job_token_sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        "paths": paths,
    }


def test_tcpdump_harvest_downloads_and_removes_workdir_slices(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    listing = [
        f"{workdir}/cap20260615_130000.pcap",
        f"{workdir}/cap20260615_131500.pcap",
        "/etc/passwd",
    ]
    session = HarvestFakeSession(listing)

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    # The out-of-workdir path is filtered (defense in depth); only the two workdir slices harvest.
    assert sorted(path.name for path in downloaded) == [
        "cap20260615_130000.pcap",
        "cap20260615_131500.pcap",
    ]
    assert session.downloads == [
        f"{workdir}/cap20260615_130000.pcap",
        f"{workdir}/cap20260615_131500.pcap",
    ]
    rm_commands = [command for command in session.commands if command.startswith("rm -f --")]
    assert len(rm_commands) == 2
    # The remote listing script excludes the in-progress slice by mtime and honors keep_open.
    listing_command = next(command for command in session.commands if "keep_open=" in command)
    assert '"$path" -nt "$newest"' in listing_command
    assert "keep_open=1" in listing_command


def test_tcpdump_harvest_refuses_redacted_handle_before_remote_access(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = replace(_harvest_handle(adapter, spec, workdir), job_token="")
    remote_path = f"{workdir}/cap20260615_130000.pcap"
    session = HarvestFakeSession([remote_path])

    with pytest.raises(JobIdentityError, match="identity token is required"):
        adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert session.downloads == []
    assert not any("keep_open=" in command for command in session.commands)
    assert not any(command.startswith("rm -f --") for command in session.commands)


def test_tcpdump_harvest_identity_probe_does_not_expose_raw_token(tmp_path: Path) -> None:
    class IdentityFailureSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            self.commands.append(command)
            self.command_kwargs.append(kwargs)
            if "identity_file=${1:?missing identity file}" in command:
                raise RemoteCommandError(command, 5, "identity mismatch")
            return super().exec(command, **kwargs)

    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    token = "sensitive-job-token"
    handle = replace(_harvest_handle(adapter, spec, workdir), job_token=token)
    failures: list[str] = []
    session = IdentityFailureSession([f"{workdir}/cap20260615_130000.pcap"])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        failure_recorder=failures.append,
    )

    assert downloaded == ()
    assert token not in "\n".join((*session.commands, *failures))
    assert hashlib.sha256(token.encode("utf-8")).hexdigest() in session.commands[0]
    assert session.downloads == []


def test_tcpdump_harvest_preserves_local_name_collisions(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    leaf = "cap20260615_130000.pcap"
    remote_path = f"{workdir}/{leaf}"
    existing = tmp_path / leaf
    existing.write_bytes(b"existing")
    session = HarvestFakeSession([remote_path])

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert downloaded == (tmp_path / f"{leaf}.1",)
    assert existing.read_bytes() == b"existing"
    assert downloaded[0].read_bytes() == b"pcap"
    assert session.downloads == [remote_path]
    assert any(command == f"rm -f -- {remote_path}" for command in session.commands)


def test_tcpdump_harvest_retries_maximum_length_local_slice(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    leaf = "a" * 250 + ".pcap"
    existing = tmp_path / leaf
    existing.write_bytes(b"existing")
    session = HarvestFakeSession([f"{workdir}/{leaf}"])

    downloaded, = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert existing.read_bytes() == b"existing"
    assert downloaded.read_bytes() == b"pcap"
    assert len(downloaded.name.encode("utf-8")) <= 255


def test_tcpdump_harvest_normalizes_local_slice_names(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    remote_path = f"{workdir}/cap:2026?.pcap"
    session = HarvestFakeSession([remote_path])

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert downloaded == (tmp_path / "cap_2026_.pcap",)
    assert downloaded[0].read_bytes() == b"pcap"
    assert session.downloads == [remote_path]
    assert any(command.startswith("rm -f -- ") and remote_path in command for command in session.commands)


def _capture_harvest_listing_script(
    adapter: TcpdumpAdapter, spec: TcpdumpSpec, workdir: str, *, keep_open: bool = True
) -> str:
    """Render the remote harvest-listing shell script without executing a download/rm."""
    captured: dict[str, str] = {}

    class _CaptureSession(FakeSession):
        def __init__(self) -> None:
            super().__init__({})

        def exec(self, command: str, **kwargs) -> CommandResult:
            captured["script"] = command
            return CommandResult(command=command, exit_code=0, stdout="", stderr="")

        def download(self, *args, **kwargs):  # pragma: no cover - empty listing means no download
            raise AssertionError("download must not run for an empty listing")

    handle = _harvest_handle(adapter, spec, workdir)
    adapter.harvest_rotated_slices(_CaptureSession(), spec, handle, workdir, keep_open_slice=keep_open)
    return captured["script"]


def _run_harvest_listing(script: str) -> list[str]:
    result = subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=True)
    return [item for item in result.stdout.split("\0") if item]


@pytest.mark.skipif(os.name != "posix", reason="exercises the POSIX harvest-listing shell script")
def test_harvest_listing_skips_in_progress_slice(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = tmp_path / "job"
    workdir.mkdir()
    names = ["cap20260615_130000.pcap", "cap20260615_130100.pcap", "cap20260615_130200.pcap"]
    base = 1_700_000_000
    for index, name in enumerate(names):
        path = workdir / name
        path.write_bytes(b"x")
        os.utime(path, (base + index, base + index))

    harvested = _run_harvest_listing(_capture_harvest_listing_script(adapter, spec, str(workdir)))

    # Strictly-older-than-newest: the two closed slices harvest; the newest (still-open) is skipped.
    assert sorted(Path(path).name for path in harvested) == names[:2]


@pytest.mark.skipif(os.name != "posix", reason="exercises the POSIX harvest-listing shell script")
def test_harvest_listing_defers_when_mtimes_tie(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = tmp_path / "job"
    workdir.mkdir()
    for name in ("cap20260615_130000.pcap", "cap20260615_130100.pcap"):
        path = workdir / name
        path.write_bytes(b"x")
        os.utime(path, (1_700_000_000, 1_700_000_000))

    # Both share the newest whole-second mtime -> nothing harvested (deferred to a later poll), so
    # sub-second rotation can never harvest the slice tcpdump is still writing.
    assert _run_harvest_listing(_capture_harvest_listing_script(adapter, spec, str(workdir))) == []


@pytest.mark.skipif(os.name != "posix", reason="exercises the POSIX harvest-listing shell script")
def test_harvest_listing_single_slice_is_never_harvested(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = tmp_path / "job"
    workdir.mkdir()
    (workdir / "cap20260615_130000.pcap").write_bytes(b"x")

    assert _run_harvest_listing(_capture_harvest_listing_script(adapter, spec, str(workdir))) == []


@pytest.mark.skipif(os.name != "posix", reason="exercises the POSIX harvest-listing shell script")
def test_harvest_listing_keep_open_false_includes_newest(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = tmp_path / "job"
    workdir.mkdir()
    names = ["cap20260615_130000.pcap", "cap20260615_130100.pcap"]
    base = 1_700_000_000
    for index, name in enumerate(names):
        path = workdir / name
        path.write_bytes(b"x")
        os.utime(path, (base + index, base + index))

    # keep_open_slice=False is the "final" harvest: the in-progress slice is also taken.
    script = _capture_harvest_listing_script(adapter, spec, str(workdir), keep_open=False)
    assert sorted(Path(path).name for path in _run_harvest_listing(script)) == names


@pytest.mark.skipif(os.name != "posix", reason="exercises the POSIX harvest-listing shell script")
def test_harvest_listing_skips_symlinked_slice(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = tmp_path / "job"
    workdir.mkdir()
    base = 1_700_000_000
    real = workdir / "cap20260615_130000.pcap"
    real.write_bytes(b"x")
    os.utime(real, (base, base))
    # A symlink among the slices (newest mtime) must be excluded by the `-L` guard, even with a
    # second real slice present so something would otherwise be harvestable.
    older = workdir / "cap20260615_125900.pcap"
    older.write_bytes(b"x")
    os.utime(older, (base - 60, base - 60))
    link = workdir / "cap20260615_130100.pcap"
    os.symlink(real, link)

    script = _capture_harvest_listing_script(adapter, spec, str(workdir))
    harvested = [Path(path).name for path in _run_harvest_listing(script)]
    assert "cap20260615_130100.pcap" not in harvested  # symlink skipped
    assert "cap20260615_125900.pcap" in harvested


def test_harvest_keeps_local_slice_when_remote_remove_fails(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    failures: list[str] = []

    class _RmFailsSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command.startswith("rm -f --"):
                raise RemoteCommandError(command, 1, "remote rm failed")
            return super().exec(command, **kwargs)

    session = _RmFailsSession([slice_path])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        failure_recorder=failures.append,
    )

    # The slice was downloaded before the failed remove, so it is not lost: kept locally, counted as
    # harvested, and left on the sensor (re-listable next poll) rather than aborting the harvest.
    assert (tmp_path / "cap20260615_130000.pcap").exists()
    assert session.downloads == [slice_path]
    assert [path.name for path in downloaded] == ["cap20260615_130000.pcap"]
    assert len(failures) == 1
    assert failures[0].startswith(f"{slice_path}: remote remove failed:")
    assert "remote rm failed" in failures[0]


def test_harvest_retries_remote_remove_after_downloaded_slice_hits_file_limit(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    failures: list[str] = []

    class _RmFailsOnceSession(HarvestFakeSession):
        def __init__(self) -> None:
            super().__init__([slice_path])
            self.remove_failures_remaining = 1
            self.remove_attempts = 0

        def exec(self, command: str, **kwargs) -> CommandResult:
            if command.startswith("rm -f --"):
                self.remove_attempts += 1
                if self.remove_failures_remaining:
                    self.remove_failures_remaining -= 1
                    raise RemoteCommandError(command, 1, "remote rm failed")
            return super().exec(command, **kwargs)

    session = _RmFailsOnceSession()

    first = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=None, max_total_bytes=None),
        failure_recorder=failures.append,
    )
    second = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=None, max_total_bytes=None),
        failure_recorder=failures.append,
    )

    assert [path.name for path in first] == ["cap20260615_130000.pcap"]
    assert second == ()
    assert session.downloads == [slice_path]
    assert session.remove_attempts == 2
    assert len(failures) == 1
    assert failures[0].startswith(f"{slice_path}: remote remove failed:")
    assert "remote rm failed" in failures[0]


def test_harvest_retries_remote_remove_after_adapter_restart_hits_file_limit(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    failures: list[str] = []

    class _RmFailsSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command.startswith("rm -f --"):
                raise RemoteCommandError(command, 1, "remote rm failed")
            return super().exec(command, **kwargs)

    first = adapter.harvest_rotated_slices(
        _RmFailsSession([slice_path]),
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=None, max_total_bytes=None),
        failure_recorder=failures.append,
    )
    fresh_session = HarvestFakeSession([slice_path])
    second = TcpdumpAdapter().harvest_rotated_slices(
        fresh_session,
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=None, max_total_bytes=None),
        failure_recorder=failures.append,
    )

    assert [path.name for path in first] == ["cap20260615_130000.pcap"]
    assert second == ()
    assert fresh_session.downloads == []
    assert any(command == f"rm -f -- {slice_path}" for command in fresh_session.commands)
    assert len(failures) == 1
    assert failures[0].startswith(f"{slice_path}: remote remove failed:")


def test_harvest_redownloads_pending_slice_when_local_copy_is_missing(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    failures: list[str] = []

    class _RmFailsSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command.startswith("rm -f --"):
                raise RemoteCommandError(command, 1, "remote rm failed")
            return super().exec(command, **kwargs)

    class _RecordingSession(HarvestFakeSession):
        def __init__(self) -> None:
            super().__init__([slice_path])
            self.events: list[tuple[str, str]] = []

        def exec(self, command: str, **kwargs) -> CommandResult:
            self.events.append(("exec", command))
            return super().exec(command, **kwargs)

        def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
            self.events.append(("download", remote_path))
            return super().download(remote_path, local_path, **kwargs)

    first = adapter.harvest_rotated_slices(
        _RmFailsSession([slice_path]),
        spec,
        handle,
        tmp_path,
        failure_recorder=failures.append,
    )
    first[0].unlink()
    retry_session = _RecordingSession()

    second = TcpdumpAdapter().harvest_rotated_slices(
        retry_session,
        spec,
        handle,
        tmp_path,
        failure_recorder=failures.append,
    )

    assert [path.name for path in second] == ["cap20260615_130000.pcap"]
    assert retry_session.downloads == [slice_path]
    download_index = retry_session.events.index(("download", slice_path))
    remove_index = retry_session.events.index(("exec", f"rm -f -- {slice_path}"))
    assert download_index < remove_index


def test_harvest_redownloads_legacy_pending_slice_without_recorded_local_copy(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    state_dir = tmp_path / ".wirestride-harvest-state"
    state_dir.mkdir()
    (state_dir / "pending-removals.json").write_text(
        json.dumps(_pending_harvest_state(handle, [slice_path])),
        encoding="utf-8",
    )

    class _RecordingSession(HarvestFakeSession):
        def __init__(self) -> None:
            super().__init__([slice_path])
            self.events: list[tuple[str, str]] = []

        def exec(self, command: str, **kwargs) -> CommandResult:
            self.events.append(("exec", command))
            return super().exec(command, **kwargs)

        def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
            self.events.append(("download", remote_path))
            return super().download(remote_path, local_path, **kwargs)

    session = _RecordingSession()

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert [path.name for path in downloaded] == ["cap20260615_130000.pcap"]
    assert session.downloads == [slice_path]
    download_index = session.events.index(("download", slice_path))
    remove_index = session.events.index(("exec", f"rm -f -- {slice_path}"))
    assert download_index < remove_index


def test_harvest_records_absolute_pending_local_paths_for_relative_dirs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    local_dir = Path("harvest")

    class _RmFailsSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command.startswith("rm -f --"):
                raise RemoteCommandError(command, 1, "remote rm failed")
            return super().exec(command, **kwargs)

    adapter.harvest_rotated_slices(
        _RmFailsSession([slice_path]),
        spec,
        handle,
        local_dir,
        failure_recorder=lambda failure: None,
    )

    state_file = adapter._pending_harvest_removals_path(local_dir)
    payload = json.loads(state_file.read_text(encoding="utf-8"))
    recorded_local_path = payload["local_paths"][slice_path]
    assert Path(recorded_local_path).is_absolute()

    skip_remote_path = adapter.final_collect_skip_remote_path(
        HarvestFakeSession([]),
        spec,
        handle,
        Path("final"),
        harvest_state_dir=local_dir,
    )

    assert skip_remote_path is not None
    assert skip_remote_path(slice_path)


def test_harvest_redownloads_legacy_relative_pending_local_paths_from_state_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    local_dir = tmp_path / "harvest"
    local_dir.mkdir()
    local_slice = local_dir / "cap20260615_130000.pcap"
    local_slice.write_bytes(b"pcap")
    state_dir = local_dir / ".wirestride-harvest-state"
    state_dir.mkdir()
    pending_state = _pending_harvest_state(handle, [slice_path])
    pending_state["local_paths"] = {slice_path: local_slice.name}
    (state_dir / "pending-removals.json").write_text(
        json.dumps(pending_state),
        encoding="utf-8",
    )
    other_cwd = tmp_path / "other"
    other_cwd.mkdir()
    monkeypatch.chdir(other_cwd)

    class _RmFailsSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command.startswith("rm -f --"):
                raise RemoteCommandError(command, 1, "remote rm failed")
            return super().exec(command, **kwargs)

    downloaded = adapter.harvest_rotated_slices(
        _RmFailsSession([slice_path]),
        spec,
        handle,
        local_dir,
        failure_recorder=lambda failure: None,
    )

    payload = json.loads((state_dir / "pending-removals.json").read_text(encoding="utf-8"))
    assert [path.name for path in downloaded] == ["cap20260615_130000.pcap.1"]
    assert payload["local_paths"][slice_path] == str(downloaded[0].resolve())
    assert slice_path in payload["local_copy_metadata"]


def test_harvest_records_pending_local_copy_before_remote_remove_attempt(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    recorded: list[tuple[str, Path]] = []

    class _InterruptedRemoveSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command.startswith("rm -f --"):
                raise RuntimeError("interrupted during remote remove")
            return super().exec(command, **kwargs)

    with pytest.raises(RuntimeError, match="interrupted during remote remove"):
        adapter.harvest_rotated_slices(
            _InterruptedRemoveSession([slice_path]),
            spec,
            handle,
            tmp_path,
            post_download_recorder=lambda remote_path, local_path: recorded.append(
                (remote_path, Path(local_path))
            ),
        )

    assert recorded == [(slice_path, tmp_path / "cap20260615_130000.pcap")]
    state_file = adapter._pending_harvest_removals_path(tmp_path)
    payload = json.loads(state_file.read_text(encoding="utf-8"))
    assert payload["local_paths"][slice_path] == str(recorded[0][1].resolve())

    skip_remote_path = adapter.final_collect_skip_remote_path(
        HarvestFakeSession([]),
        spec,
        handle,
        tmp_path / "final",
        harvest_state_dir=tmp_path,
    )

    assert skip_remote_path is not None
    assert skip_remote_path(slice_path)


def test_final_collect_skip_satisfies_missing_required_artifact_glob(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    local_slice = tmp_path / "cap20260615_130000.pcap"
    local_slice.write_bytes(b"pcap")
    adapter._store_pending_harvest_removals(
        tmp_path,
        handle=handle,
        pending_removals={slice_path: local_slice},
    )
    artifact = adapter.artifact_manifest(spec, workdir)[0]

    skip_remote_path = adapter.final_collect_skip_remote_path(
        HarvestFakeSession([]),
        spec,
        handle,
        tmp_path / "final",
        harvest_state_dir=tmp_path,
    )

    assert skip_remote_path is not None
    assert skip_remote_path.satisfies_missing_required_artifact(artifact) is True
    skip_remote_path.validate_skipped_paths()


def test_final_collect_skip_rechecks_pending_local_copy(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    local_slice = tmp_path / "cap20260615_130000.pcap"
    local_slice.write_bytes(b"pcap")
    adapter._store_pending_harvest_removals(
        tmp_path,
        handle=handle,
        pending_removals={slice_path: local_slice},
    )
    skip_remote_path = adapter.final_collect_skip_remote_path(
        HarvestFakeSession([]),
        spec,
        handle,
        tmp_path / "final",
        harvest_state_dir=tmp_path,
    )

    assert skip_remote_path is not None
    assert skip_remote_path(slice_path)

    local_slice.unlink()

    assert not skip_remote_path(slice_path)


def test_final_collect_skip_rejects_modified_pending_local_copy(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    local_slice = tmp_path / "cap20260615_130000.pcap"
    local_slice.write_bytes(b"pcap")
    adapter._store_pending_harvest_removals(
        tmp_path,
        handle=handle,
        pending_removals={slice_path: local_slice},
    )
    local_slice.write_bytes(b"truncated")
    skip_remote_path = adapter.final_collect_skip_remote_path(
        HarvestFakeSession([]),
        spec,
        handle,
        tmp_path / "final",
        harvest_state_dir=tmp_path,
    )

    assert skip_remote_path is not None
    assert not skip_remote_path(slice_path)


def test_final_collect_skip_rejects_tampered_pending_hmac(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    local_slice = tmp_path / "cap20260615_130000.pcap"
    local_slice.write_bytes(b"pcap")
    adapter._store_pending_harvest_removals(
        tmp_path,
        handle=handle,
        pending_removals={slice_path: local_slice},
    )
    state_file = adapter._pending_harvest_removals_path(tmp_path)
    payload = json.loads(state_file.read_text(encoding="utf-8"))
    payload["local_copy_metadata"][slice_path]["hmac_sha256"] = "0" * 64
    state_file.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")

    skip_remote_path = adapter.final_collect_skip_remote_path(
        HarvestFakeSession([]),
        spec,
        handle,
        tmp_path / "final",
        harvest_state_dir=tmp_path,
    )

    assert skip_remote_path is not None
    assert not skip_remote_path(slice_path)
    with pytest.raises(ResourceLimitError, match="pending remote slice"):
        skip_remote_path.validate_download_failure()


def test_valid_pending_harvest_local_copy_accepts_only_contained_regular_files(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    harvest_dir = tmp_path / "harvest"
    harvest_dir.mkdir()

    inside = harvest_dir / "slice.pcap"
    inside.write_bytes(b"pcap")
    assert adapter._valid_pending_harvest_local_copy(harvest_dir, str(inside)) is True

    # A missing copy, a None record, and a directory are all rejected.
    assert adapter._valid_pending_harvest_local_copy(harvest_dir, None) is False
    assert adapter._valid_pending_harvest_local_copy(harvest_dir, str(harvest_dir / "gone.pcap")) is False
    nested = harvest_dir / "nested"
    nested.mkdir()
    assert adapter._valid_pending_harvest_local_copy(harvest_dir, str(nested)) is False

    # A real file that resolves outside the harvest root is rejected (relative_to fails closed), so a
    # forged state file cannot point the trusted local copy at an arbitrary path.
    outside = tmp_path / "outside.pcap"
    outside.write_bytes(b"pcap")
    assert adapter._valid_pending_harvest_local_copy(harvest_dir, str(outside)) is False


@pytest.mark.skipif(os.name != "posix", reason="symlink creation is platform-specific on Windows")
def test_valid_pending_harvest_local_copy_rejects_symlinked_copy(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    harvest_dir = tmp_path / "harvest"
    harvest_dir.mkdir()
    real = tmp_path / "real.pcap"
    real.write_bytes(b"pcap")

    # A symlinked local copy is rejected even though it points at a real file, so a forged harvest
    # state file cannot use a symlink to suppress a needed remote delete or download.
    link = harvest_dir / "slice.pcap"
    os.symlink(real, link)
    assert adapter._valid_pending_harvest_local_copy(harvest_dir, str(link)) is False


def test_valid_pending_harvest_local_copy_rejects_reserved_state_file(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    harvest_dir = tmp_path / "harvest"
    state_file = adapter._pending_harvest_removals_path(harvest_dir)
    state_file.parent.mkdir(parents=True)
    state_file.write_text("{}", encoding="utf-8")

    assert adapter._valid_pending_harvest_local_copy(harvest_dir, str(state_file)) is False


def test_harvest_pending_remove_state_stays_scoped_to_local_dir(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir_a = "/tmp/wirestride/job-a"
    workdir_b = "/tmp/wirestride/job-b"
    handle_a = _harvest_handle(adapter, spec, workdir_a)
    handle_b = _harvest_handle(adapter, spec, workdir_b)
    slice_a = f"{workdir_a}/cap20260615_130000.pcap"
    slice_b = f"{workdir_b}/cap20260615_130000.pcap"
    local_a = tmp_path / "a"
    local_b = tmp_path / "b"

    class _RmFailsSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command.startswith("rm -f --"):
                raise RemoteCommandError(command, 1, "remote rm failed")
            return super().exec(command, **kwargs)

    adapter.harvest_rotated_slices(
        _RmFailsSession([slice_a]),
        spec,
        handle_a,
        local_a,
        failure_recorder=lambda failure: None,
    )
    adapter.harvest_rotated_slices(
        HarvestFakeSession([slice_b]),
        spec,
        handle_b,
        local_b,
    )

    state_b = adapter._pending_harvest_removals_path(local_b)
    assert not state_b.exists()


def test_harvest_corrupt_pending_remove_state_reports_resource_limit_error(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    state_file = adapter._pending_harvest_removals_path(tmp_path)
    state_file.parent.mkdir()
    state_file.write_text("{not json", encoding="utf-8")

    with pytest.raises(ResourceLimitError, match="local harvest state file .* is invalid"):
        adapter.harvest_rotated_slices(
            HarvestFakeSession([f"{workdir}/cap20260615_130000.pcap"]),
            spec,
            handle,
            tmp_path,
        )


def test_harvest_invalid_utf8_pending_remove_state_reports_resource_limit_error(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    state_file = adapter._pending_harvest_removals_path(tmp_path)
    state_file.parent.mkdir()
    state_file.write_bytes(b"\xff\xfe")

    with pytest.raises(ResourceLimitError, match="local harvest state file .* is invalid"):
        adapter.harvest_rotated_slices(
            HarvestFakeSession([f"{workdir}/cap20260615_130000.pcap"]),
            spec,
            handle,
            tmp_path,
        )


def test_harvest_ignores_pending_remove_state_from_different_handle(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    state_dir = tmp_path / ".wirestride-harvest-state"
    state_dir.mkdir()
    (state_dir / "pending-removals.json").write_text(
        json.dumps(
            {
                "job_id": "old-job",
                "remote_workdir": workdir,
                "paths": [slice_path],
            }
        ),
        encoding="utf-8",
    )
    session = HarvestFakeSession([slice_path])

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert [path.name for path in downloaded] == ["cap20260615_130000.pcap"]
    assert session.downloads == [slice_path]


def test_harvest_discards_unverifiable_legacy_pending_remove_when_slice_not_harvestable(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    state_dir = tmp_path / ".wirestride-harvest-state"
    state_dir.mkdir()
    (state_dir / "pending-removals.json").write_text(
        json.dumps(_pending_harvest_state(handle, [slice_path])),
        encoding="utf-8",
    )
    session = HarvestFakeSession([])

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert downloaded == ()
    assert session.downloads == []
    assert not any(command == f"rm -f -- {slice_path}" for command in session.commands)
    assert not (state_dir / "pending-removals.json").exists()
    skip_remote_path = adapter.final_collect_skip_remote_path(session, spec, handle, tmp_path)
    assert skip_remote_path is None or not skip_remote_path(slice_path)


def test_harvest_preserves_missing_local_pending_slice_when_not_harvestable(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    missing_local_slice = tmp_path / "cap20260615_130000.pcap"
    adapter._store_pending_harvest_removals(
        tmp_path,
        handle=handle,
        pending_removals={slice_path: str(missing_local_slice)},
    )
    session = HarvestFakeSession([])
    failures: list[str] = []

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        failure_recorder=failures.append,
    )

    assert downloaded == ()
    assert session.downloads == []
    assert failures == [f"{slice_path}: local harvest copy for pending remote slice is no longer valid"]
    assert slice_path in adapter._load_pending_harvest_removals(
        tmp_path,
        handle=handle,
        output_glob=f"{workdir}/cap*_*.pcap",
    )
    skip_remote_path = adapter.final_collect_skip_remote_path(session, spec, handle, tmp_path)
    assert skip_remote_path is not None
    with pytest.raises(ResourceLimitError, match="pending remote slice"):
        skip_remote_path.validate_skipped_paths()


def test_final_collect_discards_legacy_pending_remove_state_without_local_copy(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    state_dir = tmp_path / ".wirestride-harvest-state"
    state_dir.mkdir()
    (state_dir / "pending-removals.json").write_text(
        json.dumps(_pending_harvest_state(handle, [slice_path])),
        encoding="utf-8",
    )
    session = HarvestFakeSession([])

    skip_remote_path = adapter.final_collect_skip_remote_path(session, spec, handle, tmp_path)

    assert skip_remote_path is None or not skip_remote_path(slice_path)
    assert not (state_dir / "pending-removals.json").exists()


def test_harvest_ignores_pending_remove_state_from_reused_job_with_different_token(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    state_dir = tmp_path / ".wirestride-harvest-state"
    state_dir.mkdir()
    old_state = _pending_harvest_state(handle, [slice_path])
    old_state["job_token_sha256"] = hashlib.sha256(b"old-token").hexdigest()
    (state_dir / "pending-removals.json").write_text(json.dumps(old_state), encoding="utf-8")
    session = HarvestFakeSession([])

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert downloaded == ()
    assert session.downloads == []
    assert not any(command.startswith("rm -f --") for command in session.commands)
    assert not (state_dir / "pending-removals.json").exists()


def test_harvest_ignores_pending_remove_state_for_reserved_lifecycle_path(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    state_dir = tmp_path / ".wirestride-harvest-state"
    state_dir.mkdir()
    (state_dir / "pending-removals.json").write_text(
        json.dumps(
            _pending_harvest_state(
                handle,
                [handle.identity_path or f"{workdir}/.wirestride-private/job.identity"],
            )
        ),
        encoding="utf-8",
    )
    session = HarvestFakeSession([])

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert downloaded == ()
    assert session.downloads == []
    assert not any(command.startswith("rm -f --") for command in session.commands)
    assert not (state_dir / "pending-removals.json").exists()


def test_harvest_ignores_pending_remove_state_for_nested_glob_match(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    nested_path = f"{workdir}/cap20260615/secret_130000.pcap"
    state_dir = tmp_path / ".wirestride-harvest-state"
    state_dir.mkdir()
    (state_dir / "pending-removals.json").write_text(
        json.dumps(_pending_harvest_state(handle, [nested_path])),
        encoding="utf-8",
    )
    session = HarvestFakeSession([])

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert downloaded == ()
    assert session.downloads == []
    assert not any(command == f"rm -f -- {nested_path}" for command in session.commands)
    assert not (state_dir / "pending-removals.json").exists()


def test_harvest_refuses_pending_remove_outside_remote_workdir(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    forged_path = "/tmp/wirestride/other/cap20260615_130000.pcap"
    state_dir = tmp_path / ".wirestride-harvest-state"
    state_dir.mkdir()
    (state_dir / "pending-removals.json").write_text(
        json.dumps(_pending_harvest_state(handle, [forged_path])),
        encoding="utf-8",
    )
    session = HarvestFakeSession([])

    with pytest.raises(ResourceLimitError, match="local harvest state file .* is invalid"):
        adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert not any(command.startswith("rm -f --") for command in session.commands)


def test_harvest_rejects_symlink_parent_before_state_access(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    symlink_parent = tmp_path / "linked-parent"
    local_dir = symlink_parent / "entry"
    session = HarvestFakeSession([f"{workdir}/cap20260615_130000.pcap"])
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == symlink_parent:
            return True
        return original_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(ResourceLimitError, match="local harvest state path .* is a symlink"):
        adapter.harvest_rotated_slices(session, spec, handle, local_dir)

    assert session.downloads == []
    assert not any(command.startswith("rm -f --") for command in session.commands)


def test_harvest_reserves_pending_state_directory_name_for_local_slices(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename=".wirestride-harvest-state",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    remote_path = f"{workdir}/.wirestride-harvest-state"
    session = HarvestFakeSession([remote_path])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        keep_open_slice=False,
    )

    assert [path.name for path in downloaded] == [".wirestride-harvest-state.slice"]
    assert session.downloads == [remote_path]
    assert any(command == f"rm -f -- {remote_path}" for command in session.commands)


def test_harvest_reserves_pending_state_directory_name_case_insensitively(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename=".WIRESTRIDE-HARVEST-STATE",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    remote_path = f"{workdir}/.WIRESTRIDE-HARVEST-STATE"
    session = HarvestFakeSession([remote_path])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        keep_open_slice=False,
    )

    assert [path.name for path in downloaded] == [".WIRESTRIDE-HARVEST-STATE.slice"]
    assert session.downloads == [remote_path]
    assert any(command == f"rm -f -- {remote_path}" for command in session.commands)


def test_harvest_records_slice_before_remote_remove(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    events: list[str] = []

    class _OrderingSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command.startswith("rm -f --"):
                events.append(f"remove:{command}")
            return super().exec(command, **kwargs)

    def record_slice(remote_path: str, local_path: Path) -> None:
        events.append(f"record:{remote_path}:{local_path.name}")

    downloaded = adapter.harvest_rotated_slices(
        _OrderingSession([slice_path]),
        spec,
        handle,
        tmp_path,
        post_download_recorder=record_slice,
    )

    assert [path.name for path in downloaded] == ["cap20260615_130000.pcap"]
    assert events == [
        f"record:{slice_path}:cap20260615_130000.pcap",
        f"remove:rm -f -- {slice_path}",
    ]


def test_harvest_keeps_remote_slice_when_recording_fails(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    failures: list[str] = []

    class _RemoveRecordingSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            assert not command.startswith("rm -f --")
            return super().exec(command, **kwargs)

    def fail_record(remote_path: str, local_path: Path) -> None:
        del remote_path, local_path
        raise RuntimeError("journal unavailable")

    downloaded = adapter.harvest_rotated_slices(
        _RemoveRecordingSession([slice_path]),
        spec,
        handle,
        tmp_path,
        failure_recorder=failures.append,
        post_download_recorder=fail_record,
    )

    assert downloaded == ()
    assert not (tmp_path / "cap20260615_130000.pcap").exists()
    assert failures == [f"{slice_path}: harvest record failed: journal unavailable"]


def test_harvest_keeps_remote_slice_when_recorded_local_copy_disappears(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    failures: list[str] = []

    class _RemoveRecordingSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            assert not command.startswith("rm -f --")
            return super().exec(command, **kwargs)

    def delete_recorded_copy(remote_path: str, local_path: Path) -> None:
        del remote_path
        local_path.unlink()

    downloaded = adapter.harvest_rotated_slices(
        _RemoveRecordingSession([slice_path]),
        spec,
        handle,
        tmp_path,
        failure_recorder=failures.append,
        post_download_recorder=delete_recorded_copy,
    )

    assert downloaded == ()
    assert failures == [f"{slice_path}: local harvest copy disappeared before remote remove"]

    second = adapter.harvest_rotated_slices(
        HarvestFakeSession([slice_path]),
        spec,
        handle,
        tmp_path,
    )
    assert [path.name for path in second] == ["cap20260615_130000.pcap"]


def test_remove_harvested_slice_validates_raw_local_path_before_canonical_record(
    monkeypatch, tmp_path: Path
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    local_copy = tmp_path / "cap20260615_130000.pcap"
    local_copy.write_bytes(b"pcap")
    canonical_target = tmp_path / "other.pcap"
    canonical_target.write_bytes(b"other")
    pending_removals: dict[str, str | None] = {slice_path: str(local_copy)}
    failures: list[str] = []
    valid_calls: list[Path] = []

    class _RemoveRecordingSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            self.commands.append(command)
            self.command_kwargs.append(kwargs)
            return CommandResult(command=command, exit_code=0, stdout="", stderr="")

    def canonicalize_to_target(local_path: Path | str | None) -> str | None:
        if local_path is None:
            return None
        return str(canonical_target)

    def validate_raw_path(local_dir: Path, local_path: str | None) -> bool:
        del local_dir
        if local_path is not None:
            valid_calls.append(Path(local_path))
        return local_path is not None and Path(local_path) == canonical_target

    monkeypatch.setattr(
        TcpdumpAdapter,
        "_pending_harvest_local_path_record",
        staticmethod(canonicalize_to_target),
    )
    monkeypatch.setattr(
        TcpdumpAdapter,
        "_valid_pending_harvest_local_copy",
        staticmethod(validate_raw_path),
    )
    session = _RemoveRecordingSession([slice_path])

    removed = adapter._remove_harvested_slice(
        session,
        slice_path,
        local_dir=tmp_path,
        handle=handle,
        pending_removals=pending_removals,
        local_path=local_copy,
        timeout=None,
        failure_recorder=failures.append,
    )

    assert removed is False
    assert valid_calls == [local_copy]
    assert not any(command.startswith("rm -f --") for command in session.commands)
    assert pending_removals[slice_path] == str(local_copy)
    assert failures == [f"{slice_path}: local harvest copy disappeared before remote remove"]


def test_remove_harvested_slice_refuses_delete_when_local_copy_vanished(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    failures: list[str] = []

    class _RemoveRejectingSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            assert not command.startswith("rm -f --")
            return super().exec(command, **kwargs)

    # The recorded local copy was validated by the caller but disappeared before this removal.
    missing_local_copy = tmp_path / "cap20260615_130000.pcap"
    pending_removals: dict[str, str | None] = {slice_path: str(missing_local_copy)}

    removed = adapter._remove_harvested_slice(
        _RemoveRejectingSession([slice_path]),
        slice_path,
        local_dir=tmp_path,
        handle=handle,
        pending_removals=pending_removals,
        local_path=missing_local_copy,
        timeout=None,
        failure_recorder=failures.append,
    )

    assert removed is False
    assert failures == [f"{slice_path}: local harvest copy disappeared before remote remove"]
    # The slice stays pending so it is not silently lost from the sensor.
    assert slice_path in pending_removals


def test_remove_harvested_slice_revalidates_pending_record_before_delete(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    local_copy = tmp_path / "cap20260615_130000.pcap"
    local_copy.write_bytes(b"pcap")
    pending_removals = {
        slice_path: adapter._pending_harvest_removal_record(
            tmp_path,
            slice_path,
            local_copy,
            handle=handle,
        )
    }
    failures: list[str] = []
    local_copy.write_bytes(b"tampered")

    class _RemoveRejectingSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            assert not command.startswith("rm -f --")
            return super().exec(command, **kwargs)

    removed = adapter._remove_harvested_slice(
        _RemoveRejectingSession([slice_path]),
        slice_path,
        local_dir=tmp_path,
        handle=handle,
        pending_removals=pending_removals,
        local_path=local_copy,
        timeout=None,
        failure_recorder=failures.append,
    )

    assert removed is False
    assert failures == [f"{slice_path}: local harvest copy changed before remote remove"]
    assert slice_path in pending_removals


def test_harvest_preserves_pending_state_when_local_copy_changes_after_remote_remove(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"

    class _TamperAfterRemoveSession(HarvestFakeSession):
        def __init__(self) -> None:
            super().__init__([slice_path])
            self.local_paths: dict[str, Path] = {}

        def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
            local_path = super().download(remote_path, local_path, **kwargs)
            self.local_paths[remote_path] = Path(local_path)
            return local_path

        def exec(self, command: str, **kwargs) -> CommandResult:
            result = super().exec(command, **kwargs)
            if command == f"rm -f -- {slice_path}":
                self.local_paths[slice_path].write_bytes(b"tampered")
            return result

    session = _TamperAfterRemoveSession()

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert downloaded == ()
    assert session.downloads == [slice_path]
    assert f"rm -f -- {slice_path}" in session.commands
    assert slice_path in adapter._load_pending_harvest_removals(
        tmp_path,
        handle=handle,
        output_glob=f"{workdir}/cap*_*.pcap",
    )


def test_retry_pending_harvest_removal_rechecks_before_remote_delete(
    monkeypatch, tmp_path: Path
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap20260615_130000.pcap"
    local_copy = tmp_path / "cap20260615_130000.pcap"
    local_copy.write_bytes(b"pcap")
    pending_removals: dict[str, str | None] = {slice_path: str(local_copy)}
    failures: list[str] = []

    calls = {"n": 0}

    def flaky_valid(local_dir, local_path) -> bool:
        # Valid at the retry pre-check, then vanishes right before the remote delete, exercising
        # the re-validation window through the retry path rather than a direct call.
        calls["n"] += 1
        return calls["n"] == 1

    monkeypatch.setattr(TcpdumpAdapter, "_valid_pending_harvest_local_copy", staticmethod(flaky_valid))

    class _RemoveRejectingSession(HarvestFakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            assert not command.startswith("rm -f --")
            return super().exec(command, **kwargs)

    remaining = adapter._retry_pending_harvest_removals(
        _RemoveRejectingSession([slice_path]),
        (slice_path,),
        local_dir=tmp_path,
        handle=handle,
        pending_removals=pending_removals,
        timeout=None,
        failure_recorder=failures.append,
    )

    assert calls["n"] >= 2
    assert failures == [f"{slice_path}: local harvest copy disappeared before remote remove"]
    assert slice_path in pending_removals
    assert slice_path not in remaining


def test_harvest_continues_past_a_failing_slice_download(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    older = f"{workdir}/cap20260615_130000.pcap"
    newer = f"{workdir}/cap20260615_130100.pcap"

    class _FirstDownloadFailsSession(HarvestFakeSession):
        def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
            if remote_path == older:
                raise ResourceLimitError("slice exceeds max_file_bytes")
            return super().download(remote_path, local_path, **kwargs)

    session = _FirstDownloadFailsSession([older, newer])

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    # The un-downloadable older slice is skipped (left for retry); the newer slice is still
    # harvested and removed, so one bad slice does not head-of-line-block disk reclamation.
    assert [path.name for path in downloaded] == ["cap20260615_130100.pcap"]
    assert session.downloads == [newer]
    rm_commands = [command for command in session.commands if command.startswith("rm -f --")]
    assert rm_commands == [f"rm -f -- {newer}"]


def test_harvest_reports_failing_slice_download(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    older = f"{workdir}/cap20260615_130000.pcap"
    newer = f"{workdir}/cap20260615_130100.pcap"
    failures: list[str] = []

    class _FirstDownloadFailsSession(HarvestFakeSession):
        def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
            if remote_path == older:
                raise ResourceLimitError("slice exceeds max_file_bytes")
            return super().download(remote_path, local_path, **kwargs)

    session = _FirstDownloadFailsSession([older, newer])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        failure_recorder=failures.append,
    )

    assert [path.name for path in downloaded] == ["cap20260615_130100.pcap"]
    assert failures == [f"{older}: slice exceeds max_file_bytes"]
    rm_commands = [command for command in session.commands if command.startswith("rm -f --")]
    assert rm_commands == [f"rm -f -- {newer}"]


def test_harvest_enforces_max_files_before_download(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    older = f"{workdir}/cap20260615_130000.pcap"
    newer = f"{workdir}/cap20260615_130100.pcap"
    session = HarvestFakeSession([older, newer])

    with pytest.raises(ResourceLimitError, match="max_files=1"):
        adapter.harvest_rotated_slices(
            session,
            spec,
            handle,
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=None, max_total_bytes=None),
        )

    assert session.downloads == []
    assert not any(command.startswith("rm -f --") for command in session.commands)


def test_harvest_enforces_total_bytes_before_download(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    older = f"{workdir}/cap20260615_130000.pcap"
    newer = f"{workdir}/cap20260615_130100.pcap"

    class _SizedHarvestSession(HarvestFakeSession):
        def stat_file_size(self, remote_path: str, **kwargs) -> int:
            del kwargs
            return {older: 6, newer: 6}[remote_path]

    session = _SizedHarvestSession([older, newer])

    with pytest.raises(ResourceLimitError, match="max_total_bytes=10"):
        adapter.harvest_rotated_slices(
            session,
            spec,
            handle,
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=10),
        )

    assert session.downloads == []
    assert not any(command.startswith("rm -f --") for command in session.commands)


def test_harvest_reports_over_limit_slice_and_keeps_harvesting(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    older = f"{workdir}/cap20260615_130000.pcap"
    newer = f"{workdir}/cap20260615_130100.pcap"
    failures: list[str] = []

    class _SizedHarvestSession(HarvestFakeSession):
        def stat_file_size(self, remote_path: str, **kwargs) -> int:
            del kwargs
            return {older: 99, newer: 1}[remote_path]

    session = _SizedHarvestSession([older, newer])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=10, max_total_bytes=None),
        failure_recorder=failures.append,
    )

    assert [path.name for path in downloaded] == ["cap20260615_130100.pcap"]
    assert session.downloads == [newer]
    assert len(failures) == 1
    assert failures[0].startswith(f"{older}: remote artifact {older} exceeded max_file_bytes=10")
    assert any(command == f"rm -f -- {newer}" for command in session.commands)


def test_harvest_counts_existing_local_slices_against_total_bytes(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    older = f"{workdir}/cap20260615_130000.pcap"
    newer = f"{workdir}/cap20260615_130100.pcap"
    failures: list[str] = []
    (tmp_path / "cap20260615_125900.pcap").write_bytes(b"x" * 9)

    class _SizedHarvestSession(HarvestFakeSession):
        def stat_file_size(self, remote_path: str, **kwargs) -> int:
            del kwargs
            return {older: 2, newer: 1}[remote_path]

        def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
            local_path = super().download(remote_path, local_path, **kwargs)
            local_path.write_bytes(b"x")
            return local_path

    session = _SizedHarvestSession([older, newer])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=10),
        failure_recorder=failures.append,
    )

    assert [path.name for path in downloaded] == ["cap20260615_130100.pcap"]
    assert session.downloads == [newer]
    assert len(failures) == 1
    assert failures[0].startswith(f"{older}: artifact collection exceeded max_total_bytes=10")
    assert any(command == f"rm -f -- {newer}" for command in session.commands)


def test_harvest_counts_existing_local_slices_against_max_files(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    older = f"{workdir}/cap20260615_130000.pcap"
    newer = f"{workdir}/cap20260615_130100.pcap"
    failures: list[str] = []
    (tmp_path / "cap20260615_125800.pcap").write_bytes(b"old")
    (tmp_path / "cap20260615_125900.pcap").write_bytes(b"old")
    session = HarvestFakeSession([older, newer])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=3, max_file_bytes=None, max_total_bytes=None),
        failure_recorder=failures.append,
    )

    assert [path.name for path in downloaded] == ["cap20260615_130000.pcap"]
    assert session.downloads == [older]
    assert failures == ["harvest listing: artifact collection exceeded max_files=3"]
    assert any(command == f"rm -f -- {older}" for command in session.commands)
    assert not any(command == f"rm -f -- {newer}" for command in session.commands)


def test_harvest_rejects_symlink_local_directory_before_download(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    remote_path = f"{workdir}/cap20260615_130000.pcap"
    session = HarvestFakeSession([remote_path])
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == tmp_path:
            return True
        return original_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(ResourceLimitError, match="local harvest directory .* is a symlink"):
        adapter.harvest_rotated_slices(
            session,
            spec,
            handle,
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=None, max_total_bytes=None),
        )

    assert session.downloads == []
    assert not any(command.startswith("rm -f --") for command in session.commands)


def test_harvest_rejects_symlink_local_slice_before_download(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    remote_path = f"{workdir}/cap20260615_130000.pcap"
    existing = tmp_path / "existing.pcap"
    existing.write_bytes(b"old")
    session = HarvestFakeSession([remote_path])
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == existing:
            return True
        return original_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(ResourceLimitError, match="local harvest artifact .* is a symlink"):
        adapter.harvest_rotated_slices(
            session,
            spec,
            handle,
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=2, max_file_bytes=None, max_total_bytes=None),
        )

    assert session.downloads == []
    assert not any(command.startswith("rm -f --") for command in session.commands)


def test_harvest_counts_max_files_after_per_file_skips(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    older = f"{workdir}/cap20260615_130000.pcap"
    newer = f"{workdir}/cap20260615_130100.pcap"
    failures: list[str] = []
    (tmp_path / "cap20260615_125900.pcap").write_bytes(b"old")

    class _SizedHarvestSession(HarvestFakeSession):
        def stat_file_size(self, remote_path: str, **kwargs) -> int:
            del kwargs
            return {older: 99, newer: 1}[remote_path]

    session = _SizedHarvestSession([older, newer])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=2, max_file_bytes=10, max_total_bytes=None),
        failure_recorder=failures.append,
    )

    assert [path.name for path in downloaded] == ["cap20260615_130100.pcap"]
    assert session.downloads == [newer]
    assert len(failures) == 1
    assert failures[0].startswith(f"{older}: remote artifact {older} exceeded max_file_bytes=10")
    assert any(command == f"rm -f -- {newer}" for command in session.commands)
    assert not any(command == f"rm -f -- {older}" for command in session.commands)


def test_harvest_plumbs_timeout_and_max_bytes_to_download_and_remove(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    remote_path = f"{workdir}/cap20260615_130000.pcap"
    session = HarvestFakeSession([remote_path])
    transfer_limits = TransferLimits(max_bytes_per_second=2048)

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=123, max_total_bytes=None),
        transfer_limits=transfer_limits,
        timeout=7.5,
    )

    assert [path.name for path in downloaded] == ["cap20260615_130000.pcap"]
    assert session.download_kwargs == [{"timeout": 7.5, "max_bytes": 123, "transfer_limits": transfer_limits}]
    remove_kwargs = [
        kwargs
        for command, kwargs in zip(session.commands, session.command_kwargs, strict=True)
        if command.startswith("rm -f --")
    ]
    assert remove_kwargs == [{"check": True, "timeout": 7.5}]


def test_harvest_plumbs_explicit_unlimited_transfer_limits_to_download(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    remote_path = f"{workdir}/cap20260615_130000.pcap"
    session = HarvestFakeSession([remote_path])
    transfer_limits = TransferLimits()

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        transfer_limits=transfer_limits,
    )

    assert [path.name for path in downloaded] == ["cap20260615_130000.pcap"]
    assert session.download_kwargs == [{"timeout": None, "transfer_limits": transfer_limits}]


def test_harvest_omits_unset_transfer_limits_from_download(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    remote_path = f"{workdir}/cap20260615_130000.pcap"
    session = HarvestFakeSession([remote_path])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
    )

    assert [path.name for path in downloaded] == ["cap20260615_130000.pcap"]
    assert session.download_kwargs == [{"timeout": None}]


def test_harvest_enforces_max_files_without_remote_stat(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    older = f"{workdir}/cap20260615_130000.pcap"
    newer = f"{workdir}/cap20260615_130100.pcap"
    failures: list[str] = []
    session = HarvestFakeSession([older, newer])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=100, max_total_bytes=None),
        failure_recorder=failures.append,
    )

    assert [path.name for path in downloaded] == ["cap20260615_130000.pcap"]
    assert session.downloads == [older]
    assert any(failure.startswith("harvest listing: artifact collection exceeded max_files=1") for failure in failures)
    assert any(command == f"rm -f -- {older}" for command in session.commands)
    assert not any(command == f"rm -f -- {newer}" for command in session.commands)


def test_harvest_enforces_max_file_bytes_after_download_without_remote_stat(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    remote_path = f"{workdir}/cap20260615_130000.pcap"
    failures: list[str] = []
    session = HarvestFakeSession([remote_path])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=3, max_total_bytes=None),
        failure_recorder=failures.append,
    )

    assert downloaded == ()
    assert session.downloads == [remote_path]
    assert failures == [f"{remote_path}: remote artifact {remote_path} exceeded max_file_bytes=3"]
    assert not any(command == f"rm -f -- {remote_path}" for command in session.commands)
    assert not (tmp_path / "cap20260615_130000.pcap").exists()


def test_harvest_enforces_max_total_bytes_after_download_with_stale_remote_stat(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    remote_path = f"{workdir}/cap20260615_130000.pcap"
    failures: list[str] = []

    class _StaleSizedHarvestSession(HarvestFakeSession):
        def stat_file_size(self, remote_path: str, **kwargs) -> int:
            del remote_path, kwargs
            return 1

        def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
            local_path = Path(local_path)
            local_path.parent.mkdir(parents=True, exist_ok=True)
            local_path.write_bytes(b"pcap-data")
            self.downloads.append(remote_path)
            self.download_kwargs.append(kwargs)
            return local_path

    session = _StaleSizedHarvestSession([remote_path])

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=5),
        failure_recorder=failures.append,
    )

    assert downloaded == ()
    assert session.downloads == [remote_path]
    assert failures == [f"{remote_path}: artifact collection exceeded max_total_bytes=5"]
    assert not any(command == f"rm -f -- {remote_path}" for command in session.commands)
    assert not (tmp_path / "cap20260615_130000.pcap").exists()


def test_harvest_skips_slice_on_transport_error_and_keeps_harvesting(tmp_path: Path) -> None:
    # A transient SFTP/transport failure (paramiko.SSHException / EOFError) is NOT an OSError, but it
    # must still skip only the affected slice -- not abort the whole entry's harvest -- so a momentary
    # connection blip cannot head-of-line-block disk reclamation for the newer, healthy slices.
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    older = f"{workdir}/cap20260615_130000.pcap"
    newer = f"{workdir}/cap20260615_130100.pcap"

    class _TransportBlipSession(HarvestFakeSession):
        def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
            if remote_path == older:
                raise paramiko.SSHException("transient SFTP read error")
            return super().download(remote_path, local_path, **kwargs)

    session = _TransportBlipSession([older, newer])

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path)

    assert [path.name for path in downloaded] == ["cap20260615_130100.pcap"]
    assert session.downloads == [newer]
    rm_commands = [command for command in session.commands if command.startswith("rm -f --")]
    assert rm_commands == [f"rm -f -- {newer}"]


def _least_privilege_count_rotated_spec() -> TcpdumpSpec:
    # Size+count rotation (-C -W) with a non-templated name: tcpdump cycles a fixed set of numeric
    # leaf names (cap.pcap0, cap.pcap1, ...) and reuses them on wrap.
    return TcpdumpSpec(
        interface="eth0",
        rotation_file_size_mb=1,
        rotation_file_count=3,
        output_filename="cap.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )


def test_harvest_rejects_incremental_cyclic_count_rotation(tmp_path: Path) -> None:
    # Size+count rotation reuses leaf names while tcpdump is running. A listed old path can wrap back
    # into the active file before removal, so incremental harvest fails closed instead of deleting it.
    adapter = TcpdumpAdapter()
    spec = _least_privilege_count_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    slice_path = f"{workdir}/cap.pcap0"
    failures: list[str] = []

    downloaded = adapter.harvest_rotated_slices(
        HarvestFakeSession([slice_path]),
        spec,
        handle,
        tmp_path,
        failure_recorder=failures.append,
    )

    assert downloaded == ()
    assert failures == [
        "incremental harvest is unsafe for wrapping tcpdump size/count rotation; stop and collect instead"
    ]


def test_harvest_raises_resource_limit_for_cyclic_count_rotation_without_recorder(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = _least_privilege_count_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)

    with pytest.raises(ResourceLimitError, match="wrapping tcpdump size/count rotation"):
        adapter.harvest_rotated_slices(
            HarvestFakeSession([f"{workdir}/cap.pcap0"]),
            spec,
            handle,
            tmp_path,
        )


@pytest.mark.parametrize("output_filename", ("cap.pcap", "cap-%M.pcap", "cap-%S.pcap"))
def test_harvest_rejects_incremental_repeating_timed_rotation_names(
    output_filename: str,
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=1,
        output_filename=output_filename,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    session = HarvestFakeSession([f"{workdir}/cap.pcap"])
    failures: list[str] = []

    downloaded = adapter.harvest_rotated_slices(
        session,
        spec,
        handle,
        tmp_path,
        failure_recorder=failures.append,
    )

    assert downloaded == ()
    assert session.downloads == []
    assert session.commands == []
    assert failures == [
        "incremental harvest is unsafe for timed tcpdump rotation names that can repeat; "
        "use a full date-time template or stop and collect instead"
    ]


def test_harvest_raises_resource_limit_for_repeating_timed_rotation_without_recorder(
    tmp_path: Path,
) -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=1,
        output_filename="cap-%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)

    with pytest.raises(ResourceLimitError, match="timed tcpdump rotation names that can repeat"):
        adapter.harvest_rotated_slices(
            HarvestFakeSession([f"{workdir}/cap-00.pcap"]),
            spec,
            handle,
            tmp_path,
        )


def test_harvest_with_keep_open_false_plumbs_flag_and_downloads_listing(tmp_path: Path) -> None:
    # keep_open_slice=False is the final-sweep path. This covers the Python plumbing only: the flag
    # reaches the listing as keep_open=0 and every listed slice is downloaded+removed. The actual
    # newest-mtime-skip semantics (keep_open=0 *includes* the in-progress slice) are owned by the
    # POSIX shell test test_harvest_listing_keep_open_false_includes_newest, which runs the real
    # script with real mtimes; HarvestFakeSession deliberately returns the listing verbatim.
    adapter = TcpdumpAdapter()
    spec = _least_privilege_rotated_spec()
    workdir = "/tmp/wirestride/job"
    handle = _harvest_handle(adapter, spec, workdir)
    newest = f"{workdir}/cap20260615_130500.pcap"
    session = HarvestFakeSession([newest])

    downloaded = adapter.harvest_rotated_slices(session, spec, handle, tmp_path, keep_open_slice=False)

    listing_cmd = next(command for command in session.commands if "keep_open=" in command)
    assert "keep_open=0" in listing_cmd
    assert [path.name for path in downloaded] == ["cap20260615_130500.pcap"]
    assert session.downloads == [newest]
    assert any(command == f"rm -f -- {newest}" for command in session.commands)


def test_tcpdump_preflight_accepts_tcpdump_only_sudoers() -> None:
    # A host whose sudoers grants only `sudo tcpdump` must pass preflight on the least-privilege
    # path: it probes `sudo -n -- tcpdump --version` and never gates on generic `sudo -n true`.
    spec = _least_privilege_rotated_spec()
    session = FakeSession({})  # default exit code 0 -> the tcpdump --version probe succeeds

    TcpdumpAdapter().preflight(session, spec)

    assert any("tcpdump --version" in command for command in session.commands)
    assert all("sudo -n true" not in command for command in session.commands)


def test_tcpdump_preflight_rejects_drop_user_not_matching_ssh_user() -> None:
    # privilege_drop_user must be the SSH connection user; otherwise tcpdump can't write the
    # workdir and the unprivileged stop/collect would fail at runtime.
    spec = _least_privilege_rotated_spec()  # privilege_drop_user="hopper"
    session = FakeSession({})
    session.target_user = "someone-else"

    with pytest.raises(ToolPreflightError, match="must equal the SSH connection user"):
        TcpdumpAdapter().preflight(session, spec)


def test_tcpdump_harvest_skips_non_least_privilege_specs(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=False,
    )
    handle = _harvest_handle(adapter, spec, "/tmp/wirestride/job")
    session = HarvestFakeSession([])

    assert adapter.harvest_rotated_slices(session, spec, handle, tmp_path) == ()
    assert session.commands == []


def test_tcpdump_harvest_skips_single_file_drop_spec(tmp_path: Path) -> None:
    # A privilege_drop_user spec without rotation produces one savefile, not harvestable slices.
    # The has_rotated_output guard must short-circuit before listing anything on the sensor.
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        output_filename="single.pcap",
        timeout=30.0,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )
    handle = _harvest_handle(adapter, spec, "/tmp/wirestride/job")
    session = HarvestFakeSession([])

    assert adapter.harvest_rotated_slices(session, spec, handle, tmp_path) == ()
    assert session.commands == []


def test_tcpdump_requires_trusted_stage_context_false_for_drop_spec() -> None:
    # The least-privilege drop path collects individual user-owned slices, never a root-staged
    # capture.tar.gz, so it needs no trusted (privileged) stage context. This is what lets the
    # guardian collect after the owner dies; assert it directly instead of only via the slow
    # supervision integration test.
    assert TcpdumpAdapter().requires_trusted_stage_context(_least_privilege_rotated_spec()) is False


def test_tcpdump_instance_hooks_require_trusted_context() -> None:
    def _hook(*_args: object, **_kwargs: object) -> None:
        return None

    base_spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    rotated_spec = _least_privilege_rotated_spec()

    stage_adapter = TcpdumpAdapter()
    assert stage_adapter.requires_trusted_stage_context(base_spec) is False
    stage_adapter.stage_artifacts = _hook
    assert stage_adapter.requires_trusted_stage_context(base_spec) is True

    cleanup_adapter = TcpdumpAdapter()
    assert cleanup_adapter.requires_trusted_cleanup_context(base_spec) is False
    cleanup_adapter.cleanup_artifacts = _hook
    assert cleanup_adapter.requires_trusted_cleanup_context(base_spec) is True

    harvest_adapter = TcpdumpAdapter()
    assert harvest_adapter.requires_trusted_harvest_context(rotated_spec) is False
    harvest_adapter.harvest_rotated_slices = _hook
    assert harvest_adapter.requires_trusted_harvest_context(rotated_spec) is True

    final_collect_adapter = TcpdumpAdapter()
    assert final_collect_adapter.requires_trusted_final_collect_context(base_spec) is False
    final_collect_adapter.final_collect_skip_remote_path = _hook
    assert final_collect_adapter.requires_trusted_final_collect_context(base_spec) is True


def test_tcpdump_adapter_uses_lifecycle_privilege_for_remote_output_dir() -> None:
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        output_filename="capture.pcap",
        remote_output_dir="/tmp/recording/RCD",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )
    session = FakeSession({})

    TcpdumpAdapter().prepare_remote_assets(session, spec, "/tmp/job")

    assert len(session.commands) == 1
    assert "sudo -n sh -c" not in session.commands[0]
    assert 'if [ -L "$current" ]; then' in session.commands[0]
    assert 'if [ -L "$output" ]; then' in session.commands[0]
    assert 'chmod 0700 -- "$dir"' in session.commands[0]


def test_tcpdump_cleanup_recomputes_remote_output_artifacts_from_spec() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/wirestride/job",
        pid_path="/tmp/wirestride/job/job.pid",
        child_pid_path="/tmp/wirestride/job/child.pid",
        exit_path="/tmp/wirestride/job/job.exit",
        stdout_path="/tmp/wirestride/job/stdout.log",
        stderr_path="/tmp/wirestride/job/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/etc/passwd"),),
    )
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        sudo=False,
    )
    session = FakeSession({})

    TcpdumpAdapter().cleanup_artifacts(session, spec, handle, handle.artifact_manifest)

    assert session.commands == ["rm -f -- /tmp/recording/RCD/capture.pcap"]
    assert session.command_kwargs == [{"check": True}]


def test_tcpdump_lifecycle_remote_output_cleanup_stays_unprivileged() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/wirestride/job",
        pid_path="/tmp/wirestride/job/job.pid",
        child_pid_path="/tmp/wirestride/job/child.pid",
        exit_path="/tmp/wirestride/job/job.exit",
        stdout_path="/tmp/wirestride/job/stdout.log",
        stderr_path="/tmp/wirestride/job/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/etc/passwd"),),
    )
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    session = FakeSession({})

    TcpdumpAdapter().cleanup_artifacts(session, spec, handle, handle.artifact_manifest)

    assert session.commands == ["rm -f -- /tmp/recording/RCD/capture.pcap"]
    assert "sudo" not in session.commands[0]
    assert session.command_kwargs == [{"check": True}]


def test_tcpdump_attached_su_login_uses_privileged_capture_dir() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/wirestride/job",
        pid_path="/tmp/wirestride/job/job.pid",
        child_pid_path="/tmp/wirestride/job/child.pid",
        exit_path="/tmp/wirestride/job/job.exit",
        stdout_path="/tmp/wirestride/job/stdout.log",
        stderr_path="/tmp/wirestride/job/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/etc/passwd"),),
    )
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        sudo=False,
        su_user="root",
        su_password="topsecret",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
    )
    session = FakeSession({})

    TcpdumpAdapter().prepare_remote_assets(session, spec, handle.remote_workdir)
    TcpdumpAdapter().cleanup_artifacts(session, spec, handle, handle.artifact_manifest)

    assert len(session.commands) == 2
    assert "/tmp/wirestride-captures/tmp_wirestride_job-" in session.commands[0]
    assert "/tcpdump" in session.commands[0]
    assert 'chmod 0700 -- "$dir"' in session.commands[0]
    assert "rm -rf -- /tmp/wirestride-captures/tmp_wirestride_job-" in session.commands[1]
    assert "/tcpdump" in session.commands[1]
    assert "rmdir -- /tmp/wirestride-captures/tmp_wirestride_job-" in session.commands[1]
    assert "2>/dev/null || true" in session.commands[1]
    assert all(kwargs.get("stdin_data") == "topsecret\n" for kwargs in session.command_kwargs)


def test_dumpcap_adapter_builds_ring_buffer_command() -> None:
    spec = DumpcapSpec(
        interfaces=("eth0", "eth1"),
        capture_filter="port 53",
        snaplen=96,
        packet_count=100,
        rotation_file_size_mb=8,
        rotation_file_count=4,
        promiscuous=False,
    )

    command = DumpcapAdapter().build_command(spec, "/tmp/job")

    assert command.argv == (
        "dumpcap",
        "-f",
        "port 53",
        "-s",
        "96",
        "-c",
        "100",
        "-p",
        "-i",
        "eth0",
        "-i",
        "eth1",
        "-w",
        "/tmp/job/dumpcap-ring/capture.pcapng",
        "-b",
        "filesize:8000",
        "-b",
        "files:4",
    )
    pattern = command.expected_artifacts[0].remote_glob
    assert pattern is not None and fnmatchcase("/tmp/job/dumpcap-ring/capture_00001_20261212102030.pcapng", pattern)


@pytest.mark.parametrize("options", [{"capture_filter": "port 53"}, {"snaplen": 0}, {"promiscuous": False}])
def test_dumpcap_scopes_each_capture_setting_to_all_interfaces(options) -> None:
    spec = DumpcapSpec(interfaces=("first", "second"), packet_count=1, **options)
    argv = DumpcapAdapter().build_command(spec, "/tmp/job").argv
    expected_flag = {"capture_filter": "-f", "snaplen": "-s", "promiscuous": "-p"}[next(iter(options))]
    assert argv.index(expected_flag) < argv.index("-i")


def test_dumpcap_sudo_lifecycle_rotation_uses_root_owned_capture_dir_and_stages() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job",
        route=route,
        tool="dumpcap",
        remote_workdir="/tmp/job",
        pid_path="/tmp/job/job.pid",
        child_pid_path="/tmp/job/child.pid",
        exit_path="/tmp/job/job.exit",
        stdout_path="/tmp/job/stdout.log",
        stderr_path="/tmp/job/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(),
    )
    spec = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        rotation_file_size_mb=1,
        rotation_file_count=2,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    adapter = DumpcapAdapter()
    session = FakeSession({})

    adapter.prepare_remote_assets(session, spec, handle.remote_workdir)
    command = adapter.build_command(spec, handle.remote_workdir)
    staged = adapter.stage_artifacts(session, spec, handle)
    adapter.cleanup_artifacts(session, spec, handle, command.expected_artifacts)

    assert command.sudo is True
    output_path = command.argv[command.argv.index("-w") + 1]
    output_dir = capture_output_dir(output_path)
    job_dir = output_dir.rsplit("/", 1)[0]
    assert output_path.startswith("/tmp/wirestride-captures/tmp_job-")
    assert output_path.endswith("/dumpcap/capture.pcapng")
    assert fnmatchcase(f"{output_dir}/capture_00001_20261212102030.pcapng", command.expected_artifacts[0].remote_glob)
    assert staged is not None
    assert staged[0].remote_path is not None
    assert staged[0].remote_path.startswith("/tmp/job/staged_")
    assert staged[0].remote_path.endswith("_0_capture/capture.tar.gz")
    assert any(output_dir in command_text for command_text in session.commands)
    assert any('ensure_dir "$job_dir" 0700' in command_text for command_text in session.commands)
    assert any('exec tar -czf - -- "$@"' in command_text for command_text in session.commands)
    assert any(f"rm -rf -- {output_dir}" in command_text for command_text in session.commands)
    assert any(f"rmdir -- {job_dir} 2>/dev/null || true" in command_text for command_text in session.commands)


@pytest.mark.parametrize(
    ("filename", "rotated"),
    [
        ("capture[1]?.pcapng", "capture[1]?_00001_20261212102030.pcapng"),
        ("capture.lab.pcapng", "capture.lab_00001_20261212102030.pcapng"),
        ("capture", "capture_00001_20261212102030"),
        (".capture.pcapng", ".capture_00001_20261212102030.pcapng"),
        ("capture.pcapng.gz", "capture_00001_20261212102030.pcapng.gz"),
        ("capture.pcapng.gz", "capture.pcapng_00001_20261212102030.gz"),
    ],
)
def test_dumpcap_adapter_selects_numbered_ring_files(filename: str, rotated: str) -> None:
    spec = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        rotation_file_size_mb=8,
        output_filename=filename,
    )

    adapter = DumpcapAdapter()
    session = FakeSession({})
    adapter.prepare_remote_assets(session, spec, "/tmp/[job]")
    command = adapter.build_command(spec, "/tmp/[job]")
    directory = command.argv[command.argv.index("-w") + 1].rsplit("/", 1)[0]
    pattern = command.expected_artifacts[0].remote_glob
    assert pattern is not None
    assert fnmatchcase(f"{directory}/{rotated}", pattern)
    assert not fnmatchcase(f"{directory}/{filename}", pattern)
    assert not fnmatchcase(f"{directory}/{rotated}.bak", pattern)
    assert not fnmatchcase(f"{directory}/{rotated}".replace("[job]", "j"), pattern)
    assert directory == "/tmp/[job]/dumpcap-ring"
    assert session.commands == ["mkdir -m 0700 -- '/tmp/[job]/dumpcap-ring'"]


@pytest.mark.parametrize("filename", [".pcapng", ".pcapng.gz"])
def test_rotated_dumpcap_rejects_empty_stem_before_command_dispatch(filename: str) -> None:
    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, rotation_file_size_mb=8, output_filename=filename)
    with pytest.raises(RouteValidationError, match="non-empty filename stem"):
        DumpcapAdapter().build_command(spec, "/tmp/job")


@pytest.mark.parametrize("extra_args", [("--compress-type", "gzip"), ("--compress-type=gzip",), ("--comp", "gzip")])
def test_dumpcap_rejects_legacy_async_gzip_on_unlimited_rings(extra_args: tuple[str, ...]) -> None:
    with pytest.raises(RouteValidationError, match="gzip with size rotation requires rotation_file_count"):
        DumpcapSpec(interfaces=("eth0",), packet_count=1, rotation_file_size_mb=8, extra_args=extra_args)


@pytest.mark.parametrize(
    ("size", "count", "extra_args"),
    [
        (8, None, ("--compress-type=none",)),
        (8, None, ("--compress-type", "none")),
        (8, None, ("--capture-comment=--compress-type=gzip",)),
        (8, 2, ("--compress-type=gzip",)),
        (None, None, ("--compress-type", "gzip")),
    ],
)
def test_dumpcap_keeps_collectable_compression_modes(
    size: int | None, count: int | None, extra_args: tuple[str, ...]
) -> None:
    spec = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        rotation_file_size_mb=size,
        rotation_file_count=count,
        extra_args=extra_args,
    )
    command = DumpcapAdapter().build_command(spec, "/tmp/job")
    offset = command.argv.index(extra_args[0])
    assert tuple(command.argv[offset : offset + len(extra_args)]) == extra_args
    assert [artifact.name for artifact in command.expected_artifacts] == ["capture"]


def test_dumpcap_requires_trusted_cleanup_context_only_for_privileged_output_dir() -> None:
    adapter = DumpcapAdapter()
    privileged_output_dir = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        rotation_file_size_mb=8,
        sudo=True,
    )
    privileged_capture_only = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        sudo=True,
    )
    unprivileged = DumpcapSpec(interfaces=("eth0",), packet_count=1)

    # Only a privileged output dir leaves remote state cleanup needs trusted live context.
    assert adapter.requires_trusted_cleanup_context(privileged_output_dir) is True
    # A privileged capture whose output stays in the runner workdir cleans up nothing, so a
    # restored handle may collect/clean it without live start context.
    assert adapter.requires_trusted_cleanup_context(privileged_capture_only) is False
    assert adapter.requires_trusted_cleanup_context(unprivileged) is False


def test_dumpcap_instance_hooks_require_trusted_context() -> None:
    def _hook(*_args: object, **_kwargs: object) -> None:
        return None

    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False)

    stage_adapter = DumpcapAdapter()
    assert stage_adapter.requires_trusted_stage_context(spec) is False
    stage_adapter.stage_artifacts = _hook
    assert stage_adapter.requires_trusted_stage_context(spec) is True

    cleanup_adapter = DumpcapAdapter()
    assert cleanup_adapter.requires_trusted_cleanup_context(spec) is False
    cleanup_adapter.cleanup_artifacts = _hook
    assert cleanup_adapter.requires_trusted_cleanup_context(spec) is True


def test_dumpcap_adapter_sets_user_readable_umask_for_private_sudo_command_only_output_dir() -> None:
    spec = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    command = DumpcapAdapter().build_command(spec, "/tmp/job")

    assert command.sudo is False
    assert command.umask is None
    assert command.expected_artifacts[0].remote_path == "/tmp/job/capture.pcapng"
    assert 'if [ -L "$out" ]; then' in command.argv[2]
    assert 'rm -f -- "$out"' in command.argv[2]
    assert "sudo -n -- dumpcap -i eth0 -w - -c 1" in command.argv[2]
    assert ' > "$out"' in command.argv[2]


def test_dumpcap_adapter_prepares_privileged_output_directory() -> None:
    session = FakeSession({})
    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=True)
    adapter = DumpcapAdapter()

    adapter.prepare_remote_assets(session, spec, "/tmp/job")
    command = adapter.build_command(spec, "/tmp/job")

    assert session.commands == []
    assert command.sudo is False
    assert command.argv[:2] == ("sh", "-c")
    assert "sudo -n -- dumpcap -i eth0 -w - -c 1" in command.argv[2]
    assert ' > "$out"' in command.argv[2]
    assert command.argv[-1] == "/tmp/job/capture.pcapng"
    assert command.expected_artifacts[0].remote_path == "/tmp/job/capture.pcapng"


def test_dumpcap_adapter_provisions_nothing_for_unprivileged_capture() -> None:
    session = FakeSession({})
    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False)
    adapter = DumpcapAdapter()

    adapter.prepare_remote_assets(session, spec, "/tmp/job")
    command = adapter.build_command(spec, "/tmp/job")

    # A non-privileged dumpcap capture writes straight into the runner-created workdir, so
    # prepare_remote_assets must provision nothing on the remote.
    assert session.commands == []
    assert command.expected_artifacts[0].remote_path == "/tmp/job/capture.pcapng"


def test_dumpcap_adapter_opens_privileged_output_directory_for_sudo_command_only() -> None:
    session = FakeSession({})
    spec = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    adapter = DumpcapAdapter()

    adapter.prepare_remote_assets(session, spec, "/tmp/job")

    assert session.commands == []


def test_dumpcap_restored_unprivileged_collect_does_not_require_trusted_stage_context() -> None:
    assert (
        DumpcapAdapter().requires_trusted_stage_context(
            DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False)
        )
        is False
    )


def test_tcpdump_preflight_rejects_missing_tool_without_sudo() -> None:
    session = FakeSession({"tcpdump --version >/dev/null 2>&1": 1})

    with pytest.raises(ToolPreflightError, match="without privilege escalation"):
        TcpdumpAdapter().preflight(session, TcpdumpSpec(interface="eth0", packet_count=1, sudo=False))

    assert_no_unprivileged_tcpdump_lookup(session)


def test_tcpdump_preflight_accepts_passwordless_sudo_tool_lookup() -> None:
    session = FakeSession(
        {
            "command -v sudo >/dev/null 2>&1": 0,
            "sudo -n -- tcpdump --version >/dev/null 2>&1": 0,
        }
    )

    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    TcpdumpAdapter().preflight(session, spec)

    assert session.commands == ["sudo -n -- tcpdump --version >/dev/null 2>&1"]
    assert session.command_kwargs == [{"get_pty": True}]
    assert_no_unprivileged_tcpdump_probe(session)


def test_tcpdump_preflight_sudo_lifecycle_checks_shell_privilege_and_tool() -> None:
    session = FakeSession(
        {
            "command -v sudo >/dev/null 2>&1": 0,
            "sudo -n true >/dev/null 2>&1": 0,
            "sudo -n -- tcpdump --version >/dev/null 2>&1": 0,
        }
    )
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )

    TcpdumpAdapter().preflight(session, spec)

    assert session.commands == [
        "command -v sudo >/dev/null 2>&1",
        "sudo -n true >/dev/null 2>&1",
        "sudo -n -- tcpdump --version >/dev/null 2>&1",
    ]


def test_tcpdump_preflight_rejects_passwordless_sudo_tool_lookup_failure() -> None:
    session = FakeSession(
        {
            "command -v sudo >/dev/null 2>&1": 0,
            "sudo -n -- tcpdump --version >/dev/null 2>&1": 1,
        }
    )

    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    with pytest.raises(ToolPreflightError, match="passwordless sudo"):
        TcpdumpAdapter().preflight(session, spec)

    assert session.commands == ["sudo -n -- tcpdump --version >/dev/null 2>&1"]
    assert session.command_kwargs == [{"get_pty": True}]
    assert_no_unprivileged_tcpdump_probe(session)


def test_preflight_requires_sudo_when_enabled() -> None:
    session = FakeSession(
        {
            "command -v dumpcap >/dev/null 2>&1": 0,
            "command -v sudo >/dev/null 2>&1": 0,
            "sudo -n true >/dev/null 2>&1": 1,
        }
    )

    with pytest.raises(ToolPreflightError):
        DumpcapAdapter().preflight(session, DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=True))


def test_dumpcap_preflight_sudo_command_only_checks_tool_not_shell_lifecycle() -> None:
    session = FakeSession({"sudo -n -- dumpcap --version >/dev/null 2>&1": 0})
    spec = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    DumpcapAdapter().preflight(session, spec)

    assert session.commands == ["sudo -n -- dumpcap --version >/dev/null 2>&1"]
    assert session.command_kwargs == [{"get_pty": True}]


def test_preflight_accepts_password_backed_sudo() -> None:
    session = FakeSession(
        {
            "command -v sudo >/dev/null 2>&1": 0,
            "sudo -k >/dev/null 2>&1 || true": 0,
        }
    )

    TcpdumpAdapter().preflight(
        session,
        TcpdumpSpec(interface="eth0", packet_count=1, sudo=True, sudo_password="topsecret"),
    )

    password_command = session.commands[-1]
    assert password_command == 'sudo -S -p "" -- tcpdump --version >/dev/null 2>&1'
    assert session.command_kwargs[-1]["stdin_data"] == "topsecret\n"
    assert "environment" not in session.command_kwargs[-1]
    assert_no_unprivileged_tcpdump_probe(session)


def test_preflight_rejects_password_backed_sudo_tool_lookup_failure() -> None:
    session = FakeSession(
        {
            'sudo -S -p "" -- tcpdump --version >/dev/null 2>&1': 1,
            "sudo -k >/dev/null 2>&1 || true": 0,
        }
    )

    with pytest.raises(ToolPreflightError, match="password-backed sudo"):
        TcpdumpAdapter().preflight(
            session,
            TcpdumpSpec(interface="eth0", packet_count=1, sudo=True, sudo_password="topsecret"),
        )

    assert session.commands[-1] == 'sudo -S -p "" -- tcpdump --version >/dev/null 2>&1'
    assert session.command_kwargs[-1]["stdin_data"] == "topsecret\n"
    assert_no_unprivileged_tcpdump_probe(session)


def test_preflight_accepts_password_backed_su() -> None:
    session = FakeSession(
        {
            "command -v su >/dev/null 2>&1": 0,
        }
    )

    TcpdumpAdapter().preflight(
        session,
        TcpdumpSpec(interface="eth0", packet_count=1, sudo=False, su_user="root", su_password="topsecret"),
    )

    assert any('exec su "$1" -c "$2"' in command for command in session.commands)
    assert any("tcpdump --version >/dev/null 2>&1" in command for command in session.commands)
    assert_no_unprivileged_tcpdump_probe(session)
    assert session.command_kwargs[-1]["stdin_data"] == "topsecret\n"
    assert "get_pty" not in session.command_kwargs[-1]


def test_preflight_rejects_password_backed_su_tool_lookup_failure() -> None:
    command = su_sh_c("tcpdump --version >/dev/null 2>&1", user="root")
    session = FakeSession({command: 1})

    with pytest.raises(ToolPreflightError, match="password-backed su"):
        TcpdumpAdapter().preflight(
            session,
            TcpdumpSpec(interface="eth0", packet_count=1, sudo=False, su_user="root", su_password="topsecret"),
        )

    assert session.commands == [command]
    assert session.command_kwargs[-1]["stdin_data"] == "topsecret\n"
    assert_no_unprivileged_tcpdump_probe(session)


def test_dumpcap_preflight_accepts_password_backed_su() -> None:
    session = FakeSession(
        {
            "command -v dumpcap >/dev/null 2>&1": 0,
            "command -v su >/dev/null 2>&1": 0,
        }
    )

    DumpcapAdapter().preflight(
        session,
        DumpcapSpec(interfaces=("eth0",), packet_count=1, su_user="root", su_password="topsecret"),
    )

    assert any('exec su "$1" -c "$2"' in command for command in session.commands)
    assert any("dumpcap --version >/dev/null 2>&1" in command for command in session.commands)
    assert session.command_kwargs[-1]["stdin_data"] == "topsecret\n"
    assert "get_pty" not in session.command_kwargs[-1]


def test_dumpcap_preflight_rejects_password_backed_su_tool_lookup_failure() -> None:
    command = 'sh -c \'exec su "$1" -c "$2"\' -- root \'dumpcap --version >/dev/null 2>&1\''
    session = FakeSession(
        {
            "command -v su >/dev/null 2>&1": 0,
            command: 1,
        }
    )

    with pytest.raises(ToolPreflightError, match="password-backed su"):
        DumpcapAdapter().preflight(
            session,
            DumpcapSpec(interfaces=("eth0",), packet_count=1, su_user="root", su_password="topsecret"),
        )

    assert session.commands == [
        "command -v su >/dev/null 2>&1",
        'sh -c \'exec su "$1" -c "$2"\' -- root \'true >/dev/null 2>&1\'',
        command,
    ]
    assert session.command_kwargs[-1]["stdin_data"] == "topsecret\n"


def test_script_adapter_uploads_and_materializes_relative_artifacts(tmp_path: Path) -> None:
    session = FakeSession({})
    local_script = tmp_path / "test.sh"
    local_script.write_text("#!/bin/sh\necho ok > \"$WIRESTRIDE_WORKDIR/output.txt\"\n", encoding="utf-8")
    spec = ScriptSpec(
        local_path=local_script,
        interaction=InteractionSpec.from_inputs(["go"]),
        expected_artifacts=(ArtifactSpec(name="output", remote_path="output.txt"),),
    )
    adapter = ScriptAdapter()

    adapter.prepare_remote_assets(session, spec, "/tmp/job")
    command = adapter.build_command(spec, "/tmp/job")

    assert "/tmp/job/script.sh" in session.uploads
    assert command.argv == ("/bin/sh", "/tmp/job/script.sh")
    assert command.cwd == "/tmp/job"
    assert command.env["WIRESTRIDE_WORKDIR"] == "/tmp/job"
    assert command.interaction == InteractionSpec.from_inputs(["go"])
    assert command.expected_artifacts[0].remote_path == "/tmp/job/output.txt"


def test_script_adapter_preserves_su_fields() -> None:
    session = FakeSession({})
    spec = ScriptSpec(
        content="#!/bin/sh\nexit 0\n",
        su_user="root",
        su_password="topsecret",
    )
    adapter = ScriptAdapter()

    adapter.prepare_remote_assets(session, spec, "/tmp/job")
    command = adapter.build_command(spec, "/tmp/job")

    assert command.su_user == "root"
    assert command.su_password == "topsecret"


def test_script_adapter_preserves_absolute_posix_artifacts() -> None:
    adapter = ScriptAdapter()
    spec = ScriptSpec(
        content="#!/bin/sh\nexit 0\n",
        expected_artifacts=(
            ArtifactSpec(name="absolute-file", remote_path="/tmp/out.txt"),
            ArtifactSpec(name="absolute-glob", remote_glob="/tmp/out-*"),
        ),
    )

    command = adapter.build_command(spec, "/tmp/job")

    assert command.expected_artifacts[0].remote_path == "/tmp/out.txt"
    assert command.expected_artifacts[1].remote_glob == "/tmp/out-*"


def test_script_adapter_stages_archive_artifacts_and_preserves_expected_artifacts() -> None:
    session = ArchiveFakeSession()
    spec = ScriptSpec(
        content="#!/bin/sh\nexit 0\n",
        expected_artifacts=(ArtifactSpec(name="summary", remote_path="summary.txt"),),
        archive_artifacts=(
            ArchiveArtifactSpec(name="results", remote_path="results", archive_name="results.tar.gz"),
            ArchiveArtifactSpec(name="logs", remote_path="/var/tmp/logs"),
        ),
    )

    staged = ScriptAdapter().stage_artifacts(session, spec, make_script_handle())

    assert staged == (
        ArtifactSpec(name="summary", remote_path="/tmp/job-1/summary.txt"),
        staged[1],
        staged[2],
    )
    assert staged[1].remote_path is not None
    assert staged[1].remote_path.startswith("/tmp/job-1/.script_archives-")
    assert staged[1].remote_path.endswith("/0_results/results.tar.gz")
    assert staged[1].local_name == "results.tar.gz"
    assert staged[2].remote_path is not None
    assert staged[2].remote_path.startswith("/tmp/job-1/.script_archives-")
    assert staged[2].remote_path.endswith("/1_logs/logs.tar.gz")
    assert staged[2].local_name == "logs.tar.gz"
    assert any(
        "tar -czf - -C /tmp/job-1 -- results" in command
        and ".script_archives-" in command
        and "/0_results/results.tar.gz.tmp" in command
        for command in session.commands
    )
    assert all("chmod 0644" not in command for command in session.commands)
    assert any("chmod 0600" in command for command in session.commands)
    assert any(" -C /tmp/job-1 -- results" in command for command in session.commands)
    assert any(" -C /var/tmp -- logs" in command for command in session.commands)


def test_script_adapter_privates_privileged_archive_staging_dirs_and_writes() -> None:
    session = ArchiveFakeSession()
    spec = ScriptSpec(
        content="#!/bin/sh\nexit 0\n",
        sudo=True,
        archive_artifacts=(ArchiveArtifactSpec(name="results", remote_path="results"),),
    )

    ScriptAdapter().stage_artifacts(session, spec, make_script_handle())

    assert any("chmod 0700 -- /tmp/job-1/.script_archives-" in command for command in session.commands)
    sudo_command = next(command for command in session.commands if "sudo -n sh -c" in command)
    assert "umask 077" in sudo_command


def test_script_adapter_uses_per_collect_archive_roots_and_stable_local_names() -> None:
    spec = ScriptSpec(
        content="#!/bin/sh\nexit 0\n",
        expected_artifacts=(ArtifactSpec(name="preexisting", remote_path="out.tar.gz"),),
        archive_artifacts=(
            ArchiveArtifactSpec(name="results", remote_path="results", archive_name="out.tar.gz"),
            ArchiveArtifactSpec(name="logs", remote_path="logs", archive_name="out.tar.gz"),
        ),
    )
    adapter = ScriptAdapter()
    handle = make_script_handle()

    first = adapter.stage_artifacts(ArchiveFakeSession(), spec, handle)
    second = adapter.stage_artifacts(ArchiveFakeSession(), spec, handle)

    assert first[1].remote_path != second[1].remote_path
    assert [artifact.local_name for artifact in first] == [
        None,
        "0_results-out.tar.gz",
        "1_logs-out.tar.gz",
    ]
    assert [artifact.local_name for artifact in first] == [artifact.local_name for artifact in second]


def test_script_adapter_skips_missing_optional_archive_artifact() -> None:
    session = ArchiveFakeSession(missing_paths=("/tmp/job-1/optional",))
    spec = ScriptSpec(
        content="#!/bin/sh\nexit 0\n",
        archive_artifacts=(
            ArchiveArtifactSpec(name="optional", remote_path="optional", required=False),
        ),
    )

    staged = ScriptAdapter().stage_artifacts(session, spec, make_script_handle())

    assert len(staged) == 1
    assert staged[0].name == "optional"
    assert staged[0].remote_path is not None
    assert staged[0].remote_path.startswith("/tmp/job-1/.script_archives-")
    assert staged[0].remote_path.endswith("/0_optional/optional.tar.gz")
    assert staged[0].required is False
    assert staged[0].local_name == "optional.tar.gz"


def test_script_adapter_raises_for_missing_required_archive_artifact() -> None:
    session = ArchiveFakeSession(missing_paths=("/tmp/job-1/required",))
    spec = ScriptSpec(
        content="#!/bin/sh\nexit 0\n",
        archive_artifacts=(
            ArchiveArtifactSpec(name="required", remote_path="required"),
        ),
    )

    with pytest.raises(RemoteCommandError, match="archive source not found"):
        ScriptAdapter().stage_artifacts(session, spec, make_script_handle())


def test_script_adapter_raises_for_failed_archive_command() -> None:
    session = ArchiveFakeSession(failed_paths=("/tmp/job-1/results",))
    spec = ScriptSpec(
        content="#!/bin/sh\nexit 0\n",
        archive_artifacts=(
            ArchiveArtifactSpec(name="results", remote_path="results"),
        ),
    )

    with pytest.raises(RemoteCommandError, match="tar failed"):
        ScriptAdapter().stage_artifacts(session, spec, make_script_handle())


def test_script_adapter_uses_privilege_for_archive_artifacts() -> None:
    session = ArchiveFakeSession()
    spec = ScriptSpec(
        content="#!/bin/sh\nexit 0\n",
        sudo=True,
        sudo_password="secret",
        archive_artifacts=(
            ArchiveArtifactSpec(name="results", remote_path="results"),
        ),
    )

    staged = ScriptAdapter().stage_artifacts(session, spec, make_script_handle())

    assert staged
    assert "sudo -S" in session.commands[-1]
    assert "tar -czf -" in session.commands[-1]
    assert " > /tmp/job-1/.script_archives-" in session.commands[-1]
    assert "tar -czf /tmp/job-1/.script_archives/" not in session.commands[-1]
    assert session.command_kwargs[-1]["stdin_data"] == "secret\n"


def test_script_adapter_stages_non_root_su_archive_via_target_owned_redirect() -> None:
    session = ArchiveFakeSession()
    spec = ScriptSpec(
        content="#!/bin/sh\nexit 0\n",
        su_user="capture",
        su_password="secret",
        archive_artifacts=(
            ArchiveArtifactSpec(name="results", remote_path="results"),
        ),
    )

    staged = ScriptAdapter().stage_artifacts(session, spec, make_script_handle())

    assert staged == (
        staged[0],
    )
    assert staged[0].name == "results"
    assert staged[0].remote_path is not None
    assert staged[0].remote_path.startswith("/tmp/job-1/.script_archives-")
    assert staged[0].remote_path.endswith("/0_results/results.tar.gz")
    assert staged[0].local_name == "results.tar.gz"
    assert all("chmod 1777" not in command for command in session.commands)
    su_command = next(command for command in session.commands if 'exec su "$1" -c "$2"' in command)
    assert "tar -czf -" in su_command
    assert " > /tmp/job-1/.script_archives-" in su_command
    assert "tar -czf /tmp/job-1/.script_archives/" not in su_command
    assert session.command_kwargs[-1]["stdin_data"] == "secret\n"


def test_script_adapter_rejects_archive_sources_that_target_workdir_or_staging() -> None:
    session = ArchiveFakeSession()
    adapter = ScriptAdapter()
    handle = make_script_handle()

    with pytest.raises(RouteValidationError, match="runner workdir"):
        adapter.stage_artifacts(
            session,
            ScriptSpec(
                content="#!/bin/sh\nexit 0\n",
                archive_artifacts=(ArchiveArtifactSpec(name="workdir", remote_path="/tmp/job-1/"),),
            ),
            handle,
        )

    with pytest.raises(RouteValidationError, match="runner workdir"):
        adapter.stage_artifacts(
            session,
            ScriptSpec(
                content="#!/bin/sh\nexit 0\n",
                archive_artifacts=(ArchiveArtifactSpec(name="double-slash", remote_path="//tmp/job-1"),),
            ),
            handle,
        )

    with pytest.raises(RouteValidationError, match="archive staging"):
        adapter.stage_artifacts(
            session,
            ScriptSpec(
                content="#!/bin/sh\nexit 0\n",
                archive_artifacts=(ArchiveArtifactSpec(name="staging", remote_path="script_archives"),),
            ),
            handle,
        )


def test_script_adapter_rejects_privileged_nested_workdir_archive_sources() -> None:
    session = ArchiveFakeSession()
    adapter = ScriptAdapter()
    handle = make_script_handle()

    with pytest.raises(RouteValidationError, match="top-level workdir path"):
        adapter.stage_artifacts(
            session,
            ScriptSpec(
                content="#!/bin/sh\nexit 0\n",
                sudo=True,
                archive_artifacts=(ArchiveArtifactSpec(name="nested", remote_path="results/secret"),),
            ),
            handle,
        )

    staged = adapter.stage_artifacts(
        ArchiveFakeSession(),
        ScriptSpec(
            content="#!/bin/sh\nexit 0\n",
            archive_artifacts=(ArchiveArtifactSpec(name="nested", remote_path="results/secret"),),
        ),
        handle,
    )

    assert staged
    assert staged[0].remote_path is not None
    assert staged[0].remote_path.endswith("/0_nested/nested.tar.gz")


@pytest.mark.parametrize(
    ("adapter", "spec", "tool_name"),
    (
        (TcpdumpAdapter(), TcpdumpSpec(interface="eth0", packet_count=1, sudo=False), "tcpdump"),
        (DumpcapAdapter(), DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False), "dumpcap"),
    ),
)
def test_unprivileged_capture_stage_artifacts_is_direct_noop(adapter, spec, tool_name: str) -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool=tool_name,
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/etc/shadow"),),
    )
    session = FakeSession({})

    staged = adapter.stage_artifacts(session, spec, handle)

    assert staged is None
    assert session.commands == []


def test_tcpdump_adapter_stages_sudo_artifacts_into_user_readable_location() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(
            ArtifactSpec(name="capture", remote_path="/tmp/job-1/capture.pcap"),
            ArtifactSpec(name="rotated", remote_glob="/tmp/job-1/capture.pcap*"),
        ),
    )
    adapter = TcpdumpAdapter()
    session = FakeSession({})

    staged = adapter.stage_artifacts(
        session,
        TcpdumpSpec(interface="eth0", packet_count=1, sudo=True),
        handle,
    )

    assert staged is None
    assert session.commands == []


def test_capture_staging_rejects_symlink_source_before_privileged_copy() -> None:
    session = FakeSession({})

    stage_sudo_artifact_manifest(
        session,
        remote_workdir="/tmp/job-1",
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/tmp/job-1/capture.pcap"),),
    )

    sudo_command = next(command for command in session.commands if "sudo -n sh -c" in command)
    assert 'if [ -e "$artifact_root" ] || [ -L "$artifact_root" ]; then' in sudo_command
    assert 'if [ -L "$src" ]; then' in sudo_command
    assert 'if [ -L "$dst" ]; then' in sudo_command
    assert 'tmp=$(mktemp "$artifact_root/.staged.XXXXXX")' in sudo_command
    assert 'refusing symlink capture artifact' in sudo_command
    assert 'exec cat -- "$src"' in sudo_command
    assert '> "$tmp"' in sudo_command
    assert 'mv -f -- "$tmp" "$dst"' in sudo_command


def test_capture_staging_rejects_symlink_archive_destination_before_privileged_tar() -> None:
    session = FakeSession({})

    stage_sudo_artifact_manifest(
        session,
        remote_workdir="/tmp/job-1",
        artifact_manifest=(ArtifactSpec(name="capture", remote_glob="/tmp/job-1/capture.pcap*"),),
    )

    sudo_command = next(command for command in session.commands if "sudo -n sh -c" in command and "tar -czf" in command)
    assert 'if [ -e "$artifact_root" ] || [ -L "$artifact_root" ]; then' in sudo_command
    assert 'if [ -L "$archive" ]; then' in sudo_command
    assert 'refusing symlink archive artifact destination' in sudo_command
    assert 'tmp=$(mktemp "$artifact_root/.archive.XXXXXX")' in sudo_command
    assert "unset TAR_OPTIONS GZIP BZIP2 XZ_OPT ZSTD_CLEVEL" in sudo_command
    assert 'PATH="/usr/sbin:/usr/bin:/sbin:/bin"' in sudo_command
    assert 'if [ -L "$path" ]; then' in sudo_command
    assert 'refusing symlink archive artifact source' in sudo_command
    assert 'exec tar -czf - -- "$@"' in sudo_command
    assert '> "$tmp"' in sudo_command
    assert 'mv -f -- "$tmp" "$archive"' in sudo_command


def test_privileged_rotated_archive_download_enforces_archive_file_limit(tmp_path: Path) -> None:
    staged_manifest = stage_sudo_artifact_manifest(
        FakeSession({}),
        remote_workdir="/tmp/job-1",
        artifact_manifest=(ArtifactSpec(name="capture", remote_glob="/tmp/job-1/capture-*.pcap"),),
    )
    archive = staged_manifest[0]
    assert archive.remote_path is not None
    assert archive.remote_glob is None
    assert archive.local_name == "capture.tar.gz"

    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 10  # type: ignore[attr-defined]
    session.download = lambda remote_path, local_path: local_path  # type: ignore[attr-defined]

    with pytest.raises(ResourceLimitError, match="max_file_bytes=5"):
        session.download_artifacts(
            staged_manifest,
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=5, max_total_bytes=None),
        )


def test_capture_staging_required_glob_no_match_fails_instead_of_empty_archive() -> None:
    session = FakeSession({})

    stage_sudo_artifact_manifest(
        session,
        remote_workdir="/tmp/job-1",
        artifact_manifest=(ArtifactSpec(name="capture", remote_glob="/tmp/job-1/missing*.pcap", required=True),),
    )

    command = next(command for command in session.commands if "required glob artifact matched no files" in command)
    assert "exit 75" in command
    assert 'if [ "$required" = "1" ]; then' in command
    assert "exit 64" in command


def test_capture_staging_optional_glob_no_match_does_not_force_empty_archive() -> None:
    session = FakeSession({})

    staged = stage_sudo_artifact_manifest(
        session,
        remote_workdir="/tmp/job-1",
        artifact_manifest=(ArtifactSpec(name="capture", remote_glob="/tmp/job-1/missing*.pcap", required=False),),
    )

    command = next(command for command in session.commands if "required=0" in command)
    assert staged[0].required is False
    assert 'if [ "$required" = "1" ]; then' in command


def test_capture_staging_required_path_no_match_fails_instead_of_missing_download() -> None:
    session = FakeSession({})

    stage_sudo_artifact_manifest(
        session,
        remote_workdir="/tmp/job-1",
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/tmp/job-1/missing.pcap", required=True),),
    )

    command = next(command for command in session.commands if "required path artifact does not exist" in command)
    assert "exit 75" in command
    assert 'if [ "$required" = "1" ]; then' in command
    assert "exit 64" in command


def test_capture_staging_optional_path_no_match_does_not_fail_collection() -> None:
    session = FakeSession({})

    staged = stage_sudo_artifact_manifest(
        session,
        remote_workdir="/tmp/job-1",
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/tmp/job-1/missing.pcap", required=False),),
    )

    command = next(command for command in session.commands if "required=0" in command)
    assert staged[0].required is False
    assert 'if [ "$status" -eq 75 ]; then' in command
    assert 'if [ "$required" = "1" ]; then' in command


def test_capture_staging_uses_unique_directory_on_each_collect() -> None:
    session = FakeSession({})
    artifact_manifest = (ArtifactSpec(name="capture", remote_path="/tmp/job-1/capture.pcap"),)

    first = stage_sudo_artifact_manifest(
        session,
        remote_workdir="/tmp/job-1",
        artifact_manifest=artifact_manifest,
    )
    second = stage_sudo_artifact_manifest(
        session,
        remote_workdir="/tmp/job-1",
        artifact_manifest=artifact_manifest,
    )

    assert first[0].remote_path is not None
    assert second[0].remote_path is not None
    assert first[0].remote_path != second[0].remote_path


def test_dumpcap_adapter_privates_lifecycle_output_directory() -> None:
    session = FakeSession({})
    spec = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        sudo=True,
    )

    DumpcapAdapter().prepare_remote_assets(session, spec, "/tmp/job")

    assert session.commands == []


def test_tcpdump_adapter_recomputes_privileged_manifest_instead_of_trusting_handle() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/etc/shadow"),),
    )
    adapter = TcpdumpAdapter()
    session = FakeSession({})

    spec = TcpdumpSpec(interface="eth0", packet_count=1, output_filename="safe.pcap", sudo=True)
    staged = adapter.stage_artifacts(session, spec, handle)
    command = adapter.build_command(spec, handle.remote_workdir)

    assert staged is None
    assert command.expected_artifacts[0].remote_path == "/tmp/job-1/safe.pcap"
    assert command.argv[-1] == "/tmp/job-1/safe.pcap"
    assert all("/etc/shadow" not in command for command in session.commands)


def test_capture_staging_uses_chown_option_separator_for_dash_user() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="-dash", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/tmp/job-1/capture.pcap"),),
    )
    session = FakeSession({})
    session.target_user = "-dash"

    staged = stage_sudo_capture_artifacts(session, handle)

    assert staged is not None
    assert all("chown -- -dash " not in command for command in session.commands)
    assert any("chmod 0600 -- " in command for command in session.commands)


def test_capture_staging_respects_explicit_empty_artifact_manifest() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/etc/shadow"),),
    )
    session = FakeSession({})

    staged = stage_sudo_capture_artifacts(session, handle, artifact_manifest=())

    assert staged == ()
    assert all("/etc/shadow" not in command for command in session.commands)


def test_capture_staging_sanitizes_internal_artifact_names() -> None:
    session = FakeSession({})

    staged = stage_sudo_artifact_manifest(
        session,
        remote_workdir="/tmp/job-1",
        artifact_manifest=(
            ArtifactSpec(name="../escape", remote_glob="/tmp/job-1/capture.pcap*"),
        ),
    )

    assert staged[0].name == "../escape"
    assert staged[0].remote_path is not None
    assert staged[0].remote_path.startswith("/tmp/job-1/staged_")
    assert staged[0].remote_path.endswith("_0_escape/escape.tar.gz")
    assert all("/../" not in command for command in session.commands)


def test_capture_staging_uses_supplied_timeout_for_privileged_copy() -> None:
    session = FakeSession({})

    stage_sudo_artifact_manifest(
        session,
        remote_workdir="/tmp/job-1",
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/tmp/job-1/capture.pcap"),),
        timeout=123.0,
    )

    sudo_command_index = next(
        index
        for index, command in enumerate(session.commands)
        if "sudo -n sh -c" in command and 'exec cat -- "$src"' in command
    )
    assert session.command_kwargs[sudo_command_index]["timeout"] == 123.0


def test_tcpdump_adapter_stages_password_backed_sudo_artifacts_without_embedding_password() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(
            ArtifactSpec(name="capture", remote_path="/tmp/job-1/capture.pcap"),
        ),
    )
    adapter = TcpdumpAdapter()
    session = FakeSession({})

    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=True, sudo_password="topsecret")
    staged = adapter.stage_artifacts(session, spec, handle)
    command = adapter.build_command(spec, handle.remote_workdir)

    assert staged is None
    assert command.sudo is False
    assert command.sudo_password == "topsecret"
    sudo_command = command.argv[2]
    assert "sudo -S -p ''" in sudo_command
    assert "WIRESTRIDE_SUDO_PASSWORD_FILE" in sudo_command
    assert "topsecret" not in sudo_command
    assert "$WIRESTRIDE_SUDO_PASSWORD" not in sudo_command
    assert session.commands == []


def test_tcpdump_adapter_stages_password_backed_su_artifacts() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(
            ArtifactSpec(name="capture", remote_path="/tmp/job-1/capture.pcap"),
        ),
    )
    adapter = TcpdumpAdapter()
    session = FakeSession({})

    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False, su_user="root", su_password="topsecret")
    staged = adapter.stage_artifacts(session, spec, handle)
    command = adapter.build_command(spec, handle.remote_workdir)

    assert staged is None
    assert command.sudo is False
    assert command.su_password == "topsecret"
    su_command = command.argv[2]
    assert "exec su root -c 'tcpdump -i eth0 -w - -c 1' <&3" in su_command
    assert "/tmp/job-1/capture.pcap" in command.argv[-1]
    assert "WIRESTRIDE_SU_PASSWORD_FILE" in su_command
    assert "topsecret" not in su_command
    assert session.commands == []


def test_tcpdump_adapter_supports_non_root_su_stdout_capture() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="tcpdump",
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(
            ArtifactSpec(name="capture", remote_path="/tmp/job-1/capture.pcap"),
        ),
    )
    adapter = TcpdumpAdapter()
    session = FakeSession({})

    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False, su_user="capture", su_password="topsecret")
    staged = adapter.stage_artifacts(session, spec, handle)
    command = adapter.build_command(spec, handle.remote_workdir)

    assert staged is None
    assert "exec su capture -c 'tcpdump -i eth0 -w - -c 1' <&3" in command.argv[2]
    assert not any("chmod 0666" in command for command in session.commands)


def test_dumpcap_adapter_stages_password_backed_su_artifacts() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="dumpcap",
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(
            ArtifactSpec(name="capture", remote_path="/tmp/job-1/capture.pcapng"),
        ),
    )
    adapter = DumpcapAdapter()
    session = FakeSession({})

    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, su_user="root", su_password="topsecret")
    staged = adapter.stage_artifacts(session, spec, handle)
    command = adapter.build_command(spec, handle.remote_workdir)

    assert staged is None
    assert command.su_password == "topsecret"
    su_command = command.argv[2]
    assert "exec su root -c 'dumpcap -i eth0 -w - -c 1' <&3" in su_command
    assert command.argv[-1] == "/tmp/job-1/capture.pcapng"
    assert "WIRESTRIDE_SU_PASSWORD_FILE" in su_command
    assert session.commands == []


def test_dumpcap_rejects_privileged_rotated_su_capture() -> None:
    session = FakeSession({})

    with pytest.raises(RouteValidationError, match="password-backed su dumpcap captures cannot use rotated output"):
        DumpcapSpec(
            interfaces=("eth0",),
            packet_count=1,
            rotation_file_size_mb=1,
            rotation_file_count=2,
            su_user="capture",
            su_password="topsecret",
        )

    assert not any("chmod 0666" in command for command in session.commands)


def test_tcpdump_adapter_quotes_glob_before_sudo_staging_shell_expansion() -> None:
    session = FakeSession({})

    stage_sudo_artifact_manifest(
        session,
        remote_workdir="/tmp/job-1",
        artifact_manifest=(ArtifactSpec(name="capture", remote_glob="$(touch /root/pwn)/capture*.pcap"),),
    )

    sudo_command = next(command for command in session.commands if "sudo -n sh -c" in command)
    assert "set -- $(touch /root/pwn)/capture*.pcap" not in sudo_command
    assert "gh_glob_pattern_0=" in sudo_command
    assert "$(touch /root/pwn)/capture*.pcap" in sudo_command
    assert "set -- $gh_glob_pattern_0" in sudo_command


def test_dumpcap_adapter_stages_sudo_artifacts_into_user_readable_location() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="dumpcap",
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(
            ArtifactSpec(name="capture", remote_path="/tmp/job-1/capture.pcapng"),
            ArtifactSpec(name="ring", remote_glob="/tmp/job-1/capture.pcapng*"),
        ),
    )
    adapter = DumpcapAdapter()
    session = FakeSession({})

    staged = adapter.stage_artifacts(
        session,
        DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=True),
        handle,
    )

    assert staged is None
    assert session.commands == []


def test_dumpcap_adapter_recomputes_privileged_manifest_instead_of_trusting_handle() -> None:
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-1",
        route=route,
        tool="dumpcap",
        remote_workdir="/tmp/job-1",
        pid_path="/tmp/job-1/job.pid",
        child_pid_path="/tmp/job-1/child.pid",
        exit_path="/tmp/job-1/job.exit",
        stdout_path="/tmp/job-1/stdout.log",
        stderr_path="/tmp/job-1/stderr.log",
        stop_signal=StopSignal.INT,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/etc/shadow"),),
    )
    adapter = DumpcapAdapter()
    session = FakeSession({})

    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, output_filename="safe.pcapng", sudo=True)
    staged = adapter.stage_artifacts(session, spec, handle)
    command = adapter.build_command(spec, handle.remote_workdir)

    assert staged is None
    assert command.expected_artifacts[0].remote_path == "/tmp/job-1/safe.pcapng"
    assert command.argv[-1] == "/tmp/job-1/safe.pcapng"
    assert all("/etc/shadow" not in command for command in session.commands)
