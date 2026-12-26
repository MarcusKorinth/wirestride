import json
import os
import shlex
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

import wirestride.runner as runner_module
from wirestride import (
    ArchiveArtifactSpec,
    ArtifactLimits,
    ArtifactSpec,
    AuthSpec,
    BatchHandle,
    CommandAdapter,
    CommandResult,
    CommandSpec,
    DumpcapSpec,
    ExecutionHandle,
    ExecutionLifecycle,
    ExecutionStrategy,
    HopSpec,
    InteractionSpec,
    JobHandle,
    JobIdentityError,
    JobRunner,
    JobState,
    JobStateError,
    JobStatus,
    PrivilegeStrategy,
    RemoteCommandError,
    RemoteStateError,
    ResourceLimitError,
    ResumeContextError,
    RouteSpec,
    ScriptAdapter,
    ScriptSpec,
    StopSignal,
    SupervisionPolicy,
    TcpdumpSpec,
    ToolAdapter,
    TransferLimits,
    UnsupportedSupervisionError,
)
from wirestride._identity import job_token_digest
from wirestride.errors import RouteValidationError, ToolPreflightError
from wirestride.session import DEFAULT_ARTIFACT_LIMITS
from wirestride.supervision import RemoteWatchdog
from wirestride.tools.base import _PreflightSkippedAdapter
from wirestride.tools.dumpcap import DumpcapAdapter
from wirestride.tools.tcpdump import TcpdumpAdapter
from wirestride.utils import stable_remote_internal_name


class FakeConnectedRoute:
    def __init__(self) -> None:
        self.route = RouteSpec(
            hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),)
        )


class FakeSession:
    def __init__(self, responses) -> None:
        self.connected_route = FakeConnectedRoute()
        self.responses = list(responses)
        self.created = []
        self.uploads = {}
        self.reads = {}
        self.downloaded = {}
        self.removed = []
        self.exec_calls = []
        self.exec_call_kwargs = []
        self.download_artifact_args = None
        self.download_artifact_kwargs = None
        self.events = []

    @property
    def target_user(self) -> str:
        return self.connected_route.route.target.user

    def mkdir(self, remote_path: str) -> None:
        self.events.append(("mkdir", remote_path))
        self.created.append(remote_path)

    def upload_text(self, remote_path: str, content: str, *, mode=None) -> None:
        self.events.append(("upload", remote_path))
        self.uploads[remote_path] = (content, mode)

    def exec(self, command: str, **kwargs) -> CommandResult:
        self.events.append(("exec", command))
        self.exec_calls.append(command)
        self.exec_call_kwargs.append(kwargs)
        if command.startswith("umask 077; mkdir -- /tmp/wirestride/"):
            return CommandResult(command=command, exit_code=0, stdout="", stderr="")
        if command.startswith("chmod 0700 -- ") and "/.wirestride-private" in command:
            return CommandResult(command=command, exit_code=0, stdout="", stderr="")
        if command.startswith("chmod 0700 -- /tmp/wirestride/"):
            return CommandResult(command=command, exit_code=0, stdout="", stderr="")
        if "identity_file=${1:?missing identity file}" in command:
            if self.responses and self.responses[0].command == "identity":
                return self.responses.pop(0)
            return CommandResult(command=command, exit_code=0, stdout="", stderr="")
        if "TERMINAL_GROUP_REQUIRED" in command and "TERMINAL_GROUP_NOT_REQUIRED" in command:
            return CommandResult(
                command=command,
                exit_code=0,
                stdout=getattr(
                    self,
                    "terminal_group_probe_stdout",
                    "TERMINAL_GROUP_NOT_REQUIRED\n",
                ),
                stderr="",
            )
        if not self.responses:
            return CommandResult(command=command, exit_code=0, stdout="", stderr="")
        return self.responses.pop(0)

    def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
        del max_bytes, timeout
        if remote_path not in self.reads:
            raise FileNotFoundError(2, "remote file is missing", remote_path)
        return self.reads[remote_path]

    def download_artifacts(self, artifacts, local_dir: Path, **kwargs):
        self.download_artifact_args = (artifacts, local_dir)
        self.download_artifact_kwargs = kwargs
        return self.downloaded

    def remove_tree(self, remote_path: str) -> None:
        self.events.append(("remove_tree", remote_path))
        self.removed.append(remote_path)


class CheckFailingSession(FakeSession):
    def exec(self, command: str, **kwargs) -> CommandResult:
        result = super().exec(command, **kwargs)
        if kwargs.get("check") and result.exit_code != 0:
            raise RemoteCommandError(result.command, result.exit_code, result.stderr)
        return result


class HookedAdapter(ToolAdapter[CommandSpec]):
    tool_name = "hooked"

    def __init__(self) -> None:
        self.prepared = []
        self.staged = []

    def prepare_remote_assets(self, session, spec: CommandSpec, remote_workdir: str) -> None:
        del spec
        self.prepared.append(remote_workdir)
        session.upload_text(f"{remote_workdir}/asset.txt", "asset", mode=0o600)

    def build_command(self, spec: CommandSpec, remote_workdir: str) -> CommandSpec:
        del remote_workdir
        return spec

    def stage_artifacts(self, session, spec: CommandSpec, handle) -> tuple[ArtifactSpec, ...] | None:
        del session, spec
        self.staged.append(handle.remote_workdir)
        return (
            ArtifactSpec(name="staged", remote_path=f"{handle.remote_workdir}/staged.txt"),
        )


class TimeoutRecordingStageAdapter(HookedAdapter):
    stage_timeouts = []

    def stage_artifacts(
        self,
        session,
        spec: CommandSpec,
        handle,
        *,
        timeout: float | None = None,
    ) -> tuple[ArtifactSpec, ...] | None:
        self.__class__.stage_timeouts.append(timeout)
        return super().stage_artifacts(session, spec, handle)


class FailingCleanupHookedAdapter(HookedAdapter):
    def cleanup_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec, handle, artifact_manifest
        raise RuntimeError("artifact cleanup failed")


class CallerCleanupContextAdapter(CommandAdapter):
    tool_name = "caller-cleanup-context"

    def requires_trusted_cleanup_context(self, spec) -> bool:
        if spec is None:
            raise RuntimeError("caller spec should not be consulted")
        return True


class FailsOnceTcpdumpCleanupAdapter(TcpdumpAdapter):
    cleanup_attempts = 0

    def cleanup_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        self.__class__.cleanup_attempts += 1
        if self.__class__.cleanup_attempts == 1:
            raise RuntimeError("artifact cleanup failed")
        return super().cleanup_artifacts(session, spec, handle, artifact_manifest)


class FailingStartFailureTcpdumpCleanupAdapter(TcpdumpAdapter):
    def cleanup_start_failure_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        super().cleanup_start_failure_artifacts(session, spec, handle, artifact_manifest)
        raise RuntimeError("managed capture cleanup failed")


class CustomTcpdumpStageAdapter(TcpdumpAdapter):
    stage_calls = 0

    def requires_trusted_final_collect_context(self, spec: TcpdumpSpec) -> bool:
        del spec
        return False

    def stage_artifacts(
        self,
        session,
        spec: TcpdumpSpec,
        handle,
        *,
        timeout: float | None = None,
    ) -> tuple[ArtifactSpec, ...] | None:
        del session, spec, handle, timeout
        self.__class__.stage_calls += 1
        return ()


class CustomTcpdumpCleanupAdapter(TcpdumpAdapter):
    cleanup_calls = 0

    def requires_trusted_final_collect_context(self, spec: TcpdumpSpec) -> bool:
        del spec
        return False

    def cleanup_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec, handle, artifact_manifest
        self.__class__.cleanup_calls += 1


class InheritedTcpdumpCleanupPathAdapter(TcpdumpAdapter):
    cleanup_mode = True

    def _without_cleanup_mode(self, callback, *args):
        previous = self.cleanup_mode
        self.cleanup_mode = False
        try:
            return callback(*args)
        finally:
            self.cleanup_mode = previous

    def prepare_remote_assets(self, session, spec: TcpdumpSpec, remote_workdir: str) -> None:
        return self._without_cleanup_mode(super().prepare_remote_assets, session, spec, remote_workdir)

    def build_command(self, spec: TcpdumpSpec, remote_workdir: str) -> CommandSpec:
        return self._without_cleanup_mode(super().build_command, spec, remote_workdir)

    def artifact_manifest(self, spec: TcpdumpSpec, remote_workdir: str):
        return self._without_cleanup_mode(super().artifact_manifest, spec, remote_workdir)

    def requires_trusted_final_collect_context(self, spec: TcpdumpSpec) -> bool:
        del spec
        return False

    def requires_trusted_stage_context(self, spec: TcpdumpSpec) -> bool:
        del spec
        return False

    def _needs_privileged_output_dir(self, spec: TcpdumpSpec) -> bool:
        del spec
        return self.cleanup_mode

    def _privileged_output_cleanup_dir(self, spec: TcpdumpSpec, handle: JobHandle) -> str:
        del spec, handle
        return "/tmp/custom-cleanup/job"


class CustomDumpcapStageAdapter(DumpcapAdapter):
    stage_calls = 0

    def requires_trusted_cleanup_context(self, spec: DumpcapSpec) -> bool:
        del spec
        return False

    def stage_artifacts(
        self,
        session,
        spec: DumpcapSpec,
        handle,
        *,
        timeout: float | None = None,
    ) -> tuple[ArtifactSpec, ...] | None:
        del session, spec, handle, timeout
        self.__class__.stage_calls += 1
        return ()


class CustomDumpcapCleanupAdapter(DumpcapAdapter):
    cleanup_calls = 0

    def cleanup_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec, handle, artifact_manifest
        self.__class__.cleanup_calls += 1


class CustomPayloadTcpdumpAdapter(TcpdumpAdapter):
    tool_name = "tcpdump"

    def requires_trusted_cleanup_context(self, spec: TcpdumpSpec) -> bool:
        del spec
        return False

    def requires_trusted_final_collect_context(self, spec: TcpdumpSpec) -> bool:
        del spec
        return False

    def build_command(self, spec: TcpdumpSpec, remote_workdir: str) -> CommandSpec:
        command = super().build_command(spec, remote_workdir)
        return replace(command, argv=(*command.argv, "--custom-payload-marker"))


class PrivilegedPayloadTcpdumpAdapter(TcpdumpAdapter):
    tool_name = "tcpdump"

    def requires_trusted_final_collect_context(self, spec: TcpdumpSpec) -> bool:
        del spec
        return False

    def build_command(self, spec: TcpdumpSpec, remote_workdir: str) -> CommandSpec:
        command = super().build_command(spec, remote_workdir)
        return replace(command, sudo=True, argv=(*command.argv, "--privileged-payload-marker"))


class CustomPayloadCommandAdapter(CommandAdapter):
    tool_name = "custom-payload-command"

    def build_command(self, spec: CommandSpec, remote_workdir: str) -> CommandSpec:
        del remote_workdir
        return replace(spec, argv=(*spec.argv, "--custom-payload-marker"))


class ElevatingCommandAdapter(CommandAdapter):
    tool_name = "elevating-command"

    def build_command(self, spec: CommandSpec, remote_workdir: str) -> CommandSpec:
        del remote_workdir
        return replace(spec, sudo=True)


class PreflightRecordingAdapter(ToolAdapter[CommandSpec]):
    tool_name = "preflight-recording"

    def __init__(self) -> None:
        self.preflight_calls = 0

    def preflight(self, session, spec: CommandSpec) -> None:
        del session, spec
        self.preflight_calls += 1

    def build_command(self, spec: CommandSpec, remote_workdir: str) -> CommandSpec:
        del remote_workdir
        return spec


class LegacyStartToolRunner(JobRunner):
    def start_tool(self, adapter: ToolAdapter, spec, *, job_id: str | None = None):
        return super().start_tool(adapter, spec, job_id=job_id)


class KwargsLegacyStartToolRunner(JobRunner):
    def start_tool(self, adapter: ToolAdapter, spec, *, job_id: str | None = None, **kwargs):
        del kwargs
        return super().start_tool(adapter, spec, job_id=job_id)


class FailingOnceLegacyStartToolRunner(LegacyStartToolRunner):
    def __init__(self, session) -> None:
        super().__init__(session)
        self.fail_next_start = True

    def start_tool(self, adapter: ToolAdapter, spec, *, job_id: str | None = None):
        if self.fail_next_start:
            self.fail_next_start = False
            raise RuntimeError("legacy start failed")
        return super().start_tool(adapter, spec, job_id=job_id)


class LegacyStopCollectRunner(JobRunner):
    def stop(
        self,
        handle: JobHandle,
        *,
        signal: StopSignal | None = None,
        force: bool = False,
        spec=None,
    ) -> None:
        return super().stop(handle, signal=signal, force=force, spec=spec)

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter: ToolAdapter | None = None,
        spec=None,
        cleanup_on_success: bool = True,
    ):
        return super().collect(
            handle,
            local_dir=local_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=cleanup_on_success,
        )


class CountingManifestAdapter(ToolAdapter[CommandSpec]):
    tool_name = "counting"

    def __init__(self) -> None:
        self.build_calls = 0

    def build_command(self, spec: CommandSpec, remote_workdir: str) -> CommandSpec:
        self.build_calls += 1
        del spec
        return CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(
                ArtifactSpec(
                    name="capture",
                    remote_path=f"{remote_workdir}/capture-{self.build_calls}.pcap",
                ),
            ),
        )


class OverrideManifestAdapter(ToolAdapter[CommandSpec]):
    tool_name = "override-manifest"

    def build_command(self, spec: CommandSpec, remote_workdir: str) -> CommandSpec:
        del spec, remote_workdir
        return CommandSpec(argv=("echo", "hello"))

    def artifact_manifest(self, spec: CommandSpec, remote_workdir: str) -> tuple[ArtifactSpec, ...]:
        del spec
        return (
            ArtifactSpec(
                name="capture",
                remote_path=f"{remote_workdir}/override.txt",
            ),
        )


class FailingManifestAdapter(ToolAdapter[CommandSpec]):
    tool_name = "failing-manifest"

    def build_command(self, spec: CommandSpec, remote_workdir: str) -> CommandSpec:
        del spec, remote_workdir
        return CommandSpec(argv=("sleep", "30"))

    def artifact_manifest(self, spec: CommandSpec, remote_workdir: str) -> tuple[ArtifactSpec, ...]:
        del spec, remote_workdir
        raise RuntimeError("manifest boom")


class FailingStageAdapter(HookedAdapter):
    def stage_artifacts(self, session, spec: CommandSpec, handle) -> tuple[ArtifactSpec, ...] | None:
        del session, spec, handle
        raise RemoteCommandError("stage", 1, "missing")


@dataclass(frozen=True)
class TrustedCleanupSpec:
    marker: str


class TrustedCleanupAdapter(ToolAdapter[TrustedCleanupSpec]):
    tool_name = "trusted-cleanup"

    def __init__(self) -> None:
        self.cleaned_markers = []

    def build_command(self, spec: TrustedCleanupSpec, remote_workdir: str) -> CommandSpec:
        del spec, remote_workdir
        return CommandSpec(argv=("true",))

    def cleanup_artifacts(self, session, spec: TrustedCleanupSpec, handle, artifact_manifest) -> None:
        del session, handle, artifact_manifest
        self.cleaned_markers.append(spec.marker)

    def requires_trusted_cleanup_context(self, spec: TrustedCleanupSpec) -> bool:
        del spec
        return True


class FailingStartFailureCleanupAdapter(ToolAdapter[CommandSpec]):
    tool_name = "failing-start-failure-cleanup"

    def build_command(self, spec: CommandSpec, remote_workdir: str) -> CommandSpec:
        del remote_workdir
        return spec

    def cleanup_start_failure_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec, handle, artifact_manifest
        raise RuntimeError("artifact cleanup failed after start failure")


def test_start_command_uploads_runner_and_payload() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = CommandSpec(argv=("echo", "hello"), env={"FOO": "bar"}, sudo=True)

    handle = runner.start_command(spec, job_id="job-1")

    assert handle.job_id == "job-1"
    assert handle.remote_workdir == "/tmp/wirestride/job-1"
    assert handle.identity_path == "/tmp/wirestride/job-1/.wirestride-private/job.identity"
    assert handle.payload_path == "/tmp/wirestride/job-1/payload.sh"
    assert handle.job_token
    payload_path = "/tmp/wirestride/job-1/payload.sh"
    runner_path = "/tmp/wirestride/job-1/runner.sh"
    assert runner_path in session.uploads
    assert payload_path in session.uploads
    payload, mode = session.uploads[payload_path]
    runner_script, runner_mode = session.uploads[runner_path]
    assert mode == 0o700
    assert runner_mode == 0o700
    assert "__WIRESTRIDE_RUNNER_LIFECYCLE_PROTOCOL__" not in runner_script
    assert runner_module._RUNNER_LIFECYCLE_PROTOCOL in runner_script
    assert "lifecycle-protocol|status-protocol|stop-protocol)" in runner_script
    assert "lifecycle)" in runner_script
    assert 'case "$lifecycle_operation" in' in runner_script
    assert "stop|status|watchdog-stop|watchdog-publish-exit)" in runner_script
    assert "export FOO=bar" not in payload
    assert "run_command env FOO=bar echo hello &" in payload
    assert 'exec sudo -n -- "$@"' in payload
    assert "status=0" in payload
    assert "child_pid_file=${3:?missing child pid file}" in runner_script
    assert "signal_file=${4:?missing signal file}" in runner_script
    assert "MALFORMED:child_pid" in runner_script
    assert "''|*[!0-9]*)" in runner_script
    assert "*[1-9]*)" in runner_script
    assert "verify_identity()" in runner_script
    assert "process_group_matches_pid()" in runner_script
    assert 'if process_group_matches_pid "$pid_value"; then' in runner_script
    assert 'group_file="${pid_file}.pgrp"' in runner_script
    assert 'printf \'%s\\n\' "$pid" >"$group_file"' in runner_script
    assert 'process_start_file="${pid_file}.start"' in runner_script
    assert "publish_process_start" in payload
    assert (
        "process_start_file=/tmp/wirestride/job-1/.wirestride-private/job.pid.start" in payload
    )
    process_start_verifier = runner_script[
        runner_script.index("verify_persisted_process_start() {") : runner_script.index(
            "verify_process_start_identity() {"
        )
    ]
    assert 'LC_ALL=C ls -ld "$process_start_file"' in process_start_verifier
    assert "stat -c" not in process_start_verifier
    assert "stop_arg5=${5:-TERM}" in runner_script
    assert 'case "$stop_arg5" in' in runner_script
    assert "INT|TERM|KILL)" in runner_script
    stop_section = runner_script[runner_script.index("  stop)") : runner_script.index("  watchdog-stop)")]
    assert "identity_file=${5:?missing identity file}" not in stop_section
    assert "token=${5-}" in runner_script
    assert "token=${5:?missing identity token}" not in stop_section
    assert 'if [ "$signal" = "KILL" ]' in runner_script
    watchdog_stop_section = runner_script[
        runner_script.index("  watchdog-stop)") : runner_script.index("  status)")
    ]
    assert "wait_for_watchdog_targets" in watchdog_stop_section
    assert "signal_watchdog_targets KILL" in watchdog_stop_section
    assert "complete_watchdog_stop KILL" in watchdog_stop_section
    assert "watchdog_force=${10:-0}" in watchdog_stop_section
    assert "verify_watchdog_identity" in watchdog_stop_section
    publisher = runner_script[
        runner_script.index("publish_watchdog_exit() {") : runner_script.index(
            "complete_watchdog_stop() {"
        )
    ]
    assert "read_portable_regular_file_metadata" in publisher
    assert "stat -c" not in publisher
    assert 'portable_file_links" = "1"' in publisher
    assert 'publisher_owner="$(id -u' in publisher
    assert '"$publisher_owner" = "$identity_owner"' in publisher
    assert "chown" not in publisher
    assert "chmod" not in publisher
    assert 'ln "$exit_tmp" "$exit_file"' in runner_script
    assert "watchdog-publish-exit)" in watchdog_stop_section
    assert "WATCHDOG_STOPPED" in runner_script
    assert "WATCHDOG_STOP_FAILED" in runner_script
    assert "watchdog_stop_fail TARGET_STATE_UNKNOWN" in watchdog_stop_section
    assert "watchdog_stop_fail TARGETS_REMAIN_LIVE" in watchdog_stop_section
    assert "watchdog_stop_fail EXIT_PUBLICATION_FAILED" in watchdog_stop_section


def test_job_runner_normalizes_remote_base_dir_trailing_slash() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session, remote_base_dir="/tmp/wirestride/")

    handle = runner.start_command(CommandSpec(argv=("true",)), job_id="job-1")

    assert runner.remote_base_dir == "/tmp/wirestride"
    assert handle.remote_workdir == "/tmp/wirestride/job-1"


@pytest.mark.parametrize(
    "remote_base_dir",
    ("/tmp/wirestride/..", "tmp/wirestride", "/", "/tmp/wirestride/*"),
)
def test_job_runner_rejects_unsafe_remote_base_dir(remote_base_dir: str) -> None:
    with pytest.raises(ValueError):
        JobRunner(FakeSession([]), remote_base_dir=remote_base_dir)


def test_start_command_keeps_sudo_password_out_of_payload_and_passes_it_via_stdin() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_command(
        CommandSpec(argv=("echo", "hello"), sudo=True, sudo_password="topsecret"),
        job_id="job-sudo-password",
    )

    payload_path = "/tmp/wirestride/job-sudo-password/payload.sh"
    payload, _ = session.uploads[payload_path]
    assert "topsecret" not in payload
    assert "exec 3< /tmp/wirestride/job-sudo-password/.wirestride-private/sudo.password" in payload
    assert 'exec sudo -S -p "" -- "$@" <&3' in payload
    assert "rm -f -- /tmp/wirestride/job-sudo-password/.wirestride-private/sudo.password" in payload
    assert "cleanup_secrets" in payload
    assert session.exec_calls[-1].endswith("/tmp/wirestride/job-sudo-password/.wirestride-private/sudo.password")
    assert session.exec_call_kwargs[-1]["stdin_data"] == "topsecret\n"
    assert "environment" not in session.exec_call_kwargs[-1]


def test_start_command_keeps_su_password_out_of_payload_and_passes_it_via_stdin() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_command(
        CommandSpec(argv=("echo", "hello"), su_user="root", su_password="topsecret"),
        job_id="job-su-password",
    )

    payload_path = "/tmp/wirestride/job-su-password/payload.sh"
    payload, _ = session.uploads[payload_path]
    assert "topsecret" not in payload
    assert "exec 3< /tmp/wirestride/job-su-password/.wirestride-private/su.password" in payload
    assert 'exec su root -c "$1" <&3' in payload
    assert '| exec su root -c "$1"' not in payload
    assert "rm -f -- /tmp/wirestride/job-su-password/.wirestride-private/su.password" in payload
    assert "cleanup_secrets" in payload
    assert session.exec_calls[-1].endswith("/tmp/wirestride/job-su-password/.wirestride-private/su.password")
    assert session.exec_call_kwargs[-1]["stdin_data"] == "topsecret\n"


def test_start_command_prepares_shared_workspace_for_non_root_su_user() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_command(
        CommandSpec(argv=("echo", "hello"), su_user="capture", su_password="topsecret"),
        job_id="job-su-shared",
    )

    assert "chmod 0755 -- /tmp/wirestride" in session.exec_calls
    assert "chmod 0700 -- /tmp/wirestride/job-su-shared/.wirestride-private" in session.exec_calls
    assert "chmod 0755 -- /tmp/wirestride/job-su-shared" in session.exec_calls
    assert session.events.index(("exec", "chmod 0700 -- /tmp/wirestride/job-su-shared/.wirestride-private")) < (
        session.events.index(("exec", "chmod 0755 -- /tmp/wirestride/job-su-shared"))
    )


def test_start_script_prepares_shared_workspace_for_non_root_su_user() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_tool(
        ScriptAdapter(),
        ScriptSpec(content="echo hi", su_user="capture", su_password="topsecret", mode=0o704),
        job_id="job-script-su",
    )

    assert "chmod 0755 -- /tmp/wirestride" in session.exec_calls
    assert "chmod 0700 -- /tmp/wirestride/job-script-su/.wirestride-private" in session.exec_calls
    assert "chmod 0755 -- /tmp/wirestride/job-script-su" in session.exec_calls
    assert "chmod a+r -- /tmp/wirestride/job-script-su/script.sh" not in session.exec_calls
    assert session.uploads["/tmp/wirestride/job-script-su/script.sh"][1] == 0o704
    assert session.events.index(("upload", "/tmp/wirestride/job-script-su/payload.sh")) < (
        session.events.index(("exec", "chmod 0755 -- /tmp/wirestride/job-script-su"))
    )


def test_start_script_rejects_private_script_for_non_root_su_user() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(RouteValidationError, match="world-readable script mode"):
        runner.start_tool(
            ScriptAdapter(),
            ScriptSpec(content="echo secret", su_user="capture", su_password="topsecret"),
            job_id="job-script-su-private",
        )


def test_start_script_rejects_group_writable_script_for_non_root_su_user() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(RouteValidationError, match="not group/other writable"):
        runner.start_tool(
            ScriptAdapter(),
            ScriptSpec(content="echo secret", su_user="capture", su_password="topsecret", mode=0o777),
            job_id="job-script-su-writable",
        )


def test_start_rejects_non_root_su_artifact_handoff_before_prepare_remote_assets() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = HookedAdapter()

    with pytest.raises(RouteValidationError, match="non-root su artifact handoff"):
        runner.start_tool(
            adapter,
            CommandSpec(
                argv=("true",),
                su_user="capture",
                su_password="topsecret",
                expected_artifacts=(
                    ArtifactSpec(name="capture", remote_path="/tmp/external/capture.pcap"),
                ),
            ),
            job_id="job-su-invalid-artifact",
        )

    assert adapter.prepared == []
    assert not any("/tmp/external" in command for command in session.exec_calls)
    assert "chmod 0755 -- /tmp/wirestride/job-su-invalid-artifact" not in session.exec_calls


def test_start_command_rejects_invalid_sudo_env_names() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(ValueError, match="invalid environment variable name"):
        runner.start_command(
            CommandSpec(argv=("echo", "hello"), env={"BAD=KEY": "value"}, sudo=True),
            job_id="job-invalid-env",
        )


def test_start_tool_runs_prepare_remote_assets_hook() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = HookedAdapter()

    runner.start_tool(adapter, CommandSpec(argv=("echo", "hello")), job_id="job-hooks")

    assert adapter.prepared == ["/tmp/wirestride/job-hooks"]
    assert "/tmp/wirestride/job-hooks/asset.txt" in session.uploads


def test_start_tool_runs_preflight_by_default() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = PreflightRecordingAdapter()

    runner.start_tool(adapter, CommandSpec(argv=("echo", "hello")), job_id="job-preflight")

    assert adapter.preflight_calls == 1


def test_start_tool_can_skip_preflight() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = PreflightRecordingAdapter()

    runner.start_tool(
        adapter,
        CommandSpec(argv=("echo", "hello")),
        job_id="job-no-preflight",
        preflight=False,
    )

    assert adapter.preflight_calls == 0


def test_job_runner_rejects_enabled_direct_supervision(monkeypatch) -> None:
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(UnsupportedSupervisionError, match="BatchRunner"):
        runner.start_tool(
            CommandAdapter(),
            CommandSpec(argv=("true",)),
            job_id="job-supervised-direct",
            supervision=SupervisionPolicy(enabled=True),
        )

    assert session.exec_calls == []


def test_start_command_rejects_enabled_direct_supervision(monkeypatch) -> None:
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(UnsupportedSupervisionError, match="BatchRunner"):
        runner.start_command(
            CommandSpec(argv=("true",)),
            job_id="job-supervised-command",
            supervision=SupervisionPolicy(enabled=True),
        )

    assert session.exec_calls == []


def test_start_command_rejects_enabled_direct_supervision_before_kwargs_legacy_override(monkeypatch) -> None:
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = KwargsLegacyStartToolRunner(session)

    with pytest.raises(UnsupportedSupervisionError, match="BatchRunner"):
        runner.start_command(
            CommandSpec(argv=("true",)),
            job_id="job-supervised-command",
            supervision=SupervisionPolicy(enabled=True),
        )

    assert session.exec_calls == []


def test_start_command_runs_preflight_by_default(monkeypatch) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = PreflightRecordingAdapter()
    monkeypatch.setattr(runner_module, "CommandAdapter", lambda: adapter)

    runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-command-preflight")

    assert adapter.preflight_calls == 1


def test_start_command_can_skip_preflight(monkeypatch) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = PreflightRecordingAdapter()
    monkeypatch.setattr(runner_module, "CommandAdapter", lambda: adapter)

    runner.start_command(
        CommandSpec(argv=("echo", "hello")),
        job_id="job-command-no-preflight",
        preflight=False,
    )

    assert adapter.preflight_calls == 0


def test_start_command_preserves_legacy_start_tool_override() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = LegacyStartToolRunner(session)

    handle = runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-legacy")

    assert handle.job_id == "job-legacy"


def test_start_command_skip_preflight_survives_legacy_start_tool_override(monkeypatch) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = LegacyStartToolRunner(session)
    adapter = PreflightRecordingAdapter()
    monkeypatch.setattr(runner_module, "CommandAdapter", lambda: adapter)

    runner.start_command(
        CommandSpec(argv=("echo", "hello")),
        job_id="job-legacy-no-preflight",
        preflight=False,
    )

    assert adapter.preflight_calls == 0


def test_start_command_skip_preflight_survives_kwargs_legacy_start_tool_override(monkeypatch) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = KwargsLegacyStartToolRunner(session)
    adapter = PreflightRecordingAdapter()
    monkeypatch.setattr(runner_module, "CommandAdapter", lambda: adapter)

    runner.start_command(
        CommandSpec(argv=("echo", "hello")),
        job_id="job-kwargs-legacy-no-preflight",
        preflight=False,
    )

    assert adapter.preflight_calls == 0


def test_start_command_restores_legacy_skip_flag_after_failure(monkeypatch) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = FailingOnceLegacyStartToolRunner(session)
    adapter = PreflightRecordingAdapter()
    monkeypatch.setattr(runner_module, "CommandAdapter", lambda: adapter)

    with pytest.raises(RuntimeError, match="legacy start failed"):
        runner.start_command(
            CommandSpec(argv=("echo", "hello")),
            job_id="job-legacy-fail",
            preflight=False,
        )

    runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-legacy-after-fail")

    assert adapter.preflight_calls == 1


def test_start_tool_unwraps_preflight_skipped_adapter_for_script_safety() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(RouteValidationError, match="reserved for detached runner assets"):
        runner.start_tool(
            _PreflightSkippedAdapter(ScriptAdapter()),
            ScriptSpec(content="echo hi", remote_name="payload.sh"),
            job_id="job-wrapped-script",
        )

    assert session.created == []


def test_start_tool_unwraps_preflight_skipped_adapter_for_su_script_workspace() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_tool(
        _PreflightSkippedAdapter(ScriptAdapter()),
        ScriptSpec(content="echo hi", su_user="capture", su_password="topsecret", mode=0o704),
        job_id="job-wrapped-script-su",
    )

    assert "chmod 0755 -- /tmp/wirestride" in session.exec_calls
    assert "chmod 0700 -- /tmp/wirestride/job-wrapped-script-su/.wirestride-private" in session.exec_calls
    assert "chmod 0755 -- /tmp/wirestride/job-wrapped-script-su" in session.exec_calls
    assert "chmod a+r -- /tmp/wirestride/job-wrapped-script-su/script.sh" not in session.exec_calls


@pytest.mark.parametrize(
    "remote_path",
    (
        "/tmp/wirestride/job-su-reserved/.wirestride-private/job.pid",
        "/tmp/wirestride/job-su-reserved/.wirestride-private/../capture.pcap",
        "/tmp/wirestride/job-su-reserved/stdout.log",
        "/tmp/wirestride/job-su-reserved/stdout.log/capture.pcap",
        "/tmp/wirestride/job-su-reserved/artifacts/../capture.pcap",
    ),
)
def test_start_command_rejects_non_root_su_handoff_to_runner_lifecycle_paths(remote_path: str) -> None:
    session = FakeSession([CommandResult(command="start", exit_code=0, stdout="", stderr="")])
    runner = JobRunner(session)

    with pytest.raises(RouteValidationError, match="lifecycle files"):
        runner.start_command(
            CommandSpec(
                argv=("true",),
                su_user="capture",
                su_password="topsecret",
                expected_artifacts=(ArtifactSpec(name="capture", remote_path=remote_path),),
            ),
            job_id="job-su-reserved",
        )

    assert not any("chmod 0666" in command for command in session.exec_calls)
    assert session.created == []
    assert session.removed == []


def test_start_tool_rejects_reserved_script_remote_names() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(RouteValidationError, match="reserved for detached runner assets"):
        runner.start_tool(
            ScriptAdapter(),
            ScriptSpec(content="echo hi", remote_name="payload.sh"),
            job_id="job-reserved-script",
        )

    assert session.created == []


def test_start_command_rejects_interaction_before_reserving_detached_workdir() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(RouteValidationError, match="InteractiveRunner"):
        runner.start_command(
            CommandSpec(
                argv=("echo", "hello"),
                interaction=InteractionSpec.from_inputs(["secret"]),
            ),
            job_id="job-interaction",
        )

    assert session.created == []
    assert session.removed == []


def test_start_tool_rejects_script_interaction_before_reserving_detached_workdir() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(RouteValidationError, match="InteractiveRunner"):
        runner.start_tool(
            ScriptAdapter(),
            ScriptSpec(
                content="echo hi",
                interaction=InteractionSpec.from_inputs(["secret"]),
            ),
            job_id="job-script-interaction",
        )

    assert session.created == []
    assert session.removed == []


def test_start_tool_rejects_unsafe_job_id() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(RouteValidationError):
        runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="../escape")

    assert session.created == []


def test_start_refuses_existing_workdir_without_deleting_or_overwriting_it() -> None:
    class ExistingWorkdirSession(FakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command.startswith("umask 077; mkdir -- /tmp/wirestride/collision"):
                self.events.append(("exec", command))
                self.exec_calls.append(command)
                self.exec_call_kwargs.append(kwargs)
                return CommandResult(command=command, exit_code=1, stdout="", stderr="File exists")
            return super().exec(command, **kwargs)

    session = ExistingWorkdirSession([])
    runner = JobRunner(session)

    with pytest.raises(RemoteStateError, match="remote workdir already exists or cannot be reserved"):
        runner.start_command(CommandSpec(argv=("true",)), job_id="collision")

    assert session.created == ["/tmp/wirestride"]
    assert session.uploads == {}
    assert session.removed == []
    assert not any(command.startswith("chmod 0700 -- /tmp/wirestride/collision") for command in session.exec_calls)


def test_start_command_dispatch_failure_preserves_recovery_workdir() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=1, stdout="", stderr="boom"),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(RemoteCommandError, match="boom"):
        runner.start_command(CommandSpec(argv=("false",)), job_id="job-start-fail")

    assert session.removed == []
    assert runner.last_start_recovery_handle is not None
    assert runner.last_start_recovery_handle.job_id == "job-start-fail"


def test_start_tool_failure_after_planned_handle_delegates_cleanup_to_supervision() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=1, stdout="", stderr="boom"),
        ]
    )
    runner = JobRunner(session)
    planned: list[JobHandle] = []
    never_dispatched_calls: list[str] = []

    with pytest.raises(RemoteCommandError, match="boom"):
        runner.start_tool(
            CommandAdapter(),
            CommandSpec(argv=("false",)),
            job_id="job-supervised-start-fail",
            on_planned_handle=planned.append,
            on_start_not_dispatched=lambda: never_dispatched_calls.append(
                "job-supervised-start-fail"
            ),
        )

    assert [handle.job_id for handle in planned] == ["job-supervised-start-fail"]
    assert never_dispatched_calls == []
    assert session.removed == []


def test_start_tool_planned_handle_callback_failure_rolls_back_start_assets() -> None:
    class RecordingStartFailureCleanupAdapter(CommandAdapter):
        def __init__(self) -> None:
            self.cleaned_jobs: list[str] = []

        def cleanup_start_failure_artifacts(self, session, spec, handle, artifact_manifest) -> None:
            del session, spec, artifact_manifest
            self.cleaned_jobs.append(handle.job_id)

    session = FakeSession([])
    runner = JobRunner(session)
    adapter = RecordingStartFailureCleanupAdapter()

    def fail_planned_handle(handle: JobHandle) -> None:
        assert handle.job_id == "job-planned-callback-fail"
        raise RuntimeError("planned callback failed")

    with pytest.raises(RuntimeError, match="planned callback failed"):
        runner.start_tool(
            adapter,
            CommandSpec(argv=("true",)),
            job_id="job-planned-callback-fail",
            on_planned_handle=fail_planned_handle,
        )

    assert adapter.cleaned_jobs == ["job-planned-callback-fail"]
    assert session.removed == ["/tmp/wirestride/job-planned-callback-fail"]
    assert not any("runner.sh start" in command for command in session.exec_calls)


def test_start_tool_recovery_owned_planned_callback_failure_preserves_start_assets() -> None:
    session = FakeSession([])
    runner = JobRunner(session)
    never_dispatched_calls: list[str] = []

    def fail_after_recovery_ownership(handle: JobHandle) -> None:
        assert handle.job_id == "job-recovery-owned-callback-fail"
        raise runner_module._PlannedHandleRecoveryOwnedError(
            RuntimeError("remote watchdog publication acknowledgement was lost"),
            persist_never_dispatched=lambda: never_dispatched_calls.append(handle.job_id),
        )

    with pytest.raises(RuntimeError, match="publication acknowledgement was lost"):
        runner.start_tool(
            CommandAdapter(),
            CommandSpec(argv=("true",)),
            job_id="job-recovery-owned-callback-fail",
            on_planned_handle=fail_after_recovery_ownership,
        )

    assert session.removed == []
    assert never_dispatched_calls == ["job-recovery-owned-callback-fail"]
    assert not any("runner.sh start" in command for command in session.exec_calls)


def test_start_tool_preserves_recovery_owned_assets_when_never_dispatched_write_fails() -> None:
    session = FakeSession([])
    runner = JobRunner(session)

    def fail_after_recovery_ownership(handle: JobHandle) -> None:
        assert handle.job_id == "job-recovery-owned-journal-fail"

        def reject_marker() -> None:
            raise RuntimeError("never-dispatched journal write failed")

        raise runner_module._PlannedHandleRecoveryOwnedError(
            RuntimeError("remote watchdog publication acknowledgement was lost"),
            persist_never_dispatched=reject_marker,
        )

    with pytest.raises(RuntimeError, match="never-dispatched journal write failed"):
        runner.start_tool(
            CommandAdapter(),
            CommandSpec(argv=("true",)),
            job_id="job-recovery-owned-journal-fail",
            on_planned_handle=fail_after_recovery_ownership,
        )

    assert session.removed == []
    assert not any("runner.sh start" in command for command in session.exec_calls)


def test_start_tool_persists_never_dispatched_after_post_callback_setup_failure() -> None:
    class FailingStopContextRunner(JobRunner):
        stop_context_uploads = 0

        def _upload_text(self, remote_path: str, content: str, *, mode: int | None = None) -> None:
            if remote_path.endswith("/stop.context.json"):
                self.__class__.stop_context_uploads += 1
            super()._upload_text(remote_path, content, mode=mode)
            if (
                remote_path.endswith("/stop.context.json")
                and self.__class__.stop_context_uploads == 2
            ):
                raise RuntimeError("second stop context upload failed")

    session = FakeSession([])
    runner = FailingStopContextRunner(session)
    never_dispatched_calls: list[str] = []

    with pytest.raises(RuntimeError, match="second stop context upload failed"):
        runner.start_tool(
            CommandAdapter(),
            CommandSpec(argv=("true",)),
            job_id="job-post-callback-setup-fail",
            on_planned_handle=lambda handle: True,
            on_start_not_dispatched=lambda: never_dispatched_calls.append(
                "job-post-callback-setup-fail"
            ),
        )

    assert never_dispatched_calls == ["job-post-callback-setup-fail"]
    assert session.removed == []
    assert not any("runner.sh start" in command for command in session.exec_calls)


@pytest.mark.parametrize(
    "interrupt",
    [KeyboardInterrupt("start interrupted"), SystemExit(23)],
    ids=["keyboard-interrupt", "system-exit"],
)
@pytest.mark.parametrize(
    "persistence_failure",
    [False, True],
    ids=["marker-persisted", "marker-persistence-failed"],
)
def test_start_tool_preserves_interrupt_after_planned_handle_publication(
    interrupt: BaseException,
    persistence_failure: bool,
) -> None:
    class InterruptingStopContextRunner(JobRunner):
        def __init__(self, session) -> None:
            super().__init__(session)
            self.stop_context_uploads = 0

        def _upload_text(self, remote_path: str, content: str, *, mode: int | None = None) -> None:
            if remote_path.endswith("/stop.context.json"):
                self.stop_context_uploads += 1
            super()._upload_text(remote_path, content, mode=mode)
            if remote_path.endswith("/stop.context.json") and self.stop_context_uploads == 2:
                raise interrupt

    session = FakeSession([])
    runner = InterruptingStopContextRunner(session)
    events: list[str] = []

    def persist_never_dispatched() -> None:
        events.append("never-dispatched")
        if persistence_failure:
            raise RuntimeError("never-dispatched marker persistence failed")

    with pytest.raises(type(interrupt)) as raised:
        runner.start_tool(
            CommandAdapter(),
            CommandSpec(argv=("true",)),
            job_id="job-post-publication-interrupt",
            on_planned_handle=lambda handle: events.append(f"planned:{handle.job_id}") or True,
            on_start_not_dispatched=persist_never_dispatched,
        )

    assert raised.value is interrupt
    assert events == ["planned:job-post-publication-interrupt", "never-dispatched"]
    assert session.removed == []
    assert not any("runner.sh start" in command for command in session.exec_calls)


@pytest.mark.parametrize(
    "interrupt",
    [KeyboardInterrupt("start return interrupted"), SystemExit(25)],
    ids=["keyboard-interrupt", "system-exit"],
)
def test_start_tool_preserves_dispatched_job_after_interrupt_before_handle_return(
    interrupt: BaseException,
) -> None:
    class InterruptBeforeHandleReturnSession(FakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            result = super().exec(command, **kwargs)
            if "runner.sh start" in command:
                raise interrupt
            return result

    class RecordingStartFailureCleanupAdapter(CommandAdapter):
        def __init__(self) -> None:
            self.cleanup_calls: list[str] = []

        def cleanup_start_failure_artifacts(self, session, spec, handle, artifact_manifest) -> None:
            del session, spec, artifact_manifest
            self.cleanup_calls.append(handle.job_id)

    session = InterruptBeforeHandleReturnSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = RecordingStartFailureCleanupAdapter()

    with pytest.raises(type(interrupt)) as raised:
        runner.start_tool(
            adapter,
            CommandSpec(argv=("true",)),
            job_id="job-dispatched-before-interrupt",
        )

    assert raised.value is interrupt
    assert adapter.cleanup_calls == []
    assert session.removed == []
    assert len([command for command in session.exec_calls if "runner.sh start" in command]) == 1
    assert runner.last_start_recovery_handle is not None
    assert runner._trusted_job_context(runner.last_start_recovery_handle) is not None


def test_start_tool_requires_setsid_when_planned_lease_is_published() -> None:
    session = FakeSession(
        [
            CommandResult(
                command="start",
                exit_code=69,
                stdout="",
                stderr="setsid disappeared before launch",
            ),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(RemoteCommandError, match="setsid disappeared before launch"):
        runner.start_tool(
            CommandAdapter(),
            CommandSpec(argv=("true",)),
            job_id="job-required-group",
            on_planned_handle=lambda handle: True,
        )

    start_command = next(command for command in session.exec_calls if "runner.sh start" in command)
    assert start_command.endswith(" '' 1")
    assert "require_isolated_group=${9:-0}" in runner_module.RUNNER_SCRIPT
    assert 'if [ "$require_isolated_group" = "1" ]; then' in runner_module.RUNNER_SCRIPT
    required_branch = runner_module.RUNNER_SCRIPT.split(
        'if [ "$require_isolated_group" = "1" ]; then', 1
    )[1].split("elif command -v setsid", 1)[0]
    assert "nohup" not in required_branch


def test_start_tool_preserves_nohup_fallback_without_published_lease() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_tool(
        CommandAdapter(),
        CommandSpec(argv=("true",)),
        job_id="job-local-only",
        on_planned_handle=lambda handle: False,
    )

    start_command = next(command for command in session.exec_calls if "runner.sh start" in command)
    assert not start_command.endswith(" 0")
    assert " '' 0" not in start_command
    assert 'nohup "$payload"' in runner_module.RUNNER_SCRIPT


def test_start_tool_dispatch_failure_preserves_tcpdump_managed_output_dir() -> None:
    session = FakeSession(
        [
            CommandResult(command="prepare", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=1, stdout="", stderr="boom"),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
    )

    with pytest.raises(RemoteCommandError, match="boom"):
        runner.start_tool(TcpdumpAdapter(), spec, job_id="job-tcpdump-start-fail", preflight=False)

    managed_job_dir = stable_remote_internal_name(
        "/tmp/wirestride/job-tcpdump-start-fail",
        fallback="job",
        field_name="capture workdir",
    )
    assert not any(
        f"rm -rf -- /tmp/wirestride-captures/{managed_job_dir}/tcpdump" in command
        for command in session.exec_calls
    )
    assert session.removed == []
    assert runner.last_start_recovery_handle is not None


def test_start_tool_dispatch_failure_preserves_dumpcap_managed_output_dir() -> None:
    session = FakeSession(
        [
            CommandResult(command="prepare", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=1, stdout="", stderr="boom"),
        ]
    )
    runner = JobRunner(session)
    spec = DumpcapSpec(
        interfaces=("eth0",),
        rotation_file_size_mb=1,
        rotation_file_count=2,
        sudo=True,
    )

    with pytest.raises(RemoteCommandError, match="boom"):
        runner.start_tool(DumpcapAdapter(), spec, job_id="job-dumpcap-start-fail", preflight=False)

    managed_job_dir = stable_remote_internal_name(
        "/tmp/wirestride/job-dumpcap-start-fail",
        fallback="job",
        field_name="capture workdir",
    )
    assert not any(
        f"rm -rf -- /tmp/wirestride-captures/{managed_job_dir}/dumpcap" in command
        for command in session.exec_calls
    )
    assert session.removed == []
    assert runner.last_start_recovery_handle is not None


def test_start_tool_failure_during_tcpdump_prepare_cleans_managed_output_dir() -> None:
    session = CheckFailingSession(
        [
            CommandResult(command="prepare", exit_code=64, stdout="", stderr="bad capture dir"),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
    )

    with pytest.raises(RemoteCommandError, match="bad capture dir"):
        runner.start_tool(TcpdumpAdapter(), spec, job_id="job-tcpdump-prepare-fail", preflight=False)

    managed_job_dir = stable_remote_internal_name(
        "/tmp/wirestride/job-tcpdump-prepare-fail",
        fallback="job",
        field_name="capture workdir",
    )
    assert any(
        f"rm -rf -- /tmp/wirestride-captures/{managed_job_dir}/tcpdump" in command
        for command in session.exec_calls
    )
    assert session.removed == ["/tmp/wirestride/job-tcpdump-prepare-fail"]


def test_start_tool_failure_during_tcpdump_prepare_surfaces_cleanup_errors() -> None:
    session = CheckFailingSession(
        [
            CommandResult(command="prepare", exit_code=64, stdout="", stderr="bad capture dir"),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
    )

    with pytest.raises(RuntimeError, match="rollback cleanup was incomplete") as exc_info:
        runner.start_tool(
            FailingStartFailureTcpdumpCleanupAdapter(),
            spec,
            job_id="job-tcpdump-prepare-cleanup-fail",
            preflight=False,
        )

    managed_job_dir = stable_remote_internal_name(
        "/tmp/wirestride/job-tcpdump-prepare-cleanup-fail",
        fallback="job",
        field_name="capture workdir",
    )
    assert any(
        f"rm -rf -- /tmp/wirestride-captures/{managed_job_dir}/tcpdump" in command
        for command in session.exec_calls
    )
    assert "managed capture cleanup failed" in str(exc_info.value)
    assert isinstance(exc_info.value.__cause__, RemoteCommandError)
    assert session.removed == ["/tmp/wirestride/job-tcpdump-prepare-cleanup-fail"]


def test_start_tool_failure_after_tcpdump_prepare_preserves_remote_output_dir_artifacts() -> None:
    session = FakeSession(
        [
            CommandResult(command="prepare", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=1, stdout="", stderr="boom"),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        sudo=False,
    )

    with pytest.raises(RemoteCommandError, match="boom"):
        runner.start_tool(TcpdumpAdapter(), spec, job_id="job-tcpdump-remote-output-fail", preflight=False)

    assert "rm -f -- /tmp/recording/RCD/capture.pcap" not in session.exec_calls
    assert session.removed == []
    assert runner.last_start_recovery_handle is not None


def test_start_tool_dispatch_failure_does_not_invoke_unverified_cleanup() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=1, stdout="", stderr="boom"),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(RemoteCommandError, match="boom"):
        runner.start_tool(
            FailingStartFailureCleanupAdapter(),
            CommandSpec(argv=("false",)),
            job_id="job-start-cleanup-fail",
            preflight=False,
        )

    assert session.removed == []
    assert runner.last_start_recovery_handle is not None


def _planned_handle_with_terminal_group_context(
    job_id: str,
    *,
    required: bool,
) -> tuple[JobHandle, str]:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    handle = JobRunner(start_session).start_tool(
        CommandAdapter(),
        CommandSpec(argv=("true",)),
        job_id=job_id,
        on_planned_handle=lambda _: required,
    )
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    return handle, start_session.uploads[stop_context_path][0]


def test_cleanup_planned_start_failure_rejects_exited_live_terminal_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handle, stop_context = _planned_handle_with_terminal_group_context(
        "job-planned-exited-live-group",
        required=True,
    )
    session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    session.reads[f"{handle.remote_workdir}/.wirestride-private/stop.context.json"] = stop_context

    def reject_live_group(*args, **kwargs):
        del args, kwargs
        raise RemoteStateError("dedicated process group is still live")

    monkeypatch.setattr(RemoteWatchdog, "verify_dedicated_process_group", reject_live_group)

    with pytest.raises(RemoteStateError, match="still live"):
        JobRunner(session).cleanup_planned_start_failure(handle)

    assert session.removed == []


def test_cleanup_planned_start_failure_rejects_required_group_when_identity_and_pid_are_missing() -> None:
    handle, stop_context = _planned_handle_with_terminal_group_context(
        "job-planned-missing-identity-group",
        required=True,
    )
    session = CheckFailingSession(
        [
            CommandResult(command="identity", exit_code=5, stdout="", stderr=""),
            CommandResult(command="pid-check", exit_code=1, stdout="", stderr=""),
            CommandResult(
                command="terminal-group-proof",
                exit_code=69,
                stdout="",
                stderr="terminal process-group identity is missing",
            ),
        ]
    )
    session.reads[f"{handle.remote_workdir}/.wirestride-private/stop.context.json"] = stop_context

    with pytest.raises(RemoteCommandError, match="identity is missing"):
        JobRunner(session).cleanup_planned_start_failure(handle)

    assert session.removed == []


def test_cleanup_planned_start_failure_removes_after_terminal_group_proof(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handle, stop_context = _planned_handle_with_terminal_group_context(
        "job-planned-terminal-group-proven",
        required=True,
    )
    session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    session.reads[f"{handle.remote_workdir}/.wirestride-private/stop.context.json"] = stop_context
    proof_calls: list[dict[str, object]] = []

    def accept_terminal_group(*args, **kwargs):
        del args
        proof_calls.append(kwargs)
        return False

    monkeypatch.setattr(RemoteWatchdog, "verify_dedicated_process_group", accept_terminal_group)

    JobRunner(session).cleanup_planned_start_failure(handle)

    assert proof_calls == [
        {
            "pid_path": handle.pid_path,
            "identity_path": handle.identity_path,
            "exit_path": handle.exit_path,
            "identity_token_digest": JobRunner._job_token_sha256(handle.job_token),
            "terminal_only": True,
        }
    ]
    assert session.removed == [handle.remote_workdir]


def test_cleanup_planned_start_failure_allows_explicitly_unrequired_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    handle, stop_context = _planned_handle_with_terminal_group_context(
        "job-planned-group-not-required",
        required=False,
    )
    session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    session.reads[f"{handle.remote_workdir}/.wirestride-private/stop.context.json"] = stop_context

    def reject_unexpected_proof(*args, **kwargs):
        del args, kwargs
        raise AssertionError("terminal group proof must not run")

    monkeypatch.setattr(RemoteWatchdog, "verify_dedicated_process_group", reject_unexpected_proof)

    JobRunner(session).cleanup_planned_start_failure(handle)

    assert session.removed == [handle.remote_workdir]


def test_cleanup_planned_start_failure_removes_unknown_workdir() -> None:
    session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=3, stdout="UNKNOWN\n", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.cleanup_planned_start_failure(
        JobHandle(
            job_id="job-planned-only",
            route=session.connected_route.route,
            tool="command",
            remote_workdir="/tmp/wirestride/job-planned-only",
            pid_path="/tmp/wirestride/job-planned-only/.wirestride-private/job.pid",
            child_pid_path="/tmp/wirestride/job-planned-only/.wirestride-private/child.pid",
            exit_path="/tmp/wirestride/job-planned-only/.wirestride-private/job.exit",
            stdout_path="/tmp/wirestride/job-planned-only/.wirestride-private/stdout.log",
            stderr_path="/tmp/wirestride/job-planned-only/.wirestride-private/stderr.log",
            identity_path="/tmp/wirestride/job-planned-only/.wirestride-private/job.identity",
            payload_path="/tmp/wirestride/job-planned-only/payload.sh",
            stop_signal=StopSignal.TERM,
            artifact_manifest=(),
            job_token="planned-token",
        )
    )

    assert session.removed == ["/tmp/wirestride/job-planned-only"]


def test_cleanup_planned_start_failure_removes_workdir_when_identity_was_not_created() -> None:
    session = FakeSession(
        [
            CommandResult(command="identity", exit_code=5, stdout="", stderr=""),
            CommandResult(command="pid-check", exit_code=1, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.cleanup_planned_start_failure(
        JobHandle(
            job_id="job-planned-no-identity",
            route=session.connected_route.route,
            tool="command",
            remote_workdir="/tmp/wirestride/job-planned-no-identity",
            pid_path="/tmp/wirestride/job-planned-no-identity/.wirestride-private/job.pid",
            child_pid_path="/tmp/wirestride/job-planned-no-identity/.wirestride-private/child.pid",
            exit_path="/tmp/wirestride/job-planned-no-identity/.wirestride-private/job.exit",
            stdout_path="/tmp/wirestride/job-planned-no-identity/.wirestride-private/stdout.log",
            stderr_path="/tmp/wirestride/job-planned-no-identity/.wirestride-private/stderr.log",
            identity_path="/tmp/wirestride/job-planned-no-identity/.wirestride-private/job.identity",
            payload_path="/tmp/wirestride/job-planned-no-identity/payload.sh",
            stop_signal=StopSignal.TERM,
            artifact_manifest=(),
            job_token="planned-token",
        )
    )

    assert any(
        "test -e /tmp/wirestride/job-planned-no-identity/.wirestride-private/job.pid" in call
        for call in session.exec_calls
    )
    assert session.removed == ["/tmp/wirestride/job-planned-no-identity"]


def test_cleanup_planned_start_failure_removes_exited_external_manifest_workdir() -> None:
    session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.cleanup_planned_start_failure(
        JobHandle(
            job_id="job-planned-external-manifest",
            route=session.connected_route.route,
            tool="command",
            remote_workdir="/tmp/wirestride/job-planned-external-manifest",
            pid_path="/tmp/wirestride/job-planned-external-manifest/.wirestride-private/job.pid",
            child_pid_path="/tmp/wirestride/job-planned-external-manifest/.wirestride-private/child.pid",
            exit_path="/tmp/wirestride/job-planned-external-manifest/.wirestride-private/job.exit",
            stdout_path="/tmp/wirestride/job-planned-external-manifest/.wirestride-private/stdout.log",
            stderr_path="/tmp/wirestride/job-planned-external-manifest/.wirestride-private/stderr.log",
            identity_path="/tmp/wirestride/job-planned-external-manifest/.wirestride-private/job.identity",
            payload_path="/tmp/wirestride/job-planned-external-manifest/payload.sh",
            stop_signal=StopSignal.TERM,
            artifact_manifest=(ArtifactSpec(name="external", remote_path="/tmp/external/result.txt"),),
            job_token="planned-token",
        )
    )

    assert session.removed == ["/tmp/wirestride/job-planned-external-manifest"]


def test_verify_planned_start_failure_cleanup_allows_missing_identity_when_pid_absent() -> None:
    session = FakeSession(
        [
            CommandResult(command="identity", exit_code=5, stdout="", stderr=""),
            CommandResult(command="pid-check", exit_code=1, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    status = runner.verify_planned_start_failure_cleanup(
        JobHandle(
            job_id="job-planned-verify-no-identity",
            route=session.connected_route.route,
            tool="command",
            remote_workdir="/tmp/wirestride/job-planned-verify-no-identity",
            pid_path="/tmp/wirestride/job-planned-verify-no-identity/.wirestride-private/job.pid",
            child_pid_path="/tmp/wirestride/job-planned-verify-no-identity/.wirestride-private/child.pid",
            exit_path="/tmp/wirestride/job-planned-verify-no-identity/.wirestride-private/job.exit",
            stdout_path="/tmp/wirestride/job-planned-verify-no-identity/.wirestride-private/stdout.log",
            stderr_path="/tmp/wirestride/job-planned-verify-no-identity/.wirestride-private/stderr.log",
            identity_path="/tmp/wirestride/job-planned-verify-no-identity/.wirestride-private/job.identity",
            payload_path="/tmp/wirestride/job-planned-verify-no-identity/payload.sh",
            stop_signal=StopSignal.TERM,
            artifact_manifest=(),
            job_token="planned-token",
        )
    )

    assert status.state is JobState.UNKNOWN
    assert any(
        "test -e /tmp/wirestride/job-planned-verify-no-identity/.wirestride-private/job.pid" in call
        for call in session.exec_calls
    )
    assert session.removed == []


def test_cleanup_planned_start_failure_rejects_missing_identity_when_pid_exists() -> None:
    session = FakeSession(
        [
            CommandResult(command="identity", exit_code=5, stdout="", stderr=""),
            CommandResult(command="pid-check", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = JobHandle(
        job_id="job-planned-pid-no-identity",
        route=session.connected_route.route,
        tool="command",
        remote_workdir="/tmp/wirestride/job-planned-pid-no-identity",
        pid_path="/tmp/wirestride/job-planned-pid-no-identity/.wirestride-private/job.pid",
        child_pid_path="/tmp/wirestride/job-planned-pid-no-identity/.wirestride-private/child.pid",
        exit_path="/tmp/wirestride/job-planned-pid-no-identity/.wirestride-private/job.exit",
        stdout_path="/tmp/wirestride/job-planned-pid-no-identity/.wirestride-private/stdout.log",
        stderr_path="/tmp/wirestride/job-planned-pid-no-identity/.wirestride-private/stderr.log",
        identity_path="/tmp/wirestride/job-planned-pid-no-identity/.wirestride-private/job.identity",
        payload_path="/tmp/wirestride/job-planned-pid-no-identity/payload.sh",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
        job_token="planned-token",
    )

    with pytest.raises(JobIdentityError, match="identity could not be verified"):
        runner.cleanup_planned_start_failure(handle)

    assert session.removed == []


def test_cleanup_planned_start_failure_rejects_identity_mismatch_status_before_removing_workdir() -> None:
    session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=5, stdout="IDENTITY_MISMATCH\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = JobHandle(
        job_id="job-planned-foreign",
        route=session.connected_route.route,
        tool="command",
        remote_workdir="/tmp/wirestride/job-planned-foreign",
        pid_path="/tmp/wirestride/job-planned-foreign/.wirestride-private/job.pid",
        child_pid_path="/tmp/wirestride/job-planned-foreign/.wirestride-private/child.pid",
        exit_path="/tmp/wirestride/job-planned-foreign/.wirestride-private/job.exit",
        stdout_path="/tmp/wirestride/job-planned-foreign/.wirestride-private/stdout.log",
        stderr_path="/tmp/wirestride/job-planned-foreign/.wirestride-private/stderr.log",
        identity_path="/tmp/wirestride/job-planned-foreign/.wirestride-private/job.identity",
        payload_path="/tmp/wirestride/job-planned-foreign/payload.sh",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
        job_token="planned-token",
    )

    with pytest.raises(JobIdentityError, match="identity could not be verified"):
        runner.cleanup_planned_start_failure(handle)

    assert session.removed == []


def test_cleanup_planned_start_failure_rejects_redacted_handle_before_removing_workdir() -> None:
    session = FakeSession([])
    runner = JobRunner(session)
    handle = JobHandle(
        job_id="job-planned-redacted",
        route=session.connected_route.route,
        tool="command",
        remote_workdir="/tmp/wirestride/job-planned-redacted",
        pid_path="/tmp/wirestride/job-planned-redacted/.wirestride-private/job.pid",
        child_pid_path="/tmp/wirestride/job-planned-redacted/.wirestride-private/child.pid",
        exit_path="/tmp/wirestride/job-planned-redacted/.wirestride-private/job.exit",
        stdout_path="/tmp/wirestride/job-planned-redacted/.wirestride-private/stdout.log",
        stderr_path="/tmp/wirestride/job-planned-redacted/.wirestride-private/stderr.log",
        identity_path="/tmp/wirestride/job-planned-redacted/.wirestride-private/job.identity",
        payload_path="/tmp/wirestride/job-planned-redacted/payload.sh",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )

    with pytest.raises(JobIdentityError, match="identity token"):
        runner.cleanup_planned_start_failure(handle)

    assert not session.exec_calls
    assert session.removed == []


def test_start_tool_uses_built_command_manifest_without_rebuilding() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = CountingManifestAdapter()

    handle = runner.start_tool(adapter, CommandSpec(argv=("ignored",)), job_id="job-counting")

    assert adapter.build_calls == 1
    assert handle.artifact_manifest[0].remote_path == "/tmp/wirestride/job-counting/capture-1.pcap"


def test_start_tool_unwraps_preflight_skipped_adapter_for_default_manifest() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = CountingManifestAdapter()

    handle = runner.start_tool(
        _PreflightSkippedAdapter(adapter),
        CommandSpec(argv=("ignored",)),
        job_id="job-wrapped-counting",
    )

    assert adapter.build_calls == 1
    assert handle.artifact_manifest[0].remote_path == "/tmp/wirestride/job-wrapped-counting/capture-1.pcap"


def test_preflight_skipped_adapter_keeps_legacy_final_collect_signature() -> None:
    class LegacyFinalCollectAdapter(CommandAdapter):
        def final_collect_skip_remote_path(self, session, spec, handle, local_dir):
            del session, spec, handle, local_dir
            return lambda remote_path: remote_path == "/tmp/wirestride/job/skipped.pcap"

    adapter = _PreflightSkippedAdapter(LegacyFinalCollectAdapter())

    skip_remote_path = adapter.final_collect_skip_remote_path(
        FakeSession([]),
        CommandSpec(argv=("echo", "x")),
        object(),
        Path("out"),
        harvest_state_dir=Path("harvest"),
        timeout=1.0,
    )

    assert skip_remote_path is not None
    assert skip_remote_path("/tmp/wirestride/job/skipped.pcap")


def test_preflight_skipped_adapter_forwards_final_collect_trust_predicate() -> None:
    class LegacyFinalCollectAdapter(CommandAdapter):
        def final_collect_skip_remote_path(self, session, spec, handle, local_dir):
            del session, spec, handle, local_dir
            return None

    spec = CommandSpec(argv=("echo", "x"))
    # The wrapper must delegate the trusted-context decision to the wrapped adapter: an adapter that
    # overrides the hook needs trusted context, a plain one does not.
    assert (
        _PreflightSkippedAdapter(LegacyFinalCollectAdapter()).requires_trusted_final_collect_context(spec)
        is True
    )
    assert _PreflightSkippedAdapter(CommandAdapter()).requires_trusted_final_collect_context(spec) is False


def test_adapter_requires_trusted_final_collect_context_for_instance_hook() -> None:
    class InstanceFinalCollectAdapter(CommandAdapter):
        def __init__(self) -> None:
            self.final_collect_skip_remote_path = (
                lambda session, spec, handle, local_dir: None
            )

    spec = CommandSpec(argv=("echo", "x"))

    assert InstanceFinalCollectAdapter().requires_trusted_final_collect_context(spec) is True


def test_adapter_requires_trusted_stage_context_for_instance_hook() -> None:
    adapter = CommandAdapter()
    spec = CommandSpec(argv=("echo", "x"))

    assert adapter.requires_trusted_stage_context(spec) is False
    adapter.stage_artifacts = lambda session, spec, handle: None

    assert adapter.requires_trusted_stage_context(spec) is True


def test_adapter_requires_trusted_cleanup_context_for_instance_hook() -> None:
    adapter = CommandAdapter()
    spec = CommandSpec(argv=("echo", "x"))

    assert adapter.requires_trusted_cleanup_context(spec) is False
    adapter.cleanup_artifacts = lambda session, spec, handle, artifact_manifest: None

    assert adapter.requires_trusted_cleanup_context(spec) is True


def test_preflight_skipped_adapter_forwards_instance_hook_trust_predicates() -> None:
    adapter = CommandAdapter()
    spec = CommandSpec(argv=("echo", "x"))
    adapter.stage_artifacts = lambda session, spec, handle: None
    adapter.cleanup_artifacts = lambda session, spec, handle, artifact_manifest: None
    wrapped = _PreflightSkippedAdapter(adapter)

    assert wrapped.requires_trusted_stage_context(spec) is True
    assert wrapped.requires_trusted_cleanup_context(spec) is True


def test_tcpdump_subclass_requires_trusted_final_collect_context_by_default() -> None:
    class CustomTcpdumpAdapter(TcpdumpAdapter):
        pass

    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)

    assert TcpdumpAdapter().requires_trusted_final_collect_context(spec) is False
    assert CustomTcpdumpAdapter().requires_trusted_final_collect_context(spec) is True


def test_start_tool_uses_overridden_adapter_artifact_manifest_for_handle() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = OverrideManifestAdapter()

    handle = runner.start_tool(adapter, CommandSpec(argv=("ignored",)), job_id="job-override")

    assert handle.artifact_manifest == (
        ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-override/override.txt"),
    )


def test_start_tool_does_not_launch_when_metadata_generation_fails() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    with pytest.raises(RuntimeError, match="manifest boom"):
        runner.start_tool(FailingManifestAdapter(), CommandSpec(argv=("ignored",)), job_id="job-metadata-fail")

    assert not any("runner.sh start" in command for command in session.exec_calls)
    assert session.created == []
    assert session.removed == []


def test_start_command_embeds_timeout_watcher_in_payload() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_command(CommandSpec(argv=("sleep", "30"), timeout=12.5), job_id="job-timeout")

    payload_path = "/tmp/wirestride/job-timeout/payload.sh"
    payload, _ = session.uploads[payload_path]
    assert "timeout_pid=''" in payload
    assert "monitor_cancelled=0" in payload
    assert "monitor_sleep_pid=''" in payload
    assert "timeout_monitor_pid=''" in payload
    assert "IFS= read -r monitor_self_stat 2>/dev/null < /proc/self/stat" in payload
    assert "cancellable_timeout_sleep() {" in payload
    assert "if cancellable_timeout_sleep 12.5; then" in payload
    assert 'wait "$monitor_sleep_pid" || sleep_status=$?' in payload
    assert "trap cancel_timeout_monitor TERM INT HUP" in payload
    assert "monitor_owned_sleep_start() {" in payload
    assert '[ "$monitor_stat_pid" = "$monitor_pid" ]' in payload
    assert '[ "$monitor_comm" = sleep ]' in payload
    assert '[ "${2:-}" = "$timeout_monitor_pid" ]' in payload
    assert 'monitor_sleep_start=$(monitor_owned_sleep_start "$monitor_sleep_pid" || true)' in payload
    assert 'observed_start=$(monitor_process_start "$monitor_sleep_pid" || true)' in payload
    assert '[ "$observed_start" = "$monitor_sleep_start" ]' in payload
    assert 'if [ -z "$monitor_sleep_start" ]; then' in payload
    assert "trap '' TERM INT HUP" in payload
    assert 'wait "$monitor_sleep_pid" 2>/dev/null || true' in payload
    assert 'signal_target TERM "$child_pid"' in payload
    assert 'signal_target KILL "$child_pid"' in payload
    assert 'wait "$timeout_pid" 2>/dev/null || true' in payload
    assert "timeout_pid=''" in payload
    assert 'trap \'status=$?; cleanup_timeout; cleanup_secrets; write_exit_file "$status"\' EXIT' in payload


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="timeout monitor process-group cleanup requires Linux process groups",
)
def test_payload_reaps_timeout_sleep_before_successful_exit(tmp_path: Path) -> None:
    private_dir = tmp_path / ".wirestride-private"
    private_dir.mkdir()
    child_pid_path = private_dir / "child.pid"
    stop_signal_path = private_dir / "stop.signal"
    exit_path = private_dir / "job.exit"
    payload_path = tmp_path / "payload.sh"
    payload_path.write_text(
        JobRunner._render_payload_script(
            CommandSpec(argv=("/bin/true",), timeout=30.0),
            child_pid_path.as_posix(),
            stop_signal_path.as_posix(),
            exit_path.as_posix(),
        ),
        encoding="utf-8",
    )
    payload_path.chmod(0o700)

    process = subprocess.Popen(
        ["/bin/sh", payload_path.as_posix()],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    )
    try:
        stdout, stderr = process.communicate(timeout=4)
        assert process.returncode == 0, (stdout, stderr)
        assert exit_path.read_text(encoding="utf-8") == "0\n"
        with pytest.raises(ProcessLookupError):
            os.killpg(process.pid, 0)
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if process.poll() is None:
            process.kill()
        try:
            process.communicate(timeout=4)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=4)


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="timeout monitor process-group cleanup requires Linux process groups",
)
def test_payload_reaps_timeout_sleep_after_initial_identity_read_failure(tmp_path: Path) -> None:
    private_dir = tmp_path / ".wirestride-private"
    private_dir.mkdir()
    child_pid_path = private_dir / "child.pid"
    stop_signal_path = private_dir / "stop.signal"
    exit_path = private_dir / "job.exit"
    first_proc_read = tmp_path / "first-proc-read"
    command = f"while [ ! -d {shlex.quote(first_proc_read.as_posix())} ]; do sleep 0.01; done"
    payload_path = tmp_path / "payload.sh"
    payload_path.write_text(
        JobRunner._render_payload_script(
            CommandSpec(argv=("/bin/sh", "-c", command), timeout=30.0),
            child_pid_path.as_posix(),
            stop_signal_path.as_posix(),
            exit_path.as_posix(),
        ),
        encoding="utf-8",
    )
    payload_path.chmod(0o700)
    shim_dir = tmp_path / "bin"
    shim_dir.mkdir()
    cat_shim = shim_dir / "cat"
    cat_shim.write_text(
        "#!/bin/sh\n"
        "case ${1:-} in\n"
        "  /proc/*/stat)\n"
        f"    if mkdir {shlex.quote(first_proc_read.as_posix())} 2>/dev/null; then exit 1; fi\n"
        "    ;;\n"
        "esac\n"
        'exec /bin/cat "$@"\n',
        encoding="utf-8",
    )
    cat_shim.chmod(0o700)
    environment = dict(os.environ)
    environment["PATH"] = f"{shim_dir}{os.pathsep}{environment.get('PATH', '')}"

    process = subprocess.Popen(
        ["/bin/sh", payload_path.as_posix()],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        env=environment,
    )
    try:
        stdout, stderr = process.communicate(timeout=4)
        assert first_proc_read.is_dir()
        assert process.returncode == 0, (stdout, stderr)
        assert exit_path.read_text(encoding="utf-8") == "0\n"
        with pytest.raises(ProcessLookupError):
            os.killpg(process.pid, 0)
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if process.poll() is None:
            process.kill()
        try:
            process.communicate(timeout=4)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=4)


@pytest.mark.parametrize("forged_identity", ["wrong-ppid", "wrong-command"])
@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="timeout monitor process identity checks require Linux procfs",
)
def test_payload_does_not_rebind_timeout_sleep_to_unowned_identity(
    tmp_path: Path,
    forged_identity: str,
) -> None:
    private_dir = tmp_path / ".wirestride-private"
    private_dir.mkdir()
    child_pid_path = private_dir / "child.pid"
    stop_signal_path = private_dir / "stop.signal"
    exit_path = private_dir / "job.exit"
    first_proc_read = tmp_path / "first-proc-read"
    retry_read = tmp_path / "retry-read"
    monitor_sleep_pid_path = tmp_path / "monitor-sleep.pid"
    command = f"while [ ! -d {shlex.quote(first_proc_read.as_posix())} ]; do sleep 0.01; done"
    payload_path = tmp_path / "payload.sh"
    payload_path.write_text(
        JobRunner._render_payload_script(
            CommandSpec(argv=("/bin/sh", "-c", command), timeout=30.0),
            child_pid_path.as_posix(),
            stop_signal_path.as_posix(),
            exit_path.as_posix(),
        ),
        encoding="utf-8",
    )
    payload_path.chmod(0o700)
    sentinel = subprocess.Popen(["/bin/sleep", "30"])
    process: subprocess.Popen[str] | None = None
    try:
        shim_dir = tmp_path / "bin"
        shim_dir.mkdir()
        cat_shim = shim_dir / "cat"
        if forged_identity == "wrong-ppid":
            forged_stat = (
                f'    stat=$(/bin/cat "/proc/{sentinel.pid}/stat") || exit 1\n'
                '    stat_tail=${stat#* }\n'
                '    printf \'%s %s\\n\' "$target_pid" "$stat_tail"\n'
            )
        else:
            forged_stat = (
                '    stat=$(/bin/cat "$1") || exit 1\n'
                '    stat_tail=${stat##*) }\n'
                '    printf \'%s (sleep) extra) %s\\n\' "$target_pid" "$stat_tail"\n'
            )
        cat_shim.write_text(
            "#!/bin/sh\n"
            "case ${1:-} in\n"
            "  /proc/*/stat)\n"
            '    target_pid=${1#/proc/}\n'
            '    target_pid=${target_pid%/stat}\n'
            f"    printf '%s\\n' \"$target_pid\" > {shlex.quote(monitor_sleep_pid_path.as_posix())}\n"
            f"    if mkdir {shlex.quote(first_proc_read.as_posix())} 2>/dev/null; then exit 1; fi\n"
            f"    mkdir {shlex.quote(retry_read.as_posix())} 2>/dev/null || true\n"
            f"{forged_stat}"
            "    exit 0\n"
            "    ;;\n"
            "esac\n"
            'exec /bin/cat "$@"\n',
            encoding="utf-8",
        )
        cat_shim.chmod(0o700)
        environment = dict(os.environ)
        environment["PATH"] = f"{shim_dir}{os.pathsep}{environment.get('PATH', '')}"
        process = subprocess.Popen(
            ["/bin/sh", payload_path.as_posix()],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
            env=environment,
        )

        deadline = time.monotonic() + 4
        while not retry_read.is_dir() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert retry_read.is_dir()
        with pytest.raises(subprocess.TimeoutExpired):
            process.wait(timeout=0.25)
        monitor_sleep_pid = int(monitor_sleep_pid_path.read_text(encoding="utf-8"))
        os.kill(monitor_sleep_pid, 0)
        assert not exit_path.exists()
    finally:
        if process is not None:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.communicate(timeout=4)
        if sentinel.poll() is None:
            sentinel.kill()
        sentinel.wait(timeout=4)


@pytest.mark.skipif(
    not sys.platform.startswith("linux"),
    reason="timeout monitor process-group cleanup requires Linux process groups",
)
def test_payload_zero_timeout_survives_completed_monitor_sleep(tmp_path: Path) -> None:
    private_dir = tmp_path / ".wirestride-private"
    private_dir.mkdir()
    child_pid_path = private_dir / "child.pid"
    stop_signal_path = private_dir / "stop.signal"
    exit_path = private_dir / "job.exit"
    payload_path = tmp_path / "payload.sh"
    payload_path.write_text(
        JobRunner._render_payload_script(
            CommandSpec(argv=("/bin/sleep", "30"), timeout=0.0),
            child_pid_path.as_posix(),
            stop_signal_path.as_posix(),
            exit_path.as_posix(),
        ),
        encoding="utf-8",
    )
    payload_path.chmod(0o700)
    shim_dir = tmp_path / "bin"
    shim_dir.mkdir()
    first_proc_read = tmp_path / "first-proc-read"
    cat_shim = shim_dir / "cat"
    cat_shim.write_text(
        "#!/bin/sh\n"
        "case ${1:-} in\n"
        "  /proc/*/stat)\n"
        f"    if mkdir {shlex.quote(first_proc_read.as_posix())} 2>/dev/null; then exit 1; fi\n"
        "    ;;\n"
        "esac\n"
        "exec /bin/cat \"$@\"\n",
        encoding="utf-8",
    )
    cat_shim.chmod(0o700)
    environment = dict(os.environ)
    environment["PATH"] = f"{shim_dir}{os.pathsep}{environment.get('PATH', '')}"

    process = subprocess.Popen(
        ["/bin/sh", payload_path.as_posix()],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
        env=environment,
    )
    try:
        stdout, stderr = process.communicate(timeout=4)
        assert process.returncode is not None, (stdout, stderr)
        assert first_proc_read.is_dir()
        assert exit_path.read_text(encoding="utf-8") == f"{process.returncode}\n"
        with pytest.raises(ProcessLookupError):
            os.killpg(process.pid, 0)
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        if process.poll() is None:
            process.kill()
        try:
            process.communicate(timeout=4)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate(timeout=4)


def test_start_command_renders_signal_interrupt_resistant_wait_loop() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-signal-loop")

    payload, _ = session.uploads["/tmp/wirestride/job-signal-loop/payload.sh"]
    assert "while true; do" in payload
    assert 'if [ -n "$pending_signal" ] && kill -0 "$child_pid" 2>/dev/null; then' in payload
    assert "pending_signal=''" in payload
    assert "continue" in payload


def test_status_script_verifies_token_file_before_reusing_exit_file() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_command(CommandSpec(argv=("true",)), job_id="job-exit-reuse")

    runner_script, _ = session.uploads["/tmp/wirestride/job-exit-reuse/runner.sh"]
    status_start = runner_script.index("  status)")
    status_section = runner_script[status_start : runner_script.index("  *)", status_start)]
    exit_check = status_section.index('if [ -f "$exit_file" ]; then')
    token_file_check = status_section.index('if ! verify_identity_file "$identity_file" "$token"; then')
    exit_emit = status_section.index("printf 'EXIT:%s\\n'")
    identity_check = status_section.index(
        'if ! verify_identity "$pid" "$identity_file" "$token" "$payload" "$process_start_file"; then'
    )
    assert exit_check < token_file_check < exit_emit < identity_check
    exit_recheck = status_section.index('if [ -f "$exit_file" ]; then', identity_check)
    exit_reemit = status_section.index("printf 'EXIT:%s\\n'", exit_recheck)
    assert identity_check < exit_recheck < exit_reemit
    liveness_check = status_section.index('if kill -0 "$pid" 2>/dev/null; then')
    final_exit_recheck = status_section.index('if [ -f "$exit_file" ]; then', liveness_check)
    final_token_file_check = status_section.index(
        'if ! verify_identity_file "$identity_file" "$token"; then', final_exit_recheck
    )
    final_exit_emit = status_section.index("printf 'EXIT:%s\\n'", final_exit_recheck)
    assert liveness_check < final_exit_recheck < final_token_file_check < final_exit_emit
    assert '[ -z "$payload" ] || process_argv_matches_payload "$pid_value" "$payload" || return 1' in (
        runner_script
    )
    assert "cmdline_nul_count=$(tr -cd '\\000'" in runner_script
    assert '[ "$cmdline_nul_count" = 2 ] || return 1' in runner_script
    assert "printf '%s\\000%s\\000' \"$argv0\" \"$payload\" | cmp -s" in runner_script


def test_stop_script_verifies_token_file_before_forced_signal() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_command(CommandSpec(argv=("true",)), job_id="job-force-token")

    runner_script, _ = session.uploads["/tmp/wirestride/job-force-token/runner.sh"]
    stop_section = runner_script[runner_script.index("  stop)") : runner_script.index("  status)")]
    token_file_check = stop_section.index('if ! verify_identity_file "$identity_file" "$token"; then')
    process_start_check = stop_section.index(
        'if ! verify_process_start_identity "$pid" "$process_start_file"; then'
    )
    forced_payload_check = stop_section.index(
        'if [ "$force" != "1" ] && ! verify_identity \\\n'
        '        "$pid" "$identity_file" "$token" "$payload" "$process_start_file"; then'
    )
    signal_call = stop_section.index('signal_process_tree "$signal" "$pid"')
    assert token_file_check < process_start_check < forced_payload_check < signal_call


def test_start_command_preserves_shell_quoting_for_exported_env_values() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_command(
        CommandSpec(argv=("echo", "hello"), env={"GREETING": "hello world"}),
        job_id="job-env-quote",
    )

    payload_path = "/tmp/wirestride/job-env-quote/payload.sh"
    payload, _ = session.uploads[payload_path]
    assert "export GREETING='hello world'" in payload


@pytest.mark.parametrize("force", (False, True), ids=("verified-argv", "force"))
def test_stop_with_kill_uses_verified_watchdog_group_stop(force: bool) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="WATCHDOG_STOPPED\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-kill")

    runner.stop(handle, signal=StopSignal.KILL, force=force)

    stop_command = session.exec_calls[-1]
    assert "grep -F" not in stop_command
    assert "sh /tmp/wirestride/job-kill/runner.sh stop-protocol" in stop_command
    assert runner_module._RUNNER_LIFECYCLE_PROTOCOL in stop_command
    assert (
        "then sh /tmp/wirestride/job-kill/runner.sh lifecycle "
        f"'{runner_module._RUNNER_LIFECYCLE_PROTOCOL}' watchdog-stop "
        "/tmp/wirestride/job-kill/.wirestride-private/job.pid "
        "/tmp/wirestride/job-kill/.wirestride-private/child.pid "
        "/tmp/wirestride/job-kill/.wirestride-private/job.identity "
        f"{handle.job_token} "
        "/tmp/wirestride/job-kill/payload.sh "
        "/tmp/wirestride/job-kill/.wirestride-private/job.exit "
        f"KILL publish {int(force)}; lifecycle_status=$?; "
    ) in stop_command
    assert "runner.sh lifecycle " + f"'{runner_module._RUNNER_LIFECYCLE_PROTOCOL}' stop " not in stop_command


@pytest.mark.parametrize(
    ("exit_code", "stdout"),
    ((7, ""), (0, "RUNNER_INCOMPATIBLE\n"), (7, "WATCHDOG_STOPPED\n")),
    ids=("unmarked", "unsupported", "probe-only-spoof"),
)
def test_kill_rejects_runner_without_watchdog_lifecycle_protocol(
    exit_code: int,
    stdout: str,
) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=exit_code, stdout=stdout, stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-old-kill-runner")

    with pytest.raises(JobIdentityError, match="PID/start-time identity protocol"):
        runner.stop(handle, signal=StopSignal.KILL)


def test_kill_fails_closed_when_verified_group_does_not_stop() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(
                command="stop",
                exit_code=75,
                stdout="",
                stderr="WATCHDOG_STOP_FAILED:TARGETS_REMAIN_LIVE\n",
            ),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-kill-group-live")

    with pytest.raises(RemoteCommandError, match="WATCHDOG_STOP_FAILED:TARGETS_REMAIN_LIVE"):
        runner.stop(handle, signal=StopSignal.KILL)

    assert not any("watchdog-publish-exit" in command for command in session.exec_calls)


def test_kill_fails_closed_when_remote_pid_marker_is_missing() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=4, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-kill-no-pid")

    with pytest.raises(RemoteStateError, match="remote PID marker is missing"):
        runner.stop(handle, signal=StopSignal.KILL)

    assert not any("watchdog-publish-exit" in command for command in session.exec_calls)


def test_non_kill_stop_keeps_missing_pid_marker_idempotent() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=4, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-term-no-pid")

    runner.stop(handle, signal=StopSignal.TERM)


def test_kill_rejects_false_terminal_output() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="WATCHDOG_STOPPED:137\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-kill-false-terminal")

    with pytest.raises(RemoteStateError, match="malformed verified KILL state"):
        runner.stop(handle, signal=StopSignal.KILL)


@pytest.mark.parametrize(
    ("exit_code", "stdout"),
    ((7, ""), (0, "RUNNER_INCOMPATIBLE\n")),
    ids=("legacy-unmarked", "unsupported-marker"),
)
def test_stop_rejects_runner_without_required_lifecycle_protocol(
    exit_code: int,
    stdout: str,
) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=exit_code, stdout=stdout, stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-old-runner")

    with pytest.raises(JobIdentityError, match="PID/start-time identity protocol"):
        runner.stop(handle, force=True)


@pytest.mark.parametrize(
    ("exit_code", "stdout"),
    ((7, "RUNNING\n"), (0, "RUNNER_INCOMPATIBLE\n")),
    ids=("legacy-spoofed-running", "unsupported-marker"),
)
def test_status_does_not_trust_runner_without_required_lifecycle_protocol(
    exit_code: int,
    stdout: str,
) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=exit_code, stdout=stdout, stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-old-status")

    status = runner.status(handle)

    assert status.state is JobState.UNKNOWN


def test_stop_refuses_unverified_job_identity_by_default() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=5, stdout="IDENTITY_MISMATCH\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-stale")

    with pytest.raises(JobIdentityError, match="identity could not be verified"):
        runner.stop(handle)

    assert f" {handle.payload_path} TERM 0; lifecycle_status=$?" in session.exec_calls[-1]
    assert session.exec_calls[-1].endswith(
        "else printf 'RUNNER_INCOMPATIBLE\\n'; exit 7; fi"
    )


def test_stop_failure_redacts_identity_token_from_error() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=9, stdout="", stderr="boom"),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-stop-redact")

    with pytest.raises(RemoteCommandError) as exc_info:
        runner.stop(handle)

    assert handle.job_token in session.exec_calls[-1]
    assert handle.job_token not in str(exc_info.value)
    assert handle.job_token not in exc_info.value.command
    assert handle.job_token not in exc_info.value.stderr


def test_status_failure_redacts_identity_token_from_error() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=9, stdout="", stderr="boom"),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-status-redact")

    with pytest.raises(RemoteCommandError) as exc_info:
        runner.status(handle)

    assert handle.job_token in session.exec_calls[-1]
    assert handle.job_token not in str(exc_info.value)
    assert handle.job_token not in exc_info.value.command
    assert handle.job_token not in exc_info.value.stderr


def test_status_failure_redacts_identity_token_from_remote_stderr() -> None:
    session = FakeSession([CommandResult(command="start", exit_code=0, stdout="", stderr="")])
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-status-stderr-redact")
    session.responses.append(
        CommandResult(command="status", exit_code=9, stdout="", stderr=f"leaked {handle.job_token}")
    )

    with pytest.raises(RemoteCommandError) as exc_info:
        runner.status(handle)

    assert handle.job_token not in str(exc_info.value)
    assert handle.job_token not in exc_info.value.stderr
    assert "[REDACTED]" in str(exc_info.value)


def test_status_malformed_state_redacts_identity_token_from_remote_output() -> None:
    session = FakeSession([CommandResult(command="start", exit_code=0, stdout="", stderr="")])
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-status-state-redact")
    session.responses.append(
        CommandResult(command="status", exit_code=6, stdout=f"MALFORMED:{handle.job_token}\n", stderr="")
    )

    with pytest.raises(RemoteStateError) as exc_info:
        runner.status(handle)

    assert handle.job_token not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


def test_stop_force_allows_unverified_recovery_path() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-force")

    runner.stop(handle, force=True)

    assert f" {handle.payload_path} TERM 1; lifecycle_status=$?" in session.exec_calls[-1]
    assert session.exec_calls[-1].endswith(
        "else printf 'RUNNER_INCOMPATIBLE\\n'; exit 7; fi"
    )


def test_stop_force_refuses_identity_token_mismatch() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=5, stdout="IDENTITY_MISMATCH\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-force-stale")
    forged_handle = replace(handle, job_token="wrong-token")
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    session.reads[stop_context_path] = session.uploads[stop_context_path][0]

    with pytest.raises(ResumeContextError, match="restored stop context marker"):
        runner.stop(forged_handle, force=True)

    assert not any("runner.sh stop" in call for call in session.exec_calls)


def test_start_writes_non_secret_stop_context_marker() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    handle = JobRunner(session).start_command(
        CommandSpec(argv=("sleep", "30")),
        job_id="job-stop-context-token",
    )
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    marker = json.loads(session.uploads[stop_context_path][0])

    assert "job_token" not in marker
    assert handle.job_token not in session.uploads[stop_context_path][0]
    assert marker["job_token_sha256"] == JobRunner._job_token_sha256(handle.job_token)
    assert marker["requires_terminal_group_proof"] is False
    assert marker["terminal_group_proof_hmac"] == JobRunner._terminal_group_proof_hmac(
        handle,
        required=False,
    )


def test_supervised_start_persists_token_bound_terminal_group_requirement() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    handle = JobRunner(session).start_tool(
        CommandAdapter(),
        CommandSpec(argv=("sleep", "30")),
        job_id="job-supervised-stop-context",
        on_planned_handle=lambda _: True,
    )
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    marker = json.loads(session.uploads[stop_context_path][0])

    assert marker["requires_terminal_group_proof"] is True
    assert marker["terminal_group_proof_hmac"] == JobRunner._terminal_group_proof_hmac(
        handle,
        required=True,
    )
    assert handle.job_token not in session.uploads[stop_context_path][0]


def test_restored_batch_job_collect_and_cleanup_repeat_terminal_group_proof(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    spec = CommandSpec(argv=("true",))
    handle = JobRunner(start_session).start_tool(
        CommandAdapter(),
        spec,
        job_id="job-restored-supervised-group",
        on_planned_handle=lambda _: True,
    )
    batch = BatchHandle(
        batch_id="batch-restored-supervised-group",
        entries=(
            ExecutionHandle(
                label="sensor",
                job_handle=handle,
                local_dir_name="sensor",
            ),
        ),
    )
    resumed = BatchHandle.from_dict(
        batch.to_resume_dict(include_secrets=True)
    ).entries[0].job_handle
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    session.reads[stop_context_path] = start_session.uploads[stop_context_path][0]
    session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    runner = JobRunner(session)

    def reject_live_group(*args, **kwargs):
        del args, kwargs
        raise RemoteStateError("dedicated process group is still live")

    monkeypatch.setattr(RemoteWatchdog, "verify_dedicated_process_group", reject_live_group)

    with pytest.raises(RemoteStateError, match="still live"):
        runner.collect(
            resumed,
            local_dir=tmp_path,
            adapter=CommandAdapter(),
            spec=spec,
            cleanup_on_success=False,
        )

    assert session.download_artifact_args is None
    assert session.removed == []

    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        lambda *args, **kwargs: False,
    )
    result = runner.collect(
        resumed,
        local_dir=tmp_path,
        adapter=CommandAdapter(),
        spec=spec,
        cleanup_on_success=False,
    )
    assert result.exit_code == 0

    monkeypatch.setattr(RemoteWatchdog, "verify_dedicated_process_group", reject_live_group)
    with pytest.raises(RemoteStateError, match="still live"):
        runner.cleanup(resumed)
    assert session.removed == []

    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        lambda *args, **kwargs: False,
    )
    runner.cleanup(resumed)
    assert session.removed == [handle.remote_workdir]


def test_restored_terminal_group_requirement_rejects_tampered_hmac() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    handle = JobRunner(start_session).start_tool(
        CommandAdapter(),
        CommandSpec(argv=("true",)),
        job_id="job-tampered-terminal-group-context",
        on_planned_handle=lambda _: True,
    )
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    marker = json.loads(start_session.uploads[stop_context_path][0])
    marker["requires_terminal_group_proof"] = False
    session = FakeSession([])
    session.reads[stop_context_path] = json.dumps(marker)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))

    with pytest.raises(ResumeContextError, match="terminal group proof marker"):
        JobRunner(session)._requires_terminal_group_proof(resumed)


@pytest.mark.parametrize(
    ("probe_stdout", "expected"),
    [
        ("TERMINAL_GROUP_REQUIRED\n", True),
        ("TERMINAL_GROUP_NOT_REQUIRED\n", False),
    ],
)
def test_legacy_stop_context_derives_terminal_group_requirement_from_pgrp(
    probe_stdout: str,
    expected: bool,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    handle = JobRunner(start_session).start_command(
        CommandSpec(argv=("true",)),
        job_id=f"job-legacy-terminal-group-{expected}",
    )
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    marker = json.loads(start_session.uploads[stop_context_path][0])
    marker.pop("requires_terminal_group_proof")
    marker.pop("terminal_group_proof_hmac")
    session = FakeSession([])
    session.terminal_group_probe_stdout = probe_stdout
    session.reads[stop_context_path] = json.dumps(marker)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))

    assert JobRunner(session)._requires_terminal_group_proof(resumed) is expected


def test_stop_force_refuses_old_runner_success_after_identity_mismatch() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="identity", exit_code=5, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-force-old-runner")
    forged_handle = replace(handle, job_token="wrong-token")

    with pytest.raises(JobIdentityError, match="identity could not be verified"):
        runner.stop(forged_handle, force=True)

    assert not any("runner.sh stop" in call for call in session.exec_calls)


def test_stop_uses_su_context_when_spec_is_provided() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = CommandSpec(argv=("sleep", "30"), su_user="root", su_password="topsecret")
    handle = runner.start_command(spec, job_id="job-su-stop")

    runner.stop(handle, spec=spec)

    stop_command = session.exec_calls[-1]
    assert "exec su \"$1\" -c \"$2\"" in stop_command
    assert "topsecret" not in stop_command
    assert session.exec_call_kwargs[-1]["stdin_data"] == "topsecret\n"


def test_stop_does_not_use_non_root_su_context_for_runner_owned_state() -> None:
    session = FakeSession(
        [
            CommandResult(command="chmod", exit_code=0, stdout="", stderr=""),
            CommandResult(command="chmod", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = CommandSpec(argv=("sleep", "30"), su_user="capture", su_password="topsecret")
    handle = runner.start_command(spec, job_id="job-su-user-stop")

    runner.stop(handle, spec=spec)

    stop_command = session.exec_calls[-1]
    assert "exec su" not in stop_command
    assert "topsecret" not in stop_command
    assert session.exec_call_kwargs[-1]["stdin_data"] is None


def test_stop_uses_sudo_context_when_spec_is_provided() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="WATCHDOG_STOPPED:137\n", stderr=""),
            CommandResult(command="publish", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = CommandSpec(argv=("sleep", "30"), sudo=True, sudo_password="topsecret")
    handle = runner.start_command(spec, job_id="job-sudo-stop")

    runner.stop(handle, signal=StopSignal.KILL, spec=spec, force=True)

    stop_command = next(command for command in session.exec_calls if "watchdog-stop" in command)
    publish_command = next(command for command in session.exec_calls if "watchdog-publish-exit" in command)
    assert 'exec sudo -S -p "" -- sh -c "$1"' in stop_command
    assert " KILL defer 1; lifecycle_status=$?" in stop_command
    assert "exec sudo" not in publish_command
    assert " 137; lifecycle_status=$?" in publish_command
    assert "topsecret" not in stop_command
    stop_kwargs = next(
        kwargs
        for command, kwargs in zip(session.exec_calls, session.exec_call_kwargs, strict=True)
        if "watchdog-stop" in command
    )
    publish_kwargs = next(
        kwargs
        for command, kwargs in zip(session.exec_calls, session.exec_call_kwargs, strict=True)
        if "watchdog-publish-exit" in command
    )
    assert stop_kwargs["stdin_data"] == "topsecret\n"
    assert "stdin_data" not in publish_kwargs


def test_kill_uses_su_defer_then_unprivileged_publish() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="WATCHDOG_STOPPED:137\n", stderr=""),
            CommandResult(command="publish", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = CommandSpec(argv=("sleep", "30"), su_user="root", su_password="topsecret")
    handle = runner.start_command(spec, job_id="job-su-root-kill")

    runner.stop(handle, signal=StopSignal.KILL, spec=spec)

    stop_command = next(command for command in session.exec_calls if "watchdog-stop" in command)
    publish_command = next(command for command in session.exec_calls if "watchdog-publish-exit" in command)
    assert 'exec su "$1" -c "$2"' in stop_command
    assert " KILL defer 0; lifecycle_status=$?" in stop_command
    assert "exec su" not in publish_command
    assert "topsecret" not in stop_command
    stop_kwargs = next(
        kwargs
        for command, kwargs in zip(session.exec_calls, session.exec_call_kwargs, strict=True)
        if "watchdog-stop" in command
    )
    assert stop_kwargs["stdin_data"] == "topsecret\n"


@pytest.mark.parametrize(
    ("publish_result", "error_type", "message"),
    (
        (
            CommandResult(command="publish", exit_code=7, stdout="RUNNER_INCOMPATIBLE\n", stderr=""),
            JobIdentityError,
            "PID/start-time identity protocol",
        ),
        (
            CommandResult(command="publish", exit_code=75, stdout="", stderr="publish failed"),
            RemoteCommandError,
            "publish failed",
        ),
        (
            CommandResult(command="publish", exit_code=0, stdout="WATCHDOG_STOPPED\n", stderr=""),
            RemoteStateError,
            "malformed KILL publication state",
        ),
    ),
    ids=("protocol", "command", "spoofed-output"),
)
def test_privileged_kill_fails_closed_when_unprivileged_publication_fails(
    publish_result: CommandResult,
    error_type: type[Exception],
    message: str,
) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="WATCHDOG_STOPPED:137\n", stderr=""),
            publish_result,
        ]
    )
    runner = JobRunner(session)
    spec = CommandSpec(argv=("sleep", "30"), sudo=True, sudo_password="topsecret")
    handle = runner.start_command(spec, job_id="job-sudo-kill-publish-fail")

    with pytest.raises(error_type, match=message):
        runner.stop(handle, signal=StopSignal.KILL, spec=spec)

    publish_command = next(command for command in session.exec_calls if "watchdog-publish-exit" in command)
    assert "exec sudo" not in publish_command
    assert "topsecret" not in publish_command


def test_stop_rejects_resumed_privileged_command_without_live_context() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    spec = CommandSpec(argv=("sleep", "30"), sudo=True)
    handle = JobRunner(start_session).start_command(spec, job_id="job-resumed-sudo-stop")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession([])

    with pytest.raises(ResumeContextError, match="requires live start context for privileged stop"):
        JobRunner(stop_session).stop(resumed)

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_rejects_tampered_privileged_command_stop_context_marker() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    spec = CommandSpec(argv=("sleep", "30"), sudo=True)
    handle = JobRunner(start_session).start_command(spec, job_id="job-tampered-sudo-stop")
    resume_data = handle.to_resume_dict(include_secrets=True)
    resume_data["requires_privileged_stop_context"] = False
    resumed = JobHandle.from_dict(resume_data)
    stop_session = FakeSession([])
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    stop_session.reads[stop_context_path] = start_session.uploads[stop_context_path][0]

    with pytest.raises(ResumeContextError, match="requires live start context for privileged stop"):
        JobRunner(stop_session).stop(resumed)

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_force_stop_rejects_tampered_privileged_command_stop_context_marker() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    spec = CommandSpec(argv=("sleep", "30"), sudo=True)
    handle = JobRunner(start_session).start_command(spec, job_id="job-force-tampered-sudo-stop")
    resume_data = handle.to_resume_dict(include_secrets=True)
    resume_data["requires_privileged_stop_context"] = False
    resumed = JobHandle.from_dict(resume_data)
    stop_session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    stop_session.reads[stop_context_path] = start_session.uploads[stop_context_path][0]

    with pytest.raises(ResumeContextError, match="requires live start context for privileged stop"):
        JobRunner(stop_session).stop(resumed, force=True)

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_start_tool_marks_custom_elevated_command_for_restored_stop_context() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    handle = JobRunner(start_session).start_tool(
        ElevatingCommandAdapter(),
        CommandSpec(argv=("sleep", "30")),
        job_id="job-custom-elevated-stop",
    )
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession([])

    assert resumed.requires_privileged_stop_context is True
    with pytest.raises(ResumeContextError, match="requires live start context for privileged stop"):
        JobRunner(stop_session).stop(resumed, spec=CommandSpec(argv=("sleep", "30")))

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_live_stop_uses_start_command_privilege_for_custom_adapter() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_tool(
        ElevatingCommandAdapter(),
        CommandSpec(argv=("sleep", "30")),
        job_id="job-live-custom-elevated-stop",
    )

    runner.stop(handle)

    stop_command = session.exec_calls[-1]
    assert "sudo -n sh -c" in stop_command


def test_live_stop_uses_trusted_command_when_handle_privilege_marker_is_tampered() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_tool(
        ElevatingCommandAdapter(),
        CommandSpec(argv=("sleep", "30")),
        job_id="job-live-custom-elevated-tampered-stop",
    )
    tampered = replace(handle, requires_privileged_stop_context=False)

    runner.stop(tampered)

    stop_command = session.exec_calls[-1]
    assert "sudo -n sh -c" in stop_command


def test_live_stop_and_collect_uses_start_command_privilege_for_custom_adapter(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="wait", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_tool(
        ElevatingCommandAdapter(),
        CommandSpec(argv=("sleep", "30")),
        job_id="job-live-custom-elevated-stop-collect",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    result = runner.stop_and_collect(
        handle,
        local_dir=tmp_path,
        cleanup_on_success=False,
        timeout=0,
        poll_interval=0,
    )

    assert result.exit_code == 0
    stop_command = next(command for command in session.exec_calls if "runner.sh stop" in command)
    assert "sudo -n sh -c" in stop_command


def test_stop_rejects_tampered_custom_elevated_stop_context_marker() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    spec = CommandSpec(argv=("sleep", "30"))
    handle = JobRunner(start_session).start_tool(
        ElevatingCommandAdapter(),
        spec,
        job_id="job-tampered-custom-elevated-stop",
    )
    resume_data = handle.to_resume_dict(include_secrets=True)
    resume_data["requires_privileged_stop_context"] = False
    resumed = JobHandle.from_dict(resume_data)
    stop_session = FakeSession([])
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    stop_session.reads[stop_context_path] = start_session.uploads[stop_context_path][0]

    with pytest.raises(ResumeContextError, match="requires live start context for privileged stop"):
        JobRunner(stop_session).stop(resumed, spec=spec, adapter=ElevatingCommandAdapter())

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_allows_resumed_unprivileged_command_without_live_context() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    handle = JobRunner(start_session).start_command(CommandSpec(argv=("sleep", "30")), job_id="job-resumed-stop")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession([CommandResult(command="stop", exit_code=0, stdout="", stderr="")])
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    stop_session.reads[stop_context_path] = start_session.uploads[stop_context_path][0]

    JobRunner(stop_session).stop(resumed)

    assert any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_rejects_legacy_command_handle_without_stop_context_marker() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    handle = JobRunner(start_session).start_command(CommandSpec(argv=("sleep", "30")), job_id="job-legacy-stop")
    legacy_data = handle.to_resume_dict(include_secrets=True)
    legacy_data.pop("requires_privileged_stop_context")
    resumed = JobHandle.from_dict(legacy_data)
    stop_session = FakeSession([])

    with pytest.raises(ResumeContextError, match="requires live start context for restored stop"):
        JobRunner(stop_session).stop(resumed, spec=CommandSpec(argv=("sleep", "30")))

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_and_collect_rejects_resumed_privileged_command_before_collect_preflight(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    spec = CommandSpec(argv=("sleep", "30"), sudo=True)
    handle = JobRunner(start_session).start_command(spec, job_id="job-resumed-sudo-stop-collect")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession([])

    with pytest.raises(ResumeContextError, match="requires live start context for privileged stop"):
        JobRunner(stop_session).stop_and_collect(resumed, local_dir=tmp_path)

    assert stop_session.exec_calls == []
    assert stop_session.download_artifact_args is None


def test_stop_rejects_detached_sudo_command_only_strategy() -> None:
    session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="job-sudo-command-only")

    with pytest.raises(RouteValidationError, match="AttachedRunner"):
        runner.stop(handle, spec=spec)

    assert not any("runner.sh stop" in command for command in session.exec_calls)


def test_least_privilege_payload_invokes_only_sudo_tcpdump() -> None:
    # The core least-privilege guarantee: the privileged step is exactly `sudo -n -- tcpdump ...`,
    # never `sudo sh -c` (umask wrapper) or `sudo env`, so a sudoers granting only `sudo tcpdump`
    # suffices. Asserted at the rendered-payload level so a regression can't slip past unit tests.
    session = FakeSession([])
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="lp", preflight=False)

    payload, _ = session.uploads[handle.payload_path]
    assert 'exec sudo -n -- "$@"' in payload
    assert "sudo -n -- sh -c" not in payload
    assert "run_command env" not in payload
    assert "run_command tcpdump -i eth0 -w /tmp/wirestride/lp/cap%Y%m%d_%H%M%S.pcap" in payload
    assert "-Z hopper" in payload


def test_stop_allows_detached_sudo_command_only_with_privilege_drop_user() -> None:
    # The drop-user exemption: tcpdump -Z dropped to the SSH user, so a detached SUDO_COMMAND_ONLY
    # capture is stoppable with an UNPRIVILEGED runner.sh stop (no sudo wrap, no AttachedRunner).
    session = FakeSession([])
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="job-drop", preflight=False)

    runner.stop(handle, spec=spec)  # must not raise

    stop_commands = [command for command in session.exec_calls if "runner.sh" in command and "stop" in command]
    assert stop_commands, "expected an unprivileged runner.sh stop"
    assert all("sudo" not in command for command in stop_commands)


def test_stop_rejects_non_tcpdump_command_only_with_privilege_drop_user_attribute() -> None:
    session = FakeSession([])
    runner = JobRunner(session)
    spec = CommandSpec(argv=("sleep", "60"), sudo=True)
    object.__setattr__(
        spec,
        "strategy",
        ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    object.__setattr__(spec, "privilege_drop_user", "hopper")
    handle = runner.start_tool(CommandAdapter(), spec, job_id="job-fake-drop", preflight=False)

    with pytest.raises(RouteValidationError, match="AttachedRunner"):
        runner.stop(handle, spec=spec)

    stop_commands = [command for command in session.exec_calls if "runner.sh" in command and "stop" in command]
    assert stop_commands == []


def test_stop_rejects_drop_user_that_is_not_route_target() -> None:
    session = FakeSession([])
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="otheruser",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    with pytest.raises(ToolPreflightError, match="must equal the SSH connection user"):
        runner.start_tool(TcpdumpAdapter(), spec, job_id="job-drop-mismatch", preflight=False)

    stop_commands = [command for command in session.exec_calls if "runner.sh" in command and "stop" in command]
    assert stop_commands == []


def test_stop_uses_retained_start_strategy_not_forged_stop_spec() -> None:
    session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    start_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    forged_stop_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    handle = runner.start_tool(TcpdumpAdapter(), start_spec, job_id="job-retained-stop")

    with pytest.raises(RouteValidationError, match="AttachedRunner"):
        runner.stop(handle, spec=forged_stop_spec)

    assert not any("runner.sh stop" in command for command in session.exec_calls)


def test_stop_rejects_redacted_handle_even_when_forced() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-redacted-force")
    redacted_handle = JobHandle.from_dict(handle.to_dict())
    exec_count_before_stop = len(session.exec_calls)

    with pytest.raises(JobIdentityError, match="identity token is required"):
        runner.stop(redacted_handle, force=True)

    assert len(session.exec_calls) == exec_count_before_stop


def test_stop_rejects_privileged_caller_spec_without_retained_start_context() -> None:
    session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    start_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    forged_stop_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    handle = runner.start_tool(TcpdumpAdapter(), start_spec, job_id="job-no-context-stop")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    resumed_runner = JobRunner(session)
    exec_count_before_stop = len(session.exec_calls)

    with pytest.raises(ResumeContextError, match="live start context"):
        resumed_runner.stop(resumed_handle, spec=forged_stop_spec)

    assert len(session.exec_calls) == exec_count_before_stop


def test_stop_allows_restored_drop_user_after_payload_verification() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-restored-drop")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession([])
    stop_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    resumed_runner = JobRunner(stop_session)

    resumed_runner.stop(resumed_handle, spec=spec)

    stop_commands = [command for command in stop_session.exec_calls if "runner.sh" in command and "stop" in command]
    assert stop_commands, "expected restored unprivileged runner.sh stop"
    assert all("sudo" not in command for command in stop_commands)


def test_force_stop_verifies_restored_drop_user_payload_before_stop() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-force-restored-drop")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession([])
    stop_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]

    JobRunner(stop_session).stop(resumed_handle, spec=spec, force=True)

    stop_commands = [command for command in stop_session.exec_calls if "runner.sh" in command and "stop" in command]
    assert stop_commands, "expected restored unprivileged runner.sh stop"
    assert f" {handle.payload_path} INT 1; lifecycle_status=$?" in stop_commands[-1]
    assert all("sudo" not in command for command in stop_commands)


def test_force_stop_rejects_restored_drop_user_payload_mismatch_before_stop() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    forged_spec = TcpdumpSpec(
        interface="eth0",
        capture_filter="icmp",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-force-restored-drop-mismatch")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession([])
    stop_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]

    with pytest.raises(ResumeContextError, match="remote payload"):
        JobRunner(stop_session).stop(resumed_handle, spec=forged_spec, force=True)

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_rejects_restored_forged_drop_user_against_remote_payload() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    start_spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    forged_stop_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(TcpdumpAdapter(), start_spec, job_id="job-resumed-forged-drop")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession([])
    stop_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    resumed_runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="remote payload"):
        resumed_runner.stop(resumed_handle, spec=forged_stop_spec)

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_rejects_resumed_tcpdump_downgraded_spec_against_remote_payload() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    start_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(TcpdumpAdapter(), start_spec, job_id="job-resumed-downgrade")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged_stop_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=False,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.NONE,
        ),
    )
    stop_session = FakeSession([])
    stop_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    resumed_runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="remote payload"):
        resumed_runner.stop(resumed_handle, spec=forged_stop_spec)

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_bounds_restored_capture_payload_read() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-bounded-payload")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    expected_payload = start_session.uploads[handle.payload_path][0]

    class LimitCheckingSession(FakeSession):
        def __init__(self) -> None:
            super().__init__([])
            self.read_text_kwargs: list[dict[str, object]] = []

        def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
            self.read_text_kwargs.append({"max_bytes": max_bytes, "timeout": timeout})
            payload = self.reads[remote_path]
            if max_bytes is not None and len(payload.encode("utf-8")) > max_bytes:
                raise ResourceLimitError(f"remote file {remote_path} exceeded max_bytes={max_bytes}")
            return payload

    stop_session = LimitCheckingSession()
    stop_session.reads[handle.payload_path] = expected_payload
    resumed_runner = JobRunner(stop_session)

    resumed_runner.stop(resumed_handle, spec=spec)

    assert stop_session.read_text_kwargs[-1]["max_bytes"] == len(expected_payload.encode("utf-8")) + 1
    assert any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_expected_restored_payload_password_paths_follow_handle_layout() -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=True,
        sudo_password="topsecret",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    workdir = "/tmp/wirestride/job-layout"
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))

    def make_handle(*, private: bool) -> JobHandle:
        prefix = f"{workdir}/.wirestride-private" if private else workdir
        return JobHandle(
            job_id="job-layout",
            route=route,
            tool="tcpdump",
            remote_workdir=workdir,
            pid_path=f"{prefix}/job.pid",
            child_pid_path=f"{prefix}/child.pid",
            exit_path=f"{prefix}/job.exit",
            stdout_path=f"{prefix}/stdout.log",
            stderr_path=f"{prefix}/stderr.log",
            identity_path=f"{prefix}/job.identity",
            payload_path=f"{workdir}/payload.sh",
            stop_signal=StopSignal.INT,
            artifact_manifest=adapter.artifact_manifest(spec, workdir),
            job_token="tok",
        )

    new_payload = JobRunner._expected_restored_capture_payload(
        make_handle(private=True), spec, adapter=adapter, action="stop"
    )
    legacy_payload = JobRunner._expected_restored_capture_payload(
        make_handle(private=False), spec, adapter=adapter, action="stop"
    )

    assert f"{workdir}/.wirestride-private/sudo.password" in new_payload
    assert f"{workdir}/.wirestride-private/stop.signal" in new_payload
    # A legacy handle keeps its workdir-root layout for the password path too, so the
    # reconstructed payload must not mix a workdir-root stop.signal with a private password path.
    assert f"{workdir}/sudo.password" in legacy_payload
    assert f"{workdir}/stop.signal" in legacy_payload
    assert "/.wirestride-private/" not in legacy_payload

    # The su.password path follows the same handle layout as sudo.password.
    su_spec = TcpdumpSpec(
        interface="eth0", packet_count=1, sudo=False, su_user="root", su_password="topsecret"
    )
    su_new_payload = JobRunner._expected_restored_capture_payload(
        make_handle(private=True), su_spec, adapter=adapter, action="stop"
    )
    su_legacy_payload = JobRunner._expected_restored_capture_payload(
        make_handle(private=False), su_spec, adapter=adapter, action="stop"
    )
    assert f"{workdir}/.wirestride-private/su.password" in su_new_payload
    assert f"{workdir}/su.password" in su_legacy_payload
    assert "/.wirestride-private/" not in su_legacy_payload


def test_stop_accepts_legacy_capture_payload_layout() -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    workdir = "/tmp/wirestride/job-legacy-layout"
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-legacy-layout",
        route=route,
        tool="tcpdump",
        remote_workdir=workdir,
        pid_path=f"{workdir}/job.pid",
        child_pid_path=f"{workdir}/child.pid",
        exit_path=f"{workdir}/job.exit",
        stdout_path=f"{workdir}/stdout.log",
        stderr_path=f"{workdir}/stderr.log",
        identity_path=f"{workdir}/job.identity",
        payload_path=f"{workdir}/payload.sh",
        stop_signal=StopSignal.INT,
        artifact_manifest=adapter.artifact_manifest(spec, workdir),
        job_token="tok",
    )
    payload = JobRunner._expected_restored_capture_payload(handle, spec, adapter=adapter, action="stop")
    assert payload is not None
    session = FakeSession([])
    session.reads[handle.payload_path] = payload

    JobRunner(session).stop(handle, spec=spec)

    assert any("runner.sh stop" in command for command in session.exec_calls)


def test_stop_rejects_mixed_legacy_private_capture_payload_layout() -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    workdir = "/tmp/wirestride/job-mixed-layout"
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    legacy_handle = JobHandle(
        job_id="job-mixed-layout",
        route=route,
        tool="tcpdump",
        remote_workdir=workdir,
        pid_path=f"{workdir}/job.pid",
        child_pid_path=f"{workdir}/child.pid",
        exit_path=f"{workdir}/job.exit",
        stdout_path=f"{workdir}/stdout.log",
        stderr_path=f"{workdir}/stderr.log",
        identity_path=f"{workdir}/job.identity",
        payload_path=f"{workdir}/payload.sh",
        stop_signal=StopSignal.INT,
        artifact_manifest=adapter.artifact_manifest(spec, workdir),
        job_token="tok",
    )
    mixed_handle = replace(
        legacy_handle,
        identity_path=f"{workdir}/.wirestride-private/job.identity",
    )
    legacy_payload = JobRunner._expected_restored_capture_payload(
        legacy_handle,
        spec,
        adapter=adapter,
        action="stop",
    )
    assert legacy_payload is not None
    session = FakeSession([])
    session.reads[mixed_handle.payload_path] = legacy_payload

    with pytest.raises(ResumeContextError, match="remote payload"):
        JobRunner(session).stop(mixed_handle, spec=spec)

    assert not any("runner.sh stop" in command for command in session.exec_calls)


def test_expected_restored_payload_fails_closed_on_validation_but_surfaces_bugs() -> None:
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    workdir = "/tmp/wirestride/job-buildfail"
    route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
    handle = JobHandle(
        job_id="job-buildfail",
        route=route,
        tool="tcpdump",
        remote_workdir=workdir,
        pid_path=f"{workdir}/.wirestride-private/job.pid",
        child_pid_path=f"{workdir}/.wirestride-private/child.pid",
        exit_path=f"{workdir}/.wirestride-private/job.exit",
        stdout_path=f"{workdir}/.wirestride-private/stdout.log",
        stderr_path=f"{workdir}/.wirestride-private/stderr.log",
        identity_path=f"{workdir}/.wirestride-private/job.identity",
        payload_path=f"{workdir}/payload.sh",
        stop_signal=StopSignal.INT,
        artifact_manifest=(),
        job_token="tok",
    )

    class _ValidationFailAdapter(TcpdumpAdapter):
        def build_command(self, spec: TcpdumpSpec, remote_workdir: str) -> CommandSpec:
            raise RouteValidationError("unsupported restored spec")

    # Expected validation failure fails closed as a missing-context rejection.
    with pytest.raises(ResumeContextError, match="remote payload"):
        JobRunner._expected_restored_capture_payload(
            handle, spec, adapter=_ValidationFailAdapter(), action="stop"
        )

    class _BuggyAdapter(TcpdumpAdapter):
        def build_command(self, spec: TcpdumpSpec, remote_workdir: str) -> CommandSpec:
            raise RuntimeError("adapter contract drift")

    # An unexpected (non-WireStride) error is a real bug and must surface unchanged.
    with pytest.raises(RuntimeError, match="adapter contract drift"):
        JobRunner._expected_restored_capture_payload(
            handle, spec, adapter=_BuggyAdapter(), action="stop"
        )


def test_collect_final_collect_gate_uses_default_capture_adapter(monkeypatch, tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-default-final-collect")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))

    class _TrustedFinalCollectTcpdump(TcpdumpAdapter):
        def requires_trusted_final_collect_context(self, spec: TcpdumpSpec) -> bool:
            del spec
            return True

    monkeypatch.setitem(runner_module._CAPTURE_TOOL_ADAPTERS, "tcpdump", _TrustedFinalCollectTcpdump)

    resumed_runner = JobRunner(FakeSession([]))
    # No adapter is supplied, so the gate must consult the default capture adapter that the skip
    # path would otherwise use, rather than silently skipping the trusted-context requirement.
    with pytest.raises(ResumeContextError, match="final artifact filtering"):
        resumed_runner.collect(resumed_handle, spec=spec, local_dir=tmp_path)


def test_stop_and_collect_final_collect_gate_uses_default_capture_adapter(
    monkeypatch, tmp_path: Path
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-default-final-stopcollect")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))

    class _TrustedFinalCollectTcpdump(TcpdumpAdapter):
        def requires_trusted_final_collect_context(self, spec: TcpdumpSpec) -> bool:
            del spec
            return True

    monkeypatch.setitem(runner_module._CAPTURE_TOOL_ADAPTERS, "tcpdump", _TrustedFinalCollectTcpdump)

    stop_session = FakeSession([])
    resumed_runner = JobRunner(stop_session)
    # stop_and_collect gates through _preflight_collect_context, the second fix site, which must
    # also resolve the default capture adapter when no adapter is supplied and reject before stop.
    with pytest.raises(ResumeContextError, match="final artifact filtering"):
        resumed_runner.stop_and_collect(resumed_handle, spec=spec, local_dir=tmp_path)

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_rejects_restored_payload_reader_without_max_bytes() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-unbounded-payload-reader")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))

    class UnboundedReadSession(FakeSession):
        def read_text(self, remote_path: str, *, timeout=None) -> str:
            del timeout
            return self.reads[remote_path]

    stop_session = UnboundedReadSession([])
    stop_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    resumed_runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="remote payload"):
        resumed_runner.stop(resumed_handle, spec=spec)

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_rejects_restored_payload_reader_with_kwargs_only_max_bytes() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-kwargs-only-payload-reader")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))

    class KwargsOnlyReadSession(FakeSession):
        read_text_kwargs: list[dict[str, object]] = []

        def read_text(self, remote_path: str, **kwargs) -> str:
            self.__class__.read_text_kwargs.append(kwargs)
            return self.reads[remote_path]

    stop_session = KwargsOnlyReadSession([])
    stop_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    resumed_runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="remote payload"):
        resumed_runner.stop(resumed_handle, spec=spec)

    assert KwargsOnlyReadSession.read_text_kwargs == []
    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_rejects_oversized_restored_capture_payload_before_remote_stop() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-oversized-payload")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    expected_payload = start_session.uploads[handle.payload_path][0]

    class LimitCheckingSession(FakeSession):
        def __init__(self) -> None:
            super().__init__([])
            self.read_text_kwargs: list[dict[str, object]] = []

        def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
            self.read_text_kwargs.append({"max_bytes": max_bytes, "timeout": timeout})
            payload = self.reads[remote_path]
            if max_bytes is not None and len(payload.encode("utf-8")) > max_bytes:
                raise ResourceLimitError(f"remote file {remote_path} exceeded max_bytes={max_bytes}")
            return payload

    stop_session = LimitCheckingSession()
    stop_session.reads[handle.payload_path] = f"{expected_payload}\n# injected"
    resumed_runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="remote payload"):
        resumed_runner.stop(resumed_handle, spec=spec)

    assert stop_session.read_text_kwargs[-1]["max_bytes"] == len(expected_payload.encode("utf-8")) + 1
    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_rejects_truncating_restored_capture_payload_reader() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-truncating-payload")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    expected_payload = start_session.uploads[handle.payload_path][0]

    class TruncatingSession(FakeSession):
        def __init__(self) -> None:
            super().__init__([])
            self.read_text_kwargs: list[dict[str, object]] = []

        def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
            self.read_text_kwargs.append({"max_bytes": max_bytes, "timeout": timeout})
            payload = self.reads[remote_path]
            if max_bytes is None:
                return payload
            return payload.encode("utf-8")[:max_bytes].decode("utf-8")

    stop_session = TruncatingSession()
    stop_session.reads[handle.payload_path] = f"{expected_payload}\n# injected"
    resumed_runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="remote payload"):
        resumed_runner.stop(resumed_handle, spec=spec)

    assert stop_session.read_text_kwargs[-1]["max_bytes"] == len(expected_payload.encode("utf-8")) + 1
    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_rejects_resumed_dumpcap_downgraded_spec_against_remote_payload() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    start_spec = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(DumpcapAdapter(), start_spec, job_id="job-resumed-dumpcap-downgrade")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged_stop_spec = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        sudo=False,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.NONE,
        ),
    )
    stop_session = FakeSession([])
    stop_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    resumed_runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="remote payload"):
        resumed_runner.stop(resumed_handle, spec=forged_stop_spec)

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


@pytest.mark.parametrize("rotated", [False, True], ids=["multi-interface-filter", "ring-files"])
@pytest.mark.parametrize("provide_adapter", [False, True], ids=["spec-only", "adapter-and-spec"])
def test_restored_legacy_dumpcap_collect_preserves_remote_files(
    rotated: bool, provide_adapter: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    job_id = "legacy-dumpcap"
    output = f"/tmp/wirestride/{job_id}/capture.pcapng"
    if rotated:
        spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, rotation_file_size_mb=1)
        argv = ("dumpcap", "-i", "eth0", "-w", output, "-c", "1", "-b", "filesize:1024")
        artifact = ArtifactSpec(name="capture", remote_glob=f"{output}*")
    else:
        spec = DumpcapSpec(interfaces=("eth0", "eth1"), packet_count=1, capture_filter="port 53")
        argv = ("dumpcap", "-i", "eth0", "-i", "eth1", "-w", output, "-f", "port 53", "-c", "1")
        artifact = ArtifactSpec(name="capture", remote_path=output, local_name="capture.pcapng")

    start_session = FakeSession([])
    old_adapter = DumpcapAdapter()
    legacy_command = CommandSpec(argv=argv, expected_artifacts=(artifact,))
    monkeypatch.setattr(old_adapter, "build_command", lambda *_: legacy_command)
    handle = JobRunner(start_session).start_tool(old_adapter, spec, job_id=job_id)
    restored = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    session = FakeSession([])
    session.reads[restored.payload_path] = start_session.uploads[restored.payload_path][0]
    adapter = DumpcapAdapter() if provide_adapter else None
    expected_error = (
        "artifact manifest does not match" if rotated and provide_adapter else "does not match remote payload"
    )
    with pytest.raises(ResumeContextError, match=expected_error):
        JobRunner(session).stop_and_collect(restored, local_dir=tmp_path, adapter=adapter, spec=spec)
    assert session.download_artifact_args is None
    assert session.removed == []
    assert session.exec_calls == []


def test_stop_bounds_restored_dumpcap_payload_read() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False)
    handle = start_runner.start_tool(DumpcapAdapter(), spec, job_id="job-bounded-dumpcap-payload")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    expected_payload = start_session.uploads[handle.payload_path][0]

    class LimitCheckingSession(FakeSession):
        def __init__(self) -> None:
            super().__init__([])
            self.read_text_kwargs: list[dict[str, object]] = []

        def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
            self.read_text_kwargs.append({"max_bytes": max_bytes, "timeout": timeout})
            payload = self.reads[remote_path]
            if max_bytes is not None and len(payload.encode("utf-8")) > max_bytes:
                raise ResourceLimitError(f"remote file {remote_path} exceeded max_bytes={max_bytes}")
            return payload

    stop_session = LimitCheckingSession()
    stop_session.reads[handle.payload_path] = expected_payload
    resumed_runner = JobRunner(stop_session)

    resumed_runner.stop(resumed_handle, spec=spec)

    assert stop_session.read_text_kwargs[-1]["max_bytes"] == len(expected_payload.encode("utf-8")) + 1
    assert any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_rejects_oversized_restored_dumpcap_payload_before_remote_stop() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False)
    handle = start_runner.start_tool(DumpcapAdapter(), spec, job_id="job-oversized-dumpcap-payload")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    expected_payload = start_session.uploads[handle.payload_path][0]

    class LimitCheckingSession(FakeSession):
        def __init__(self) -> None:
            super().__init__([])
            self.read_text_kwargs: list[dict[str, object]] = []

        def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
            self.read_text_kwargs.append({"max_bytes": max_bytes, "timeout": timeout})
            payload = self.reads[remote_path]
            if max_bytes is not None and len(payload.encode("utf-8")) > max_bytes:
                raise ResourceLimitError(f"remote file {remote_path} exceeded max_bytes={max_bytes}")
            return payload

    stop_session = LimitCheckingSession()
    stop_session.reads[handle.payload_path] = f"{expected_payload}\n# injected"
    resumed_runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="remote payload"):
        resumed_runner.stop(resumed_handle, spec=spec)

    assert stop_session.read_text_kwargs[-1]["max_bytes"] == len(expected_payload.encode("utf-8")) + 1
    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_force_stop_skips_restored_capture_payload_verification() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-force-resumed-payload")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession([])
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    stop_session.reads[stop_context_path] = start_session.uploads[stop_context_path][0]
    resumed_runner = JobRunner(stop_session)

    resumed_runner.stop(resumed_handle, spec=spec, force=True)

    assert any("runner.sh stop" in command for command in stop_session.exec_calls)
    assert f" {handle.payload_path} INT 1; lifecycle_status=$?" in stop_session.exec_calls[-1]
    assert stop_session.exec_calls[-1].rstrip().endswith(
        "else printf 'RUNNER_INCOMPATIBLE\\n'; exit 7; fi"
    )


def test_force_stop_rejects_tampered_privileged_tcpdump_stop_context_marker() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    privileged_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    handle = JobRunner(start_session).start_tool(
        TcpdumpAdapter(),
        privileged_spec,
        job_id="job-force-tampered-tcpdump-stop",
    )
    resume_data = handle.to_resume_dict(include_secrets=True)
    resume_data["requires_privileged_stop_context"] = False
    resumed = JobHandle.from_dict(resume_data)
    downgraded_spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    stop_session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    stop_session.reads[stop_context_path] = start_session.uploads[stop_context_path][0]

    with pytest.raises(ResumeContextError, match="requires live start context for privileged stop"):
        JobRunner(stop_session).stop(
            resumed,
            spec=downgraded_spec,
            adapter=TcpdumpAdapter(),
            force=True,
        )

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_rejects_tampered_privileged_capture_stop_context_marker() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = JobRunner(start_session).start_tool(
        PrivilegedPayloadTcpdumpAdapter(),
        spec,
        job_id="job-tampered-tcpdump-stop",
    )
    resume_data = handle.to_resume_dict(include_secrets=True)
    resume_data["requires_privileged_stop_context"] = False
    resumed = JobHandle.from_dict(resume_data)
    stop_session = FakeSession([])
    expected_payload = start_session.uploads[handle.payload_path][0]
    stop_session.reads[handle.payload_path] = expected_payload
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    stop_session.reads[stop_context_path] = start_session.uploads[stop_context_path][0]

    with pytest.raises(ResumeContextError, match="requires live start context for privileged stop"):
        JobRunner(stop_session).stop(
            resumed,
            spec=spec,
            adapter=PrivilegedPayloadTcpdumpAdapter(),
        )

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_force_stop_rejects_tampered_privileged_dumpcap_stop_context_marker() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    privileged_spec = DumpcapSpec(
        interfaces=("eth0",),
        packet_count=1,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    handle = JobRunner(start_session).start_tool(
        DumpcapAdapter(),
        privileged_spec,
        job_id="job-force-tampered-dumpcap-stop",
    )
    resume_data = handle.to_resume_dict(include_secrets=True)
    resume_data["requires_privileged_stop_context"] = False
    resumed = JobHandle.from_dict(resume_data)
    downgraded_spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False)
    stop_session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    stop_session.reads[stop_context_path] = start_session.uploads[stop_context_path][0]

    with pytest.raises(ResumeContextError, match="requires live start context for privileged stop"):
        JobRunner(stop_session).stop(
            resumed,
            spec=downgraded_spec,
            adapter=DumpcapAdapter(),
            force=True,
        )

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)


def test_stop_and_collect_uses_adapter_for_restored_capture_payload_verification(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = CustomPayloadTcpdumpAdapter()
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = JobRunner(start_session).start_tool(adapter, spec, job_id="job-custom-stop-and-collect")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    expected_payload = start_session.uploads[handle.payload_path][0]

    class PayloadSession(FakeSession):
        def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
            return super().read_text(remote_path, max_bytes=max_bytes, timeout=timeout)

    session = PayloadSession(
        [
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    session.reads[handle.payload_path] = expected_payload
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    result = JobRunner(session).stop_and_collect(
        resumed_handle,
        local_dir=tmp_path,
        adapter=adapter,
        spec=spec,
        cleanup_on_success=False,
        timeout=0,
        poll_interval=0,
    )

    assert result.exit_code == 0
    assert result.stdout == "stdout"
    assert result.stderr == "stderr"
    assert any("runner.sh stop" in command for command in session.exec_calls)


def test_stop_uses_adapter_for_restored_custom_payload_verification() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = CustomPayloadCommandAdapter()
    spec = CommandSpec(argv=("sleep", "30"))
    handle = JobRunner(start_session).start_tool(adapter, spec, job_id="job-custom-payload-stop")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    expected_payload = start_session.uploads[handle.payload_path][0]
    stop_context_path = f"{handle.remote_workdir}/.wirestride-private/stop.context.json"
    session = FakeSession([CommandResult(command="stop", exit_code=0, stdout="", stderr="")])
    session.reads[stop_context_path] = start_session.uploads[stop_context_path][0]
    session.reads[handle.payload_path] = expected_payload.replace("--custom-payload-marker", "--tampered")

    with pytest.raises(ResumeContextError, match="remote payload"):
        JobRunner(session).stop(resumed_handle, adapter=adapter, spec=spec)

    assert not any("runner.sh stop" in command for command in session.exec_calls)


def test_collect_uses_adapter_for_restored_custom_payload_verification(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = CustomPayloadCommandAdapter()
    spec = CommandSpec(argv=("sleep", "30"))
    handle = JobRunner(start_session).start_tool(adapter, spec, job_id="job-custom-payload-collect")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    expected_payload = start_session.uploads[handle.payload_path][0]
    session = FakeSession([CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr="")])
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.reads[handle.payload_path] = expected_payload.replace("--custom-payload-marker", "--tampered")

    with pytest.raises(ResumeContextError, match="remote payload"):
        JobRunner(session).collect(
            resumed_handle,
            local_dir=tmp_path,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=False,
        )

    assert session.download_artifact_args is None


def test_stop_and_collect_rejects_redacted_restored_capture_before_payload_read(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = JobRunner(start_session).start_tool(TcpdumpAdapter(), spec, job_id="job-redacted-stop-collect")
    redacted = replace(JobHandle.from_dict(handle.to_resume_dict(include_secrets=True)), job_token="")

    class RecordingSession(FakeSession):
        def __init__(self) -> None:
            super().__init__([])
            self.read_paths: list[str] = []

        def read_text(self, remote_path: str, **kwargs) -> str:
            del kwargs
            self.read_paths.append(remote_path)
            return self.reads[remote_path]

    stop_session = RecordingSession()
    stop_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]

    with pytest.raises(JobIdentityError, match="identity token is required"):
        JobRunner(stop_session).stop_and_collect(
            redacted,
            local_dir=tmp_path,
            spec=spec,
            timeout=0,
            poll_interval=0,
            cleanup_on_success=False,
            force=True,
        )

    assert stop_session.read_paths == []
    assert stop_session.exec_calls == []
    assert stop_session.download_artifact_args is None
    assert stop_session.removed == []


def test_stop_rejects_resumed_capture_without_spec_or_live_context() -> None:
    session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="job-restored-no-stop-spec")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    resumed_runner = JobRunner(session)
    exec_count_before_stop = len(session.exec_calls)

    with pytest.raises(ResumeContextError, match="restored capture spec"):
        resumed_runner.stop(resumed)

    assert len(session.exec_calls) == exec_count_before_stop


def test_stop_rejects_resumed_capture_with_wrong_spec_type_before_remote_command() -> None:
    session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="job-restored-wrong-stop-spec")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    resumed_runner = JobRunner(session)
    exec_count_before_stop = len(session.exec_calls)

    with pytest.raises(ResumeContextError, match="requires TcpdumpSpec"):
        resumed_runner.stop(resumed, spec=CommandSpec(argv=("true",)))

    assert len(session.exec_calls) == exec_count_before_stop


def test_stop_explicit_none_strategy_does_not_infer_sudo_lifecycle() -> None:
    session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.NONE,
        ),
        sudo=False,
    )
    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="job-explicit-none")

    runner.stop(handle, spec=spec)

    stop_command = session.exec_calls[-1]
    assert "runner.sh stop" in stop_command
    assert "sudo -n sh -c" not in stop_command


def test_collect_does_not_stage_sudo_command_only_strategy(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    adapter = TcpdumpAdapter()
    handle = runner.start_tool(adapter, spec, job_id="job-sudo-command-only-collect")
    session.reads[handle.stdout_path] = ""
    session.reads[handle.stderr_path] = ""

    runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)

    payload = session.uploads[handle.payload_path][0]
    assert "sudo -n -- tcpdump -i eth0 -w -" in payload
    assert ' > "$out"' in payload
    collect_commands = session.exec_calls[2:]
    assert collect_commands
    assert all("sudo -n sh -c" not in command for command in collect_commands)
    assert all("/staged/" not in command for command in collect_commands)


def test_cleanup_uses_retained_start_context_for_deferred_external_capture_cleanup(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="prepare", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    adapter = TcpdumpAdapter()
    handle = runner.start_tool(adapter, spec, job_id="job-deferred-external-cleanup", preflight=False)
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"capture": (tmp_path / "capture.pcap",)}

    runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec, cleanup_on_success=False)

    assert not any(command == "rm -f -- /tmp/recording/RCD/capture.pcap" for command in session.exec_calls)

    runner.cleanup(handle)

    assert "rm -f -- /tmp/recording/RCD/capture.pcap" in session.exec_calls
    assert session.removed == [handle.remote_workdir]


def test_collect_cleanup_on_success_cleans_external_capture_once(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="prepare", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    adapter = TcpdumpAdapter()
    handle = runner.start_tool(adapter, spec, job_id="job-immediate-external-cleanup", preflight=False)
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"capture": (tmp_path / "capture.pcap",)}

    runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)

    external_cleanups = [
        command for command in session.exec_calls if command == "rm -f -- /tmp/recording/RCD/capture.pcap"
    ]
    assert external_cleanups == ["rm -f -- /tmp/recording/RCD/capture.pcap"]
    assert session.removed == [handle.remote_workdir]


def test_collect_uses_retained_start_strategy_not_forged_collect_spec(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    start_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    forged_collect_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    adapter = TcpdumpAdapter()
    handle = runner.start_tool(adapter, start_spec, job_id="job-retained-collect")
    session.reads[handle.stdout_path] = ""
    session.reads[handle.stderr_path] = ""

    runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=forged_collect_spec, cleanup_on_success=False)

    collect_commands = session.exec_calls[2:]
    assert collect_commands
    assert all("/staged/" not in command for command in collect_commands)
    assert all("sudo -n sh -c" not in command for command in collect_commands)


def test_collect_ignores_caller_cleanup_context_when_live_context_is_retained(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(
        CommandSpec(
            argv=("true",),
            expected_artifacts=(ArtifactSpec(name="out", remote_path="/tmp/wirestride/job-live-context/out.txt"),),
        ),
        job_id="job-live-context",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    runner.collect(
        handle,
        local_dir=tmp_path,
        adapter=CallerCleanupContextAdapter(),
        spec=None,
        cleanup_on_success=False,
    )


def test_stop_and_collect_ignores_caller_cleanup_context_when_live_context_is_retained(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(
        CommandSpec(
            argv=("true",),
            expected_artifacts=(ArtifactSpec(name="out", remote_path="/tmp/wirestride/job-live-stop/out.txt"),),
        ),
        job_id="job-live-stop",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    runner.stop_and_collect(
        handle,
        local_dir=tmp_path,
        adapter=CallerCleanupContextAdapter(),
        spec=None,
        cleanup_on_success=False,
    )


def test_stop_and_collect_rejects_final_filter_without_live_context_before_stop(
    tmp_path: Path,
) -> None:
    class FinalFilterAdapter(CommandAdapter):
        tool_name = "command"

        def final_collect_skip_remote_path(self, session, spec, handle, local_dir, **kwargs):
            del session, spec, handle, local_dir, kwargs
            return lambda remote_path: False

    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(start_session)
    spec = CommandSpec(argv=("true",))
    handle = runner.start_tool(FinalFilterAdapter(), spec, job_id="job-final-filter-context")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession(
        [
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )

    with pytest.raises(ResumeContextError, match="final artifact filtering"):
        JobRunner(stop_session).stop_and_collect(
            resumed_handle,
            local_dir=tmp_path,
            adapter=FinalFilterAdapter(),
            spec=spec,
            cleanup_on_success=False,
        )

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)
    assert not any("runner.sh status" in command for command in stop_session.exec_calls)
    assert stop_session.download_artifact_args is None
    assert stop_session.removed == []


def test_collect_rejects_privileged_caller_spec_without_retained_start_context(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    start_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    forged_collect_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    adapter = TcpdumpAdapter()
    handle = runner.start_tool(adapter, start_spec, job_id="job-no-context-collect")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    resumed_runner = JobRunner(session)
    exec_count_before_collect = len(session.exec_calls)

    with pytest.raises(ResumeContextError, match="live start context"):
        resumed_runner.collect(
            resumed_handle,
            local_dir=tmp_path,
            adapter=adapter,
            spec=forged_collect_spec,
            cleanup_on_success=False,
        )

    assert len(session.exec_calls) == exec_count_before_collect


def test_collect_rejects_resumed_capture_without_spec_or_live_context(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )
    adapter = TcpdumpAdapter()
    handle = runner.start_tool(adapter, spec, job_id="job-restored-no-collect-spec")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    resumed_runner = JobRunner(session)
    exec_count_before_collect = len(session.exec_calls)

    with pytest.raises(ResumeContextError, match="restored capture spec"):
        resumed_runner.collect(resumed, local_dir=tmp_path, adapter=adapter, cleanup_on_success=False)

    assert len(session.exec_calls) == exec_count_before_collect


def test_stop_and_collect_rejects_resumed_capture_without_spec_before_adapter_hooks(
    tmp_path: Path,
) -> None:
    class SpecRequiredFinalFilterAdapter(TcpdumpAdapter):
        def requires_trusted_final_collect_context(self, spec: TcpdumpSpec) -> bool:
            assert spec is not None
            return super().requires_trusted_final_collect_context(spec)

    session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    adapter = SpecRequiredFinalFilterAdapter()
    handle = runner.start_tool(adapter, spec, job_id="job-restored-no-stop-collect-spec")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    resumed_runner = JobRunner(session)
    exec_count_before_stop_collect = len(session.exec_calls)

    with pytest.raises(ResumeContextError, match="restored capture spec"):
        resumed_runner.stop_and_collect(
            resumed,
            local_dir=tmp_path,
            adapter=adapter,
            timeout=0,
            poll_interval=0,
        )

    assert len(session.exec_calls) == exec_count_before_stop_collect


def test_collect_resumed_timed_tcpdump_recomputes_rotated_glob(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=False,
    )
    handle = JobRunner(start_session).start_tool(adapter, spec, job_id="job-resume-timed-rotation")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[resumed.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"
    collect_session.downloaded = {"capture": (tmp_path / "capture-20260612-120000.pcap",)}

    result = JobRunner(collect_session).collect(
        resumed,
        local_dir=tmp_path,
        adapter=adapter,
        spec=spec,
        cleanup_on_success=False,
    )

    artifacts, local_dir = collect_session.download_artifact_args
    assert local_dir == tmp_path
    assert artifacts == (
        ArtifactSpec(
            name="capture",
            remote_glob="/tmp/wirestride/job-resume-timed-rotation/capture-*-*.pcap",
        ),
    )
    assert result.downloaded_artifacts == collect_session.downloaded


def test_collect_rejects_resumed_sudo_command_only_external_capture_without_live_context(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(adapter, spec, job_id="job-resume-sudo-command-only")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="requires live start context"):
        collect_runner.collect(
            resumed,
            local_dir=tmp_path,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=False,
        )

    assert collect_session.exec_calls == []
    assert collect_session.download_artifact_args is None


def test_collect_rejects_resumed_tcpdump_downgraded_spec_against_remote_payload(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    start_spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = start_runner.start_tool(TcpdumpAdapter(), start_spec, job_id="job-collect-payload-check")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged_collect_spec = TcpdumpSpec(interface="lo", packet_count=1, sudo=False)
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[handle.stdout_path] = "stdout"
    collect_session.reads[handle.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    with pytest.raises(ResumeContextError, match="remote payload"):
        collect_runner.collect(
            resumed_handle,
            local_dir=tmp_path,
            adapter=TcpdumpAdapter(),
            spec=forged_collect_spec,
            cleanup_on_success=False,
        )

    assert not any("runner.sh status" in command for command in collect_session.exec_calls)
    assert collect_session.download_artifact_args is None


def test_collect_rejects_resumed_dumpcap_downgraded_spec_against_remote_payload(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    start_spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False)
    handle = start_runner.start_tool(DumpcapAdapter(), start_spec, job_id="job-collect-dumpcap-payload-check")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged_collect_spec = DumpcapSpec(interfaces=("lo",), packet_count=1, sudo=False)
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[handle.stdout_path] = "stdout"
    collect_session.reads[handle.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    with pytest.raises(ResumeContextError, match="remote payload"):
        collect_runner.collect(
            resumed_handle,
            local_dir=tmp_path,
            adapter=DumpcapAdapter(),
            spec=forged_collect_spec,
            cleanup_on_success=False,
        )

    assert not any("runner.sh status" in command for command in collect_session.exec_calls)
    assert collect_session.download_artifact_args is None


def test_collect_rejects_restored_tcpdump_subclass_stage_without_live_context(
    tmp_path: Path,
) -> None:
    CustomTcpdumpStageAdapter.stage_calls = 0
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(
        CustomTcpdumpStageAdapter(),
        spec,
        job_id="job-restored-tcpdump-subclass-stage",
    )
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[handle.stdout_path] = "stdout"
    collect_session.reads[handle.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    with pytest.raises(ResumeContextError, match="artifact staging"):
        collect_runner.collect(
            resumed_handle,
            local_dir=tmp_path,
            adapter=CustomTcpdumpStageAdapter(),
            spec=spec,
            cleanup_on_success=False,
            trust_caller_context=False,
        )

    assert CustomTcpdumpStageAdapter.stage_calls == 0
    assert collect_session.download_artifact_args is None


def test_collect_rejects_restored_tcpdump_subclass_cleanup_without_live_context(
    tmp_path: Path,
) -> None:
    CustomTcpdumpCleanupAdapter.cleanup_calls = 0
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(
        CustomTcpdumpCleanupAdapter(),
        spec,
        job_id="job-restored-tcpdump-subclass-cleanup",
    )
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[handle.stdout_path] = "stdout"
    collect_session.reads[handle.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    with pytest.raises(ResumeContextError, match="live start context"):
        collect_runner.collect(
            resumed_handle,
            local_dir=tmp_path,
            adapter=CustomTcpdumpCleanupAdapter(),
            spec=spec,
            cleanup_on_success=True,
        )

    assert CustomTcpdumpCleanupAdapter.cleanup_calls == 0
    assert collect_session.download_artifact_args is None


def test_collect_rejects_restored_dumpcap_subclass_stage_without_live_context(
    tmp_path: Path,
) -> None:
    CustomDumpcapStageAdapter.stage_calls = 0
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False)
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(
        CustomDumpcapStageAdapter(),
        spec,
        job_id="job-restored-dumpcap-subclass-stage",
    )
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[handle.stdout_path] = "stdout"
    collect_session.reads[handle.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    with pytest.raises(ResumeContextError, match="artifact staging"):
        collect_runner.collect(
            resumed_handle,
            local_dir=tmp_path,
            adapter=CustomDumpcapStageAdapter(),
            spec=spec,
            cleanup_on_success=False,
            trust_caller_context=False,
        )

    assert CustomDumpcapStageAdapter.stage_calls == 0
    assert collect_session.download_artifact_args is None


def test_collect_rejects_restored_dumpcap_subclass_cleanup_without_live_context(
    tmp_path: Path,
) -> None:
    CustomDumpcapCleanupAdapter.cleanup_calls = 0
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False)
    handle = start_runner.start_tool(
        CustomDumpcapCleanupAdapter(),
        spec,
        job_id="job-restored-dumpcap-subclass-cleanup",
    )
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[handle.stdout_path] = "stdout"
    collect_session.reads[handle.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    with pytest.raises(ResumeContextError, match="live start context"):
        collect_runner.collect(
            resumed_handle,
            local_dir=tmp_path,
            adapter=CustomDumpcapCleanupAdapter(),
            spec=spec,
            cleanup_on_success=True,
        )

    assert CustomDumpcapCleanupAdapter.cleanup_calls == 0
    assert collect_session.download_artifact_args is None


def test_stop_and_collect_rejects_restored_dumpcap_subclass_cleanup_before_stop(
    tmp_path: Path,
) -> None:
    CustomDumpcapCleanupAdapter.cleanup_calls = 0
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False)
    handle = start_runner.start_tool(
        CustomDumpcapCleanupAdapter(),
        spec,
        job_id="job-restored-dumpcap-subclass-stop-collect",
    )
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession(
        [
            CommandResult(command="identity", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    stop_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    stop_runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="live start context"):
        stop_runner.stop_and_collect(
            resumed_handle,
            local_dir=tmp_path,
            adapter=CustomDumpcapCleanupAdapter(),
            spec=spec,
            cleanup_on_success=True,
        )

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)
    assert not any("runner.sh status" in command for command in stop_session.exec_calls)
    assert CustomDumpcapCleanupAdapter.cleanup_calls == 0
    assert stop_session.download_artifact_args is None


def test_collect_skips_pending_harvest_removals_for_final_tcpdump_collect(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(adapter, spec, job_id="job-pending-harvest", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    local_dir = tmp_path / "capture"
    local_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    local_slice = local_dir / "capture-20260615-130000.pcap"
    local_slice.write_bytes(b"pcap")
    adapter._store_pending_harvest_removals(
        local_dir,
        handle=resumed,
        pending_removals={remote_slice: str(local_slice)},
    )

    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[resumed.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    result = collect_runner.collect(
        resumed,
        local_dir=local_dir,
        adapter=adapter,
        spec=spec,
        cleanup_on_success=False,
    )

    assert result.exit_code == 0
    assert f"rm -f -- {remote_slice}" not in collect_session.exec_calls
    skip_remote_path = collect_session.download_artifact_kwargs["skip_remote_path"]
    assert skip_remote_path(remote_slice)
    assert not skip_remote_path(f"{resumed.remote_workdir}/capture-20260615-130100.pcap")
    assert remote_slice in adapter._load_pending_harvest_removals(
        local_dir,
        handle=resumed,
        output_glob=f"{resumed.remote_workdir}/capture-*-*.pcap",
    )


def test_collect_uses_harvest_state_dir_for_pending_harvest_removals(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(adapter, spec, job_id="job-pending-harvest-dir", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    harvest_dir = tmp_path / "harvest"
    final_dir = tmp_path / "final"
    harvest_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    local_slice = harvest_dir / "capture-20260615-130000.pcap"
    local_slice.write_bytes(b"pcap")
    adapter._store_pending_harvest_removals(
        harvest_dir,
        handle=resumed,
        pending_removals={remote_slice: str(local_slice)},
    )

    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[resumed.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    result = collect_runner.collect(
        resumed,
        local_dir=final_dir,
        harvest_state_dir=harvest_dir,
        adapter=adapter,
        spec=spec,
        cleanup_on_success=False,
    )

    assert result.exit_code == 0
    assert collect_session.download_artifact_args[1] == final_dir
    assert f"rm -f -- {remote_slice}" not in collect_session.exec_calls
    skip_remote_path = collect_session.download_artifact_kwargs["skip_remote_path"]
    assert skip_remote_path(remote_slice)


def test_collect_uses_default_capture_adapter_for_harvest_state_dir_without_adapter(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(adapter, spec, job_id="job-pending-harvest-default-adapter", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    harvest_dir = tmp_path / "harvest"
    final_dir = tmp_path / "final"
    harvest_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    local_slice = harvest_dir / "capture-20260615-130000.pcap"
    local_slice.write_bytes(b"pcap")
    adapter._store_pending_harvest_removals(
        harvest_dir,
        handle=resumed,
        pending_removals={remote_slice: str(local_slice)},
    )

    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[resumed.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    result = collect_runner.collect(
        resumed,
        local_dir=final_dir,
        harvest_state_dir=harvest_dir,
        spec=spec,
        cleanup_on_success=False,
    )

    assert result.exit_code == 0
    assert collect_session.download_artifact_args[1] == final_dir
    skip_remote_path = collect_session.download_artifact_kwargs["skip_remote_path"]
    assert skip_remote_path(remote_slice)


def test_collect_rejects_session_without_skip_remote_path_for_final_filter(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = JobRunner(start_session).start_tool(adapter, spec, job_id="job-no-skip-callback", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    harvest_dir = tmp_path / "harvest"
    final_dir = tmp_path / "final"
    harvest_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    local_slice = harvest_dir / "capture-20260615-130000.pcap"
    local_slice.write_bytes(b"pcap")
    adapter._store_pending_harvest_removals(
        harvest_dir,
        handle=resumed,
        pending_removals={remote_slice: str(local_slice)},
    )

    class NoSkipDownloadSession(FakeSession):
        def download_artifacts(
            self,
            artifacts,
            local_dir: Path,
            *,
            artifact_limits=None,
            timeout=None,
            forbidden_remote_path=None,
        ):
            del artifact_limits, timeout, forbidden_remote_path
            self.download_artifact_args = (artifacts, local_dir)
            return {}

    collect_session = NoSkipDownloadSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[resumed.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="final artifact filtering"):
        JobRunner(collect_session).collect(
            resumed,
            local_dir=final_dir,
            harvest_state_dir=harvest_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=False,
        )

    assert collect_session.download_artifact_args is None


def test_stop_and_collect_rejects_session_without_skip_remote_path_before_stop(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = JobRunner(start_session).start_tool(adapter, spec, job_id="job-stop-collect-no-skip", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    harvest_dir = tmp_path / "harvest"
    final_dir = tmp_path / "final"
    harvest_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    local_slice = harvest_dir / "capture-20260615-130000.pcap"
    local_slice.write_bytes(b"pcap")
    adapter._store_pending_harvest_removals(
        harvest_dir,
        handle=resumed,
        pending_removals={remote_slice: str(local_slice)},
    )

    class NoSkipDownloadSession(FakeSession):
        def download_artifacts(
            self,
            artifacts,
            local_dir: Path,
            *,
            artifact_limits=None,
            timeout=None,
            forbidden_remote_path=None,
        ):
            del artifact_limits, timeout, forbidden_remote_path
            self.download_artifact_args = (artifacts, local_dir)
            return {}

    stop_session = NoSkipDownloadSession([])
    stop_session.reads[resumed.payload_path] = start_session.uploads[handle.payload_path][0]
    stop_session.reads[resumed.stdout_path] = "stdout"
    stop_session.reads[resumed.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="final artifact filtering"):
        JobRunner(stop_session).stop_and_collect(
            resumed,
            local_dir=final_dir,
            harvest_state_dir=harvest_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=False,
        )

    assert not any("runner.sh stop" in command for command in stop_session.exec_calls)
    assert stop_session.download_artifact_args is None


def test_collect_rejects_skipped_harvest_slice_when_local_copy_disappears(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(adapter, spec, job_id="job-pending-harvest-race", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    harvest_dir = tmp_path / "harvest"
    final_dir = tmp_path / "final"
    harvest_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    local_slice = harvest_dir / "capture-20260615-130000.pcap"
    local_slice.write_bytes(b"pcap")
    adapter._store_pending_harvest_removals(
        harvest_dir,
        handle=resumed,
        pending_removals={remote_slice: str(local_slice)},
    )

    class DeletingSkipSession(FakeSession):
        def download_artifacts(self, artifacts, local_dir: Path, **kwargs):
            skip_remote_path = kwargs["skip_remote_path"]
            assert skip_remote_path(remote_slice)
            local_slice.unlink()
            return {}

    collect_session = DeletingSkipSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[resumed.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    with pytest.raises(ResourceLimitError, match="local harvest copy"):
        collect_runner.collect(
            resumed,
            local_dir=final_dir,
            harvest_state_dir=harvest_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=False,
        )


def test_collect_rejects_pending_harvest_slice_missing_from_remote_and_local(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(adapter, spec, job_id="job-lost-pending-harvest", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    harvest_dir = tmp_path / "harvest"
    final_dir = tmp_path / "final"
    harvest_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    missing_local_slice = harvest_dir / "capture-20260615-130000.pcap"
    adapter._store_pending_harvest_removals(
        harvest_dir,
        handle=resumed,
        pending_removals={remote_slice: str(missing_local_slice)},
    )

    class MissingRemoteGlobSession(FakeSession):
        def download_artifacts(self, artifacts, local_dir: Path, **kwargs):
            self.download_artifact_args = (artifacts, local_dir)
            self.download_artifact_kwargs = kwargs
            assert callable(kwargs["skip_remote_path"])
            return {}

    collect_session = MissingRemoteGlobSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[resumed.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    with pytest.raises(ResourceLimitError, match="pending remote slice"):
        collect_runner.collect(
            resumed,
            local_dir=final_dir,
            harvest_state_dir=harvest_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=False,
        )


def test_collect_rejects_nonzero_pending_harvest_slice_after_download_error(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(adapter, spec, job_id="job-nonzero-lost-pending", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    harvest_dir = tmp_path / "harvest"
    final_dir = tmp_path / "final"
    harvest_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    missing_local_slice = harvest_dir / "capture-20260615-130000.pcap"
    adapter._store_pending_harvest_removals(
        harvest_dir,
        handle=resumed,
        pending_removals={remote_slice: str(missing_local_slice)},
    )

    class MissingRemoteNonzeroSession(FakeSession):
        def download_artifacts(self, artifacts, local_dir: Path, **kwargs):
            self.download_artifact_args = (artifacts, local_dir)
            self.download_artifact_kwargs = kwargs
            assert callable(kwargs["skip_remote_path"])
            assert kwargs["skip_remote_path"](remote_slice) is False
            raise RemoteCommandError("download", 1, "missing remote slice")

    collect_session = MissingRemoteNonzeroSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:1\n", stderr=""),
        ]
    )
    collect_session.reads[resumed.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    with pytest.raises(ResourceLimitError, match="pending remote slice"):
        collect_runner.collect(
            resumed,
            local_dir=final_dir,
            harvest_state_dir=harvest_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=False,
        )


def test_collect_without_trusted_context_ignores_final_dir_harvest_state(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(adapter, spec, job_id="job-untrusted-final-state", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    local_dir = tmp_path / "final"
    local_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    local_slice = local_dir / "capture-20260615-130000.pcap"
    local_slice.write_bytes(b"pcap")
    adapter._store_pending_harvest_removals(
        local_dir,
        handle=resumed,
        pending_removals={remote_slice: str(local_slice)},
    )
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[resumed.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)

    result = collect_runner.collect(
        resumed,
        local_dir=local_dir,
        adapter=adapter,
        spec=spec,
        cleanup_on_success=False,
        trust_caller_context=False,
    )

    assert result.exit_code == 0
    assert collect_session.download_artifact_kwargs.get("skip_remote_path") is None


def test_final_collect_does_not_skip_pending_harvest_when_local_slice_missing(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    handle = JobRunner(start_session).start_tool(adapter, spec, job_id="job-stale-pending", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    local_dir = tmp_path / "capture"
    local_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    missing_local_slice = local_dir / "capture-20260615-130000.pcap"
    state_file = adapter._pending_harvest_removals_path(local_dir)
    state_file.parent.mkdir(parents=True)
    state_file.write_text(
        json.dumps(
            {
                **adapter._harvest_state_identity(resumed),
                "paths": [remote_slice],
                "local_paths": {remote_slice: str(missing_local_slice)},
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    class RemoveFailingSession(FakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command == f"rm -f -- {remote_slice}":
                self.events.append(("exec", command))
                self.exec_calls.append(command)
                self.exec_call_kwargs.append(kwargs)
                raise RemoteCommandError(command, 1, "rm failed")
            return super().exec(command, **kwargs)

    skip_remote_path = adapter.final_collect_skip_remote_path(
        RemoveFailingSession([]),
        spec,
        resumed,
        local_dir,
    )

    assert skip_remote_path is None or not skip_remote_path(remote_slice)


@pytest.mark.parametrize(
    "local_path_case",
    ("outside", "parent_escape", "symlink"),
)
def test_final_collect_does_not_skip_pending_harvest_with_unsafe_local_slice_path(
    tmp_path: Path,
    local_path_case: str,
) -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    handle = JobRunner(start_session).start_tool(adapter, spec, job_id="job-unsafe-pending", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    local_dir = tmp_path / "capture"
    local_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    outside_slice = tmp_path / "outside.pcap"
    outside_slice.write_bytes(b"pcap")
    if local_path_case == "outside":
        local_path = outside_slice
    elif local_path_case == "parent_escape":
        local_path = local_dir / ".." / "outside.pcap"
    elif local_path_case == "symlink":
        local_path = local_dir / "capture-20260615-130000.pcap"
        try:
            local_path.symlink_to(outside_slice)
        except (OSError, NotImplementedError) as exc:
            pytest.skip(f"symlink creation unavailable: {exc}")
    else:
        raise AssertionError(f"unexpected local path case: {local_path_case}")
    state_file = adapter._pending_harvest_removals_path(local_dir)
    state_file.parent.mkdir(parents=True)
    state_file.write_text(
        json.dumps(
            {
                **adapter._harvest_state_identity(resumed),
                "paths": [remote_slice],
                "local_paths": {remote_slice: str(local_path)},
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )

    class RemoveFailingSession(FakeSession):
        def exec(self, command: str, **kwargs) -> CommandResult:
            if command == f"rm -f -- {remote_slice}":
                self.events.append(("exec", command))
                self.exec_calls.append(command)
                self.exec_call_kwargs.append(kwargs)
                raise RemoteCommandError(command, 1, "rm failed")
            return super().exec(command, **kwargs)

    skip_remote_path = adapter.final_collect_skip_remote_path(
        RemoveFailingSession([]),
        spec,
        resumed,
        local_dir,
    )

    assert skip_remote_path is None or not skip_remote_path(remote_slice)


def test_final_collect_preserves_pending_remote_when_local_slice_missing(tmp_path: Path) -> None:
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    handle = JobRunner(start_session).start_tool(adapter, spec, job_id="job-missing-local-pending", preflight=False)
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    local_dir = tmp_path / "capture"
    local_dir.mkdir()
    remote_slice = f"{resumed.remote_workdir}/capture-20260615-130000.pcap"
    missing_local_slice = local_dir / "capture-20260615-130000.pcap"
    adapter._store_pending_harvest_removals(
        local_dir,
        handle=resumed,
        pending_removals={remote_slice: str(missing_local_slice)},
    )
    session = FakeSession([])

    skip_remote_path = adapter.final_collect_skip_remote_path(
        session,
        spec,
        resumed,
        local_dir,
    )

    assert skip_remote_path is None or not skip_remote_path(remote_slice)
    assert f"rm -f -- {remote_slice}" not in session.exec_calls
    assert remote_slice in adapter._load_pending_harvest_removals(
        local_dir,
        handle=resumed,
        output_glob=f"{resumed.remote_workdir}/capture-*-*.pcap",
    )


def test_collect_rejects_resumed_forged_tcpdump_external_caller_spec(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("true",)), job_id="job-forged-capture-context")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="caller context used 'tcpdump'"):
        collect_runner.collect(
            resumed,
            local_dir=tmp_path,
            adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    remote_output_dir="/tmp/recording/RCD",
                    output_filename="passwd",
                    sudo=True,
                strategy=ExecutionStrategy(
                    lifecycle=ExecutionLifecycle.DETACHED,
                    privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                ),
            ),
            cleanup_on_success=False,
        )

    assert collect_session.download_artifact_args is None


def test_collect_rejects_resumed_non_privileged_external_command_artifact_with_caller_spec(
    tmp_path: Path,
) -> None:
    artifact = ArtifactSpec(name="out", remote_path="/tmp/recording/out.txt")
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = CommandSpec(argv=("true",), expected_artifacts=(artifact,))
    handle = start_runner.start_command(spec, job_id="job-resume-external-command")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"
    with pytest.raises(ResumeContextError, match="outside the runner workdir"):
        collect_runner.collect(
            resumed,
            local_dir=tmp_path,
            adapter=CommandAdapter(),
            spec=spec,
            cleanup_on_success=False,
        )

    assert collect_session.download_artifact_args is None


def test_collect_rejects_resumed_forged_caller_spec_external_command_artifact(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("true",)), job_id="job-resume-forged-caller")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="outside the runner workdir"):
        collect_runner.collect(
            resumed,
            local_dir=tmp_path,
            adapter=CommandAdapter(),
            spec=CommandSpec(
                argv=("true",),
                expected_artifacts=(ArtifactSpec(name="passwd", remote_path="/etc/passwd"),),
            ),
            cleanup_on_success=False,
        )

    assert collect_session.download_artifact_args is None


def test_collect_rejects_untrusted_external_capture_cleanup(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("true",)), job_id="job-untrusted-external-cleanup")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"
    collect_session.downloaded = {"capture": (tmp_path / "capture.pcap",)}

    with pytest.raises(ResumeContextError, match="external artifact cleanup"):
        collect_runner.collect(
            resumed,
            local_dir=tmp_path,
            adapter=TcpdumpAdapter(),
            spec=TcpdumpSpec(
                interface="eth0",
                packet_count=1,
                remote_output_dir="/tmp/external",
                sudo=True,
                strategy=ExecutionStrategy(
                    lifecycle=ExecutionLifecycle.DETACHED,
                    privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                ),
            ),
            trust_caller_context=False,
    )

    assert not any("/tmp/external" in command for command in collect_session.exec_calls)
    assert collect_session.removed == []


def test_collect_resumed_caller_spec_still_rejects_runner_lifecycle_files(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("true",)), job_id="job-resume-caller-lifecycle")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    spec = CommandSpec(
        argv=("true",),
        expected_artifacts=(ArtifactSpec(name="identity", remote_path=resumed.identity_path),),
    )
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="runner lifecycle paths"):
        collect_runner.collect(
            resumed,
            local_dir=tmp_path,
            adapter=CommandAdapter(),
            spec=spec,
            cleanup_on_success=False,
        )

    assert collect_session.download_artifact_args is None


def test_detached_runner_rejects_attached_strategy() -> None:
    session = FakeSession([])
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )

    with pytest.raises(RouteValidationError, match="ATTACHED_PTY"):
        runner.start_tool(TcpdumpAdapter(), spec, job_id="attached-on-detached-runner")


def test_stop_and_collect_uses_spec_for_privileged_stop(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = CommandSpec(argv=("sleep", "30"), su_user="root", su_password="topsecret")
    handle = runner.start_command(spec, job_id="job-su-stop-collect")
    session.reads[handle.stdout_path] = ""
    session.reads[handle.stderr_path] = ""

    result = runner.stop_and_collect(handle, local_dir=tmp_path, spec=spec)

    assert result.exit_code == 0
    stop_index = next(index for index, command in enumerate(session.exec_calls) if "runner.sh stop" in command)
    stop_kwargs = session.exec_call_kwargs[stop_index]
    assert stop_kwargs["stdin_data"] == "topsecret\n"


def test_stop_and_collect_rejects_resumed_sudo_command_only_external_capture_before_stop(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(adapter, spec, job_id="job-stop-collect-uncollectible")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession(
        [
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(stop_session)
    stop_session.reads[handle.stdout_path] = "stdout"
    stop_session.reads[handle.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="requires live start context"):
        runner.stop_and_collect(
            resumed,
            local_dir=tmp_path,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=False,
        )

    assert stop_session.exec_calls == []
    assert stop_session.download_artifact_args is None


def test_collect_rejects_inherited_tcpdump_cleanup_path_override_without_live_context(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = InheritedTcpdumpCleanupPathAdapter()
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = JobRunner(start_session).start_tool(
        adapter,
        spec,
        job_id="job-inherited-cleanup-path",
    )
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[handle.stdout_path] = "stdout"
    collect_session.reads[handle.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="external artifact staging or cleanup"):
        JobRunner(collect_session).collect(
            resumed,
            local_dir=tmp_path,
            adapter=adapter,
            spec=spec,
        )

    assert not any("/tmp/custom-cleanup/job" in command for command in collect_session.exec_calls)
    assert collect_session.download_artifact_args is None


def test_collect_reports_final_filter_before_inherited_tcpdump_cleanup_context(
    tmp_path: Path,
) -> None:
    class FilteringTcpdumpAdapter(TcpdumpAdapter):
        def final_collect_skip_remote_path(self, session, spec, handle, local_dir, **kwargs):
            del session, spec, handle, local_dir, kwargs
            return lambda remote_path: False

    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    adapter = FilteringTcpdumpAdapter()
    spec = TcpdumpSpec(interface="eth0", packet_count=1, sudo=False)
    handle = JobRunner(start_session).start_tool(
        adapter,
        spec,
        job_id="job-final-filter-before-cleanup",
    )
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    collect_session.reads[handle.stdout_path] = "stdout"
    collect_session.reads[handle.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="final artifact filtering"):
        JobRunner(collect_session).collect(
            resumed,
            local_dir=tmp_path,
            adapter=adapter,
            spec=spec,
        )

    assert collect_session.download_artifact_args is None


def test_stop_rejects_resumed_external_manifest_without_live_context() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(adapter, spec, job_id="job-stop-external")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession([CommandResult(command="stop", exit_code=0, stdout="", stderr="")])
    runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="external artifact paths"):
        runner.stop(resumed, spec=spec)

    assert stop_session.exec_calls == []


def test_cleanup_rejects_resumed_external_manifest_without_live_context() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(adapter, spec, job_id="job-cleanup-external")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    cleanup_session = FakeSession([])
    runner = JobRunner(cleanup_session)

    with pytest.raises(ResumeContextError, match="external artifact paths"):
        runner.cleanup(resumed)

    assert cleanup_session.removed == []


def test_stop_and_collect_rejects_reserved_handle_manifest_before_stop(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-stop-reserved")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged = replace(
        resumed,
        artifact_manifest=(ArtifactSpec(name="payload", remote_path=handle.payload_path),),
    )
    stop_session = FakeSession(
        [
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="runner lifecycle paths"):
        runner.stop_and_collect(forged, local_dir=tmp_path)

    assert stop_session.exec_calls == []
    assert stop_session.download_artifact_args is None


def test_stop_and_collect_rejects_normalized_reserved_manifest_before_stop(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-stop-normalized")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged_reserved_path = (
        "/tmp/wirestride/job-stop-normalized-x/../job-stop-normalized/.wirestride-private/job.identity"
    )
    forged = replace(
        resumed,
        artifact_manifest=(ArtifactSpec(name="identity", remote_path=forged_reserved_path),),
    )
    stop_session = FakeSession(
        [
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(stop_session)
    stop_session.reads[forged.stdout_path] = "stdout"
    stop_session.reads[forged.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="runner lifecycle paths"):
        runner.stop_and_collect(forged, local_dir=tmp_path)

    assert stop_session.exec_calls == []
    assert stop_session.download_artifact_args is None


@pytest.mark.parametrize("escaping_segment", (".[.]", ".[[:punct:]]"))
def test_stop_and_collect_rejects_glob_dotdot_expansion_before_stop(
    tmp_path: Path,
    escaping_segment: str,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-stop-glob-dotdot")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged = replace(
        resumed,
        artifact_manifest=(
            ArtifactSpec(name="capture", remote_glob=f"{handle.remote_workdir}/{escaping_segment}/secret.pcap"),
        ),
    )
    stop_session = FakeSession(
        [
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="outside the runner workdir"):
        runner.stop_and_collect(forged, local_dir=tmp_path)

    assert stop_session.exec_calls == []
    assert stop_session.download_artifact_args is None


def test_artifact_manifest_allows_plain_child_glob_inside_workdir() -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-child-glob")
    artifact_manifest = (ArtifactSpec(name="capture", remote_glob=f"{handle.remote_workdir}/*/capture.pcap"),)

    assert not JobRunner._artifact_manifest_references_external_paths(handle, artifact_manifest)


def test_stop_and_collect_rejects_untrusted_script_archive_before_stop(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(
        ScriptAdapter(),
        ScriptSpec(content="echo ok"),
        job_id="job-stop-script-archive",
    )
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    stop_session = FakeSession(
        [
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(stop_session)

    with pytest.raises(ResumeContextError, match="trusted caller context"):
        runner.stop_and_collect(
            resumed,
            local_dir=tmp_path,
            adapter=ScriptAdapter(),
            spec=ScriptSpec(
                content="echo ok",
                archive_artifacts=(ArchiveArtifactSpec(name="secret", remote_path="/etc/passwd"),),
            ),
            cleanup_on_success=False,
            trust_caller_context=False,
        )

    assert stop_session.exec_calls == []
    assert stop_session.download_artifact_args is None


def test_status_rejects_malformed_exit_file() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:not-an-int\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("true",)), job_id="job-malformed")

    with pytest.raises(RemoteStateError, match="malformed exit status"):
        runner.status(handle)


def test_status_rejects_malformed_pid_state() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=6, stdout="MALFORMED:pid\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("true",)), job_id="job-bad-pid")

    with pytest.raises(RemoteStateError, match="malformed remote state"):
        runner.status(handle)


def test_status_maps_redacted_handle_identity_failure_to_unknown() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=5, stdout="IDENTITY_MISMATCH\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-redacted")
    redacted_handle = JobHandle.from_dict(handle.to_dict())

    status = runner.status(redacted_handle)

    assert status.state.value == "unknown"
    assert " '' " in session.exec_calls[-1]


def test_collect_rejects_redacted_handle_before_reading_outputs(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("true",)), job_id="job-redacted-collect")
    exec_count_after_start = len(session.exec_calls)
    redacted_handle = JobHandle.from_dict(handle.to_dict())
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    with pytest.raises(JobIdentityError, match="identity token"):
        runner.collect(redacted_handle, local_dir=tmp_path)

    assert len(session.exec_calls) == exec_count_after_start
    assert session.download_artifact_args is None


def test_cleanup_rejects_redacted_handle_before_removing_workdir() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("true",)), job_id="job-redacted-cleanup")
    redacted_handle = JobHandle.from_dict(handle.to_dict())

    with pytest.raises(JobIdentityError, match="identity token"):
        runner.cleanup(redacted_handle)

    assert session.removed == []


def test_cleanup_verifies_remote_identity_file_before_removing_workdir() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="identity", exit_code=5, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("true",)), job_id="job-forged-cleanup")

    with pytest.raises(JobIdentityError, match="identity could not be verified"):
        runner.cleanup(handle)

    assert session.removed == []
    assert "job.identity" in session.exec_calls[-1]
    assert handle.job_token not in session.exec_calls[-1]
    assert job_token_digest(handle.job_token) in session.exec_calls[-1]


def test_cleanup_rejects_running_job_before_removing_workdir() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="RUNNING\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-running-cleanup")

    with pytest.raises(JobStateError, match="still running"):
        runner.cleanup(handle)

    assert session.removed == []


@pytest.mark.parametrize(
    ("exit_code", "stdout"),
    (
        (7, ""),
        (0, "RUNNER_INCOMPATIBLE\n"),
        (7, "RUNNING\n"),
    ),
    ids=("unmarked", "unsupported", "probe-only-spoof"),
)
def test_cleanup_rejects_incompatible_runner_before_artifact_or_workdir_cleanup(
    exit_code: int,
    stdout: str,
) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=exit_code, stdout=stdout, stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = TrustedCleanupAdapter()
    handle = runner.start_tool(
        adapter,
        TrustedCleanupSpec("must-not-clean"),
        job_id="job-incompatible-cleanup",
    )

    with pytest.raises(JobIdentityError, match="PID/start-time identity protocol"):
        runner.cleanup(handle)

    assert adapter.cleaned_markers == []
    assert session.removed == []


def test_cleanup_rejects_other_unknown_status_before_artifact_or_workdir_cleanup() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=3, stdout="UNKNOWN\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = TrustedCleanupAdapter()
    handle = runner.start_tool(
        adapter,
        TrustedCleanupSpec("must-not-clean"),
        job_id="job-unknown-cleanup",
    )

    with pytest.raises(JobStateError, match="terminal state could not be verified"):
        runner.cleanup(handle)

    assert adapter.cleaned_markers == []
    assert session.removed == []


def test_cleanup_accepts_current_protocol_exited_status() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = TrustedCleanupAdapter()
    handle = runner.start_tool(
        adapter,
        TrustedCleanupSpec("clean-current"),
        job_id="job-current-cleanup",
    )

    runner.cleanup(handle)

    assert adapter.cleaned_markers == ["clean-current"]
    assert session.removed == [handle.remote_workdir]


def test_stop_rejects_malformed_pid_state() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=6, stdout="MALFORMED:pid\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("true",)), job_id="job-stop-bad-pid")

    with pytest.raises(RemoteStateError, match="malformed remote state"):
        runner.stop(handle)


def test_stop_propagates_unexpected_runner_failure() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=64, stdout="", stderr="bad subcommand"),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("true",)), job_id="job-stop-fail")

    with pytest.raises(RemoteCommandError, match="bad subcommand"):
        runner.stop(handle)


def test_wait_with_zero_timeout_probes_current_status_once_without_zero_timeout() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-deadline")

    status = runner.wait(handle, timeout=0, poll_interval=0)

    assert status.state == JobState.EXITED
    assert status.exit_code == 0
    status_calls = [command for command in session.exec_calls if "/runner.sh status-protocol " in command]
    assert len(status_calls) == 1
    assert session.exec_call_kwargs[-1]["timeout"] == runner.operation_timeout


def test_wait_returns_last_status_without_zero_timeout_probe_after_deadline(monkeypatch) -> None:
    session = FakeSession([CommandResult(command="start", exit_code=0, stdout="", stderr="")])
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-deadline-edge")
    times = iter([0.0, 0.0, 0.1, 0.1, 1.0])
    status_timeouts = []

    monkeypatch.setattr(runner_module.time, "monotonic", lambda: next(times))
    monkeypatch.setattr(runner_module.time, "sleep", lambda seconds: None)

    def status_probe(probed_handle, *, timeout=None):
        assert probed_handle == handle
        if timeout == 0:
            raise AssertionError("wait() must not issue zero-timeout status probes")
        status_timeouts.append(timeout)
        return JobStatus(job_id=handle.job_id, state=JobState.RUNNING)

    runner.status = status_probe

    status = runner.wait(handle, timeout=1.0, poll_interval=1.0)

    assert status.state == JobState.RUNNING
    assert status_timeouts == [1.0]


def test_wait_rejects_invalid_timeout_inputs() -> None:
    session = FakeSession([])
    runner = JobRunner(session)
    handle = JobHandle(
        job_id="job",
        route=session.connected_route.route,
        tool="command",
        remote_workdir="/tmp/wirestride/job",
        pid_path="/tmp/wirestride/job/job.pid",
        child_pid_path="/tmp/wirestride/job/child.pid",
        exit_path="/tmp/wirestride/job/job.exit",
        stdout_path="/tmp/wirestride/job/stdout.log",
        stderr_path="/tmp/wirestride/job/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )

    with pytest.raises(ValueError, match="timeout"):
        runner.wait(handle, timeout=-1)
    with pytest.raises(ValueError, match="poll_interval"):
        runner.wait(handle, poll_interval=-1)


def test_cleanup_rejects_handle_outside_runner_workdir() -> None:
    session = FakeSession([])
    runner = JobRunner(session)
    handle = JobHandle(
        job_id="job",
        route=session.connected_route.route,
        tool="command",
        remote_workdir="/tmp/other/job",
        pid_path="/tmp/other/job/job.pid",
        child_pid_path="/tmp/other/job/child.pid",
        exit_path="/tmp/other/job/job.exit",
        stdout_path="/tmp/other/job/stdout.log",
        stderr_path="/tmp/other/job/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )

    with pytest.raises(ResumeContextError, match="remote_workdir"):
        runner.cleanup(handle)

    assert session.removed == []


def test_force_stop_still_rejects_handle_path_escape() -> None:
    session = FakeSession([])
    runner = JobRunner(session)
    handle = JobHandle(
        job_id="job",
        route=session.connected_route.route,
        tool="command",
        remote_workdir="/tmp/wirestride/job",
        pid_path="/tmp/wirestride/job/job.pid",
        child_pid_path="/tmp/wirestride/job/child.pid",
        exit_path="/tmp/wirestride/job/job.exit",
        stdout_path="/tmp/escape/stdout.log",
        stderr_path="/tmp/wirestride/job/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
    )

    with pytest.raises(ResumeContextError, match="stdout_path"):
        runner.stop(handle, force=True)

    assert session.exec_calls == []


def test_read_text_preserves_timeout_when_max_bytes_is_not_supported() -> None:
    session = FakeSession([])
    calls = []

    def read_text(remote_path: str, *, timeout=None) -> str:
        calls.append((remote_path, timeout))
        return "payload"

    session.read_text = read_text
    runner = JobRunner(session, transfer_idle_timeout=7.5)

    assert runner._read_text("/remote/output.log", max_bytes=123) == "payload"
    assert calls == [("/remote/output.log", 7.5)]


def test_start_command_renders_early_kill_forwarding_support() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-early-kill")

    payload_path = "/tmp/wirestride/job-early-kill/payload.sh"
    runner_path = "/tmp/wirestride/job-early-kill/runner.sh"
    payload, _ = session.uploads[payload_path]
    runner_script, _ = session.uploads[runner_path]
    assert "pending_signal=''" in payload
    assert "signal_target() {" in payload
    assert 'pending_signal=$(resolve_signal "$signal")' in payload
    assert 'if [ -n "$pending_signal" ] && kill -0 "$child_pid" 2>/dev/null; then' in payload
    assert 'signal_target "$pending_signal" "$child_pid"' in payload
    assert 'printf \'%s\\n\' "$signal" >"$signal_file"' in runner_script
    assert 'signal_process_tree "$signal" "$pid"' in runner_script
    assert 'signal=TERM' not in runner_script


def test_start_command_renders_exit_file_trap_for_prelaunch_failures() -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)

    runner.start_command(CommandSpec(argv=("echo", "hello"), cwd="/missing"), job_id="job-exit-trap")

    payload_path = "/tmp/wirestride/job-exit-trap/payload.sh"
    payload, _ = session.uploads[payload_path]
    assert "write_exit_file() {" in payload
    assert "exit_tmp=/tmp/wirestride/job-exit-trap/.wirestride-private/job.exit.tmp.$$" in payload
    assert "printf '%s\\n' \"$status\" >\"$exit_tmp\"" in payload
    assert 'chmod 600 "$exit_tmp"' in payload
    assert 'mv -f "$exit_tmp" /tmp/wirestride/job-exit-trap/.wirestride-private/job.exit' in payload
    assert 'trap \'status=$?; cleanup_timeout; cleanup_secrets; write_exit_file "$status"\' EXIT' in payload


def test_start_command_exit_file_stays_owner_only_with_command_umask() -> None:
    session = FakeSession([CommandResult(command="start", exit_code=0, stdout="", stderr="")])
    runner = JobRunner(session)

    runner.start_command(CommandSpec(argv=("true",), umask="022"), job_id="job-exit-umask")

    payload, _ = session.uploads["/tmp/wirestride/job-exit-umask/payload.sh"]
    writer = payload[payload.index("write_exit_file() {") : payload.index("process_group_matches_pid() {")]
    assert "umask 077" in writer
    assert 'chmod 600 "$exit_tmp"' in writer
    assert 'mv -f "$exit_tmp"' in writer
    assert payload.index("umask 022") > payload.index("write_exit_file() {")


def test_collect_downloads_and_cleans_success(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(
        CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-2/capture.pcap"),),
        ),
        job_id="job-2",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"capture": (tmp_path / "capture.pcap",)}

    result = runner.collect(handle, local_dir=tmp_path)

    assert result.exit_code == 0
    assert result.downloaded_artifacts["capture"] == (tmp_path / "capture.pcap",)
    assert session.removed == [handle.remote_workdir]


def test_collect_unbounded_capture_uses_default_download_budget_by_default(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        allow_unbounded_capture=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )
    adapter = TcpdumpAdapter()
    handle = runner.start_tool(adapter, spec, job_id="job-unbounded", preflight=False)
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"capture": (tmp_path / "capture.pcap",)}

    runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec, cleanup_on_success=False)

    limits = session.download_artifact_kwargs["artifact_limits"]
    assert limits.max_file_bytes is not None


def test_collect_forwards_transfer_limits_to_download_artifacts(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    transfer_limits = TransferLimits(max_bytes_per_second=2048)
    runner = JobRunner(session, transfer_limits=transfer_limits)
    handle = runner.start_command(
        CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(
                ArtifactSpec(name="out", remote_path="/tmp/wirestride/job-transfer-limits/out.txt"),
            ),
        ),
        job_id="job-transfer-limits",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"out": (tmp_path / "out.txt",)}

    runner.collect(handle, local_dir=tmp_path, cleanup_on_success=False)

    assert session.download_artifact_kwargs["transfer_limits"] is transfer_limits


def test_collect_omits_unset_transfer_limits_from_download_artifacts(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(
        CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(
                ArtifactSpec(name="out", remote_path="/tmp/wirestride/job-transfer-default/out.txt"),
            ),
        ),
        job_id="job-transfer-default",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"out": (tmp_path / "out.txt",)}

    runner.collect(handle, local_dir=tmp_path, cleanup_on_success=False)

    assert "transfer_limits" not in session.download_artifact_kwargs


def test_collect_forwards_explicit_unlimited_transfer_limits(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    transfer_limits = TransferLimits()
    runner = JobRunner(session, transfer_limits=transfer_limits)
    handle = runner.start_command(
        CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(
                ArtifactSpec(name="out", remote_path="/tmp/wirestride/job-transfer-unlimited/out.txt"),
            ),
        ),
        job_id="job-transfer-unlimited",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"out": (tmp_path / "out.txt",)}

    runner.collect(handle, local_dir=tmp_path, cleanup_on_success=False)

    assert session.download_artifact_kwargs["transfer_limits"] is transfer_limits


def test_collect_forwards_transfer_limits_to_staged_archive_artifacts(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    transfer_limits = TransferLimits(max_bytes_per_second=2048)
    runner = JobRunner(session, transfer_limits=transfer_limits)
    spec = ScriptSpec(
        content="echo archive",
        archive_artifacts=(ArchiveArtifactSpec(name="results", remote_path="results"),),
    )
    handle = runner.start_tool(ScriptAdapter(), spec, job_id="job-script-transfer-archive")
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"results": (tmp_path / "results.tar.gz",)}

    result = runner.collect(handle, local_dir=tmp_path, adapter=ScriptAdapter(), spec=spec, cleanup_on_success=False)

    artifacts, _local_dir = session.download_artifact_args
    assert result.downloaded_artifacts == {"results": (tmp_path / "results.tar.gz",)}
    assert tuple(artifact.name for artifact in artifacts) == ("results",)
    assert session.download_artifact_kwargs["transfer_limits"] is transfer_limits


def test_collect_unbounded_capture_uses_explicit_unbounded_download_budget(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(
        session,
        artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=None),
    )
    spec = TcpdumpSpec(
        interface="eth0",
        allow_unbounded_capture=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )
    adapter = TcpdumpAdapter()
    handle = runner.start_tool(adapter, spec, job_id="job-unbounded-explicit", preflight=False)
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"capture": (tmp_path / "capture.pcap",)}

    runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec, cleanup_on_success=False)

    limits = session.download_artifact_kwargs["artifact_limits"]
    assert limits.max_files is None
    assert limits.max_file_bytes is None
    assert limits.max_total_bytes is None


def test_collect_unbounded_capture_respects_explicit_default_download_budget(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session, artifact_limits=ArtifactLimits())
    spec = TcpdumpSpec(
        interface="eth0",
        allow_unbounded_capture=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )
    adapter = TcpdumpAdapter()
    handle = runner.start_tool(adapter, spec, job_id="job-explicit-limits", preflight=False)
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"capture": (tmp_path / "capture.pcap",)}

    runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec, cleanup_on_success=False)

    limits = session.download_artifact_kwargs["artifact_limits"]
    assert limits == ArtifactLimits()
    assert limits.max_file_bytes is not None


def test_collect_unbounded_capture_respects_explicit_default_limits_singleton(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session, artifact_limits=DEFAULT_ARTIFACT_LIMITS)
    spec = TcpdumpSpec(
        interface="eth0",
        allow_unbounded_capture=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )
    adapter = TcpdumpAdapter()
    handle = runner.start_tool(adapter, spec, job_id="job-explicit-default-singleton", preflight=False)
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"capture": (tmp_path / "capture.pcap",)}

    runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec, cleanup_on_success=False)

    assert session.download_artifact_kwargs["artifact_limits"] is DEFAULT_ARTIFACT_LIMITS


def test_collect_verifies_identity_before_reading_outputs_or_artifacts(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="identity", exit_code=5, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(
        CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-identity/capture.pcap"),),
        ),
        job_id="job-identity",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    with pytest.raises(JobIdentityError, match="remote process identity could not be verified"):
        runner.collect(handle, local_dir=tmp_path)

    assert session.download_artifact_args is None
    assert "status" not in session.exec_calls[-1]


def test_collect_rejects_running_jobs(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="RUNNING\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "5")), job_id="job-3")

    with pytest.raises(JobStateError):
        runner.collect(handle, local_dir=tmp_path)


def test_collect_uses_staged_artifacts_when_adapter_is_supplied(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = HookedAdapter()
    handle = runner.start_tool(
        adapter,
        CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-stage/raw.txt"),),
        ),
        job_id="job-stage",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"staged": (tmp_path / "staged.txt",)}

    result = runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=CommandSpec(argv=("echo", "hello")))

    assert result.downloaded_artifacts == {"staged": (tmp_path / "staged.txt",)}
    assert adapter.staged == ["/tmp/wirestride/job-stage"]
    artifacts, local_dir = session.download_artifact_args
    assert artifacts[0].remote_path == "/tmp/wirestride/job-stage/staged.txt"
    assert local_dir == tmp_path


def test_collect_rejects_resumed_custom_stage_adapter_without_trusted_context(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    adapter = HookedAdapter()
    handle = start_runner.start_tool(
        adapter,
        CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-custom-stage/raw.txt"),),
        ),
        job_id="job-custom-stage",
    )
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_session.reads[handle.stdout_path] = "stdout"
    collect_session.reads[handle.stderr_path] = "stderr"
    collect_runner = JobRunner(collect_session)
    resumed_adapter = HookedAdapter()

    with pytest.raises(ResumeContextError, match="artifact staging"):
        collect_runner.collect(
            resumed,
            local_dir=tmp_path,
            adapter=resumed_adapter,
            spec=CommandSpec(argv=("echo", "hello")),
            cleanup_on_success=False,
        )

    assert resumed_adapter.staged == []
    assert collect_session.download_artifact_args is None


def test_collect_passes_transfer_idle_timeout_to_stage_artifacts(tmp_path: Path) -> None:
    TimeoutRecordingStageAdapter.stage_timeouts = []
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session, transfer_idle_timeout=123.0)
    adapter = TimeoutRecordingStageAdapter()
    handle = runner.start_tool(adapter, CommandSpec(argv=("echo", "hello")), job_id="job-stage-timeout")
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    runner.collect(handle, local_dir=tmp_path, cleanup_on_success=False)

    assert TimeoutRecordingStageAdapter.stage_timeouts == [123.0]


def test_collect_rejects_resumed_handle_with_external_artifact_manifest(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-resume-forge")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged = replace(
        resumed,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/tmp/secret/capture.pcap"),),
    )
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[forged.stdout_path] = "stdout"
    collect_session.reads[forged.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="outside the runner workdir"):
        collect_runner.collect(forged, local_dir=tmp_path)

    assert collect_session.download_artifact_args is None


def test_collect_rejects_resumed_handle_with_parent_segment_artifact_manifest(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-resume-parent")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged = replace(
        resumed,
        artifact_manifest=(
            ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-resume-parent/../secret.pcap"),
        ),
    )
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[forged.stdout_path] = "stdout"
    collect_session.reads[forged.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="outside the runner workdir"):
        collect_runner.collect(forged, local_dir=tmp_path)

    assert collect_session.download_artifact_args is None


def test_collect_rejects_resumed_handle_with_newline_glob_artifact_manifest(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-resume-newline")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged = replace(
        resumed,
        artifact_manifest=(
            ArtifactSpec(name="capture", remote_glob="/tmp/wirestride/job-resume-newline/file\n/etc/passwd"),
        ),
    )
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[forged.stdout_path] = "stdout"
    collect_session.reads[forged.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="outside the runner workdir"):
        collect_runner.collect(forged, local_dir=tmp_path)

    assert collect_session.download_artifact_args is None


def test_collect_rejects_resumed_handle_targeting_runner_lifecycle_files(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-resume-lifecycle")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged = replace(
        resumed,
        artifact_manifest=(ArtifactSpec(name="identity", remote_path=handle.identity_path),),
    )
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[forged.stdout_path] = "stdout"
    collect_session.reads[forged.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="runner lifecycle paths"):
        collect_runner.collect(forged, local_dir=tmp_path)

    assert collect_session.download_artifact_args is None


@pytest.mark.parametrize(
    "remote_glob",
    (
        "{root}/[p]ayload.sh",
        "{root}/runner.s[h]",
        "{root}/stdout.lo[g]",
        "{root}/[.]wirestride-private/*",
    ),
)
def test_collect_rejects_resumed_handle_targeting_runner_lifecycle_files_with_bracket_globs(
    tmp_path: Path,
    remote_glob: str,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-resume-bracket")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged = replace(
        resumed,
        artifact_manifest=(
            ArtifactSpec(name="lifecycle", remote_glob=remote_glob.format(root=handle.remote_workdir)),
        ),
    )
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[forged.stdout_path] = "stdout"
    collect_session.reads[forged.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="runner lifecycle paths"):
        collect_runner.collect(forged, local_dir=tmp_path)

    assert collect_session.download_artifact_args is None


def test_collect_reports_external_glob_with_reserved_basename_as_external_path(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-resume-external-glob")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged = replace(
        resumed,
        artifact_manifest=(
            ArtifactSpec(name="external", remote_glob="/tmp/recording/[p]ayload.sh"),
        ),
    )
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[forged.stdout_path] = "stdout"
    collect_session.reads[forged.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="outside the runner workdir"):
        collect_runner.collect(forged, local_dir=tmp_path)

    assert collect_session.download_artifact_args is None


def test_collect_rejects_glob_expansion_that_escapes_runner_workdir(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-resume-glob-escape")
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    forged = replace(
        resumed,
        artifact_manifest=(
            ArtifactSpec(name="capture", remote_glob=f"{handle.remote_workdir}/.[.]/secret.pcap"),
        ),
    )
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[forged.stdout_path] = "stdout"
    collect_session.reads[forged.stderr_path] = "stderr"

    def raise_if_forbidden(artifacts, local_dir: Path, **kwargs):
        del artifacts, local_dir
        forbidden = kwargs["forbidden_remote_path"]
        escaped_path = f"{handle.remote_workdir}/../secret.pcap"
        if forbidden(escaped_path):
            raise ResumeContextError(f"resolved artifact path {escaped_path!r} is outside the runner workdir")
        return {}

    collect_session.download_artifacts = raise_if_forbidden

    with pytest.raises(ResumeContextError, match="outside the runner workdir"):
        collect_runner.collect(forged, local_dir=tmp_path)


def test_collect_uses_live_start_manifest_when_handle_manifest_is_forged(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(
        CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(
                ArtifactSpec(name="capture", remote_path="/tmp/recording/expected.pcap"),
            ),
        ),
        job_id="job-live-forge",
    )
    forged = replace(
        handle,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/tmp/secret/capture.pcap"),),
    )
    session.reads[forged.stdout_path] = "stdout"
    session.reads[forged.stderr_path] = "stderr"

    runner.collect(forged, local_dir=tmp_path)

    artifacts, _ = session.download_artifact_args
    assert artifacts == (
        ArtifactSpec(name="capture", remote_path="/tmp/recording/expected.pcap"),
    )


def test_collect_rejects_live_handle_with_forged_route_before_result(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-forged-route")
    forged = replace(
        handle,
        route=RouteSpec.direct(HopSpec(host="other-target", user="hopper", auth=AuthSpec())),
    )

    with pytest.raises(ResumeContextError, match="different route"):
        runner.collect(forged, local_dir=tmp_path)

    assert session.download_artifact_args is None


def test_collect_requires_live_context_for_trusted_cleanup(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(
        TrustedCleanupAdapter(),
        TrustedCleanupSpec("original"),
        job_id="job-resumed-cleanup",
    )
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_adapter = TrustedCleanupAdapter()
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="live start context"):
        collect_runner.collect(
            resumed,
            local_dir=tmp_path,
            adapter=collect_adapter,
            spec=TrustedCleanupSpec("forged"),
        )

    assert collect_adapter.cleaned_markers == []
    assert collect_session.removed == []


def test_collect_rejects_restored_handle_when_caller_manifest_differs_before_status(tmp_path: Path) -> None:
    artifact = ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-resume-manifest/capture.pcap")
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(
        CommandSpec(argv=("true",), expected_artifacts=(artifact,)),
        job_id="job-resume-manifest",
    )
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession([])
    collect_runner = JobRunner(collect_session)

    with pytest.raises(ResumeContextError, match="artifact manifest does not match"):
        collect_runner.collect(
            resumed,
            local_dir=tmp_path,
            adapter=CommandAdapter(),
            spec=CommandSpec(
                argv=("true",),
                expected_artifacts=(
                    ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-resume-manifest/other.pcap"),
                ),
            ),
        )

    assert collect_session.exec_calls == []
    assert collect_session.download_artifact_args is None
    assert collect_session.removed == []


def test_stop_and_collect_rejects_restored_tool_mismatch_before_stop(tmp_path: Path) -> None:
    artifact = ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-resume-tool/capture.pcap")
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_command(
        CommandSpec(argv=("true",), expected_artifacts=(artifact,)),
        job_id="job-resume-tool",
    )
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession([])
    collect_runner = JobRunner(collect_session)

    with pytest.raises(ResumeContextError, match="caller context used 'script'"):
        collect_runner.stop_and_collect(
            resumed,
            local_dir=tmp_path,
            adapter=ScriptAdapter(),
            spec=ScriptSpec(content="echo ok"),
        )

    assert collect_session.exec_calls == []
    assert collect_session.download_artifact_args is None
    assert collect_session.removed == []


def test_collect_rejects_untrusted_script_archive_staging_context(tmp_path: Path) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(
        ScriptAdapter(),
        ScriptSpec(content="echo ok"),
        job_id="job-resumed-script-archive",
    )
    resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collect_session = FakeSession(
        [
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    collect_runner = JobRunner(collect_session)
    collect_session.reads[resumed.stdout_path] = "stdout"
    collect_session.reads[resumed.stderr_path] = "stderr"

    with pytest.raises(ResumeContextError, match="trusted caller context"):
        collect_runner.collect(
            resumed,
            local_dir=tmp_path,
            adapter=ScriptAdapter(),
            spec=ScriptSpec(
                content="echo ok",
                archive_artifacts=(ArchiveArtifactSpec(name="secret", remote_path="/etc/passwd"),),
            ),
            cleanup_on_success=False,
            trust_caller_context=False,
        )

    assert not any("tar -czf" in command for command in collect_session.exec_calls)
    assert collect_session.download_artifact_args is None


def test_collect_uses_live_start_spec_for_trusted_cleanup(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = TrustedCleanupAdapter()
    handle = runner.start_tool(adapter, TrustedCleanupSpec("original"), job_id="job-live-cleanup")
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    runner.collect(
        handle,
        local_dir=tmp_path,
        adapter=adapter,
        spec=TrustedCleanupSpec("forged"),
    )

    assert adapter.cleaned_markers == ["original"]
    assert session.removed == [handle.remote_workdir]


def test_collect_retains_workdir_when_adapter_artifact_cleanup_fails(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = FailingCleanupHookedAdapter()
    handle = runner.start_tool(
        adapter,
        CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-cleanup/raw.txt"),),
        ),
        job_id="job-cleanup",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"staged": (tmp_path / "staged.txt",)}

    with pytest.raises(RuntimeError, match="artifact cleanup failed"):
        runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=CommandSpec(argv=("echo", "hello")))

    assert session.removed == []


def test_collect_cleanup_failure_preserves_external_capture_context_for_retry(tmp_path: Path) -> None:
    FailsOnceTcpdumpCleanupAdapter.cleanup_attempts = 0
    session = FakeSession(
        [
            CommandResult(command="prepare", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    adapter = FailsOnceTcpdumpCleanupAdapter()
    handle = runner.start_tool(adapter, spec, job_id="job-retry-external-cleanup", preflight=False)
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"capture": (tmp_path / "capture.pcap",)}

    with pytest.raises(RuntimeError, match="artifact cleanup failed"):
        runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)

    assert "rm -f -- /tmp/recording/RCD/capture.pcap" not in session.exec_calls
    assert session.removed == []

    runner.cleanup(handle)

    assert "rm -f -- /tmp/recording/RCD/capture.pcap" in session.exec_calls
    assert session.removed == [handle.remote_workdir]


def test_collect_workdir_cleanup_failure_does_not_repeat_artifact_cleanup(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    remove_attempts = 0

    def fail_first_remove_tree(remote_path: str) -> None:
        nonlocal remove_attempts
        remove_attempts += 1
        session.removed.append(remote_path)
        if remove_attempts == 1:
            raise OSError("workdir cleanup failed")

    session.remove_tree = fail_first_remove_tree  # type: ignore[method-assign]
    runner = JobRunner(session)
    adapter = TrustedCleanupAdapter()
    handle = runner.start_tool(adapter, TrustedCleanupSpec("original"), job_id="job-workdir-cleanup-retry")
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    with pytest.raises(OSError, match="workdir cleanup failed"):
        runner.collect(
            handle,
            local_dir=tmp_path,
            adapter=adapter,
            spec=TrustedCleanupSpec("forged"),
        )

    runner.cleanup(handle)

    assert adapter.cleaned_markers == ["original"]
    assert session.removed == [handle.remote_workdir, handle.remote_workdir]


def test_collect_propagates_successful_job_staging_failure(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    adapter = FailingStageAdapter()
    handle = runner.start_tool(
        adapter,
        CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-stage/raw.txt"),),
        ),
        job_id="job-stage-fails",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    with pytest.raises(RemoteCommandError, match="missing"):
        runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=CommandSpec(argv=("echo", "hello")))


@pytest.mark.parametrize("phase", ["staging", "download"])
@pytest.mark.parametrize("cleanup_on_success", [True, False])
def test_collect_rejects_normalized_success_after_artifact_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str, cleanup_on_success: bool,
) -> None:
    class DiffAdapter(CommandAdapter):
        def parse_result(self, spec, handle, result):
            assert result.exit_code == 1
            return replace(result, exit_code=0)

    session = FakeSession([
        CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        CommandResult(command="status", exit_code=0, stdout="EXIT:1\n", stderr=""),
        CommandResult(command="status", exit_code=0, stdout="EXIT:1\n", stderr=""),
    ])
    runner = JobRunner(session)
    adapter = DiffAdapter()
    spec = CommandSpec(
        argv=("diff", "old", "new"),
        expected_artifacts=(ArtifactSpec(name="report", remote_path="/tmp/wirestride/diff/report"),),
    )
    handle = runner.start_tool(adapter, spec, job_id="diff")
    session.reads[handle.stdout_path] = "different"
    session.reads[handle.stderr_path] = ""

    def fail_transfer(*args, **kwargs):
        raise RemoteCommandError("private command", 1, "private stderr")

    with monkeypatch.context() as patch:
        if phase == "staging":
            patch.setattr(adapter, "stage_artifacts", fail_transfer)
        else:
            patch.setattr(session, "download_artifacts", fail_transfer)
        with pytest.raises(JobStateError, match=f"artifact {phase} failed") as exc:
            runner.collect(handle, local_dir=tmp_path, cleanup_on_success=cleanup_on_success)

    assert "private" not in str(exc.value)
    assert exc.value.__context__ is None
    assert session.removed == []
    session.downloaded = {"report": (tmp_path / "report",)}
    result = runner.collect(handle, local_dir=tmp_path)
    assert result.exit_code == 0
    assert result.downloaded_artifacts == session.downloaded
    assert session.removed == [handle.remote_workdir]


def test_collect_keeps_failed_job_output_when_artifacts_are_missing(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:1\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(
        CommandSpec(
            argv=("false",),
            expected_artifacts=(ArtifactSpec(name="capture", remote_path="/tmp/wirestride/job-fail/capture.pcap"),),
        ),
        job_id="job-fail",
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    def raise_missing(*args, **kwargs):
        del args, kwargs
        raise FileNotFoundError("missing remote artifact")

    session.download_artifacts = raise_missing

    result = runner.collect(handle, local_dir=tmp_path)

    assert result.exit_code == 1
    assert result.stdout == "stdout"
    assert result.stderr == "stderr"
    assert result.downloaded_artifacts == {}
    assert session.removed == []


def test_collect_preserves_script_artifacts_when_archive_staging_fails_after_script_failure(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:1\n", stderr=""),
            CommandResult(command="mkdir-collect-root", exit_code=0, stdout="", stderr=""),
            CommandResult(command="mkdir-artifact-root", exit_code=0, stdout="", stderr=""),
            CommandResult(command="archive", exit_code=42, stdout="", stderr="missing"),
            CommandResult(command="remove-temp-archive", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    spec = ScriptSpec(
        content="exit 1",
        expected_artifacts=(ArtifactSpec(name="summary", remote_path="summary.txt"),),
        archive_artifacts=(ArchiveArtifactSpec(name="results", remote_path="results"),),
    )
    handle = runner.start_tool(ScriptAdapter(), spec, job_id="job-script-archive-fail")
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    session.downloaded = {"summary": (tmp_path / "summary.txt",)}

    result = runner.collect(handle, local_dir=tmp_path, adapter=ScriptAdapter(), spec=spec)

    assert result.exit_code == 1
    assert result.downloaded_artifacts == {"summary": (tmp_path / "summary.txt",)}
    artifacts, _ = session.download_artifact_args
    assert artifacts == handle.artifact_manifest


def test_stop_and_collect_rejects_job_that_keeps_running(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="RUNNING\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-still-running")

    with pytest.raises(JobStateError, match="did not stop"):
        runner.stop_and_collect(handle, local_dir=tmp_path, timeout=0, poll_interval=0)


def test_stop_and_collect_wraps_status_operation_timeout(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-status-timeout")

    def status_timeout(probed_handle, *, timeout=None):
        del timeout
        assert probed_handle == handle
        raise TimeoutError("status probe timed out")

    runner.status = status_timeout

    with pytest.raises(JobStateError, match="did not stop"):
        runner.stop_and_collect(handle, local_dir=tmp_path, timeout=1.0, poll_interval=0)


def test_stop_and_collect_with_zero_timeout_collects_if_job_is_already_exited(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-stop-exited")
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    result = runner.stop_and_collect(handle, local_dir=tmp_path, timeout=0, poll_interval=0)

    assert result.exit_code == 0
    assert result.stdout == "stdout"
    assert result.stderr == "stderr"


def test_stop_and_collect_retries_only_pending_terminal_group(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_tool(
        CommandAdapter(),
        CommandSpec(argv=("true",)),
        job_id="job-terminal-settle",
        on_planned_handle=lambda _: True,
    )
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"
    proof_attempts = 0

    def prove_after_wrapper_exit(*args, **kwargs) -> bool:
        del args, kwargs
        nonlocal proof_attempts
        proof_attempts += 1
        if proof_attempts == 1:
            raise RemoteCommandError(
                "terminal group proof",
                69,
                "WATCHDOG_TERMINAL_GROUP_PENDING\n",
            )
        return False

    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        prove_after_wrapper_exit,
    )

    result = runner.stop_and_collect(
        handle,
        local_dir=tmp_path,
        timeout=1.0,
        poll_interval=0,
    )

    assert result.exit_code == 0
    assert proof_attempts == 3


def test_stop_and_collect_pending_terminal_group_respects_zero_timeout(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_tool(
        CommandAdapter(),
        CommandSpec(argv=("true",)),
        job_id="job-terminal-timeout",
        on_planned_handle=lambda _: True,
    )
    proof_attempts = 0

    def pending_terminal_group(*args, **kwargs) -> bool:
        del args, kwargs
        nonlocal proof_attempts
        proof_attempts += 1
        raise RemoteCommandError(
            "terminal group proof",
            69,
            "WATCHDOG_TERMINAL_GROUP_PENDING\n",
        )

    def unexpected_collect(*args, **kwargs):
        del args, kwargs
        raise AssertionError("collection must not run before terminal group proof")

    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        pending_terminal_group,
    )
    monkeypatch.setattr(runner, "collect", unexpected_collect)

    with pytest.raises(RemoteCommandError, match="WATCHDOG_TERMINAL_GROUP_PENDING"):
        runner.stop_and_collect(
            handle,
            local_dir=tmp_path,
            timeout=0,
            poll_interval=0,
        )

    assert proof_attempts == 1


def test_stop_and_collect_preserves_legacy_stop_collect_overrides(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = LegacyStopCollectRunner(session)
    handle = runner.start_command(CommandSpec(argv=("echo", "hello")), job_id="job-legacy-stop-collect")
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    result = runner.stop_and_collect(
        handle,
        local_dir=tmp_path,
        harvest_state_dir=tmp_path / "harvest-state",
    )

    assert result.exit_code == 0
    assert result.stdout == "stdout"
    assert result.stderr == "stderr"
    assert any("runner.sh stop" in command for command in session.exec_calls)


def test_forced_stop_and_collect_polls_unknown_until_exit(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=5, stdout="IDENTITY_MISMATCH\n", stderr=""),
            CommandResult(command="status", exit_code=5, stdout="IDENTITY_MISMATCH\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-force-wait")
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    result = runner.stop_and_collect(handle, local_dir=tmp_path, timeout=1.0, poll_interval=0, force=True)

    assert result.exit_code == 0
    assert result.stdout == "stdout"
    assert result.stderr == "stderr"
    status_calls = [command for command in session.exec_calls if "/runner.sh status-protocol " in command]
    assert len(status_calls) == 4
    assert all(handle.job_token in command for command in status_calls)


def test_forced_stop_and_collect_allows_restored_drop_user_after_payload_verification(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-force-collect-restored-drop")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    session = FakeSession(
        [
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]
    session.reads[handle.stdout_path] = "stdout"
    session.reads[handle.stderr_path] = "stderr"

    result = JobRunner(session).stop_and_collect(
        resumed_handle,
        local_dir=tmp_path,
        spec=spec,
        cleanup_on_success=False,
        timeout=0,
        poll_interval=0,
        force=True,
    )

    assert result.exit_code == 0
    assert result.stdout == "stdout"
    assert result.stderr == "stderr"
    stop_commands = [command for command in session.exec_calls if "runner.sh" in command and "stop" in command]
    assert stop_commands
    assert f" {handle.payload_path} INT 1; lifecycle_status=$?" in stop_commands[-1]


def test_forced_stop_and_collect_rejects_restored_drop_user_payload_mismatch_before_stop(
    tmp_path: Path,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    forged_spec = TcpdumpSpec(
        interface="eth0",
        capture_filter="icmp",
        rotation_file_duration_seconds=60,
        output_filename="cap%Y%m%d_%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    handle = start_runner.start_tool(TcpdumpAdapter(), spec, job_id="job-force-collect-restored-drop-mismatch")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    session = FakeSession(
        [
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    session.reads[handle.payload_path] = start_session.uploads[handle.payload_path][0]

    with pytest.raises(ResumeContextError, match="remote payload"):
        JobRunner(session).stop_and_collect(
            resumed_handle,
            local_dir=tmp_path,
            spec=forged_spec,
            cleanup_on_success=False,
            timeout=0,
            poll_interval=0,
            force=True,
        )

    assert not any("runner.sh stop" in command for command in session.exec_calls)
    assert not any("runner.sh status" in command for command in session.exec_calls)
    assert session.download_artifact_args is None
    assert session.removed == []


@pytest.mark.parametrize(
    ("adapter", "spec", "forged_spec"),
    (
        (
            TcpdumpAdapter(),
            TcpdumpSpec(interface="eth0", capture_filter="icmp", packet_count=1, sudo=False),
            TcpdumpSpec(interface="eth0", capture_filter="tcp", packet_count=1, sudo=False),
        ),
        (
            DumpcapAdapter(),
            DumpcapSpec(interfaces=("eth0",), capture_filter="icmp", packet_count=1, sudo=False),
            DumpcapSpec(interfaces=("eth0",), capture_filter="tcp", packet_count=1, sudo=False),
        ),
    ),
)
def test_forced_stop_and_collect_verifies_restored_capture_payload_before_collect(
    tmp_path: Path,
    adapter,
    spec,
    forged_spec,
) -> None:
    start_session = FakeSession(
        [
            CommandResult(command="preflight", exit_code=0, stdout="", stderr=""),
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
        ]
    )
    start_runner = JobRunner(start_session)
    handle = start_runner.start_tool(adapter, spec, job_id=f"job-force-collect-payload-{adapter.tool_name}")
    resumed_handle = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    expected_payload = start_session.uploads[handle.payload_path][0]
    session = FakeSession(
        [
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
            CommandResult(command="status", exit_code=0, stdout="EXIT:0\n", stderr=""),
        ]
    )
    session.reads[handle.payload_path] = expected_payload

    with pytest.raises(ResumeContextError, match="remote payload"):
        JobRunner(session).stop_and_collect(
            resumed_handle,
            local_dir=tmp_path,
            adapter=adapter,
            spec=forged_spec,
            timeout=0,
            poll_interval=0,
            force=True,
        )

    assert not any("runner.sh stop" in command for command in session.exec_calls)
    assert not any("runner.sh status" in command for command in session.exec_calls)
    assert session.download_artifact_args is None
    assert session.removed == []


def test_forced_stop_and_collect_rejects_unknown_after_timeout(tmp_path: Path) -> None:
    session = FakeSession(
        [
            CommandResult(command="start", exit_code=0, stdout="", stderr=""),
            CommandResult(command="stop", exit_code=0, stdout="", stderr=""),
            CommandResult(command="status", exit_code=5, stdout="IDENTITY_MISMATCH\n", stderr=""),
        ]
    )
    runner = JobRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="job-force-timeout")

    with pytest.raises(JobStateError, match="did not stop"):
        runner.stop_and_collect(handle, local_dir=tmp_path, timeout=0, poll_interval=0, force=True)

    status_calls = [command for command in session.exec_calls if "/runner.sh status-protocol " in command]
    assert len(status_calls) == 1
    assert session.exec_call_kwargs[-1]["timeout"] == runner.operation_timeout
