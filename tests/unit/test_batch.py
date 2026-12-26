import hashlib
import json
import re
import threading
import time
import types
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

import pytest

import wirestride.batch as batch_module
import wirestride.supervision as supervision_module
from wirestride import (
    ArtifactLimits,
    ArtifactSpec,
    AuthSpec,
    BatchHandle,
    BatchObservation,
    BatchObserver,
    BatchRunner,
    CommandAdapter,
    CommandResult,
    CommandSpec,
    ConnectionHopError,
    DumpcapAdapter,
    DumpcapSpec,
    ExecutionHandle,
    ExecutionLifecycle,
    ExecutionRequest,
    ExecutionStrategy,
    HopSpec,
    JobHandle,
    JobIdentityError,
    JobObservation,
    JobResult,
    JobRunner,
    JobState,
    JobStateError,
    JobStatus,
    ObservationOutcome,
    PrivilegeStrategy,
    RecoveryTarget,
    RemoteCommandError,
    RemoteStateError,
    ResourceLimitError,
    ResumeContextError,
    RouteSpec,
    RouteValidationError,
    ScriptAdapter,
    ScriptSpec,
    StopSignal,
    SupervisionPolicy,
    SupervisionStartStatus,
    TcpdumpAdapter,
    TcpdumpSpec,
    ToolPreflightError,
    TransferLimits,
    UnsupportedSupervisionError,
)
from wirestride.guardian import (
    ARTIFACT_LIMITS_RECOVERY_CAPABILITY,
    RECOVERY_BACKOFF_CAPABILITY,
    SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY,
    TRANSFER_LIMITS_RECOVERY_CAPABILITY,
)
from wirestride.session import DEFAULT_ARTIFACT_LIMITS, RemoteSession
from wirestride.supervision import (
    GuardianJournal,
    LocalGuardianService,
    RemoteWatchdog,
    SupervisionCoordinator,
    SupervisionState,
)
from wirestride.utils import call_with_optional_kwargs, stable_remote_internal_name


@pytest.fixture(autouse=True)
def _stop_batch_heartbeats_after_test(request, monkeypatch) -> None:
    start_heartbeat = SupervisionCoordinator.start_heartbeat
    stop_heartbeat = SupervisionCoordinator.stop_heartbeat

    def start_with_cleanup(coordinator: SupervisionCoordinator) -> None:
        start_heartbeat(coordinator)
        request.addfinalizer(lambda: stop_heartbeat(coordinator))

    monkeypatch.setattr(SupervisionCoordinator, "start_heartbeat", start_with_cleanup)


@pytest.fixture(autouse=True)
def _use_portable_clock_for_platform_neutral_batch_tests(monkeypatch) -> None:
    if supervision_module.is_linux_platform():
        return
    monkeypatch.setattr(
        supervision_module,
        "_strict_controller_lease_clock_snapshot",
        lambda: supervision_module._controller_lease_clock_snapshot(),
    )


def make_route(host: str) -> RouteSpec:
    return RouteSpec(hops=(HopSpec(host=host, user="hopper", auth=AuthSpec()),))


def watchdog_publish_ack(command: str, sensor_lease_until: int) -> str:
    nonce = re.search(r"publish_nonce=([0-9a-f]{32});", command)
    registration = re.search(r"registration_id=([0-9a-f]{32});", command)
    assert nonce is not None
    assert registration is not None
    return (
        "WIRESTRIDE_LEASE_PUBLISHED_V1="
        f"{nonce.group(1)}:{registration.group(1)}:{sensor_lease_until}\n"
    )


class AlphaAdapter(CommandAdapter):
    tool_name = "alpha-command"


class BetaAdapter(CommandAdapter):
    tool_name = "beta-command"


class GammaAdapter(CommandAdapter):
    tool_name = "gamma-command"


class SecretAdapter(CommandAdapter):
    tool_name = "secret-command"


class MarkerAdapter(CommandAdapter):
    tool_name = "marker-command"

    def __init__(self, marker: str) -> None:
        self.marker = marker


class CleanupRecordingAdapter(CommandAdapter):
    tool_name = "cleanup-recording-command"
    cleanup_calls = []

    def cleanup_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec
        self.__class__.cleanup_calls.append((handle.job_id, artifact_manifest))

    def requires_trusted_cleanup_context(self, spec) -> bool:
        del spec
        return False


class FailingCleanupRecordingAdapter(CommandAdapter):
    tool_name = "failing-cleanup-recording-command"
    cleanup_calls = []

    def cleanup_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec, artifact_manifest
        self.__class__.cleanup_calls.append(handle.job_id)
        raise RuntimeError("artifact cleanup failed")


class FailingStartFailureCleanupRecordingAdapter(CommandAdapter):
    tool_name = "failing-start-failure-cleanup-command"
    cleanup_calls = []

    def build_command(self, spec, remote_workdir: str) -> CommandSpec:
        del remote_workdir
        return spec

    def cleanup_start_failure_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec, artifact_manifest
        self.__class__.cleanup_calls.append(handle.job_id)
        raise RuntimeError("start-failure artifact cleanup failed")


class FailingStartFailureCleanupTcpdumpAdapter(TcpdumpAdapter):
    cleanup_calls = []

    def cleanup_start_failure_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        super().cleanup_start_failure_artifacts(session, spec, handle, artifact_manifest)
        self.__class__.cleanup_calls.append(handle.job_id)
        raise RuntimeError("start-failure tcpdump cleanup failed")


class CustomPayloadTcpdumpAdapter(TcpdumpAdapter):
    tool_name = "tcpdump"

    def build_command(self, spec, remote_workdir: str) -> CommandSpec:
        command = super().build_command(spec, remote_workdir)
        return replace(command, argv=(*command.argv, "--custom-payload-marker"))


class RebuildFailingElevatingCommandAdapter(CommandAdapter):
    tool_name = "rebuild-failing-elevating-command"

    def __init__(self) -> None:
        self.fail_build = False

    def build_command(self, spec: CommandSpec, remote_workdir: str) -> CommandSpec:
        del remote_workdir
        if self.fail_build:
            raise RuntimeError("command rebuild failed")
        return replace(spec, sudo=True)

    def artifact_manifest(self, spec: CommandSpec, remote_workdir: str) -> tuple[ArtifactSpec, ...]:
        del spec, remote_workdir
        return ()


class FailsOnceCleanupRecordingAdapter(CommandAdapter):
    tool_name = "fails-once-cleanup-recording-command"
    cleanup_calls = []
    remaining_failures = 1

    def cleanup_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec, artifact_manifest
        self.__class__.cleanup_calls.append(handle.job_id)
        if self.__class__.remaining_failures > 0:
            self.__class__.remaining_failures -= 1
            raise RuntimeError("artifact cleanup failed")

    def requires_trusted_cleanup_context(self, spec) -> bool:
        del spec
        return False


class SecretSpec:
    def __init__(self, *, public: str, api_token: str | None = None) -> None:
        self.public = public
        self.api_token = api_token

    def to_dict(self, *, include_secrets: bool = False):
        data = {"public": self.public}
        if include_secrets and self.api_token is not None:
            data["api_token"] = self.api_token
        return data

    @classmethod
    def from_dict(cls, data):
        return cls(public=data["public"], api_token=data.get("api_token"))


class SecretSpecSubclass(SecretSpec):
    pass


class PreflightAdapter(CommandAdapter):
    tool_name = "preflight-command"
    preflight_calls = []
    fail_hosts = set()

    def preflight(self, session, spec) -> None:
        host = session.connected_route.route.hops[-1].host
        self.__class__.preflight_calls.append((host, getattr(spec, "argv", None)))
        if host in self.__class__.fail_hosts:
            raise ToolPreflightError(f"preflight failed for {host}")


class FakeConnectedRoute:
    def __init__(self, route: RouteSpec) -> None:
        self.route = route
        self.closed = False

    def close(self) -> None:
        self.closed = True


class FakeConnector:
    calls = []
    fail_hosts = set()

    def __init__(self, route: RouteSpec) -> None:
        self.route = route

    def connect(self) -> FakeConnectedRoute:
        if self.route.hops[-1].host in self.__class__.fail_hosts:
            raise RuntimeError(f"failed to open route {self.route.hops[-1].host}")
        self.__class__.calls.append(self.route)
        return FakeConnectedRoute(self.route)


class FakeSession:
    opened_routes = []

    def __init__(self, connected_route: FakeConnectedRoute) -> None:
        self.connected_route = connected_route
        self.exec_calls = []

    def __enter__(self) -> "FakeSession":
        self.__class__.opened_routes.append(self.connected_route.route)
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.connected_route.close()

    @property
    def target_user(self) -> str:
        return self.connected_route.route.hops[-1].user

    def exec(self, command: str, **kwargs) -> CommandResult:
        del kwargs
        self.exec_calls.append(command)
        if "TERMINAL_GROUP_REQUIRED" in command and "TERMINAL_GROUP_NOT_REQUIRED" in command:
            return CommandResult(
                command=command,
                exit_code=0,
                stdout="TERMINAL_GROUP_NOT_REQUIRED\n",
                stderr="",
            )
        return CommandResult(command=command, exit_code=0, stdout="", stderr="")


class HarvestTcpdumpSession(FakeSession):
    listing_paths: tuple[str, ...] = ()
    commands: list[str] = []
    downloads: list[str] = []
    payloads: dict[str, str] = {}
    read_text_kwargs: list[dict[str, object]] = []

    def exec(self, command: str, **kwargs) -> CommandResult:
        self.__class__.commands.append(command)
        self.exec_calls.append(command)
        if "TERMINAL_GROUP_REQUIRED" in command and "TERMINAL_GROUP_NOT_REQUIRED" in command:
            return CommandResult(
                command=command,
                exit_code=0,
                stdout="TERMINAL_GROUP_NOT_REQUIRED\n",
                stderr="",
            )
        stdout = "".join(f"{path}\0" for path in self.__class__.listing_paths) if "keep_open=" in command else ""
        return CommandResult(command=command, exit_code=0, stdout=stdout, stderr="")

    def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
        del kwargs
        local_path = Path(local_path)
        local_path.parent.mkdir(parents=True, exist_ok=True)
        local_path.write_bytes(b"pcap")
        self.__class__.downloads.append(remote_path)
        return local_path

    def stat_file_size(self, remote_path: str, **kwargs) -> int:
        del remote_path, kwargs
        return len(b"pcap")

    def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
        self.__class__.read_text_kwargs.append({"max_bytes": max_bytes, "timeout": timeout})
        try:
            payload = self.__class__.payloads[remote_path]
        except KeyError as exc:
            raise FileNotFoundError(2, "remote file is missing", remote_path) from exc
        if max_bytes is not None and len(payload.encode("utf-8")) > max_bytes:
            raise ResourceLimitError(f"remote file {remote_path} exceeded max_bytes={max_bytes}")
        return payload


class FinalCollectTcpdumpSession(HarvestTcpdumpSession, RemoteSession):
    resolved_paths: tuple[str, ...] = ()
    skipped_paths: list[str] = []
    downloaded_paths: list[str] = []
    download_artifact_args: list[tuple[tuple[ArtifactSpec, ...], Path]] = []
    download_artifact_kwargs: list[dict[str, object]] = []

    def exec(self, command: str, **kwargs) -> CommandResult:
        if "runner.sh status" in command:
            self.__class__.commands.append(command)
            self.exec_calls.append(command)
            return CommandResult(command=command, exit_code=0, stdout="EXIT:0\n", stderr="")
        return super().exec(command, **kwargs)

    def resolve_artifact_paths(self, artifact: ArtifactSpec, *, timeout: float | None = None) -> tuple[str, ...]:
        del artifact, timeout
        return self.__class__.resolved_paths

    def exists(self, remote_path: str, *, timeout: float | None = None) -> bool:
        del timeout
        return remote_path in self.__class__.resolved_paths

    def stat_file_size(self, remote_path: str, *, timeout: float | None = None) -> int:
        del remote_path, timeout
        return len(b"remote pcap")

    def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
        del kwargs
        local_path = Path(local_path)
        local_path.parent.mkdir(parents=True, exist_ok=True)
        local_path.write_bytes(b"remote pcap")
        self.__class__.downloaded_paths.append(remote_path)
        return local_path

    def download_artifacts(self, artifacts, local_dir: Path, **kwargs):
        self.__class__.download_artifact_args.append((tuple(artifacts), local_dir))
        self.__class__.download_artifact_kwargs.append(kwargs)
        skip_remote_path = kwargs.get("skip_remote_path")

        if callable(skip_remote_path):

            def record_skip(remote_path: str) -> bool:
                should_skip = skip_remote_path(remote_path)
                if should_skip:
                    self.__class__.skipped_paths.append(remote_path)
                return should_skip

            kwargs = {**kwargs, "skip_remote_path": record_skip}
        return RemoteSession.download_artifacts(self, tuple(artifacts), Path(local_dir), **kwargs)


class WatchdogFakeSession(FakeSession):
    mkdir_calls = []
    uploads = {}
    exec_history = []
    fail_watchdog_start = False
    fail_watchdog_upload = False
    fail_watchdog_register_after_publish = False
    fail_watchdog_activation_after_publish = False
    fail_watchdog_rm = False

    def mkdir(self, remote_path: str) -> None:
        self.__class__.mkdir_calls.append(remote_path)

    def upload_text(self, remote_path: str, content: str, *, mode=None) -> None:
        if self.__class__.fail_watchdog_upload and ".wirestride-watchdog/jobs/" in remote_path:
            raise RuntimeError("watchdog upload failed")
        self.__class__.uploads[remote_path] = (content, mode)

    def exec(self, command: str, **kwargs) -> CommandResult:
        if (
            self.__class__.fail_watchdog_start
            and ".wirestride-watchdog/watchdog-" in command
            and " start " in command
        ):
            raise RuntimeError("watchdog start failed")
        planned_publish_failure = (
            self.__class__.fail_watchdog_register_after_publish
            and "create_only=1;" in command
        )
        activation_publish_failure = (
            self.__class__.fail_watchdog_activation_after_publish
            and "create_only=0;" in command
        )
        if (
            (planned_publish_failure or activation_publish_failure)
            and ".wirestride-watchdog/jobs/" in command
            and "tmp_file=" in command
            and "WIRESTRIDE_LEASE_PUBLISHED_V1=" in command
            and "mv -f" in command
        ):
            self.__class__.exec_history.append(command)
            super().exec(command, **kwargs)
            raise RuntimeError("transport lost after watchdog publish")
        if (
            self.__class__.fail_watchdog_rm
            and ".wirestride-watchdog/jobs/" in command
            and (
                (
                    "expected_template_digest=" in command
                    and "ACTIVE_GENERATION_UNREGISTERED=" in command
                )
                or "matching_row_validated=0;" in command
            )
        ):
            raise RuntimeError("watchdog unregister failed")
        self.__class__.exec_history.append(command)
        result = super().exec(command, **kwargs)
        if "GENERATION_ADMITTED=" in command:
            match = re.search(r"registration_id=([0-9a-f]{32});", command)
            assert match is not None
            return CommandResult(
                command=command,
                exit_code=0,
                stdout=f"GENERATION_ADMITTED={match.group(1)}\n",
                stderr="",
            )
        if "WIRESTRIDE_LEASE_PUBLISHED_V1=" in command:
            return CommandResult(
                command=command,
                exit_code=0,
                stdout=watchdog_publish_ack(command, 1_700_000_060),
                stderr="",
            )
        if "ACTIVE_GENERATION_UNREGISTERED=" in command:
            match = re.search(r"registration_id=([0-9a-f]{32});", command)
            assert match is not None
            return CommandResult(
                command=command,
                exit_code=0,
                stdout=f"ACTIVE_GENERATION_UNREGISTERED={match.group(1)}\n",
                stderr="",
            )
        return result


class SessionWithoutTranscriptLimit(FakeSession):
    init_kwargs = []

    def __init__(
        self,
        connected_route: FakeConnectedRoute,
        *,
        default_timeout=None,
        transfer_idle_timeout=None,
        max_output_bytes=None,
    ) -> None:
        self.__class__.init_kwargs.append(
            {
                "default_timeout": default_timeout,
                "transfer_idle_timeout": transfer_idle_timeout,
                "max_output_bytes": max_output_bytes,
            }
        )
        super().__init__(connected_route)


_TRANSFER_LIMITS_OMITTED = object()


class TransferLimitRecordingSession(FakeSession):
    init_kwargs = []

    def __init__(
        self,
        connected_route: FakeConnectedRoute,
        *,
        transfer_limits=_TRANSFER_LIMITS_OMITTED,
    ) -> None:
        init_kwargs = {}
        if transfer_limits is not _TRANSFER_LIMITS_OMITTED:
            init_kwargs["transfer_limits"] = transfer_limits
        self.__class__.init_kwargs.append(init_kwargs)
        super().__init__(connected_route)


class FakeJobRunner:
    start_calls = []
    start_adapter_types = []
    start_preflight_flags = []
    stop_calls = []
    stop_contexts = []
    collect_calls = []
    wait_calls = []
    cleanup_calls = []
    cleanup_artifact_flags = []
    cleanup_planned_calls = []
    verify_planned_calls = []
    events = []
    fail_on_argv = None

    def __init__(self, session: FakeSession, *, remote_base_dir: str = "/tmp/wirestride") -> None:
        self.session = session
        self.remote_base_dir = remote_base_dir

    def start_tool(
        self,
        adapter,
        spec,
        *,
        job_id: str | None = None,
        preflight: bool = True,
        on_planned_handle=None,
    ) -> JobHandle:
        spec_argv = getattr(spec, "argv", None)
        if self.__class__.fail_on_argv is not None and spec_argv == self.__class__.fail_on_argv:
            raise RuntimeError(f"failed to start {spec_argv}")
        self.__class__.start_calls.append((self.session.connected_route.route, adapter.tool_name, spec_argv, job_id))
        self.__class__.start_adapter_types.append(type(adapter))
        self.__class__.start_preflight_flags.append(preflight)
        remote_workdir = f"{self.remote_base_dir}/{job_id}"
        artifact_manifest = BatchRunner._recompute_artifact_manifest(adapter, spec, remote_workdir)
        handle = JobHandle(
            job_id=job_id or "job",
            route=self.session.connected_route.route,
            tool=adapter.tool_name,
            remote_workdir=remote_workdir,
            pid_path=f"{remote_workdir}/job.pid",
            child_pid_path=f"{remote_workdir}/child.pid",
            identity_path=f"{remote_workdir}/.wirestride-private/job.identity",
            exit_path=f"{remote_workdir}/job.exit",
            stdout_path=f"{remote_workdir}/stdout.log",
            stderr_path=f"{remote_workdir}/stderr.log",
            stop_signal=StopSignal.TERM,
            artifact_manifest=artifact_manifest,
            job_token=f"{job_id}-token",
            requires_privileged_stop_context=JobRunner._needs_privileged_stop_context(spec),
        )
        if on_planned_handle is not None:
            on_planned_handle(handle)
        return handle

    def stop(self, handle: JobHandle, *, spec=None) -> None:
        self.__class__.events.append(("stop", handle.job_id))
        self.__class__.stop_calls.append(handle.job_id)
        self.__class__.stop_contexts.append(
            (
                handle.job_id,
                getattr(spec, "sudo_password", None),
                getattr(spec, "su_user", None),
                getattr(spec, "su_password", None),
            )
        )

    def wait(self, handle: JobHandle, *, timeout: float = 30.0, poll_interval: float = 0.25) -> JobStatus:
        self.__class__.events.append(("wait", handle.job_id))
        self.__class__.wait_calls.append((handle.job_id, timeout, poll_interval))
        return JobStatus(job_id=handle.job_id, state=JobState.EXITED, exit_code=0)

    def status(self, handle: JobHandle) -> JobStatus:
        return JobStatus(job_id=handle.job_id, state=JobState.EXITED, exit_code=0)

    def verify_cleanup_identity(self, handle: JobHandle) -> None:
        del handle

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter=None,
        spec=None,
        cleanup_on_success: bool = True,
    ) -> JobResult:
        self.__class__.events.append(("collect", handle.job_id))
        self.__class__.collect_calls.append(
            (
                handle.job_id,
                local_dir,
                adapter.tool_name if adapter else None,
                cleanup_on_success,
                getattr(spec, "sudo_password", None),
                getattr(spec, "su_user", None),
                getattr(spec, "su_password", None),
            )
        )
        return JobResult(
            job_id=handle.job_id,
            tool=handle.tool,
            route=handle.route,
            remote_workdir=handle.remote_workdir,
            exit_code=0,
            stdout="ok",
            stderr="",
            downloaded_artifacts={"out": (local_dir / "out.txt",)},
        )

    def cleanup(self, handle: JobHandle, *, cleanup_artifacts: bool = True) -> None:
        self.__class__.cleanup_calls.append(handle.job_id)
        self.__class__.cleanup_artifact_flags.append(cleanup_artifacts)

    def verify_planned_start_failure_cleanup(self, handle: JobHandle) -> JobStatus:
        self.__class__.verify_planned_calls.append(handle.job_id)
        return JobStatus(job_id=handle.job_id, state=JobState.UNKNOWN)

    def cleanup_planned_start_failure(self, handle: JobHandle) -> None:
        self.__class__.cleanup_planned_calls.append(handle.job_id)
        self.cleanup(handle, cleanup_artifacts=False)


class MissingIdentityPlannedCleanupJobRunner(FakeJobRunner):
    def verify_planned_start_failure_cleanup(self, handle: JobHandle) -> JobStatus:
        self.__class__.verify_planned_calls.append(handle.job_id)
        return JobStatus(job_id=handle.job_id, state=JobState.UNKNOWN)

    def cleanup_planned_start_failure(self, handle: JobHandle) -> None:
        self.__class__.cleanup_planned_calls.append(handle.job_id)


class FailingPlannedCleanupJobRunner(FakeJobRunner):
    def cleanup_planned_start_failure(self, handle: JobHandle) -> None:
        self.__class__.cleanup_planned_calls.append(handle.job_id)
        raise RuntimeError("planned workdir cleanup failed")


class ManifestAwareFakeJobRunner(FakeJobRunner):
    def start_tool(self, adapter, spec, *, job_id: str | None = None, preflight: bool = True) -> JobHandle:
        handle = super().start_tool(adapter, spec, job_id=job_id, preflight=preflight)
        return replace(
            handle,
            artifact_manifest=tuple(adapter.artifact_manifest(spec, handle.remote_workdir)),
        )


class TrustedContextRequiredJobRunner(FakeJobRunner):
    remembered_contexts = {}

    def _remember_trusted_job(self, handle: JobHandle, *, adapter, spec, artifact_manifest) -> None:
        self.__class__.remembered_contexts[(handle.job_id, handle.job_token)] = (
            adapter,
            spec,
            tuple(artifact_manifest),
        )

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter=None,
        spec=None,
        cleanup_on_success: bool = True,
    ) -> JobResult:
        if adapter is not None and adapter.requires_trusted_cleanup_context(spec):
            if (handle.job_id, handle.job_token) not in self.__class__.remembered_contexts:
                raise ResumeContextError("requires live start context")
        return super().collect(
            handle,
            local_dir=local_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=cleanup_on_success,
        )


class InstanceCleanupTrustedContextRequiredJobRunner(FakeJobRunner):
    def __init__(self, session: FakeSession, *, remote_base_dir: str = "/tmp/wirestride") -> None:
        super().__init__(session, remote_base_dir=remote_base_dir)
        self.remembered_contexts: set[tuple[str, str]] = set()

    def _remember_trusted_job(self, handle: JobHandle, *, adapter, spec, artifact_manifest) -> None:
        del adapter, spec, artifact_manifest
        self.remembered_contexts.add((handle.job_id, handle.job_token))

    def cleanup(self, handle: JobHandle) -> None:
        if (handle.job_id, handle.job_token) not in self.remembered_contexts:
            raise ResumeContextError("cleanup requires trusted live context")
        return super().cleanup(handle)


class TrustedStopContextRequiredJobRunner(TrustedContextRequiredJobRunner):
    def stop(self, handle: JobHandle, *, spec=None) -> None:
        if getattr(spec, "sudo", False) or getattr(spec, "su_user", None) is not None:
            if (handle.job_id, handle.job_token) not in self.__class__.remembered_contexts:
                raise ResumeContextError("requires live start context")
        return super().stop(handle, spec=spec)


class RetainedContextStopJobRunner(JobRunner):
    stop_commands: list[str] = []

    def start_tool(
        self,
        adapter,
        spec,
        *,
        job_id: str | None = None,
        preflight: bool = True,
        on_planned_handle=None,
    ) -> JobHandle:
        del preflight
        resolved_job_id = job_id or "job"
        remote_workdir = f"{self.remote_base_dir}/{resolved_job_id}"
        command = adapter.build_command(spec, remote_workdir)
        artifact_manifest = tuple(adapter.artifact_manifest(spec, remote_workdir))
        handle = JobHandle(
            job_id=resolved_job_id,
            route=self.session.connected_route.route,
            tool=adapter.tool_name,
            remote_workdir=remote_workdir,
            pid_path=f"{remote_workdir}/.wirestride-private/job.pid",
            child_pid_path=f"{remote_workdir}/.wirestride-private/child.pid",
            identity_path=f"{remote_workdir}/.wirestride-private/job.identity",
            payload_path=f"{remote_workdir}/payload.sh",
            exit_path=f"{remote_workdir}/.wirestride-private/job.exit",
            stdout_path=f"{remote_workdir}/.wirestride-private/stdout.log",
            stderr_path=f"{remote_workdir}/.wirestride-private/stderr.log",
            stop_signal=StopSignal.TERM,
            artifact_manifest=artifact_manifest,
            job_token=f"{resolved_job_id}-token",
            requires_privileged_stop_context=JobRunner._needs_privileged_stop_context_for_command(
                spec,
                command,
            ),
        )
        self._remember_trusted_job(
            handle,
            adapter=adapter,
            spec=spec,
            artifact_manifest=artifact_manifest,
            command=command,
        )
        if on_planned_handle is not None:
            on_planned_handle(handle)
        return handle

    def _exec(self, command: str, **kwargs):
        del kwargs
        self.__class__.stop_commands.append(command)
        return CommandResult(command=command, exit_code=0, stdout="", stderr="")


class SerializedContextLeakJobRunner(FakeJobRunner):
    remembered_contexts = set()

    def _remember_trusted_job(self, handle: JobHandle, *, adapter, spec, artifact_manifest) -> None:
        del adapter, spec, artifact_manifest
        self.__class__.remembered_contexts.add((handle.job_id, handle.job_token))

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter=None,
        spec=None,
        cleanup_on_success: bool = True,
    ) -> JobResult:
        if (handle.job_id, handle.job_token) in self.__class__.remembered_contexts:
            return super().collect(
                handle,
                local_dir=local_dir,
                adapter=adapter,
                spec=spec,
                cleanup_on_success=cleanup_on_success,
            )
        raise ResumeContextError("serialized collect stayed untrusted")


class IdentityMismatchStatusJobRunner(FakeJobRunner):
    def verify_cleanup_identity(self, handle: JobHandle) -> None:
        raise RuntimeError(f"identity could not be verified for {handle.job_id}")


class LegacyFakeJobRunner(FakeJobRunner):
    def start_tool(self, adapter, spec, *, job_id: str | None = None) -> JobHandle:
        adapter.preflight(self.session, spec)
        return super().start_tool(adapter, spec, job_id=job_id)


class KwargsLegacyFakeJobRunner(FakeJobRunner):
    def start_tool(self, adapter, spec, *, job_id: str | None = None, **kwargs) -> JobHandle:
        del kwargs
        return super().start_tool(adapter, spec, job_id=job_id)


class KwargsAwareFakeJobRunner(FakeJobRunner):
    def start_tool(self, adapter, spec, *, job_id: str | None = None, **kwargs) -> JobHandle:
        return super().start_tool(adapter, spec, job_id=job_id, preflight=kwargs.get("preflight", True))


class DoublePlannedHookJobRunner(FakeJobRunner):
    def start_tool(
        self,
        adapter,
        spec,
        *,
        job_id: str | None = None,
        preflight: bool = True,
        on_planned_handle=None,
    ) -> JobHandle:
        handle = super().start_tool(adapter, spec, job_id=job_id, preflight=preflight)
        if on_planned_handle is not None:
            on_planned_handle(handle)
            on_planned_handle(handle)
        return handle


class MismatchedPlannedHookJobRunner(FakeJobRunner):
    def start_tool(
        self,
        adapter,
        spec,
        *,
        job_id: str | None = None,
        preflight: bool = True,
        on_planned_handle=None,
    ) -> JobHandle:
        handle = super().start_tool(adapter, spec, job_id=job_id, preflight=preflight)
        if on_planned_handle is not None:
            mismatched = JobHandle(
                job_id=f"{handle.job_id}-mismatch",
                route=handle.route,
                tool=handle.tool,
                remote_workdir=f"{handle.remote_workdir}-mismatch",
                pid_path=handle.pid_path,
                child_pid_path=handle.child_pid_path,
                exit_path=handle.exit_path,
                stdout_path=handle.stdout_path,
                stderr_path=handle.stderr_path,
                identity_path=handle.identity_path,
                stop_signal=handle.stop_signal,
                artifact_manifest=handle.artifact_manifest,
                job_token=f"{handle.job_token}-mismatch",
                payload_path=handle.payload_path,
            )
            on_planned_handle(mismatched)
        return handle


class FailingAfterPlannedHookJobRunner(FakeJobRunner):
    def start_tool(
        self,
        adapter,
        spec,
        *,
        job_id: str | None = None,
        preflight: bool = True,
        on_planned_handle=None,
    ) -> JobHandle:
        handle = super().start_tool(adapter, spec, job_id=job_id, preflight=preflight)
        if on_planned_handle is not None:
            on_planned_handle(handle)
        raise RuntimeError("remote start failed after planning")

    def cleanup_artifacts(self, handle: JobHandle, *, spec=None, artifact_manifest=None) -> None:
        del handle, spec, artifact_manifest
        raise RuntimeError("cleanup cannot find removed workdir")


class FailingAfterPlannedExternalManifestJobRunner(FakeJobRunner):
    def start_tool(
        self,
        adapter,
        spec,
        *,
        job_id: str | None = None,
        preflight: bool = True,
        on_planned_handle=None,
    ) -> JobHandle:
        handle = super().start_tool(
            adapter,
            spec,
            job_id=job_id,
            preflight=preflight,
            on_planned_handle=None,
        )
        handle = replace(
            handle,
            artifact_manifest=(
                ArtifactSpec(
                    name="external",
                    remote_path=f"/tmp/wirestride-captures/{handle.job_id}/capture.pcap",
                ),
            ),
        )
        if on_planned_handle is not None:
            on_planned_handle(handle)
        raise RuntimeError("remote start failed after planning")


class RunningAfterPlannedExternalManifestJobRunner(FailingAfterPlannedExternalManifestJobRunner):
    def verify_planned_start_failure_cleanup(self, handle: JobHandle) -> JobStatus:
        raise RuntimeError(f"job {handle.job_id} is still running")

    def cleanup_planned_start_failure(self, handle: JobHandle) -> None:
        raise RuntimeError(f"job {handle.job_id} is still running")


class SlottedPreflightJobRunner:
    __slots__ = ("remote_base_dir", "session")

    start_preflight_flags = []

    def __init__(self, session: FakeSession, *, remote_base_dir: str = "/tmp/wirestride") -> None:
        self.session = session
        self.remote_base_dir = remote_base_dir

    def start_tool(self, adapter, spec, *, job_id: str | None = None, preflight: bool = True) -> JobHandle:
        del spec
        self.__class__.start_preflight_flags.append(preflight)
        return JobHandle(
            job_id=job_id or "job",
            route=self.session.connected_route.route,
            tool=adapter.tool_name,
            remote_workdir=f"{self.remote_base_dir}/{job_id}",
            pid_path=f"{self.remote_base_dir}/{job_id}/job.pid",
            child_pid_path=f"{self.remote_base_dir}/{job_id}/child.pid",
            exit_path=f"{self.remote_base_dir}/{job_id}/job.exit",
            stdout_path=f"{self.remote_base_dir}/{job_id}/stdout.log",
            stderr_path=f"{self.remote_base_dir}/{job_id}/stderr.log",
            stop_signal=StopSignal.TERM,
            artifact_manifest=(),
            job_token=f"{job_id}-token",
        )


class SlottedLegacyJobRunner:
    __slots__ = ("remote_base_dir", "session")

    def __init__(self, session: FakeSession, *, remote_base_dir: str = "/tmp/wirestride") -> None:
        self.session = session
        self.remote_base_dir = remote_base_dir

    def start_tool(self, adapter, spec, *, job_id: str | None = None) -> JobHandle:
        adapter.preflight(self.session, spec)
        return JobHandle(
            job_id=job_id or "job",
            route=self.session.connected_route.route,
            tool=adapter.tool_name,
            remote_workdir=f"{self.remote_base_dir}/{job_id}",
            pid_path=f"{self.remote_base_dir}/{job_id}/job.pid",
            child_pid_path=f"{self.remote_base_dir}/{job_id}/child.pid",
            exit_path=f"{self.remote_base_dir}/{job_id}/job.exit",
            stdout_path=f"{self.remote_base_dir}/{job_id}/stdout.log",
            stderr_path=f"{self.remote_base_dir}/{job_id}/stderr.log",
            stop_signal=StopSignal.TERM,
            artifact_manifest=(),
            job_token=f"{job_id}-token",
        )


class JobRunnerWithoutTransferTimeout(FakeJobRunner):
    init_kwargs = []

    def __init__(
        self,
        session: FakeSession,
        *,
        remote_base_dir: str = "/tmp/wirestride",
        operation_timeout=None,
    ) -> None:
        self.__class__.init_kwargs.append(
            {
                "remote_base_dir": remote_base_dir,
                "operation_timeout": operation_timeout,
            }
        )
        super().__init__(session, remote_base_dir=remote_base_dir)


class ArtifactLimitRecordingJobRunner(FakeJobRunner):
    init_kwargs = []

    def __init__(
        self,
        session: FakeSession,
        *,
        remote_base_dir: str = "/tmp/wirestride",
        artifact_limits=None,
    ) -> None:
        self.__class__.init_kwargs.append(
            {
                "remote_base_dir": remote_base_dir,
                "artifact_limits": artifact_limits,
            }
        )
        super().__init__(session, remote_base_dir=remote_base_dir)


class TransferLimitRecordingJobRunner(FakeJobRunner):
    init_kwargs = []

    def __init__(
        self,
        session: FakeSession,
        *,
        remote_base_dir: str = "/tmp/wirestride",
        transfer_limits=_TRANSFER_LIMITS_OMITTED,
    ) -> None:
        init_kwargs = {"remote_base_dir": remote_base_dir}
        if transfer_limits is not _TRANSFER_LIMITS_OMITTED:
            init_kwargs["transfer_limits"] = transfer_limits
        self.__class__.init_kwargs.append(init_kwargs)
        super().__init__(session, remote_base_dir=remote_base_dir)


class SecretRecordingJobRunner(FakeJobRunner):
    collected_tokens = []

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter=None,
        spec=None,
        cleanup_on_success: bool = True,
    ) -> JobResult:
        self.__class__.collected_tokens.append(getattr(spec, "api_token", None))
        return super().collect(
            handle,
            local_dir=local_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=cleanup_on_success,
        )


class MarkerRecordingJobRunner(FakeJobRunner):
    collected_markers = []

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter=None,
        spec=None,
        cleanup_on_success: bool = True,
    ) -> JobResult:
        self.__class__.collected_markers.append(getattr(adapter, "marker", None))
        return super().collect(
            handle,
            local_dir=local_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=cleanup_on_success,
        )


class HarvestStateDirRecordingJobRunner(FakeJobRunner):
    harvest_state_dirs = []

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter=None,
        spec=None,
        cleanup_on_success: bool = True,
        harvest_state_dir: Path | None = None,
    ) -> JobResult:
        self.__class__.harvest_state_dirs.append(harvest_state_dir)
        return super().collect(
            handle,
            local_dir=local_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=cleanup_on_success,
        )


class LegacyPreflightCollectContextJobRunner(FakeJobRunner):
    preflight_calls: list[tuple[str, bool, Path | None]] = []

    def _preflight_collect_context(
        self,
        handle: JobHandle,
        *,
        adapter=None,
        spec=None,
        trust_caller_context: bool,
        local_dir: Path | None = None,
    ) -> None:
        del adapter, spec
        self.__class__.preflight_calls.append((handle.job_id, trust_caller_context, local_dir))


class FailingOnceCollectJobRunner(FakeJobRunner):
    failed_job_ids = set()

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter=None,
        spec=None,
        cleanup_on_success: bool = True,
    ) -> JobResult:
        if handle.job_id not in self.__class__.failed_job_ids:
            self.__class__.failed_job_ids.add(handle.job_id)
            raise RuntimeError("transient collect failure")
        return super().collect(
            handle,
            local_dir=local_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=cleanup_on_success,
        )


class FailingOnceBetaCollectJobRunner(FakeJobRunner):
    has_failed = False

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter=None,
        spec=None,
        cleanup_on_success: bool = True,
    ) -> JobResult:
        if "beta" in handle.job_id and not self.__class__.has_failed:
            self.__class__.has_failed = True
            raise RuntimeError("transient beta collect failure")
        return super().collect(
            handle,
            local_dir=local_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=cleanup_on_success,
        )


class FailingOnceCleanupJobRunner(FakeJobRunner):
    has_failed = False

    def cleanup(self, handle: JobHandle) -> None:
        super().cleanup(handle)
        if not self.__class__.has_failed:
            self.__class__.has_failed = True
            raise RuntimeError("workdir cleanup failed")


class FailedResultJobRunner(FakeJobRunner):
    fail_job_ids = set()

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter=None,
        spec=None,
        cleanup_on_success: bool = True,
    ) -> JobResult:
        result = super().collect(
            handle,
            local_dir=local_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=cleanup_on_success,
        )
        if handle.job_id in self.__class__.fail_job_ids:
            return JobResult(
                job_id=result.job_id,
                tool=result.tool,
                route=result.route,
                remote_workdir=result.remote_workdir,
                exit_code=1,
                stdout=result.stdout,
                stderr="failed",
                downloaded_artifacts=result.downloaded_artifacts,
            )
        return result


class ForgetDuringCollectJobRunner(FakeJobRunner):
    owner: BatchRunner | None = None
    batch_id: str | None = None
    has_forgotten = False

    def collect(
        self,
        handle: JobHandle,
        *,
        local_dir: Path,
        adapter=None,
        spec=None,
        cleanup_on_success: bool = True,
    ) -> JobResult:
        if not self.__class__.has_forgotten:
            self.__class__.has_forgotten = True
            assert self.__class__.owner is not None
            assert self.__class__.batch_id is not None
            self.__class__.owner.forget(self.__class__.batch_id)
        return super().collect(
            handle,
            local_dir=local_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=cleanup_on_success,
        )


class StopFailureJobRunner(FakeJobRunner):
    fail_job_ids = set()

    def stop(self, handle: JobHandle, *, spec=None) -> None:
        if handle.job_id in self.__class__.fail_job_ids:
            raise RuntimeError(f"stop failed for {handle.job_id}")
        super().stop(handle, spec=spec)


class WaitFailureJobRunner(FakeJobRunner):
    fail_job_ids = set()

    def wait(self, handle: JobHandle, *, timeout: float = 30.0, poll_interval: float = 0.25) -> JobStatus:
        if handle.job_id in self.__class__.fail_job_ids:
            raise RuntimeError(f"wait failed for {handle.job_id}")
        return super().wait(handle, timeout=timeout, poll_interval=poll_interval)


class RunningJobRunner(FakeJobRunner):
    def status(self, handle: JobHandle) -> JobStatus:
        return JobStatus(job_id=handle.job_id, state=JobState.RUNNING, exit_code=None)

    def wait(self, handle: JobHandle, *, timeout: float = 30.0, poll_interval: float = 0.25) -> JobStatus:
        self.__class__.events.append(("wait", handle.job_id))
        self.__class__.wait_calls.append((handle.job_id, timeout, poll_interval))
        return JobStatus(job_id=handle.job_id, state=JobState.RUNNING, exit_code=None)


class UnknownJobRunner(FakeJobRunner):
    def status(self, handle: JobHandle) -> JobStatus:
        return JobStatus(job_id=handle.job_id, state=JobState.UNKNOWN, exit_code=None)

    def wait(self, handle: JobHandle, *, timeout: float = 30.0, poll_interval: float = 0.25) -> JobStatus:
        self.__class__.events.append(("wait", handle.job_id))
        self.__class__.wait_calls.append((handle.job_id, timeout, poll_interval))
        return JobStatus(job_id=handle.job_id, state=JobState.UNKNOWN, exit_code=None)


class ProtocolIncompatibleCleanupJobRunner(FakeJobRunner):
    def verify_cleanup_terminal_status(self, handle: JobHandle) -> JobStatus:
        raise JobIdentityError(
            f"refusing to cleanup job {handle.job_id}: remote runner lacks the required "
            "PID/start-time identity protocol"
        )


class ExitedWithoutCodeJobRunner(FakeJobRunner):
    def wait(self, handle: JobHandle, *, timeout: float = 30.0, poll_interval: float = 0.25) -> JobStatus:
        self.__class__.events.append(("wait", handle.job_id))
        self.__class__.wait_calls.append((handle.job_id, timeout, poll_interval))
        return JobStatus(job_id=handle.job_id, state=JobState.EXITED, exit_code=None)


def reset_fakes() -> None:
    FakeConnector.calls = []
    FakeConnector.fail_hosts = set()
    FakeSession.opened_routes = []
    WatchdogFakeSession.opened_routes = []
    FinalCollectTcpdumpSession.opened_routes = []
    FinalCollectTcpdumpSession.commands = []
    FinalCollectTcpdumpSession.downloads = []
    FinalCollectTcpdumpSession.payloads = {}
    FinalCollectTcpdumpSession.read_text_kwargs = []
    FinalCollectTcpdumpSession.resolved_paths = ()
    FinalCollectTcpdumpSession.skipped_paths = []
    FinalCollectTcpdumpSession.downloaded_paths = []
    FinalCollectTcpdumpSession.download_artifact_args = []
    FinalCollectTcpdumpSession.download_artifact_kwargs = []
    WatchdogFakeSession.mkdir_calls = []
    WatchdogFakeSession.uploads = {}
    WatchdogFakeSession.exec_history = []
    WatchdogFakeSession.fail_watchdog_start = False
    WatchdogFakeSession.fail_watchdog_upload = False
    WatchdogFakeSession.fail_watchdog_register_after_publish = False
    WatchdogFakeSession.fail_watchdog_activation_after_publish = False
    WatchdogFakeSession.fail_watchdog_rm = False
    HarvestTcpdumpSession.payloads = {}
    HarvestTcpdumpSession.read_text_kwargs = []
    SessionWithoutTranscriptLimit.opened_routes = []
    SessionWithoutTranscriptLimit.init_kwargs = []
    JobRunnerWithoutTransferTimeout.init_kwargs = []
    ArtifactLimitRecordingJobRunner.init_kwargs = []
    TransferLimitRecordingSession.init_kwargs = []
    TransferLimitRecordingJobRunner.init_kwargs = []
    SlottedPreflightJobRunner.start_preflight_flags = []
    SecretRecordingJobRunner.collected_tokens = []
    HarvestStateDirRecordingJobRunner.harvest_state_dirs = []
    FailingOnceCollectJobRunner.failed_job_ids = set()
    FailingOnceBetaCollectJobRunner.has_failed = False
    FailingOnceCleanupJobRunner.has_failed = False
    FailedResultJobRunner.fail_job_ids = set()
    ForgetDuringCollectJobRunner.owner = None
    ForgetDuringCollectJobRunner.batch_id = None
    ForgetDuringCollectJobRunner.has_forgotten = False
    StopFailureJobRunner.fail_job_ids = set()
    WaitFailureJobRunner.fail_job_ids = set()
    FakeJobRunner.start_calls = []
    FakeJobRunner.start_adapter_types = []
    FakeJobRunner.start_preflight_flags = []
    FakeJobRunner.stop_calls = []
    FakeJobRunner.stop_contexts = []
    FakeJobRunner.collect_calls = []
    FakeJobRunner.wait_calls = []
    FakeJobRunner.cleanup_calls = []
    FakeJobRunner.cleanup_artifact_flags = []
    FakeJobRunner.cleanup_planned_calls = []
    FakeJobRunner.verify_planned_calls = []
    FakeJobRunner.events = []
    FakeJobRunner.fail_on_argv = None
    TrustedContextRequiredJobRunner.remembered_contexts = {}
    TrustedStopContextRequiredJobRunner.remembered_contexts = {}
    RetainedContextStopJobRunner.stop_commands = []
    SerializedContextLeakJobRunner.remembered_contexts = set()
    MarkerRecordingJobRunner.collected_markers = []
    PreflightAdapter.preflight_calls = []
    PreflightAdapter.fail_hosts = set()
    CleanupRecordingAdapter.cleanup_calls = []
    FailingCleanupRecordingAdapter.cleanup_calls = []
    FailingStartFailureCleanupRecordingAdapter.cleanup_calls = []
    FailingStartFailureCleanupTcpdumpAdapter.cleanup_calls = []
    FailsOnceCleanupRecordingAdapter.cleanup_calls = []
    FailsOnceCleanupRecordingAdapter.remaining_failures = 1


def register_cleanup_recording_resume() -> None:
    try:
        BatchRunner.register_adapter_resume(
            CleanupRecordingAdapter,
            adapter_key="cleanup-recording-command",
            spec_cls=CommandSpec,
        )
    except RouteValidationError as exc:
        if "already registered" not in str(exc):
            raise


def mark_guardian_running(
    monkeypatch,
    observed_capabilities: list[tuple[str, ...]] | None = None,
) -> None:
    def guardian_running(policy, *, required_capabilities=()):
        del policy
        if observed_capabilities is not None:
            observed_capabilities.append(tuple(required_capabilities))
        return type("GuardianResult", (), {"running": True, "warnings": ()})()

    monkeypatch.setattr(
        "wirestride.guardian.ensure_guardian_running",
        guardian_running,
    )


def test_batch_runner_binds_verified_guardian_clock_to_supervision(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    monkeypatch.setattr(
        "wirestride.guardian.ensure_guardian_running",
        lambda policy, **kwargs: type(
            "GuardianResult",
            (),
            {
                "running": True,
                "warnings": (),
                "_controller_lease_clock_id": "clock-a",
            },
        )(),
    )
    observed_clock_ids: list[str | None] = []

    def capture_create(
        *,
        policy,
        batch_id,
        remote_base_dir,
        recovery_targets,
        artifact_limits,
        transfer_limits,
        _expected_controller_lease_clock_id=None,
    ):
        del (
            policy,
            batch_id,
            remote_base_dir,
            recovery_targets,
            artifact_limits,
            transfer_limits,
        )
        observed_clock_ids.append(_expected_controller_lease_clock_id)
        return None

    monkeypatch.setattr(SupervisionCoordinator, "create", capture_create)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        preflight=False,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path),
    )

    assert observed_clock_ids == ["clock-a"]


def test_batch_runner_groups_requests_by_route_and_collects_results(tmp_path: Path) -> None:
    reset_fakes()

    route_a = make_route("host-a")
    route_b = make_route("host-b")
    requests = (
        ExecutionRequest(label="alpha", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "a"))),
        ExecutionRequest(label="beta", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "b"))),
        ExecutionRequest(label="gamma", route=route_b, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "c"))),
    )

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(requests)
    result = runner.stop_and_collect(handle, local_base_dir=tmp_path)

    assert len(handle.entries) == 3
    assert len(FakeConnector.calls) == 8
    assert FakeConnector.calls[:2] == [route_a, route_b]
    assert set(result.results) == {"alpha", "beta", "gamma"}
    assert result.failures == {}
    assert FakeJobRunner.stop_calls == [entry.job_handle.job_id for entry in handle.entries]
    assert FakeJobRunner.collect_calls[0][1] == tmp_path / "alpha"
    assert handle.entries[0].local_dir_name == "alpha"


def test_empty_supervised_batch_completes_without_heartbeat_or_retained_context(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    state_dir = tmp_path / "state"
    collect_dir = tmp_path / "collect"

    def unexpected_supervision_setup(*args, **kwargs):
        del args, kwargs
        raise AssertionError("empty batches must not initialize supervision")

    monkeypatch.setattr(
        "wirestride.guardian.ensure_guardian_running",
        unexpected_supervision_setup,
    )
    monkeypatch.setattr(
        SupervisionCoordinator,
        "create",
        unexpected_supervision_setup,
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        [],
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=state_dir,
            heartbeat_interval=0.01,
        ),
    )

    assert handle.entries == ()
    restored = BatchHandle.from_dict(handle.to_resume_dict())
    assert restored == handle
    assert runner.last_supervision_status is not None
    assert runner.last_supervision_status.requested is True
    assert runner.last_supervision_status.active is False
    assert runner.last_supervision_status.local_guardian is False
    assert runner.last_supervision_status.remote_watchdog is False
    assert runner.last_supervision_status.mode == "required"
    assert runner.last_supervision_status.warnings == ()
    assert runner.stop(restored) == {}
    stopped_result = runner.stop_and_collect(restored, local_base_dir=collect_dir)
    assert stopped_result.results == {}
    assert stopped_result.failures == {}
    assert runner.wait(restored) == {}
    result = runner.collect(restored, local_base_dir=collect_dir)
    assert result.results == {}
    assert result.failures == {}
    assert runner.harvest(restored, local_base_dir=collect_dir) == {}
    assert runner.last_harvest_failures == {}
    assert runner.cleanup(handle) == {}
    assert runner.forget(handle.batch_id) is False
    assert FakeConnector.calls == []
    assert not state_dir.exists()
    assert not collect_dir.exists()
    assert runner._request_registry == {}
    assert runner._artifact_registry == {}
    assert runner._identity_registry == {}
    assert runner._artifact_cleanup_registry == {}
    assert runner._harvest_state_registry == {}
    assert runner._supervision_registry == {}
    assert not any(
        thread.name == f"wirestride-guardian-heartbeat-{handle.batch_id}" and thread.is_alive()
        for thread in threading.enumerate()
    )


@pytest.mark.parametrize(
    "operation",
    ("harvest", "stop", "wait", "collect", "cleanup", "stop_and_collect"),
)
def test_empty_handle_alias_cannot_touch_live_batch_context(
    operation: str,
    tmp_path: Path,
) -> None:
    reset_fakes()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    live_handle = runner.start(
        (
            ExecutionRequest(
                label="live",
                route=make_route("host-live"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "live")),
            ),
        )
    )
    other_handle = runner.start(
        (
            ExecutionRequest(
                label="other",
                route=make_route("host-other"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "other")),
            ),
        )
    )

    class RecordingSupervisor:
        def __init__(self) -> None:
            self.heartbeat_running = True
            self.stop_heartbeat_calls = 0

        def stop_heartbeat(self) -> None:
            self.stop_heartbeat_calls += 1
            self.heartbeat_running = False

    live_supervisor = RecordingSupervisor()
    other_supervisor = RecordingSupervisor()
    runner._artifact_cleanup_registry[live_handle.batch_id].add("live")
    runner._artifact_cleanup_registry[other_handle.batch_id].add("other")
    runner._harvest_state_registry[live_handle.batch_id] = {
        "live": tmp_path / "live-harvest",
    }
    runner._harvest_state_registry[other_handle.batch_id] = {
        "other": tmp_path / "other-harvest",
    }
    runner._supervision_registry[live_handle.batch_id] = live_supervisor
    runner._supervision_registry[other_handle.batch_id] = other_supervisor

    registries = (
        runner._request_registry,
        runner._artifact_registry,
        runner._identity_registry,
        runner._artifact_cleanup_registry,
        runner._harvest_state_registry,
        runner._supervision_registry,
    )
    expected_order = (live_handle.batch_id, other_handle.batch_id)
    assert all(tuple(registry) == expected_order for registry in registries)
    registry_items = tuple(tuple(registry.items()) for registry in registries)
    connector_calls = tuple(FakeConnector.calls)
    opened_routes = tuple(FakeSession.opened_routes)
    empty_alias = BatchHandle.from_dict(
        BatchHandle(entries=(), batch_id=live_handle.batch_id).to_resume_dict()
    )

    if operation == "harvest":
        runner.last_harvest_failures = {"stale": "previous call"}
        outcome = runner.harvest(empty_alias, local_base_dir=tmp_path / "collect")
        assert runner.last_harvest_failures == {}
    elif operation == "stop":
        outcome = runner.stop(empty_alias, entry_order="reverse")
    elif operation == "wait":
        outcome = runner.wait(empty_alias, entry_order="reverse")
    elif operation == "collect":
        outcome = runner.collect(empty_alias, local_base_dir=tmp_path / "collect")
    elif operation == "cleanup":
        outcome = runner.cleanup(empty_alias, entry_order="reverse")
    else:
        outcome = runner.stop_and_collect(
            empty_alias,
            local_base_dir=tmp_path / "collect",
            entry_order="reverse",
        )

    if operation in ("collect", "stop_and_collect"):
        assert outcome.results == {}
        assert outcome.failures == {}
    else:
        assert outcome == {}
    assert tuple(tuple(registry.items()) for registry in registries) == registry_items
    assert all(tuple(registry) == expected_order for registry in registries)
    assert live_supervisor.heartbeat_running is True
    assert live_supervisor.stop_heartbeat_calls == 0
    assert other_supervisor.heartbeat_running is True
    assert other_supervisor.stop_heartbeat_calls == 0
    assert tuple(FakeConnector.calls) == connector_calls
    assert tuple(FakeSession.opened_routes) == opened_routes


@pytest.mark.parametrize(
    ("policy_variant", "expected_requested", "expected_mode"),
    (
        ("none", False, "required"),
        ("disabled", False, "best_effort"),
        ("best_effort", True, "best_effort"),
    ),
)
def test_repeated_empty_batch_starts_preserve_status_mode_without_side_effects(
    monkeypatch,
    tmp_path: Path,
    policy_variant: str,
    expected_requested: bool,
    expected_mode: str,
) -> None:
    reset_fakes()
    generated_ids = ("a" * 32, "b" * 32, "c" * 32)
    next_id = iter(generated_ids)
    monkeypatch.setattr(batch_module, "build_job_id", lambda: next(next_id))

    def unexpected_supervision_setup(*args, **kwargs):
        del args, kwargs
        raise AssertionError("empty batches must not initialize supervision")

    monkeypatch.setattr(
        "wirestride.guardian.ensure_guardian_running",
        unexpected_supervision_setup,
    )
    monkeypatch.setattr(
        SupervisionCoordinator,
        "create",
        unexpected_supervision_setup,
    )
    policy = None
    if policy_variant == "disabled":
        policy = SupervisionPolicy(
            enabled=False,
            mode="best_effort",
            state_dir=tmp_path / "disabled-state",
        )
    elif policy_variant == "best_effort":
        policy = SupervisionPolicy(
            enabled=True,
            mode="best_effort",
            state_dir=tmp_path / "best-effort-state",
        )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handles = [runner.start([], supervision=policy) for _ in generated_ids]

    assert tuple(handle.batch_id for handle in handles) == generated_ids
    assert all(handle.entries == () for handle in handles)
    assert runner.last_supervision_status is not None
    assert runner.last_supervision_status.requested is expected_requested
    assert runner.last_supervision_status.active is False
    assert runner.last_supervision_status.local_guardian is False
    assert runner.last_supervision_status.remote_watchdog is False
    assert runner.last_supervision_status.mode == expected_mode
    assert runner.last_supervision_status.warnings == ()
    assert FakeConnector.calls == []
    assert runner._request_registry == {}
    assert runner._artifact_registry == {}
    assert runner._identity_registry == {}
    assert runner._artifact_cleanup_registry == {}
    assert runner._harvest_state_registry == {}
    assert runner._supervision_registry == {}
    assert not (tmp_path / "disabled-state").exists()
    assert not (tmp_path / "best-effort-state").exists()
    heartbeat_names = {f"wirestride-guardian-heartbeat-{handle.batch_id}" for handle in handles}
    assert not any(thread.name in heartbeat_names and thread.is_alive() for thread in threading.enumerate())


class _HarvestStubAdapter(CommandAdapter):
    """Adapter whose harvest_rotated_slices drops one slice file per call."""

    def __init__(self) -> None:
        self.harvest_calls: list[tuple[str, Path]] = []
        self.last_kwargs: dict[str, object] = {}

    def harvest_rotated_slices(
        self,
        session,
        spec,
        handle,
        local_dir,
        *,
        keep_open_slice: bool = True,
        artifact_limits=None,
        timeout=None,
        transfer_limits=_TRANSFER_LIMITS_OMITTED,
        failure_recorder=None,
    ):
        del session, spec, failure_recorder
        self.last_kwargs = {
            "keep_open_slice": keep_open_slice,
            "artifact_limits": artifact_limits,
            "timeout": timeout,
        }
        if transfer_limits is not _TRANSFER_LIMITS_OMITTED:
            self.last_kwargs["transfer_limits"] = transfer_limits
        target = Path(local_dir)
        target.mkdir(parents=True, exist_ok=True)
        slice_path = target / f"{handle.job_id}-slice.pcap"
        slice_path.write_bytes(b"slice")
        self.harvest_calls.append((handle.job_id, target))
        return (slice_path,)


class _FailingHarvestAdapter(CommandAdapter):
    def harvest_rotated_slices(self, *args, **kwargs):
        del args, kwargs
        raise RuntimeError("harvest boom")


def _write_pending_harvest_state(
    local_dir: Path,
    handle: JobHandle,
    *,
    remote_path: str | None = None,
) -> tuple[str, Path]:
    local_dir.mkdir(parents=True, exist_ok=True)
    remote_path = remote_path or f"{handle.remote_workdir}/capture-20260615-130000.pcap"
    local_slice = local_dir / remote_path.rsplit("/", 1)[-1]
    local_slice.write_bytes(b"pcap")
    TcpdumpAdapter()._store_pending_harvest_removals(
        local_dir,
        handle=handle,
        pending_removals={remote_path: str(local_slice)},
    )
    return remote_path, local_slice


def _restored_tcpdump_payload(entry: ExecutionHandle, adapter: TcpdumpAdapter, *, action: str) -> tuple[str, str]:
    serialized_request = entry.resume_serialized_request or entry.serialized_request
    assert serialized_request is not None
    restored_spec = TcpdumpSpec.from_dict(serialized_request["spec"])
    expected_payload = JobRunner._expected_restored_capture_payload(
        entry.job_handle,
        restored_spec,
        adapter=adapter,
        action=action,
    )
    assert expected_payload is not None
    payload_path = entry.job_handle.payload_path or f"{entry.job_handle.remote_workdir}/payload.sh"
    return payload_path, expected_payload


class _StateWritingFailingHarvestAdapter(CommandAdapter):
    def harvest_rotated_slices(self, session, spec, handle, local_dir, **kwargs):
        del session, spec, kwargs
        _write_pending_harvest_state(Path(local_dir), handle)
        raise RuntimeError("harvest boom after state")


class _ReportingHarvestAdapter(_HarvestStubAdapter):
    def harvest_rotated_slices(self, *args, failure_recorder=None, **kwargs):
        if failure_recorder is not None:
            failure_recorder("old-slice.pcap: remote artifact exceeded max_bytes=4")
        return super().harvest_rotated_slices(*args, **kwargs)


def test_batch_runner_harvest_downloads_per_route_into_entry_dirs(tmp_path: Path) -> None:
    reset_fakes()
    route_a = make_route("host-a")
    route_b = make_route("host-b")
    adapter_alpha = _HarvestStubAdapter()
    adapter_beta = _HarvestStubAdapter()
    adapter_gamma = _HarvestStubAdapter()
    requests = (
        ExecutionRequest(label="alpha", route=route_a, adapter=adapter_alpha, spec=CommandSpec(argv=("tcpdump", "a"))),
        ExecutionRequest(label="beta", route=route_a, adapter=adapter_beta, spec=CommandSpec(argv=("tcpdump", "b"))),
        ExecutionRequest(label="gamma", route=route_b, adapter=adapter_gamma, spec=CommandSpec(argv=("tcpdump", "c"))),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(requests)
    FakeSession.opened_routes = []  # isolate the harvest's session opens from start's

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert set(downloaded) == {"alpha", "beta", "gamma"}
    for paths in downloaded.values():
        assert len(paths) == 1 and paths[0].exists()
    assert runner.last_harvest_failures == {}
    # Each entry harvests into its own per-label directory under the base dir.
    assert adapter_alpha.harvest_calls[0][1] == tmp_path / "alpha"
    assert adapter_gamma.harvest_calls[0][1] == tmp_path / "gamma"
    # Harvest opens one session per SSH route (alpha+beta share route_a), not one per entry.
    assert FakeSession.opened_routes.count(route_a) == 1
    assert FakeSession.opened_routes.count(route_b) == 1


def test_batch_runner_harvest_forwards_transfer_limits(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    transfer_limits = TransferLimits(max_bytes_per_second=4096)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
        transfer_limits=transfer_limits,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert set(downloaded) == {"capture"}
    assert adapter.last_kwargs["transfer_limits"] is transfer_limits


def test_batch_runner_harvest_omits_unset_transfer_limits(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert set(downloaded) == {"capture"}
    assert "transfer_limits" not in adapter.last_kwargs


def test_batch_runner_harvest_forwards_explicit_unlimited_transfer_limits(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    transfer_limits = TransferLimits()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
        transfer_limits=transfer_limits,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert set(downloaded) == {"capture"}
    assert adapter.last_kwargs["transfer_limits"] is transfer_limits


def test_batch_runner_collect_passes_previous_harvest_state_dir(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path / "harvest")
    result = runner.collect(handle, local_base_dir=tmp_path / "final")

    assert set(downloaded) == {"capture"}
    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [tmp_path / "harvest" / "capture"]


def test_batch_runner_stop_and_collect_passes_previous_harvest_state_dir(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path / "harvest")
    result = runner.stop_and_collect(handle, local_base_dir=tmp_path / "final")

    assert set(downloaded) == {"capture"}
    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [tmp_path / "harvest" / "capture"]


def test_batch_runner_collect_does_not_reread_absent_harvest_snapshot(
    tmp_path: Path,
) -> None:
    reset_fakes()

    class RegisterHarvestStateAfterSnapshotBatchRunner(BatchRunner):
        def __init__(self, **kwargs) -> None:
            super().__init__(**kwargs)
            self._registered_after_snapshot = False

        def _snapshot_batch_context(self, batch_id: str):
            snapshot = super()._snapshot_batch_context(batch_id)
            if not self._registered_after_snapshot:
                self._registered_after_snapshot = True
                self._remember_batch_harvest_state_dir(batch_id, "capture", tmp_path / "late-harvest" / "capture")
            return snapshot

    route = make_route("host-a")
    runner = RegisterHarvestStateAfterSnapshotBatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
        )
    )
    reset_fakes()
    HarvestStateDirRecordingJobRunner.harvest_state_dirs = []

    result = runner.collect(handle, local_base_dir=tmp_path / "final")

    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [None]


def test_batch_runner_stop_and_collect_supports_legacy_preflight_hook(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=LegacyPreflightCollectContextJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="alpha", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),)
    )
    reset_fakes()
    LegacyPreflightCollectContextJobRunner.preflight_calls = []

    result = runner.stop_and_collect(handle, local_base_dir=tmp_path)

    entry = handle.entries[0]
    assert result.failures == {}
    assert LegacyPreflightCollectContextJobRunner.preflight_calls == [
        (entry.job_handle.job_id, True, tmp_path / entry.local_dir_name)
    ]
    assert FakeJobRunner.stop_calls == [entry.job_handle.job_id]
    assert FakeJobRunner.collect_calls[0][0] == entry.job_handle.job_id


def test_restored_batch_collect_uses_harvest_state_base_dir_after_restart(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    harvest_base_dir = tmp_path / "harvest"
    _write_pending_harvest_state(harvest_base_dir / "capture", restored.entries[0].job_handle)
    HarvestStateDirRecordingJobRunner.harvest_state_dirs = []
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )

    result = collector.collect(
        restored,
        local_base_dir=tmp_path / "final",
        harvest_state_base_dir=harvest_base_dir,
    )

    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [harvest_base_dir / "capture"]


def test_restored_batch_collect_skips_harvested_tcpdump_slice_from_state(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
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
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=adapter,
                spec=spec,
            ),
        )
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    harvest_base_dir = tmp_path / "harvest"
    remote_slice, local_slice = _write_pending_harvest_state(harvest_base_dir / "capture", entry.job_handle)
    payload_path, expected_payload = _restored_tcpdump_payload(entry, adapter, action="artifact collection")
    FinalCollectTcpdumpSession.payloads = {
        payload_path: expected_payload,
        entry.job_handle.stdout_path: "stdout",
        entry.job_handle.stderr_path: "stderr",
    }
    FinalCollectTcpdumpSession.resolved_paths = (remote_slice,)
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FinalCollectTcpdumpSession,
        job_runner_cls=JobRunner,
    )

    result = collector.collect(
        restored,
        local_base_dir=tmp_path / "final",
        cleanup_on_success=False,
        harvest_state_base_dir=harvest_base_dir,
    )

    assert result.failures == {}
    assert tuple(result.results) == ("capture",)
    assert local_slice.read_bytes() == b"pcap"
    assert FinalCollectTcpdumpSession.skipped_paths == [remote_slice]
    assert FinalCollectTcpdumpSession.downloaded_paths == []
    assert FinalCollectTcpdumpSession.download_artifact_args[0][1] == tmp_path / "final" / "capture"
    assert "skip_remote_path" in FinalCollectTcpdumpSession.download_artifact_kwargs[0]


def test_restored_batch_stop_and_collect_uses_harvest_state_base_dir_after_restart(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    harvest_base_dir = tmp_path / "harvest"
    _write_pending_harvest_state(harvest_base_dir / "capture", restored.entries[0].job_handle)
    HarvestStateDirRecordingJobRunner.harvest_state_dirs = []
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )

    result = collector.stop_and_collect(
        restored,
        local_base_dir=tmp_path / "final",
        harvest_state_base_dir=harvest_base_dir,
    )

    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [harvest_base_dir / "capture"]


def test_restored_batch_stop_and_collect_preflights_final_filter_before_stop(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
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
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start((ExecutionRequest(label="capture", route=route, adapter=adapter, spec=spec),))
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    harvest_base_dir = tmp_path / "harvest"
    _write_pending_harvest_state(harvest_base_dir / "capture", entry.job_handle)
    payload_path, expected_payload = _restored_tcpdump_payload(entry, adapter, action="stop-and-collect")

    class NoSkipFinalCollectSession(FinalCollectTcpdumpSession):
        payloads: dict[str, str] = {payload_path: expected_payload}
        download_artifact_args: list[tuple[tuple[ArtifactSpec, ...], Path]] = []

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
            self.__class__.download_artifact_args.append((tuple(artifacts), local_dir))
            return {}

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=NoSkipFinalCollectSession,
        job_runner_cls=JobRunner,
    )

    result = collector.stop_and_collect(
        restored,
        local_base_dir=tmp_path / "final",
        cleanup_on_success=False,
        harvest_state_base_dir=harvest_base_dir,
    )

    assert "final artifact filtering" in result.failures["capture"]
    assert not any("runner.sh stop" in command for command in NoSkipFinalCollectSession.commands)
    assert NoSkipFinalCollectSession.download_artifact_args == []


def test_restored_batch_stop_and_collect_preflights_stale_pending_harvest_before_stop(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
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
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start((ExecutionRequest(label="capture", route=route, adapter=adapter, spec=spec),))
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    harvest_base_dir = tmp_path / "harvest"
    _remote_slice, local_slice = _write_pending_harvest_state(harvest_base_dir / "capture", entry.job_handle)
    local_slice.unlink()
    payload_path, expected_payload = _restored_tcpdump_payload(entry, adapter, action="stop-and-collect")
    FinalCollectTcpdumpSession.payloads = {
        payload_path: expected_payload,
        entry.job_handle.stdout_path: "stdout",
        entry.job_handle.stderr_path: "stderr",
    }
    FinalCollectTcpdumpSession.resolved_paths = ()
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FinalCollectTcpdumpSession,
        job_runner_cls=JobRunner,
    )

    result = collector.stop_and_collect(
        restored,
        local_base_dir=tmp_path / "final",
        cleanup_on_success=False,
        harvest_state_base_dir=harvest_base_dir,
    )

    assert "pending remote slice" in result.failures["capture"]
    assert not any("runner.sh stop" in command for command in FinalCollectTcpdumpSession.commands)
    assert FinalCollectTcpdumpSession.download_artifact_args == []


def test_live_batch_stop_and_collect_skips_harvested_tcpdump_slice_from_state(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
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
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FinalCollectTcpdumpSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=adapter,
                spec=spec,
            ),
        )
    )
    entry = handle.entries[0]
    harvest_base_dir = tmp_path / "harvest"
    remote_slice, local_slice = _write_pending_harvest_state(harvest_base_dir / "capture", entry.job_handle)
    FinalCollectTcpdumpSession.payloads = {
        entry.job_handle.stdout_path: "stdout",
        entry.job_handle.stderr_path: "stderr",
    }
    FinalCollectTcpdumpSession.resolved_paths = (remote_slice,)
    runner.job_runner_cls = JobRunner

    result = runner.stop_and_collect(
        handle,
        local_base_dir=tmp_path / "final",
        cleanup_on_success=False,
        harvest_state_base_dir=harvest_base_dir,
    )

    assert result.failures == {}
    assert tuple(result.results) == ("capture",)
    assert local_slice.read_bytes() == b"pcap"
    assert FinalCollectTcpdumpSession.skipped_paths == [remote_slice]
    assert FinalCollectTcpdumpSession.downloaded_paths == []
    assert FinalCollectTcpdumpSession.download_artifact_args[0][1] == tmp_path / "final" / "capture"


def test_batch_runner_normalizes_harvest_state_dir_across_cwd_changes(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )
    workdir = tmp_path / "work"
    workdir.mkdir()
    other_cwd = tmp_path / "other"
    other_cwd.mkdir()
    expected_state_dir = (workdir / "harvest" / "capture").resolve()

    monkeypatch.chdir(workdir)
    first = runner.harvest(handle, local_base_dir=Path("harvest"))
    second = runner.harvest(handle, local_base_dir=workdir / "harvest")
    monkeypatch.chdir(other_cwd)
    result = runner.collect(handle, local_base_dir=tmp_path / "final")

    assert set(first) == {"capture"}
    assert set(second) == {"capture"}
    assert runner.last_harvest_failures == {}
    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [expected_state_dir]


def test_batch_runner_harvest_rejects_changed_state_dir_after_success(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    first = runner.harvest(handle, local_base_dir=tmp_path / "harvest-a")
    second = runner.harvest(handle, local_base_dir=tmp_path / "harvest-b")
    result = runner.collect(handle, local_base_dir=tmp_path / "final")

    assert set(first) == {"capture"}
    assert second == {}
    assert "harvest directory changed" in runner.last_harvest_failures["capture"]
    assert len(adapter.harvest_calls) == 1
    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [tmp_path / "harvest-a" / "capture"]


def test_batch_runner_harvest_rejects_changed_state_dir_without_overwriting_state(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )
    entry = handle.entries[0]

    first = runner.harvest(handle, local_base_dir=tmp_path / "harvest-a")
    _write_pending_harvest_state(tmp_path / "harvest-b" / "capture", entry.job_handle)
    second = runner.harvest(handle, local_base_dir=tmp_path / "harvest-b")
    result = runner.collect(handle, local_base_dir=tmp_path / "final")

    assert set(first) == {"capture"}
    assert second == {}
    assert "harvest directory changed" in runner.last_harvest_failures["capture"]
    assert len(adapter.harvest_calls) == 1
    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [tmp_path / "harvest-a" / "capture"]


def test_batch_runner_harvest_identity_probe_does_not_expose_raw_token(tmp_path: Path) -> None:
    class RecordingIdentitySession(FakeSession):
        commands: list[str] = []

        def exec(self, command: str, **kwargs) -> CommandResult:
            self.__class__.commands.append(command)
            return super().exec(command, **kwargs)

    class RealIdentityJobRunner(FakeJobRunner):
        def verify_cleanup_identity(self, handle: JobHandle) -> None:
            JobRunner(self.session, remote_base_dir=self.remote_base_dir).verify_cleanup_identity(handle)

    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=RecordingIdentitySession,
        job_runner_cls=RealIdentityJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )
    token = handle.entries[0].job_handle.job_token

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert set(downloaded) == {"capture"}, runner.last_harvest_failures
    assert token
    session_commands = "\n".join(RecordingIdentitySession.commands)
    assert token not in session_commands
    assert hashlib.sha256(token.encode("utf-8")).hexdigest() in session_commands


def test_batch_runner_harvest_is_best_effort_per_entry(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    good = _HarvestStubAdapter()
    requests = (
        ExecutionRequest(label="ok", route=route, adapter=good, spec=CommandSpec(argv=("tcpdump", "a"))),
        ExecutionRequest(
            label="bad",
            route=route,
            adapter=_FailingHarvestAdapter(),
            spec=CommandSpec(argv=("tcpdump", "b")),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(requests)

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    # One entry's harvest failure is recorded but never aborts the rest.
    assert set(downloaded) == {"ok"}
    assert "bad" in runner.last_harvest_failures
    assert "harvest boom" in runner.last_harvest_failures["bad"]


class _FlakyHarvestAdapter(_HarvestStubAdapter):
    """Fails the first harvest call, then behaves like the stub on later calls."""

    def harvest_rotated_slices(self, *args, **kwargs):
        if not self.harvest_calls:
            # Record the attempt so the next call is treated as a recovery, not a first call.
            self.harvest_calls.append(("__failed__", Path()))
            raise RuntimeError("harvest boom")
        self.harvest_calls.clear()
        return super().harvest_rotated_slices(*args, **kwargs)


class _ReportedFailureThenSuccessHarvestAdapter(_HarvestStubAdapter):
    """Reports a first-call failure without producing slices, then succeeds."""

    def harvest_rotated_slices(self, *args, failure_recorder=None, **kwargs):
        if not self.harvest_calls:
            self.harvest_calls.append(("__reported_failure__", Path()))
            if failure_recorder is not None:
                failure_recorder("transient harvest failure")
            return ()
        self.harvest_calls.clear()
        return super().harvest_rotated_slices(*args, failure_recorder=failure_recorder, **kwargs)


class _NoopThenSuccessHarvestAdapter(_HarvestStubAdapter):
    """Returns no slices on the first clean poll, then harvests normally."""

    def harvest_rotated_slices(self, *args, **kwargs):
        if not self.harvest_calls:
            self.harvest_calls.append(("__noop__", Path()))
            return ()
        self.harvest_calls.clear()
        return super().harvest_rotated_slices(*args, **kwargs)


def test_batch_runner_harvest_resets_failures_between_calls(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    flaky = _FlakyHarvestAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="flaky", route=route, adapter=flaky, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    first = runner.harvest(handle, local_base_dir=tmp_path)
    assert first == {}
    assert "harvest boom" in runner.last_harvest_failures.get("flaky", "")

    # A subsequent successful poll must not leave the stale failure behind: each harvest() reports
    # only the outcome of that call, so a recovered entry clears out of last_harvest_failures.
    second = runner.harvest(handle, local_base_dir=tmp_path)
    assert set(second) == {"flaky"}
    assert runner.last_harvest_failures == {}


def test_batch_runner_harvest_remembers_state_dir_only_after_success(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    flaky = _FlakyHarvestAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="flaky", route=route, adapter=flaky, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    first = runner.harvest(handle, local_base_dir=tmp_path / "failed")
    first_failures = dict(runner.last_harvest_failures)
    second = runner.harvest(handle, local_base_dir=tmp_path / "successful")
    result = runner.collect(handle, local_base_dir=tmp_path / "final")

    assert first == {}
    assert "harvest boom" in first_failures.get("flaky", "")
    assert set(second) == {"flaky"}
    assert runner.last_harvest_failures == {}
    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [tmp_path / "successful" / "flaky"]


def test_batch_runner_harvest_remembers_state_dir_when_failure_left_state(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _StateWritingFailingHarvestAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    first = runner.harvest(handle, local_base_dir=tmp_path / "failed")
    first_failures = dict(runner.last_harvest_failures)
    result = runner.collect(handle, local_base_dir=tmp_path / "final")

    assert first == {}
    assert first_failures == {"capture": "harvest boom after state"}
    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [tmp_path / "failed" / "capture"]


def test_batch_runner_tcpdump_harvest_does_not_remember_empty_clean_poll(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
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
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=HarvestTcpdumpSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=spec),)
    )
    entry = handle.entries[0]
    slice_path = f"{entry.job_handle.remote_workdir}/capture-20260615-130000.pcap"
    HarvestTcpdumpSession.listing_paths = ()

    first = runner.harvest(handle, local_base_dir=tmp_path / "noop")
    first_failures = dict(runner.last_harvest_failures)
    HarvestTcpdumpSession.listing_paths = (slice_path,)
    second = runner.harvest(handle, local_base_dir=tmp_path / "successful")

    assert first == {}
    assert first_failures == {}
    assert not (tmp_path / "noop" / "capture" / ".wirestride-harvest-state").exists()
    assert set(second) == {"capture"}
    assert runner.last_harvest_failures == {}
    assert second["capture"] == (tmp_path / "successful" / "capture" / "capture-20260615-130000.pcap",)


def test_batch_runner_harvest_does_not_remember_empty_clean_poll(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _NoopThenSuccessHarvestAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    first = runner.harvest(handle, local_base_dir=tmp_path / "noop")
    first_failures = dict(runner.last_harvest_failures)
    second = runner.harvest(handle, local_base_dir=tmp_path / "successful")
    result = runner.collect(handle, local_base_dir=tmp_path / "final")

    assert first == {}
    assert first_failures == {}
    assert set(second) == {"capture"}
    assert runner.last_harvest_failures == {}
    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [tmp_path / "successful" / "capture"]


def test_batch_runner_harvest_does_not_remember_empty_reported_failure_dir(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _ReportedFailureThenSuccessHarvestAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=HarvestStateDirRecordingJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    first = runner.harvest(handle, local_base_dir=tmp_path / "failed")
    first_failures = dict(runner.last_harvest_failures)
    second = runner.harvest(handle, local_base_dir=tmp_path / "successful")
    result = runner.collect(handle, local_base_dir=tmp_path / "final")

    assert first == {}
    assert first_failures == {"capture": "transient harvest failure"}
    assert set(second) == {"capture"}
    assert runner.last_harvest_failures == {}
    assert result.failures == {}
    assert HarvestStateDirRecordingJobRunner.harvest_state_dirs == [tmp_path / "successful" / "capture"]


def test_batch_runner_harvest_skips_adapters_without_harvest_support(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="plain", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "a"))),)
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert downloaded == {}
    assert runner.last_harvest_failures == {}


def test_batch_runner_harvest_skips_redacted_non_harvestable_entries(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="plain", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "a"))),)
    )
    redacted = BatchHandle.from_dict(handle.to_dict())
    FakeConnector.calls = []
    FakeSession.opened_routes = []

    downloaded = runner.harvest(redacted, local_base_dir=tmp_path)

    assert downloaded == {}
    assert runner.last_harvest_failures == {}
    assert FakeConnector.calls == []
    assert FakeSession.opened_routes == []


def test_restored_batch_harvest_skips_redacted_script_before_restoring_spec(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="script",
                route=route,
                adapter=ScriptAdapter(),
                spec=ScriptSpec(content="echo ok"),
            ),
        )
    )
    redacted = BatchHandle.from_dict(handle.to_dict())
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    FakeConnector.calls = []
    FakeSession.opened_routes = []

    downloaded = collector.harvest(redacted, local_base_dir=tmp_path)

    assert downloaded == {}
    assert collector.last_harvest_failures == {}
    assert FakeConnector.calls == []
    assert FakeSession.opened_routes == []


def test_batch_runner_harvest_skips_non_harvestable_tcpdump_without_opening_route(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="single",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, output_filename="capture.pcap"),
            ),
        )
    )
    FakeConnector.calls = []
    FakeSession.opened_routes = []
    FakeConnector.fail_hosts = {"host-b"}

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert downloaded == {}
    assert runner.last_harvest_failures == {}
    assert FakeConnector.calls == []
    assert FakeSession.opened_routes == []


def test_batch_runner_harvest_skips_privileged_rotated_tcpdump_without_opening_route(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="privileged",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
                    ),
                ),
            ),
        )
    )
    FakeConnector.calls = []
    FakeSession.opened_routes = []
    FakeConnector.fail_hosts = {"host-b"}

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert downloaded == {}
    assert runner.last_harvest_failures == {}
    assert FakeConnector.calls == []
    assert FakeSession.opened_routes == []


def test_restored_batch_harvests_least_privilege_tcpdump_without_journal_write(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-b")

    class RecordingIdentityJobRunner(FakeJobRunner):
        verify_calls: list[str] = []

        def verify_cleanup_identity(self, handle: JobHandle) -> None:
            self.__class__.verify_calls.append(handle.job_id)
            super().verify_cleanup_identity(handle)

    record_calls: list[str] = []

    def record_artifact_sources(self, entry, *, downloaded_artifacts, source_key="artifact_sources", session=None):
        del self, downloaded_artifacts, source_key, session
        record_calls.append(entry.label)

    monkeypatch.setattr(SupervisionCoordinator, "record_artifact_sources", record_artifact_sources)
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    slice_path = f"{entry.job_handle.remote_workdir}/capture-20260615-130000.pcap"
    HarvestTcpdumpSession.listing_paths = (slice_path,)
    HarvestTcpdumpSession.commands = []
    HarvestTcpdumpSession.downloads = []
    payload_path, expected_payload = _restored_tcpdump_payload(entry, TcpdumpAdapter(), action="harvest")
    HarvestTcpdumpSession.payloads = {payload_path: expected_payload}
    FakeSession.opened_routes = []
    RecordingIdentityJobRunner.verify_calls = []
    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=HarvestTcpdumpSession,
        job_runner_cls=RecordingIdentityJobRunner,
    )

    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert tuple(downloaded) == ("capture",)
    assert downloaded["capture"] == (tmp_path / "capture" / "capture-20260615-130000.pcap",)
    assert downloaded["capture"][0].read_bytes() == b"pcap"
    assert HarvestTcpdumpSession.read_text_kwargs[-1]["max_bytes"] == len(expected_payload.encode("utf-8")) + 1
    assert HarvestTcpdumpSession.downloads == [slice_path]
    assert any(command == f"rm -f -- {slice_path}" for command in HarvestTcpdumpSession.commands)
    assert FakeSession.opened_routes == [route]
    assert RecordingIdentityJobRunner.verify_calls == [entry.job_handle.job_id]
    assert fresh_runner.last_harvest_failures == {}
    assert record_calls == []


def test_restored_batch_harvest_rejects_tcpdump_subclass_without_live_context(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-b")

    class SubclassHarvestTcpdumpAdapter(TcpdumpAdapter):
        harvest_calls: list[str] = []

        def harvest_rotated_slices(self, session, spec, handle, local_dir, **kwargs):
            del session, spec, local_dir, kwargs
            self.__class__.harvest_calls.append(handle.job_id)
            return ()

    try:
        BatchRunner.register_adapter_resume(
            SubclassHarvestTcpdumpAdapter,
            adapter_key="subclass-harvest-tcpdump",
            spec_cls=TcpdumpSpec,
        )
    except RouteValidationError as exc:
        if "already registered" not in str(exc):
            raise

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
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=SubclassHarvestTcpdumpAdapter(),
                spec=spec,
            ),
        )
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    payload_path, expected_payload = _restored_tcpdump_payload(
        entry,
        SubclassHarvestTcpdumpAdapter(),
        action="harvest",
    )
    HarvestTcpdumpSession.payloads = {payload_path: expected_payload}
    FakeSession.opened_routes = []
    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=HarvestTcpdumpSession,
        job_runner_cls=FakeJobRunner,
    )

    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert downloaded == {}
    assert fresh_runner.last_harvest_failures == {
        "capture": "requires live start context for incremental harvest"
    }
    assert SubclassHarvestTcpdumpAdapter.harvest_calls == []
    assert FakeSession.opened_routes == []


def test_restored_batch_harvest_rejects_serialized_tcpdump_output_forgery(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        if request_key not in data["entries"][0]:
            continue
        data["entries"][0][request_key]["spec"]["output_filename"] = "forged-%Y%m%d-%H%M%S.pcap"
    restored = BatchHandle.from_dict(data)
    entry = restored.entries[0]
    forged_slice = f"{entry.job_handle.remote_workdir}/forged-20260615-130000.pcap"
    HarvestTcpdumpSession.listing_paths = (forged_slice,)
    HarvestTcpdumpSession.commands = []
    HarvestTcpdumpSession.downloads = []
    FakeSession.opened_routes = []
    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=HarvestTcpdumpSession,
        job_runner_cls=FakeJobRunner,
    )

    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "harvest fingerprint does not match" in fresh_runner.last_harvest_failures["capture"]
    assert FakeSession.opened_routes == []
    assert HarvestTcpdumpSession.downloads == []
    assert not any(command == f"rm -f -- {forged_slice}" for command in HarvestTcpdumpSession.commands)


def test_restored_batch_harvest_rejects_correlated_serialized_tcpdump_forgery(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    entry_data = data["entries"][0]
    remote_workdir = entry_data["job_handle"]["remote_workdir"]
    forged_spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="forged-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    adapter = TcpdumpAdapter()
    forged_manifest = tuple(adapter.artifact_manifest(forged_spec, remote_workdir))
    entry_data["job_handle"]["artifact_manifest"] = [artifact.to_dict() for artifact in forged_manifest]
    for request_key in ("serialized_request", "redacted_serialized_request"):
        serialized_request = entry_data.get(request_key)
        if serialized_request is None:
            continue
        serialized_request["spec"] = forged_spec.to_resume_dict(include_secrets=request_key == "serialized_request")
        serialized_request["harvest_fingerprint"] = BatchRunner._harvest_fingerprint(
            adapter,
            forged_spec,
            remote_workdir,
        )
    restored = BatchHandle.from_dict(data)
    entry = restored.entries[0]
    forged_slice = f"{entry.job_handle.remote_workdir}/forged-20260615-130000.pcap"

    HarvestTcpdumpSession.listing_paths = (forged_slice,)
    HarvestTcpdumpSession.commands = []
    HarvestTcpdumpSession.downloads = []
    HarvestTcpdumpSession.read_text_kwargs = []
    payload_path = entry.job_handle.payload_path or f"{entry.job_handle.remote_workdir}/payload.sh"
    HarvestTcpdumpSession.payloads = {
        payload_path: "original payload does not match forged request"
    }
    FakeSession.opened_routes = []
    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=HarvestTcpdumpSession,
        job_runner_cls=FakeJobRunner,
    )

    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "remote payload" in fresh_runner.last_harvest_failures["capture"]
    assert HarvestTcpdumpSession.downloads == []
    assert not any(command == f"rm -f -- {forged_slice}" for command in HarvestTcpdumpSession.commands)


def test_restored_batch_harvest_rejects_oversized_payload_before_download(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    slice_path = f"{entry.job_handle.remote_workdir}/capture-20260615-130000.pcap"
    payload_path, expected_payload = _restored_tcpdump_payload(entry, TcpdumpAdapter(), action="harvest")
    HarvestTcpdumpSession.listing_paths = (slice_path,)
    HarvestTcpdumpSession.commands = []
    HarvestTcpdumpSession.downloads = []
    HarvestTcpdumpSession.read_text_kwargs = []
    HarvestTcpdumpSession.payloads = {payload_path: f"{expected_payload}\n# injected"}
    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=HarvestTcpdumpSession,
        job_runner_cls=FakeJobRunner,
    )

    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "remote payload" in fresh_runner.last_harvest_failures["capture"]
    assert HarvestTcpdumpSession.read_text_kwargs[-1]["max_bytes"] == len(expected_payload.encode("utf-8")) + 1
    assert HarvestTcpdumpSession.downloads == []
    assert not any(command == f"rm -f -- {slice_path}" for command in HarvestTcpdumpSession.commands)


def test_restored_batch_harvest_rejects_truncating_payload_reader_before_download(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    slice_path = f"{entry.job_handle.remote_workdir}/capture-20260615-130000.pcap"
    payload_path, expected_payload = _restored_tcpdump_payload(entry, TcpdumpAdapter(), action="harvest")

    class TruncatingHarvestSession(HarvestTcpdumpSession):
        listing_paths = (slice_path,)
        commands: list[str] = []
        downloads: list[str] = []
        payloads = {payload_path: f"{expected_payload}\n# injected"}
        read_text_kwargs: list[dict[str, object]] = []

        def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
            self.__class__.read_text_kwargs.append({"max_bytes": max_bytes, "timeout": timeout})
            payload = self.__class__.payloads[remote_path]
            if max_bytes is None:
                return payload
            return payload.encode("utf-8")[:max_bytes].decode("utf-8")

    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=TruncatingHarvestSession,
        job_runner_cls=FakeJobRunner,
    )

    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "remote payload" in fresh_runner.last_harvest_failures["capture"]
    assert TruncatingHarvestSession.read_text_kwargs[-1]["max_bytes"] == len(expected_payload.encode("utf-8")) + 1
    assert TruncatingHarvestSession.downloads == []
    assert not any(command == f"rm -f -- {slice_path}" for command in TruncatingHarvestSession.commands)


def test_restored_batch_harvest_rejects_payload_reader_without_max_bytes(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    slice_path = f"{entry.job_handle.remote_workdir}/capture-20260615-130000.pcap"
    payload_path, expected_payload = _restored_tcpdump_payload(entry, TcpdumpAdapter(), action="harvest")

    class UnboundedHarvestSession(HarvestTcpdumpSession):
        payloads = {payload_path: expected_payload}
        listing_paths = (slice_path,)
        commands: list[str] = []
        downloads: list[str] = []

        def read_text(self, remote_path: str, *, timeout=None) -> str:
            del timeout
            return self.__class__.payloads[remote_path]

    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=UnboundedHarvestSession,
        job_runner_cls=FakeJobRunner,
    )

    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "remote payload" in fresh_runner.last_harvest_failures["capture"]
    assert UnboundedHarvestSession.downloads == []
    assert not any(command == f"rm -f -- {slice_path}" for command in UnboundedHarvestSession.commands)


def test_restored_batch_harvest_rejects_payload_reader_with_kwargs_only_max_bytes(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    slice_path = f"{entry.job_handle.remote_workdir}/capture-20260615-130000.pcap"
    payload_path, expected_payload = _restored_tcpdump_payload(entry, TcpdumpAdapter(), action="harvest")

    class KwargsOnlyHarvestSession(HarvestTcpdumpSession):
        payloads = {payload_path: expected_payload}
        listing_paths = (slice_path,)
        commands: list[str] = []
        downloads: list[str] = []
        read_text_kwargs: list[dict[str, object]] = []

        def read_text(self, remote_path: str, **kwargs) -> str:
            self.__class__.read_text_kwargs.append(kwargs)
            return self.__class__.payloads[remote_path]

    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=KwargsOnlyHarvestSession,
        job_runner_cls=FakeJobRunner,
    )

    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "remote payload" in fresh_runner.last_harvest_failures["capture"]
    assert KwargsOnlyHarvestSession.read_text_kwargs == []
    assert KwargsOnlyHarvestSession.downloads == []
    assert not any(command == f"rm -f -- {slice_path}" for command in KwargsOnlyHarvestSession.commands)


def test_restored_batch_harvest_rejects_serialized_tcpdump_rotation_count_forgery(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_size_mb=1,
                    rotation_file_count=2,
                    output_filename="capture.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        if request_key not in data["entries"][0]:
            continue
        data["entries"][0][request_key]["spec"]["rotation_file_count"] = None
        data["entries"][0][request_key]["spec"]["allow_unbounded_capture"] = True
    restored = BatchHandle.from_dict(data)
    entry = restored.entries[0]
    wrapped_slice = f"{entry.job_handle.remote_workdir}/capture.pcap1"
    HarvestTcpdumpSession.listing_paths = (wrapped_slice,)
    HarvestTcpdumpSession.commands = []
    HarvestTcpdumpSession.downloads = []
    FakeSession.opened_routes = []
    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=HarvestTcpdumpSession,
        job_runner_cls=FakeJobRunner,
    )

    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "harvest fingerprint does not match" in fresh_runner.last_harvest_failures["capture"]
    assert FakeSession.opened_routes == []
    assert HarvestTcpdumpSession.downloads == []
    assert not any(command == f"rm -f -- {wrapped_slice}" for command in HarvestTcpdumpSession.commands)


def test_restored_old_non_harvestable_tcpdump_skips_missing_harvest_fingerprint(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="single",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    output_filename="capture.pcap",
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        if request_key in data["entries"][0]:
            data["entries"][0][request_key].pop("harvest_fingerprint", None)
    restored = BatchHandle.from_dict(data)
    FakeConnector.calls = []
    FakeSession.opened_routes = []
    FakeConnector.fail_hosts = {"host-b"}
    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=HarvestTcpdumpSession,
        job_runner_cls=FakeJobRunner,
    )

    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert downloaded == {}
    assert fresh_runner.last_harvest_failures == {}
    assert FakeConnector.calls == []
    assert FakeSession.opened_routes == []


def test_restored_old_harvestable_tcpdump_rejects_missing_harvest_fingerprint(
    tmp_path: Path,
) -> None:
    reset_fakes()
    route = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        if request_key in data["entries"][0]:
            data["entries"][0][request_key].pop("harvest_fingerprint", None)
    restored = BatchHandle.from_dict(data)
    FakeSession.opened_routes = []
    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=HarvestTcpdumpSession,
        job_runner_cls=FakeJobRunner,
    )

    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "harvest fingerprint does not match" in fresh_runner.last_harvest_failures["capture"]
    assert FakeSession.opened_routes == []


def test_restored_batch_harvest_rejects_custom_adapter_without_live_context(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-b")

    class SerializedHarvestAdapter(CommandAdapter):
        tool_name = "serialized-harvest-command"
        harvest_calls: list[str] = []

        def harvest_rotated_slices(self, session, spec, handle, local_dir, **kwargs):
            del session, spec, local_dir, kwargs
            self.__class__.harvest_calls.append(handle.job_id)
            return ()

    try:
        BatchRunner.register_adapter_resume(
            SerializedHarvestAdapter,
            adapter_key="serialized-harvest-command",
            spec_cls=CommandSpec,
        )
    except RouteValidationError as exc:
        if "already registered" not in str(exc):
            raise

    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="custom",
                route=route,
                adapter=SerializedHarvestAdapter(),
                spec=CommandSpec(argv=("true",)),
            ),
        )
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    FakeConnector.calls = []
    FakeSession.opened_routes = []

    fresh_runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    downloaded = fresh_runner.harvest(restored, local_base_dir=tmp_path)

    assert downloaded == {}
    assert fresh_runner.last_harvest_failures == {
        "custom": "requires live start context for incremental harvest"
    }
    assert SerializedHarvestAdapter.harvest_calls == []
    assert FakeConnector.calls == []
    assert FakeSession.opened_routes == []


def test_batch_runner_harvest_rejects_wrapping_tcpdump_before_opening_route(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="wrapping",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_size_mb=1,
                    rotation_file_count=3,
                    output_filename="capture.pcap",
                    sudo=True,
                    privilege_drop_user="specialist",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    FakeConnector.calls = []
    FakeSession.opened_routes = []
    FakeConnector.fail_hosts = {"host-b"}

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "unsafe for wrapping tcpdump size/count rotation" in runner.last_harvest_failures["wrapping"]
    assert FakeConnector.calls == []
    assert FakeSession.opened_routes == []


def test_batch_runner_harvest_rejects_repeating_timed_tcpdump_before_opening_route(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="timed",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=1,
                    output_filename="capture-%S.pcap",
                    sudo=True,
                    privilege_drop_user="specialist",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    FakeConnector.calls = []
    FakeSession.opened_routes = []
    FakeConnector.fail_hosts = {"host-b"}

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "unsafe for timed tcpdump rotation names that can repeat" in runner.last_harvest_failures["timed"]
    assert FakeConnector.calls == []
    assert FakeSession.opened_routes == []


class _IdentityFailJobRunner(FakeJobRunner):
    def verify_cleanup_identity(self, handle: JobHandle) -> None:
        raise JobIdentityError(f"identity mismatch for {handle.job_id}")


class _CleanupWordedIdentityFailJobRunner(FakeJobRunner):
    def verify_cleanup_identity(self, handle: JobHandle) -> None:
        raise JobIdentityError(
            f"refusing to cleanup job {handle.job_id}: remote process identity could not be verified"
        )


class _CustomCleanupWordedIdentityFailJobRunner(FakeJobRunner):
    def verify_cleanup_identity(self, handle: JobHandle) -> None:
        raise JobIdentityError(f"cleanup identity check failed for {handle.job_id}")


class _NoIdentityVerifierJobRunner(FakeJobRunner):
    verify_cleanup_identity = None


def test_batch_runner_harvest_skips_entries_failing_identity(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=_IdentityFailJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="x", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    # Identity verification fails -> the entry is skipped (recorded) and nothing is downloaded
    # or removed: harvest_rotated_slices is never reached.
    assert downloaded == {}
    assert "identity mismatch" in runner.last_harvest_failures.get("x", "")
    assert adapter.harvest_calls == []


def test_batch_runner_harvest_reports_action_neutral_identity_failure(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=_CleanupWordedIdentityFailJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="x", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert downloaded == {}
    failure = runner.last_harvest_failures.get("x", "")
    assert "refusing to use job handle" in failure
    assert "remote process identity could not be verified" in failure
    assert "cleanup" not in failure
    assert adapter.harvest_calls == []


def test_batch_runner_harvest_scrubs_custom_cleanup_identity_failure(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=_CustomCleanupWordedIdentityFailJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="x", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert downloaded == {}
    failure = runner.last_harvest_failures.get("x", "")
    assert "refusing to use job handle" in failure
    assert "remote process identity could not be verified" in failure
    assert "cleanup" not in failure
    assert adapter.harvest_calls == []


def test_batch_runner_harvest_requires_runner_identity_verifier(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=_NoIdentityVerifierJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="x", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "runner cannot verify remote identity" in runner.last_harvest_failures.get("x", "")
    assert adapter.harvest_calls == []


def test_batch_runner_harvest_rejects_retained_job_identity_mismatch(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="capture", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )
    entry = handle.entries[0]
    forged_job_handle = replace(
        entry.job_handle,
        job_id="forged-job",
        job_token="forged-token",
        remote_workdir="/tmp/wirestride/forged-job",
        pid_path="/tmp/wirestride/forged-job/job.pid",
        child_pid_path="/tmp/wirestride/forged-job/child.pid",
        identity_path="/tmp/wirestride/forged-job/.wirestride-private/job.identity",
        exit_path="/tmp/wirestride/forged-job/job.exit",
        stdout_path="/tmp/wirestride/forged-job/stdout.log",
        stderr_path="/tmp/wirestride/forged-job/stderr.log",
    )
    forged_handle = BatchHandle(entries=(replace(entry, job_handle=forged_job_handle),), batch_id=handle.batch_id)
    FakeConnector.calls = []

    downloaded = runner.harvest(forged_handle, local_base_dir=tmp_path)

    assert downloaded == {}
    assert "job identity does not match retained start context" in runner.last_harvest_failures["capture"]
    assert FakeConnector.calls == []
    assert adapter.harvest_calls == []


def test_batch_runner_harvest_records_route_open_failure_for_all_its_entries(tmp_path: Path) -> None:
    reset_fakes()
    route_a = make_route("host-a")
    route_b = make_route("host-b")
    good = _HarvestStubAdapter()
    blocked = _HarvestStubAdapter()
    requests = (
        ExecutionRequest(label="ok", route=route_a, adapter=good, spec=CommandSpec(argv=("tcpdump", "a"))),
        ExecutionRequest(label="down", route=route_b, adapter=blocked, spec=CommandSpec(argv=("tcpdump", "b"))),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(requests)
    # The route opens for start, then goes unreachable before the harvest poll.
    FakeConnector.fail_hosts = {"host-b"}

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    # A whole-route session-open failure records every entry on that route without aborting the
    # healthy route, and never reaches the adapter for the blocked entries.
    assert set(downloaded) == {"ok"}
    assert "down" in runner.last_harvest_failures
    assert "host-b" in runner.last_harvest_failures["down"]
    assert blocked.harvest_calls == []


def test_batch_runner_harvest_plumbs_timeout_and_byte_cap_to_session(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _HarvestStubAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
        transfer_idle_timeout=12.5,
        artifact_limits=ArtifactLimits(max_file_bytes=4096),
    )
    handle = runner.start(
        (ExecutionRequest(label="solo", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    runner.harvest(handle, local_base_dir=tmp_path)

    # The configured transfer idle timeout and per-file byte cap reach the adapter so download/rm
    # are bounded rather than able to hang the single poller.
    assert adapter.last_kwargs.get("timeout") == 12.5
    assert adapter.last_kwargs.get("artifact_limits") is runner.artifact_limits
    assert adapter.last_kwargs["artifact_limits"].max_file_bytes == 4096


def test_batch_runner_harvest_records_adapter_reported_failures(tmp_path: Path) -> None:
    reset_fakes()
    route = make_route("host-a")
    adapter = _ReportingHarvestAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="solo", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),)
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path)

    assert set(downloaded) == {"solo"}
    assert runner.last_harvest_failures == {
        "solo": "old-slice.pcap: remote artifact exceeded max_bytes=4"
    }


def test_batch_runner_harvest_records_supervised_artifact_sources(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    route = make_route("host-a")
    adapter = CommandAdapter()
    events: list[str] = []

    def harvest_rotated_slices(session, spec, handle, local_dir, **kwargs):
        del session, spec
        target = Path(local_dir)
        target.mkdir(parents=True, exist_ok=True)
        slice_path = target / f"{handle.job_id}-slice.pcap"
        slice_path.write_bytes(b"slice")
        events.append("download")
        recorder = kwargs.get("post_download_recorder")
        assert callable(recorder)
        events.append("record")
        recorder(f"{handle.remote_workdir}/cap20260615_130000.pcap", slice_path)
        events.append("remove")
        return (slice_path,)

    adapter.harvest_rotated_slices = harvest_rotated_slices  # type: ignore[attr-defined]
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="solo", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path / "state", auto_start_guardian=False),
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path / "harvest")

    harvested_path = downloaded["solo"][0].resolve()
    record = GuardianJournal(tmp_path / "state").get_job(handle.batch_id, "solo")
    assert record.remote_registry["harvest_artifact_sources"] == [str(harvested_path)]
    assert "artifact_sources" not in record.remote_registry
    assert record.remote_registry["artifacts_moved"] is False
    assert events == ["download", "record", "remove"]


def test_batch_runner_harvest_rejects_unsafe_local_copy_before_supervised_record(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    route = make_route("host-a")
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

    class UnsafeHarvestSession(WatchdogFakeSession):
        listing_paths: tuple[str, ...] = ()
        payloads: dict[str, str] = {}
        downloads: list[str] = []

        def exec(self, command: str, **kwargs) -> CommandResult:
            if "keep_open=" in command:
                self.__class__.exec_history.append(command)
                stdout = "".join(f"{path}\0" for path in self.__class__.listing_paths)
                return CommandResult(command=command, exit_code=0, stdout=stdout, stderr="")
            return super().exec(command, **kwargs)

        def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
            del max_bytes, timeout
            return self.__class__.payloads[remote_path]

        def stat_file_size(self, remote_path: str, **kwargs) -> int:
            del remote_path, kwargs
            return len(b"pcap")

        def download(self, remote_path: str, local_path: Path, **kwargs) -> Path:
            del local_path, kwargs
            self.__class__.downloads.append(remote_path)
            outside = tmp_path / "outside.pcap"
            outside.write_bytes(b"pcap")
            return outside

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=UnsafeHarvestSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="solo", route=route, adapter=TcpdumpAdapter(), spec=spec),),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path / "state", auto_start_guardian=False),
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    remote_slice = f"{entry.job_handle.remote_workdir}/capture-20260615-130000.pcap"
    payload_path, expected_payload = _restored_tcpdump_payload(entry, TcpdumpAdapter(), action="harvest")
    UnsafeHarvestSession.listing_paths = (remote_slice,)
    UnsafeHarvestSession.payloads = {payload_path: expected_payload}

    downloaded = runner.harvest(restored, local_base_dir=tmp_path / "harvest")

    assert downloaded == {}
    assert UnsafeHarvestSession.downloads == [remote_slice]
    record = GuardianJournal(tmp_path / "state").get_job(handle.batch_id, "solo")
    assert "harvest_artifact_sources" not in record.remote_registry
    assert "local harvest copy" in runner.last_harvest_failures["solo"]


def test_batch_runner_harvest_does_not_duplicate_supervised_recorder_write(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    route = make_route("host-a")
    adapter = CommandAdapter()
    record_calls: list[str] = []
    real_record_sources = SupervisionCoordinator.record_artifact_sources

    def record_once(self, entry, *, downloaded_artifacts, source_key="artifact_sources"):
        record_calls.append(source_key)
        if len(record_calls) > 1:
            raise RuntimeError("duplicate fallback write")
        return real_record_sources(
            self,
            entry,
            downloaded_artifacts=downloaded_artifacts,
            source_key=source_key,
        )

    def harvest_rotated_slices(session, spec, handle, local_dir, **kwargs):
        del session, spec
        target = Path(local_dir)
        target.mkdir(parents=True, exist_ok=True)
        slice_path = target / f"{handle.job_id}-slice.pcap"
        slice_path.write_bytes(b"slice")
        recorder = kwargs.get("post_download_recorder")
        assert callable(recorder)
        recorder(f"{handle.remote_workdir}/cap20260615_130000.pcap", slice_path)
        return (slice_path,)

    monkeypatch.setattr(SupervisionCoordinator, "record_artifact_sources", record_once)
    adapter.harvest_rotated_slices = harvest_rotated_slices  # type: ignore[attr-defined]
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (ExecutionRequest(label="solo", route=route, adapter=adapter, spec=CommandSpec(argv=("tcpdump", "a"))),),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path / "state", auto_start_guardian=False),
    )

    downloaded = runner.harvest(handle, local_base_dir=tmp_path / "harvest")

    assert set(downloaded) == {"solo"}
    assert runner.last_harvest_failures == {}
    assert record_calls == ["harvest_artifact_sources"]


def test_batch_runner_stop_and_collect_stops_all_routes_before_waiting_or_collecting(tmp_path: Path) -> None:
    reset_fakes()

    route_a = make_route("host-a")
    route_b = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(label="alpha", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),
            ExecutionRequest(label="beta", route=route_b, adapter=CommandAdapter(), spec=CommandSpec(argv=("b",))),
        )
    )
    reset_fakes()

    result = runner.stop_and_collect(handle, local_base_dir=tmp_path)

    assert result.failures == {}
    assert [event[0] for event in FakeJobRunner.events[:2]] == ["stop", "stop"]
    assert all(event[0] != "stop" for event in FakeJobRunner.events[2:])


def test_batch_runner_stop_supports_reverse_entry_order_across_routes() -> None:
    reset_fakes()

    route_a = make_route("host-a")
    route_b = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(label="alpha", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),
            ExecutionRequest(label="beta", route=route_b, adapter=CommandAdapter(), spec=CommandSpec(argv=("b",))),
            ExecutionRequest(label="gamma", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("c",))),
        )
    )
    reset_fakes()

    failures = runner.stop(handle, entry_order="reverse")

    assert failures == {}
    assert FakeJobRunner.stop_calls == [entry.job_handle.job_id for entry in reversed(handle.entries)]


def test_batch_runner_waits_for_jobs_without_stopping_or_collecting() -> None:
    reset_fakes()

    route_a = make_route("host-a")
    route_b = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(label="alpha", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),
            ExecutionRequest(label="beta", route=route_b, adapter=CommandAdapter(), spec=CommandSpec(argv=("b",))),
            ExecutionRequest(label="gamma", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("c",))),
        )
    )
    reset_fakes()

    failures = runner.wait(handle, timeout=1.5, poll_interval=0.1)

    assert failures == {}
    assert FakeJobRunner.wait_calls == [
        (entry.job_handle.job_id, 1.5, 0.1) for entry in handle.entries
    ]
    assert FakeJobRunner.stop_calls == []
    assert FakeJobRunner.collect_calls == []


def test_batch_runner_wait_supports_reverse_entry_order() -> None:
    reset_fakes()

    route_a = make_route("host-a")
    route_b = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(label="alpha", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),
            ExecutionRequest(label="beta", route=route_b, adapter=CommandAdapter(), spec=CommandSpec(argv=("b",))),
            ExecutionRequest(label="gamma", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("c",))),
        )
    )
    reset_fakes()

    failures = runner.wait(handle, entry_order="reverse")

    assert failures == {}
    assert FakeJobRunner.wait_calls == [
        (entry.job_handle.job_id, 30.0, 0.25) for entry in reversed(handle.entries)
    ]


def test_batch_runner_wait_reports_running_jobs_as_failures() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=RunningJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        )
    )

    failures = runner.wait(handle, timeout=0.0, poll_interval=0.0)

    assert failures == {"alpha": f"job {handle.entries[0].job_handle.job_id} did not exit before timeout"}


def test_batch_runner_wait_reports_unknown_jobs_as_failures() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=UnknownJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        )
    )

    failures = runner.wait(handle, timeout=0.0, poll_interval=0.0)

    assert failures == {"alpha": f"job {handle.entries[0].job_handle.job_id} did not exit before timeout"}


def test_batch_runner_wait_reports_exited_jobs_without_exit_code_as_failures() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ExitedWithoutCodeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        )
    )

    failures = runner.wait(handle, timeout=0.0, poll_interval=0.0)

    assert failures == {"alpha": f"job {handle.entries[0].job_handle.job_id} did not exit before timeout"}


def test_batch_runner_collect_uses_atomic_snapshot_when_forgotten_after_snapshot(tmp_path: Path) -> None:
    reset_fakes()

    class ForgetAfterSnapshotBatchRunner(BatchRunner):
        def __init__(self, **kwargs) -> None:
            super().__init__(**kwargs)
            self._forgotten_after_snapshot = False

        def _snapshot_batch_context(self, batch_id: str):
            snapshot = super()._snapshot_batch_context(batch_id)
            if not self._forgotten_after_snapshot:
                self._forgotten_after_snapshot = True
                self.forget(batch_id)
            return snapshot

    route = make_route("host-a")
    runner = ForgetAfterSnapshotBatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
        )
    )

    result = runner.collect(handle, local_base_dir=tmp_path)

    assert result.failures == {}
    assert FakeJobRunner.collect_calls[0][2] == "command"


def test_batch_runner_collect_rejects_identity_replaced_after_snapshot(tmp_path: Path) -> None:
    reset_fakes()

    class ReplaceIdentityAfterSnapshotBatchRunner(BatchRunner):
        def __init__(self, **kwargs) -> None:
            super().__init__(**kwargs)
            self._replaced_after_snapshot = False

        def _snapshot_batch_context(self, batch_id: str):
            snapshot = super()._snapshot_batch_context(batch_id)
            if not self._replaced_after_snapshot:
                self._replaced_after_snapshot = True
                with self._request_registry_lock:
                    identity_map = self._identity_registry.get(batch_id)
                    if identity_map is not None:
                        identity_map["alpha"] = ("forged-job", "forged-token")
            return snapshot

    route = make_route("host-a")
    runner = ReplaceIdentityAfterSnapshotBatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
        )
    )
    entry = handle.entries[0]
    forged_job_handle = replace(
        entry.job_handle,
        job_id="forged-job",
        job_token="forged-token",
        remote_workdir="/tmp/wirestride/forged-job",
        pid_path="/tmp/wirestride/forged-job/job.pid",
        child_pid_path="/tmp/wirestride/forged-job/child.pid",
        identity_path="/tmp/wirestride/forged-job/.wirestride-private/job.identity",
        exit_path="/tmp/wirestride/forged-job/job.exit",
        stdout_path="/tmp/wirestride/forged-job/stdout.log",
        stderr_path="/tmp/wirestride/forged-job/stderr.log",
        payload_path="/tmp/wirestride/forged-job/payload.sh",
    )
    forged_handle = BatchHandle(
        entries=(replace(entry, job_handle=forged_job_handle),),
        batch_id=handle.batch_id,
    )
    reset_fakes()

    result = runner.collect(forged_handle, local_base_dir=tmp_path)

    assert "job identity does not match retained start context" in result.failures["alpha"]
    assert FakeJobRunner.collect_calls == []


def test_batch_runner_collect_rejects_retained_context_without_identity(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
        )
    )
    runner._identity_registry.pop(handle.batch_id)

    result = runner.collect(handle, local_base_dir=tmp_path)

    assert "identity context" in result.failures["alpha"]
    assert FakeJobRunner.collect_calls == []


def test_batch_runner_stop_and_collect_reverse_stops_all_before_waiting(tmp_path: Path) -> None:
    reset_fakes()

    route_a = make_route("host-a")
    route_b = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(label="alpha", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),
            ExecutionRequest(label="beta", route=route_b, adapter=CommandAdapter(), spec=CommandSpec(argv=("b",))),
            ExecutionRequest(label="gamma", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("c",))),
        )
    )
    reset_fakes()

    result = runner.stop_and_collect(handle, local_base_dir=tmp_path, entry_order="reverse")

    expected_job_ids = [entry.job_handle.job_id for entry in reversed(handle.entries)]
    assert result.failures == {}
    assert FakeJobRunner.stop_calls == expected_job_ids
    assert FakeJobRunner.wait_calls == [(job_id, 30.0, 0.25) for job_id in expected_job_ids]
    assert [event[0] for event in FakeJobRunner.events[: len(expected_job_ids)]] == ["stop", "stop", "stop"]


def test_batch_runner_rejects_unknown_entry_order() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        )
    )

    with pytest.raises(RouteValidationError):
        runner.stop(handle, entry_order="sideways")  # type: ignore[arg-type]


def test_batch_runner_stop_and_collect_reverse_reports_stop_failure_labels(tmp_path: Path) -> None:
    reset_fakes()

    route_a = make_route("host-a")
    route_b = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(label="alpha", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),
            ExecutionRequest(label="beta", route=route_b, adapter=CommandAdapter(), spec=CommandSpec(argv=("b",))),
            ExecutionRequest(label="gamma", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("c",))),
        )
    )
    failed_job_id = next(entry.job_handle.job_id for entry in handle.entries if entry.label == "beta")
    reset_fakes()
    StopFailureJobRunner.fail_job_ids = {failed_job_id}
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=StopFailureJobRunner,
    )

    result = runner.stop_and_collect(handle, local_base_dir=tmp_path, entry_order="reverse")

    assert result.failures == {"beta": f"stop failed for {failed_job_id}"}
    assert set(result.results) == {"alpha", "gamma"}
    assert all(call[0] != failed_job_id for call in FakeJobRunner.wait_calls)
    assert FakeSession.opened_routes.count(route_b) == 1
    assert FakeSession.opened_routes.count(route_a) == 2


def test_batch_runner_stop_and_collect_reverse_reports_wait_failure_labels(tmp_path: Path) -> None:
    reset_fakes()

    route_a = make_route("host-a")
    route_b = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(label="alpha", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),
            ExecutionRequest(label="beta", route=route_b, adapter=CommandAdapter(), spec=CommandSpec(argv=("b",))),
            ExecutionRequest(label="gamma", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("c",))),
        )
    )
    failed_job_id = next(entry.job_handle.job_id for entry in handle.entries if entry.label == "alpha")
    reset_fakes()
    WaitFailureJobRunner.fail_job_ids = {failed_job_id}
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=WaitFailureJobRunner,
    )

    result = runner.stop_and_collect(handle, local_base_dir=tmp_path, entry_order="reverse")

    assert result.failures == {"alpha": f"wait failed for {failed_job_id}"}
    assert set(result.results) == {"beta", "gamma"}
    assert failed_job_id not in {call[0] for call in FakeJobRunner.collect_calls}


def test_batch_runner_stop_and_collect_reverse_reports_route_open_failure_labels(tmp_path: Path) -> None:
    reset_fakes()

    route_a = make_route("host-a")
    route_b = make_route("host-b")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(label="alpha", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),
            ExecutionRequest(label="beta", route=route_b, adapter=CommandAdapter(), spec=CommandSpec(argv=("b",))),
            ExecutionRequest(label="gamma", route=route_a, adapter=CommandAdapter(), spec=CommandSpec(argv=("c",))),
        )
    )
    reset_fakes()
    FakeConnector.fail_hosts = {"host-b"}
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = runner.stop_and_collect(handle, local_base_dir=tmp_path, entry_order="reverse")

    assert result.failures == {"beta": "failed to open route host-b"}
    assert set(result.results) == {"alpha", "gamma"}


@pytest.mark.parametrize("stage", ["constructor", "enter"])
@pytest.mark.parametrize("error_type", [RuntimeError, KeyboardInterrupt])
def test_batch_session_setup_failure_closes_route_and_preserves_error(stage, error_type) -> None:
    reset_fakes()
    route = make_route("host-a")
    request = ExecutionRequest(label="job", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("true",)))
    setup_error = error_type("session setup failed")
    closed = []

    class Connected(FakeConnectedRoute):
        def close(self):
            closed.append(self.route)
            raise OSError("secondary close failure")

    class Connector(FakeConnector):
        def connect(self):
            return Connected(self.route)

    class BrokenSession(FakeSession):
        def __init__(self, connected_route):
            if stage == "constructor":
                raise setup_error
            super().__init__(connected_route)

        def __enter__(self):
            raise setup_error

    runner = BatchRunner(connector_cls=Connector, session_cls=BrokenSession)
    if error_type is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt) as raised:
            runner.preflight([request])
        assert raised.value is setup_error
    else:
        assert runner.preflight([request]) == {"job": "session setup failed"}
    assert closed == [route]


def test_batch_runner_preserves_supported_session_limits_when_falling_back() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=SessionWithoutTranscriptLimit,
        job_runner_cls=FakeJobRunner,
        operation_timeout=1.5,
        transfer_idle_timeout=2.5,
        max_output_bytes=123,
        max_transcript_bytes=456,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        )
    )

    assert len(handle.entries) == 1
    assert SessionWithoutTranscriptLimit.opened_routes == [route]
    assert SessionWithoutTranscriptLimit.init_kwargs == [
        {"default_timeout": 1.5, "transfer_idle_timeout": 2.5, "max_output_bytes": 123}
    ]


def test_batch_runner_preserves_supported_job_runner_limits_when_falling_back() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=JobRunnerWithoutTransferTimeout,
        operation_timeout=3.5,
        transfer_idle_timeout=4.5,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        )
    )

    assert len(handle.entries) == 1
    assert JobRunnerWithoutTransferTimeout.init_kwargs == [
        {"remote_base_dir": "/tmp/wirestride", "operation_timeout": 3.5}
    ]


def test_batch_runner_forwards_explicit_default_artifact_limits_to_job_runner() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ArtifactLimitRecordingJobRunner,
        artifact_limits=DEFAULT_ARTIFACT_LIMITS,
    )

    runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        )
    )

    assert ArtifactLimitRecordingJobRunner.init_kwargs == [
        {"remote_base_dir": "/tmp/wirestride", "artifact_limits": DEFAULT_ARTIFACT_LIMITS}
    ]


def test_batch_runner_forwards_transfer_limits_to_session_and_job_runner() -> None:
    reset_fakes()

    route = make_route("host-a")
    transfer_limits = TransferLimits(max_bytes_per_second=8192)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=TransferLimitRecordingSession,
        job_runner_cls=TransferLimitRecordingJobRunner,
        transfer_limits=transfer_limits,
    )

    runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        )
    )

    assert TransferLimitRecordingSession.init_kwargs == [{"transfer_limits": transfer_limits}]
    assert TransferLimitRecordingJobRunner.init_kwargs == [
        {"remote_base_dir": "/tmp/wirestride", "transfer_limits": transfer_limits}
    ]


def test_batch_runner_omits_unset_transfer_limits_from_session_and_job_runner() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=TransferLimitRecordingSession,
        job_runner_cls=TransferLimitRecordingJobRunner,
    )

    runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        )
    )

    assert TransferLimitRecordingSession.init_kwargs == [{}]
    assert TransferLimitRecordingJobRunner.init_kwargs == [{"remote_base_dir": "/tmp/wirestride"}]


def test_batch_runner_forwards_explicit_unlimited_transfer_limits_to_session_and_job_runner() -> None:
    reset_fakes()

    route = make_route("host-a")
    transfer_limits = TransferLimits()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=TransferLimitRecordingSession,
        job_runner_cls=TransferLimitRecordingJobRunner,
        transfer_limits=transfer_limits,
    )

    runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        )
    )

    assert TransferLimitRecordingSession.init_kwargs == [{"transfer_limits": transfer_limits}]
    assert TransferLimitRecordingJobRunner.init_kwargs == [
        {"remote_base_dir": "/tmp/wirestride", "transfer_limits": transfer_limits}
    ]


def test_optional_kwarg_fallback_does_not_mask_internal_type_errors() -> None:
    calls = []

    def factory(*, max_output_bytes=None):
        calls.append(max_output_bytes)
        raise TypeError("max_output_bytes must be positive")

    with pytest.raises(TypeError, match="max_output_bytes must be positive"):
        call_with_optional_kwargs(
            factory,
            optional_kwargs={"max_output_bytes": 123},
        )

    assert calls == [123]


def test_batch_runner_preflight_groups_routes_and_reports_per_label_failures() -> None:
    reset_fakes()

    route_a = make_route("host-a")
    route_b = make_route("host-b")
    PreflightAdapter.fail_hosts = {"host-b"}
    requests = (
        ExecutionRequest(
            label="alpha",
            route=route_a,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
        ExecutionRequest(
            label="beta",
            route=route_a,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "b")),
        ),
        ExecutionRequest(
            label="gamma",
            route=route_b,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "c")),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    failures = runner.preflight(requests)

    assert failures == {"gamma": "preflight failed for host-b"}
    assert PreflightAdapter.preflight_calls == [
        ("host-a", ("echo", "a")),
        ("host-a", ("echo", "b")),
        ("host-b", ("echo", "c")),
    ]
    assert FakeConnector.calls == [route_a, route_b]


def test_batch_runner_preflight_maps_route_open_failures_to_all_labels() -> None:
    reset_fakes()

    route = make_route("host-a")
    FakeConnector.fail_hosts = {"host-a"}
    requests = (
        ExecutionRequest(
            label="alpha",
            route=route,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
        ExecutionRequest(
            label="beta",
            route=route,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "b")),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    failures = runner.preflight(requests)

    assert failures == {
        "alpha": "failed to open route host-a",
        "beta": "failed to open route host-a",
    }
    assert PreflightAdapter.preflight_calls == []


def test_batch_runner_start_runs_job_preflight_by_default() -> None:
    reset_fakes()

    route = make_route("host-a")
    requests = (
        ExecutionRequest(
            label="alpha",
            route=route,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    runner.start(requests)

    assert FakeJobRunner.start_preflight_flags == [True]


def test_batch_runner_start_can_skip_job_preflight() -> None:
    reset_fakes()

    route = make_route("host-a")
    requests = (
        ExecutionRequest(
            label="alpha",
            route=route,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    runner.start(requests, preflight=False)

    assert FakeJobRunner.start_preflight_flags == [False]


def test_batch_runner_start_preserves_legacy_job_runner_signature() -> None:
    reset_fakes()

    route = make_route("host-a")
    requests = (
        ExecutionRequest(
            label="alpha",
            route=route,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=LegacyFakeJobRunner,
    )

    handle = runner.start(requests)

    assert handle.entries[0].label == "alpha"
    assert FakeJobRunner.start_calls[0][2] == ("echo", "a")


@pytest.mark.parametrize(
    "job_runner_cls",
    (LegacyFakeJobRunner, KwargsLegacyFakeJobRunner),
)
def test_batch_runner_supervision_preserves_legacy_start_hook_compatibility(
    monkeypatch,
    tmp_path: Path,
    job_runner_cls,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        lambda *args, **kwargs: None,
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=job_runner_cls,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            auto_start_guardian=False,
            mode="required",
        ),
    )
    try:
        record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
        assert record.remote_registry["start_confirmed"] is True
        assert record.remote_registry["remote_watchdog_enabled"] is True
        assert record.remote_registry["remote_unregister_required"] is True
        assert "runner_start_never_dispatched" not in record.remote_registry
        assert FakeJobRunner.start_calls[0][2] == ("echo", "a")
    finally:
        runner.forget(handle.batch_id)


@pytest.mark.parametrize(
    "job_runner_cls",
    (LegacyFakeJobRunner, KwargsLegacyFakeJobRunner),
)
def test_batch_runner_legacy_start_propagates_ambiguous_watchdog_publication(
    monkeypatch,
    tmp_path: Path,
    job_runner_cls,
) -> None:
    reset_fakes()
    generated_ids = iter(("a" * 32, "b" * 32))
    monkeypatch.setattr(batch_module, "build_job_id", lambda: next(generated_ids))
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        lambda *args, **kwargs: None,
    )

    class MissingPublicationAcknowledgementSession(WatchdogFakeSession):
        mkdir_calls: list[str] = []
        uploads: dict[str, tuple[str, object]] = {}
        exec_history: list[str] = []

        def exec(self, command: str, **kwargs) -> CommandResult:
            if (
                "create_only=0;" in command
                and "WIRESTRIDE_LEASE_PUBLISHED_V1=" in command
            ):
                self.__class__.exec_history.append(command)
                return FakeSession.exec(self, command, **kwargs)
            return super().exec(command, **kwargs)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=MissingPublicationAcknowledgementSession,
        job_runner_cls=job_runner_cls,
    )

    with pytest.raises(
        RemoteStateError,
        match="acknowledgement is missing or malformed",
    ):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="best_effort",
            ),
        )

    record = GuardianJournal(tmp_path).get_job("a" * 32, "alpha")
    assert record.state is SupervisionState.COLLECTED
    assert record.remote_registry["remote_publish_attempted"] is True
    assert record.remote_registry["remote_publish_confirmed"] is False
    assert record.remote_registry["remote_unregister_required"] is False
    assert record.remote_registry["terminal_group_verified"] is True
    assert FakeJobRunner.stop_calls == ["alpha-" + ("b" * 32)]
    assert runner.last_supervision_status is None
    assert sum(
        "matching_row_validated=0;" in command
        for command in MissingPublicationAcknowledgementSession.exec_history
    ) == 1


def test_batch_runner_start_skip_preflight_uses_noop_adapter_for_legacy_job_runner() -> None:
    reset_fakes()

    route = make_route("host-a")
    PreflightAdapter.fail_hosts = {"host-a"}
    requests = (
        ExecutionRequest(
            label="alpha",
            route=route,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=LegacyFakeJobRunner,
    )

    runner.start(requests, preflight=False)

    assert PreflightAdapter.preflight_calls == []


def test_batch_runner_start_skip_preflight_uses_noop_adapter_for_kwargs_legacy_job_runner() -> None:
    reset_fakes()

    route = make_route("host-a")
    requests = (
        ExecutionRequest(
            label="alpha",
            route=route,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=KwargsLegacyFakeJobRunner,
    )

    runner.start(requests, preflight=False)

    assert FakeJobRunner.start_adapter_types == [PreflightAdapter]
    assert PreflightAdapter.preflight_calls == []


def test_batch_runner_start_skip_preflight_preserves_adapter_for_kwargs_aware_job_runner() -> None:
    reset_fakes()

    route = make_route("host-a")
    requests = (
        ExecutionRequest(
            label="script",
            route=route,
            adapter=ScriptAdapter(),
            spec=ScriptSpec(content="echo ok"),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=KwargsAwareFakeJobRunner,
    )

    runner.start(requests, preflight=False)

    assert FakeJobRunner.start_adapter_types == [ScriptAdapter]
    assert FakeJobRunner.start_preflight_flags == [False]


def test_batch_runner_start_skip_preflight_supports_slotted_job_runner() -> None:
    reset_fakes()

    route = make_route("host-a")
    requests = (
        ExecutionRequest(
            label="alpha",
            route=route,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=SlottedPreflightJobRunner,
    )

    runner.start(requests, preflight=False)

    assert SlottedPreflightJobRunner.start_preflight_flags == [False]


def test_batch_runner_start_skip_preflight_preserves_adapter_for_modern_job_runner() -> None:
    reset_fakes()

    route = make_route("host-a")
    requests = (
        ExecutionRequest(
            label="script",
            route=route,
            adapter=ScriptAdapter(),
            spec=ScriptSpec(content="echo ok"),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    runner.start(requests, preflight=False)

    assert FakeJobRunner.start_adapter_types == [ScriptAdapter]
    assert FakeJobRunner.start_preflight_flags == [False]


def test_batch_runner_start_skip_preflight_supports_slotted_legacy_job_runner() -> None:
    reset_fakes()

    route = make_route("host-a")
    PreflightAdapter.fail_hosts = {"host-a"}
    requests = (
        ExecutionRequest(
            label="alpha",
            route=route,
            adapter=PreflightAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=SlottedLegacyJobRunner,
    )

    handle = runner.start(requests, preflight=False)

    assert handle.entries[0].label == "alpha"
    assert PreflightAdapter.preflight_calls == []


def test_batch_runner_rejects_duplicate_labels_before_updating_start_status(monkeypatch) -> None:
    reset_fakes()
    route = make_route("host-a")
    requests = (
        ExecutionRequest(label="dup", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "a"))),
        ExecutionRequest(label="dup", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "b"))),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    sentinel_status = SupervisionStartStatus(
        requested=True,
        active=True,
        local_guardian=True,
        mode="best_effort",
        warnings=("sentinel",),
    )
    runner.last_supervision_status = sentinel_status

    def unexpected_build_job_id() -> str:
        raise AssertionError("duplicate-label validation must run before ID generation")

    monkeypatch.setattr(batch_module, "build_job_id", unexpected_build_job_id)

    with pytest.raises(RouteValidationError, match="duplicate execution request label"):
        runner.start(requests)

    assert runner.last_supervision_status is sentinel_status


def test_batch_runner_keeps_request_metadata_scoped_per_batch(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    first_batch = runner.start(
        (
            ExecutionRequest(
                label="shared",
                route=route,
                adapter=AlphaAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
        )
    )
    second_batch = runner.start(
        (
            ExecutionRequest(
                label="shared",
                route=route,
                adapter=BetaAdapter(),
                spec=CommandSpec(argv=("echo", "second")),
            ),
        )
    )

    first_result = runner.collect(first_batch, local_base_dir=tmp_path / "first")
    second_result = runner.collect(second_batch, local_base_dir=tmp_path / "second")

    assert first_result.failures == {}
    assert second_result.failures == {}
    assert FakeJobRunner.collect_calls[0][2] == "alpha-command"
    assert FakeJobRunner.collect_calls[1][2] == "beta-command"
    assert first_batch.batch_id != second_batch.batch_id


def test_batch_runner_forgets_request_context_after_collect(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=AlphaAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
        )
    )

    assert runner._lookup_request(handle, "alpha") is not None

    result = runner.collect(handle, local_base_dir=tmp_path)

    assert result.failures == {}
    assert runner._lookup_request(handle, "alpha") is None


def test_batch_runner_collect_uses_snapshot_when_registry_is_forgotten_mid_collect(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ForgetDuringCollectJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=AlphaAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
            ExecutionRequest(
                label="beta",
                route=route,
                adapter=BetaAdapter(),
                spec=CommandSpec(argv=("echo", "second")),
            ),
        )
    )
    assert all(entry.serialized_request is None for entry in handle.entries)

    ForgetDuringCollectJobRunner.owner = runner
    ForgetDuringCollectJobRunner.batch_id = handle.batch_id

    result = runner.collect(handle, local_base_dir=tmp_path)

    assert result.failures == {}
    assert [call[2] for call in FakeJobRunner.collect_calls] == ["alpha-command", "beta-command"]
    assert runner._lookup_request(handle, "alpha") is None


def test_batch_runner_stop_and_collect_uses_snapshot_when_registry_is_forgotten_mid_collect(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ForgetDuringCollectJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=AlphaAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
            ExecutionRequest(
                label="beta",
                route=route,
                adapter=BetaAdapter(),
                spec=CommandSpec(argv=("echo", "second")),
            ),
        )
    )
    assert all(entry.serialized_request is None for entry in handle.entries)

    ForgetDuringCollectJobRunner.owner = runner
    ForgetDuringCollectJobRunner.batch_id = handle.batch_id

    result = runner.stop_and_collect(handle, local_base_dir=tmp_path)

    assert result.failures == {}
    assert [call[2] for call in FakeJobRunner.collect_calls] == ["alpha-command", "beta-command"]
    assert runner._lookup_request(handle, "alpha") is None


def test_batch_runner_stop_and_collect_reverse_uses_snapshot_when_registry_is_forgotten_mid_collect(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ForgetDuringCollectJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=AlphaAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
            ExecutionRequest(
                label="beta",
                route=route,
                adapter=BetaAdapter(),
                spec=CommandSpec(argv=("echo", "second")),
            ),
        )
    )
    assert all(entry.serialized_request is None for entry in handle.entries)

    ForgetDuringCollectJobRunner.owner = runner
    ForgetDuringCollectJobRunner.batch_id = handle.batch_id

    result = runner.stop_and_collect(handle, local_base_dir=tmp_path, entry_order="reverse")

    assert result.failures == {}
    assert [call[2] for call in FakeJobRunner.collect_calls] == ["beta-command", "alpha-command"]
    assert runner._lookup_request(handle, "alpha") is None


def test_batch_runner_preserves_request_context_after_failed_collect_retry(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FailingOnceCollectJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=AlphaAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
        )
    )
    assert handle.entries[0].serialized_request is None

    failed = runner.collect(handle, local_base_dir=tmp_path / "failed")
    retried = runner.collect(handle, local_base_dir=tmp_path / "retried")

    assert failed.results == {}
    assert failed.failures == {"alpha": "transient collect failure"}
    assert retried.failures == {}
    assert set(retried.results) == {"alpha"}
    assert FakeJobRunner.collect_calls[-1][2] == "alpha-command"
    assert runner._lookup_request(handle, "alpha") is None


def test_batch_runner_preserves_request_context_after_failed_stop_and_collect_retry(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FailingOnceCollectJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=AlphaAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
        )
    )
    assert handle.entries[0].serialized_request is None

    failed = runner.stop_and_collect(handle, local_base_dir=tmp_path / "failed")
    retried = runner.stop_and_collect(handle, local_base_dir=tmp_path / "retried")

    assert failed.results == {}
    assert failed.failures == {"alpha": "transient collect failure"}
    assert retried.failures == {}
    assert set(retried.results) == {"alpha"}
    assert FakeJobRunner.collect_calls[-1][2] == "alpha-command"
    assert runner._lookup_request(handle, "alpha") is None


def test_batch_runner_defers_cleanup_until_entire_collect_succeeds(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FailingOnceBetaCollectJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
            ExecutionRequest(
                label="beta",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "beta")),
            ),
        )
    )

    failed = runner.collect(handle, local_base_dir=tmp_path / "failed")

    assert set(failed.results) == {"alpha"}
    assert failed.failures == {"beta": "transient beta collect failure"}
    assert FakeJobRunner.collect_calls[0][3] is False
    assert FakeJobRunner.cleanup_calls == []

    retried = runner.collect(handle, local_base_dir=tmp_path / "retried")

    assert FakeJobRunner.cleanup_calls == [entry.job_handle.job_id for entry in handle.entries]
    assert retried.failures == {}
    assert set(retried.results) == {"alpha", "beta"}
    assert runner._lookup_request(handle, "alpha") is None


def test_batch_runner_invokes_adapter_cleanup_before_workdir_cleanup(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    result = runner.collect(handle, local_base_dir=tmp_path)

    job_id = handle.entries[0].job_handle.job_id
    assert result.failures == {}
    assert CleanupRecordingAdapter.cleanup_calls == [(job_id, handle.entries[0].job_handle.artifact_manifest)]
    assert FakeJobRunner.cleanup_calls == [job_id]


def test_batch_cleanup_can_preserve_external_artifacts_after_copy_failure() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    failures = runner.cleanup(handle, cleanup_artifacts=False, finalize=True)

    job_id = handle.entries[0].job_handle.job_id
    assert failures == {}
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == [job_id]
    assert FakeJobRunner.cleanup_artifact_flags == [False]
    assert runner._lookup_request(handle, "alpha") is None


def test_batch_cleanup_planned_start_failure_uses_runner_planned_cleanup() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=UnknownJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    failures = runner._cleanup_planned_start_failures(handle)

    job_id = handle.entries[0].job_handle.job_id
    assert failures == {}
    assert FakeJobRunner.verify_planned_calls == [job_id]
    assert FakeJobRunner.cleanup_planned_calls == [job_id]
    assert FakeJobRunner.cleanup_calls == [job_id]
    assert FakeJobRunner.cleanup_artifact_flags == [False]
    assert runner._lookup_request(handle, "alpha") is None


def test_batch_cleanup_planned_start_failure_uses_runner_fallback_when_identity_missing() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=MissingIdentityPlannedCleanupJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    failures = runner._cleanup_planned_start_failures(handle)

    job_id = handle.entries[0].job_handle.job_id
    assert failures == {}
    assert FakeJobRunner.verify_planned_calls == [job_id]
    assert FakeJobRunner.cleanup_planned_calls == [job_id]
    assert FakeJobRunner.cleanup_calls == []
    assert runner._lookup_request(handle, "alpha") is None


def test_batch_collect_cleanup_failure_preserves_context_for_retry(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=FailsOnceCleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    result = runner.collect(handle, local_base_dir=tmp_path)

    job_id = handle.entries[0].job_handle.job_id
    assert result.results == {}
    assert result.failures == {"alpha": "artifact cleanup failed"}
    assert FailsOnceCleanupRecordingAdapter.cleanup_calls == [job_id]
    assert FakeJobRunner.cleanup_calls == []
    assert runner._lookup_request(handle, "alpha") is not None

    cleanup_failures = runner.cleanup(handle)

    assert cleanup_failures == {}
    assert FailsOnceCleanupRecordingAdapter.cleanup_calls == [job_id, job_id]
    assert FakeJobRunner.cleanup_calls == [job_id]
    assert runner._lookup_request(handle, "alpha") is None


def test_batch_collect_workdir_cleanup_failure_does_not_repeat_artifact_cleanup(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FailingOnceCleanupJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    result = runner.collect(handle, local_base_dir=tmp_path)

    job_id = handle.entries[0].job_handle.job_id
    assert result.results == {}
    assert result.failures == {"alpha": "workdir cleanup failed"}
    assert CleanupRecordingAdapter.cleanup_calls == [(job_id, handle.entries[0].job_handle.artifact_manifest)]
    assert FakeJobRunner.cleanup_calls == [job_id]
    assert runner._lookup_request(handle, "alpha") is not None

    cleanup_failures = runner.cleanup(handle)

    assert cleanup_failures == {}
    assert CleanupRecordingAdapter.cleanup_calls == [(job_id, handle.entries[0].job_handle.artifact_manifest)]
    assert FakeJobRunner.cleanup_calls == [job_id, job_id]
    assert runner._lookup_request(handle, "alpha") is None


@pytest.mark.parametrize("operation", ["cleanup", "collect", "stop_and_collect"])
@pytest.mark.parametrize("failure", ["interrupt", "close"])
def test_batch_cleanup_retry_skips_only_confirmed_workdir_removals(
    tmp_path: Path, operation: str, failure: str,
) -> None:
    reset_fakes()
    removed = []
    fault_pending = True

    class CleanupSession(FakeSession):
        def __exit__(self, *args):
            nonlocal fault_pending
            super().__exit__(*args)
            if failure == "close" and fault_pending and removed:
                fault_pending = False
                raise OSError("cleanup session close failed")

    class CleanupRunner(FakeJobRunner):
        def verify_cleanup_identity(self, handle):
            if handle.job_id in removed:
                raise JobIdentityError("workdir already removed")

        def cleanup(self, handle, *, cleanup_artifacts=True):
            nonlocal fault_pending
            if failure == "interrupt" and fault_pending and removed:
                fault_pending = False
                raise KeyboardInterrupt
            removed.append(handle.job_id)

    runner = BatchRunner(connector_cls=FakeConnector, session_cls=CleanupSession, job_runner_cls=CleanupRunner)
    route = make_route("host-a")
    requests = tuple(
        ExecutionRequest(label=label, route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("id",), sudo=True))
        for label in ("first", "second")
    )
    handle = runner.start(requests)
    first, second = handle.entries
    kwargs = {} if operation == "cleanup" else {"local_base_dir": tmp_path}
    if failure == "interrupt":
        with pytest.raises(KeyboardInterrupt):
            getattr(runner, operation)(handle, **kwargs)
        assert removed == [first.job_handle.job_id]
        assert runner._lookup_request(handle, "second") is not None
    else:
        result = getattr(runner, operation)(handle, **kwargs)
        failures = result if operation == "cleanup" else result.failures
        assert failures == {label: "cleanup session close failed" for label in ("first", "second")}
        assert runner._lookup_request(handle, "second") is None

    assert runner._lookup_request(handle, "first") is None
    changed = replace(first, job_handle=replace(first.job_handle, job_token="different-job"))
    assert "first" in runner.cleanup(replace(handle, entries=(changed,)))
    FakeConnector.calls.clear()
    assert runner.cleanup(handle) == {}
    assert FakeConnector.calls == ([route] if failure == "interrupt" else [])
    assert removed == [first.job_handle.job_id, second.job_handle.job_id]
    assert runner._lookup_request(handle, "second") is None
    assert not runner.forget(handle.batch_id)


@pytest.mark.parametrize("first_error", [KeyboardInterrupt, OSError])
def test_restored_cleanup_retries_preserve_confirmed_work_across_failures(first_error) -> None:
    reset_fakes()
    route = make_route("host-a")
    requests = tuple(
        ExecutionRequest(label=label, route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("true",)))
        for label in ("first", "second")
    )
    starter = BatchRunner(connector_cls=FakeConnector, session_cls=FakeSession, job_runner_cls=FakeJobRunner)
    handle = BatchHandle.from_dict(starter.start(requests).to_resume_dict(include_secrets=True))
    removed = []
    errors = [first_error, OSError]

    class CleanupRunner(FakeJobRunner):
        def verify_cleanup_identity(self, handle):
            if handle.job_id in removed:
                raise JobIdentityError("workdir already removed")

        def cleanup(self, handle, *, cleanup_artifacts=True):
            if removed and errors:
                raise errors.pop(0)("cleanup interrupted")
            removed.append(handle.job_id)

    runner = BatchRunner(connector_cls=FakeConnector, session_cls=FakeSession, job_runner_cls=CleanupRunner)
    if first_error is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt):
            runner.cleanup(handle)
    else:
        assert runner.cleanup(handle) == {"second": "cleanup interrupted"}
    assert runner.cleanup(handle) == {"second": "cleanup interrupted"}
    assert runner.cleanup(handle) == {}
    assert removed == [entry.job_handle.job_id for entry in handle.entries]
    assert not runner.forget(handle.batch_id)


def test_restored_batch_cleanup_marker_survives_without_retained_context(tmp_path: Path) -> None:
    reset_fakes()
    try:
        BatchRunner.register_adapter_resume(
            CleanupRecordingAdapter,
            adapter_key="cleanup-recording-command",
            spec_cls=CommandSpec,
        )
    except RouteValidationError as exc:
        if "already registered" not in str(exc):
            raise

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )
    restored_handle = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    restored = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FailingOnceCleanupJobRunner,
        max_retained_batches=0,
    )

    first_failures = restored.cleanup(restored_handle)

    job_id = restored_handle.entries[0].job_handle.job_id
    assert first_failures == {"alpha": "workdir cleanup failed"}
    assert CleanupRecordingAdapter.cleanup_calls == [(job_id, ())]
    assert restored._artifact_cleanup_registry[restored_handle.batch_id] == {"alpha"}
    restored._prune_retained_batch_contexts()
    assert restored._artifact_cleanup_registry[restored_handle.batch_id] == {"alpha"}

    second_failures = restored.cleanup(restored_handle)

    assert second_failures == {}
    assert CleanupRecordingAdapter.cleanup_calls == [(job_id, ())]
    assert FakeJobRunner.cleanup_calls == [job_id, job_id]


def test_batch_collect_seeds_trusted_context_before_external_workdir_cleanup(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=InstanceCleanupTrustedContextRequiredJobRunner,
    )
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=spec,
            ),
        )
    )

    result = runner.collect(handle, local_base_dir=tmp_path)

    assert result.failures == {}
    assert FakeJobRunner.cleanup_calls == [handle.entries[0].job_handle.job_id]


def test_batch_start_rollback_seeds_trusted_context_before_external_workdir_cleanup() -> None:
    reset_fakes()

    route = make_route("host-a")
    FakeJobRunner.fail_on_argv = ("fail",)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=InstanceCleanupTrustedContextRequiredJobRunner,
    )
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    with pytest.raises(RuntimeError) as exc_info:
        runner.start(
            (
                ExecutionRequest(label="alpha", route=route, adapter=TcpdumpAdapter(), spec=spec),
                ExecutionRequest(
                    label="failed",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("fail",)),
                ),
            )
        )

    assert "failed to start" in str(exc_info.value)
    assert "cleanup was incomplete" not in str(exc_info.value)
    assert len(FakeJobRunner.cleanup_calls) == 1


def test_batch_cleanup_uses_start_manifest_when_handle_manifest_is_forged() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )
    entry = handle.entries[0]
    forged_job_handle = replace(
        entry.job_handle,
        artifact_manifest=(ArtifactSpec(name="out", remote_path="/tmp/secret/out.txt"),),
    )
    forged_handle = BatchHandle(
        entries=(replace(entry, job_handle=forged_job_handle),),
        batch_id=handle.batch_id,
    )

    failures = runner.cleanup(forged_handle)

    assert failures == {}
    assert CleanupRecordingAdapter.cleanup_calls == [(entry.job_handle.job_id, entry.job_handle.artifact_manifest)]
    assert FakeJobRunner.cleanup_calls == [entry.job_handle.job_id]


@pytest.mark.parametrize(
    ("remote_path_template", "message"),
        (
            ("{workdir}/.wirestride-private/job.identity", "runner lifecycle"),
            ("/etc/passwd", "external"),
        ),
)
def test_restored_batch_cleanup_rejects_forged_handle_manifest_before_runner_cleanup(
    remote_path_template: str,
    message: str,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )
    entry = handle.entries[0]
    remote_path = remote_path_template.format(workdir=entry.job_handle.remote_workdir)
    forged_job_handle = replace(
        entry.job_handle,
        artifact_manifest=(ArtifactSpec(name="forged", remote_path=remote_path),),
    )
    restored = BatchHandle.from_dict(
        BatchHandle(
            entries=(replace(entry, job_handle=forged_job_handle),),
            batch_id=handle.batch_id,
        ).to_resume_dict(include_secrets=True)
    )
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    failures = collector.cleanup(restored)

    assert message in failures["alpha"]
    assert FakeJobRunner.cleanup_calls == []


def test_batch_runner_deferred_cleanup_keeps_context_until_cleanup(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    result = runner.collect(handle, local_base_dir=tmp_path, cleanup_on_success=False)
    cleanup_failures = runner.cleanup(handle)

    job_id = handle.entries[0].job_handle.job_id
    assert result.failures == {}
    assert runner._lookup_request(handle, "alpha") is None
    assert cleanup_failures == {}
    assert CleanupRecordingAdapter.cleanup_calls == [(job_id, handle.entries[0].job_handle.artifact_manifest)]


def test_batch_cleanup_validates_handle_before_adapter_cleanup() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )
    entry = handle.entries[0]
    forged_job_handle = replace(entry.job_handle, remote_workdir="/tmp/other/alpha")
    forged_handle = BatchHandle(
        entries=(replace(entry, job_handle=forged_job_handle),),
        batch_id=handle.batch_id,
    )

    failures = runner.cleanup(forged_handle)

    assert "remote_workdir" in failures["alpha"]
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == []


def test_batch_cleanup_requires_identity_before_adapter_cleanup() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )
    entry = handle.entries[0]
    real_like_handle = replace(
        entry.job_handle,
        identity_path=f"{entry.job_handle.remote_workdir}/job.identity",
        payload_path=f"{entry.job_handle.remote_workdir}/payload.sh",
        job_token="secret-token",
    )
    real_like_batch = BatchHandle(entries=(replace(entry, job_handle=real_like_handle),), batch_id=handle.batch_id)
    redacted = BatchHandle.from_dict(real_like_batch.to_dict(include_secrets=False))

    failures = runner.cleanup(redacted)

    assert "identity token" in failures["alpha"]
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == []


def test_batch_cleanup_verifies_remote_identity_before_adapter_cleanup() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=IdentityMismatchStatusJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    failures = runner.cleanup(handle)

    assert "identity could not be verified" in failures["alpha"]
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == []


def test_batch_cleanup_rejects_running_job_before_adapter_cleanup() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=RunningJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    failures = runner.cleanup(handle)

    assert "still running" in failures["alpha"]
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == []


def test_batch_cleanup_rejects_protocol_incompatibility_before_all_destructive_actions() -> None:
    reset_fakes()

    class RecordingSupervisor:
        collected: list[str] = []
        failed: list[tuple[str, str]] = []

        def mark_collected(self, entry, *, session) -> bool:
            del session
            self.collected.append(entry.label)
            return True

        def mark_cleanup_failed(self, entry, *, error: str) -> None:
            self.failed.append((entry.label, error))

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ProtocolIncompatibleCleanupJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )
    supervisor = RecordingSupervisor()
    runner._remember_batch_supervision(handle.batch_id, supervisor)

    failures = runner.cleanup(handle)

    assert "PID/start-time identity protocol" in failures["alpha"]
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert supervisor.collected == []
    assert supervisor.failed == [("alpha", failures["alpha"])]
    assert FakeJobRunner.cleanup_calls == []
    assert runner._lookup_request(handle, "alpha") is not None


def test_batch_cleanup_rejects_other_unknown_status_before_destructive_actions() -> None:
    reset_fakes()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=UnknownJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    failures = runner.cleanup(handle)

    assert "terminal state could not be verified" in failures["alpha"]
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == []
    assert runner._lookup_request(handle, "alpha") is not None


def test_batch_cleanup_rejects_command_only_external_context_after_retained_context_is_forgotten() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    remote_output_dir="/tmp/recording/RCD",
                    sudo=True,
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    runner.forget(handle.batch_id)

    failures = runner.cleanup(handle)

    assert "requires live start context" in failures["capture"]
    assert FakeJobRunner.cleanup_calls == []


def test_restored_batch_stop_rejects_command_only_external_capture_without_live_context() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    remote_output_dir="/tmp/recording/RCD",
                    sudo=True,
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(connector_cls=FakeConnector, session_cls=FakeSession, job_runner_cls=FakeJobRunner)

    failures = collector.stop(restored)

    assert "uses detached SUDO_COMMAND_ONLY with sudo=True" in failures["capture"]
    assert FakeJobRunner.stop_calls == []


def test_batch_stop_fails_closed_when_privileged_context_command_rebuild_fails() -> None:
    reset_fakes()

    route = make_route("host-a")
    adapter = RebuildFailingElevatingCommandAdapter()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=RetainedContextStopJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="elevated",
                route=route,
                adapter=adapter,
                spec=CommandSpec(argv=("sleep", "30")),
            ),
        )
    )
    adapter.fail_build = True

    failures = runner.stop(handle)

    assert handle.entries[0].job_handle.requires_privileged_stop_context is True
    assert "requires live start context for privileged stop" in failures["elevated"]
    assert RetainedContextStopJobRunner.stop_commands == []


def test_restored_batch_stop_allows_unprivileged_tcpdump_without_live_context() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(connector_cls=FakeConnector, session_cls=FakeSession, job_runner_cls=FakeJobRunner)

    failures = collector.stop(restored)

    assert failures == {}
    assert FakeJobRunner.stop_calls == [handle.entries[0].job_handle.job_id]


def test_restored_batch_stop_preflight_continues_after_legacy_command_failure() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
            ExecutionRequest(
                label="legacy",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("sleep", "30")),
            ),
        )
    )
    resume_data = handle.to_resume_dict(include_secrets=True)
    for entry in resume_data["entries"]:
        if entry["label"] == "legacy":
            entry["job_handle"].pop("requires_privileged_stop_context")
            break
    restored = type(handle).from_dict(resume_data)
    collector = BatchRunner(connector_cls=FakeConnector, session_cls=FakeSession, job_runner_cls=FakeJobRunner)

    failures = collector.stop(restored)

    assert "requires live start context for restored stop" in failures["legacy"]
    capture_entry = next(entry for entry in handle.entries if entry.label == "capture")
    assert FakeJobRunner.stop_calls == [capture_entry.job_handle.job_id]


def test_restored_batch_stop_and_collect_allows_unprivileged_tcpdump_without_live_context(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(connector_cls=FakeConnector, session_cls=FakeSession, job_runner_cls=FakeJobRunner)

    result = collector.stop_and_collect(restored, local_base_dir=tmp_path)

    assert result.failures == {}
    assert tuple(result.results) == ("capture",)
    assert FakeJobRunner.stop_calls == [handle.entries[0].job_handle.job_id]
    assert FakeJobRunner.wait_calls[0][0] == handle.entries[0].job_handle.job_id
    assert FakeJobRunner.collect_calls[0][2] == "tcpdump"


def test_restored_batch_stop_uses_registered_capture_adapter_for_payload_check() -> None:
    reset_fakes()

    BatchRunner.register_adapter_resume(
        CustomPayloadTcpdumpAdapter,
        adapter_key="custom-payload-tcpdump",
        spec_cls=TcpdumpSpec,
    )
    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=CustomPayloadTcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    payload_path, expected_payload = _restored_tcpdump_payload(entry, CustomPayloadTcpdumpAdapter(), action="stop")

    class PayloadStopSession(FakeSession):
        payloads: dict[str, str] = {payload_path: expected_payload}

        def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
            del max_bytes, timeout
            return self.__class__.payloads[remote_path]

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=PayloadStopSession,
    )

    failures = collector.stop(restored)

    assert failures == {}


def test_restored_batch_stop_rejects_registered_capture_adapter_payload_mismatch() -> None:
    reset_fakes()

    class MismatchCustomPayloadTcpdumpAdapter(CustomPayloadTcpdumpAdapter):
        pass

    BatchRunner.register_adapter_resume(
        MismatchCustomPayloadTcpdumpAdapter,
        adapter_key="custom-payload-tcpdump-mismatch",
        spec_cls=TcpdumpSpec,
    )
    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=MismatchCustomPayloadTcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    payload_path, mismatched_payload = _restored_tcpdump_payload(entry, TcpdumpAdapter(), action="stop")

    class PayloadMismatchStopSession(FakeSession):
        payloads: dict[str, str] = {payload_path: mismatched_payload}

        def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
            del max_bytes, timeout
            return self.__class__.payloads[remote_path]

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=PayloadMismatchStopSession,
    )

    failures = collector.stop(restored)

    assert "remote payload" in failures["capture"]
    assert FakeJobRunner.stop_calls == []


def test_restored_batch_stop_and_collect_allows_privilege_drop_stop_after_restart(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = collector.stop_and_collect(restored, local_base_dir=tmp_path)

    assert result.failures == {}
    assert tuple(result.results) == ("capture",)
    assert FakeJobRunner.stop_calls == [handle.entries[0].job_handle.job_id]
    assert FakeJobRunner.wait_calls[0][0] == handle.entries[0].job_handle.job_id
    assert FakeJobRunner.collect_calls[0][2] == "tcpdump"


def test_restored_batch_stop_and_collect_rejects_forged_payload_before_wait(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="eth0",
        capture_filter="tcp",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
        privilege_drop_user="hopper",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start((ExecutionRequest(label="capture", route=route, adapter=adapter, spec=spec),))
    original_restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    entry = original_restored.entries[0]
    payload_path, expected_payload = _restored_tcpdump_payload(entry, adapter, action="stop")

    forged_data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        serialized = forged_data["entries"][0].get(request_key)
        if serialized is not None:
            serialized["spec"]["capture_filter"] = "icmp"
    forged_restored = type(handle).from_dict(forged_data)

    class RecordingHarvestTcpdumpSession(HarvestTcpdumpSession):
        download_artifact_args: list[tuple[tuple[ArtifactSpec, ...], Path]] = []

        def download_artifacts(self, artifacts, local_dir: Path, **kwargs):
            del kwargs
            self.__class__.download_artifact_args.append((tuple(artifacts), local_dir))
            return {}

    HarvestTcpdumpSession.payloads = {payload_path: expected_payload}
    HarvestTcpdumpSession.commands = []
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=RecordingHarvestTcpdumpSession,
        job_runner_cls=JobRunner,
    )

    result = collector.stop_and_collect(forged_restored, local_base_dir=tmp_path)

    assert result.results == {}
    assert "remote payload" in result.failures["capture"]
    assert not any("runner.sh stop" in command for command in HarvestTcpdumpSession.commands)
    assert not any("runner.sh status" in command for command in HarvestTcpdumpSession.commands)
    assert RecordingHarvestTcpdumpSession.download_artifact_args == []


def test_restored_batch_stop_rejects_serialized_privilege_drop_stop_forgery() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        if request_key not in data["entries"][0]:
            continue
        data["entries"][0][request_key]["spec"]["privilege_drop_user"] = "other"
    restored = type(handle).from_dict(data)
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    failures = collector.stop(restored)

    assert "must equal the SSH connection user" in failures["capture"]
    assert FakeJobRunner.stop_calls == []


def test_restored_batch_stop_rejects_serialized_privilege_drop_stop_downgrade_forgery() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        serialized_request = data["entries"][0].get(request_key)
        if serialized_request is None:
            continue
        spec = serialized_request["spec"]
        spec["sudo"] = False
        spec.pop("privilege_drop_user", None)
        spec.pop("strategy", None)
    restored = type(handle).from_dict(data)
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    failures = collector.stop(restored)

    assert "requires live start context to verify tcpdump privilege-drop stop semantics" in (
        failures["capture"]
    )
    assert FakeJobRunner.stop_calls == []


def test_restored_batch_stop_and_collect_rejects_serialized_privilege_drop_stop_downgrade_forgery(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        serialized_request = data["entries"][0].get(request_key)
        if serialized_request is None:
            continue
        spec = serialized_request["spec"]
        spec["sudo"] = False
        spec.pop("privilege_drop_user", None)
        spec.pop("strategy", None)
    restored = type(handle).from_dict(data)
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = collector.stop_and_collect(restored, local_base_dir=tmp_path)

    assert result.results == {}
    assert "requires live start context to verify tcpdump privilege-drop stop semantics" in (
        result.failures["capture"]
    )
    assert FakeJobRunner.stop_calls == []
    assert FakeJobRunner.wait_calls == []
    assert FakeJobRunner.collect_calls == []


def test_restored_batch_stop_rejects_missing_drop_user_harvest_fingerprint() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        serialized_request = data["entries"][0].get(request_key)
        if serialized_request is not None:
            serialized_request.pop("harvest_fingerprint", None)
    restored = type(handle).from_dict(data)
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    failures = collector.stop(restored)

    assert "requires live start context to verify tcpdump privilege-drop stop semantics" in (
        failures["capture"]
    )
    assert FakeJobRunner.stop_calls == []


def test_restored_batch_stop_and_collect_rejects_missing_drop_user_harvest_fingerprint(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        serialized_request = data["entries"][0].get(request_key)
        if serialized_request is not None:
            serialized_request.pop("harvest_fingerprint", None)
    restored = type(handle).from_dict(data)
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = collector.stop_and_collect(restored, local_base_dir=tmp_path)

    assert result.results == {}
    assert "requires live start context to verify tcpdump privilege-drop stop semantics" in (
        result.failures["capture"]
    )
    assert FakeJobRunner.stop_calls == []
    assert FakeJobRunner.wait_calls == []
    assert FakeJobRunner.collect_calls == []


def test_restored_batch_stop_allows_old_non_drop_tcpdump_without_harvest_fingerprint() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="single",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    output_filename="capture.pcap",
                    sudo=False,
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        serialized_request = data["entries"][0].get(request_key)
        if serialized_request is not None:
            serialized_request.pop("harvest_fingerprint", None)
    restored = type(handle).from_dict(data)
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    failures = collector.stop(restored)

    assert failures == {}
    assert FakeJobRunner.stop_calls == [handle.entries[0].job_handle.job_id]


def test_restored_batch_stop_and_collect_allows_old_non_drop_tcpdump_without_harvest_fingerprint(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="single",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    output_filename="capture.pcap",
                    sudo=False,
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    for request_key in ("serialized_request", "redacted_serialized_request"):
        serialized_request = data["entries"][0].get(request_key)
        if serialized_request is not None:
            serialized_request.pop("harvest_fingerprint", None)
    restored = type(handle).from_dict(data)
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = collector.stop_and_collect(restored, local_base_dir=tmp_path)

    assert result.failures == {}
    assert tuple(result.results) == ("single",)
    assert FakeJobRunner.stop_calls == [handle.entries[0].job_handle.job_id]
    assert FakeJobRunner.wait_calls[0][0] == handle.entries[0].job_handle.job_id
    assert FakeJobRunner.collect_calls[0][2] == "tcpdump"


def test_restored_batch_stop_ignores_serialized_privilege_drop_stop_fingerprint_forgery() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    rotation_file_duration_seconds=60,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                    sudo=True,
                    privilege_drop_user="hopper",
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    entry_data = data["entries"][0]
    for request_key in ("serialized_request", "redacted_serialized_request"):
        serialized_request = entry_data.get(request_key)
        if serialized_request is None:
            continue
        serialized_request["privilege_drop_stop_fingerprint"] = {
            "tool": "tcpdump",
            "artifact_manifest": [],
            "sudo": True,
            "privilege_drop_user": "hopper",
            "route_target_user": "hopper",
            "strategy": {
                "lifecycle": ExecutionLifecycle.DETACHED.value,
                "privilege": PrivilegeStrategy.SUDO_COMMAND_ONLY.value,
            },
        }
    restored = type(handle).from_dict(data)
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    failures = collector.stop(restored)

    assert failures == {}
    assert FakeJobRunner.stop_calls == [handle.entries[0].job_handle.job_id]


def test_restored_batch_rejects_serialized_adapter_that_does_not_match_handle_tool() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    data["entries"][0]["serialized_request"] = {  # type: ignore[index]
        "adapter": "command",
        "spec": CommandSpec(argv=("true",)).to_resume_dict(include_secrets=True),
    }
    data["entries"][0].pop("redacted_serialized_request", None)  # type: ignore[index]
    restored = type(handle).from_dict(data)
    collector = BatchRunner(connector_cls=FakeConnector, session_cls=FakeSession, job_runner_cls=FakeJobRunner)

    failures = collector.stop(restored)

    assert "serialized adapter context uses 'command'" in failures["capture"]
    assert FakeJobRunner.stop_calls == []


def test_restored_batch_cleanup_rejects_sudo_lifecycle_external_capture_without_live_context() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    remote_output_dir="/tmp/recording/RCD",
                    sudo=True,
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
                    ),
                ),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    failures = collector.cleanup(restored)

    assert "requires live start context" in failures["capture"]
    assert FakeJobRunner.cleanup_calls == []


def test_batch_start_rollback_invokes_adapter_cleanup() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    FakeJobRunner.fail_on_argv = ("echo", "fail")

    with pytest.raises(RuntimeError, match="failed to start"):
        runner.start(
            (
                ExecutionRequest(
                    label="started",
                    route=route,
                    adapter=CleanupRecordingAdapter(),
                    spec=CommandSpec(
                        argv=("echo", "started"),
                        expected_artifacts=(
                            ArtifactSpec(
                                name="out",
                                remote_path="/tmp/wirestride/started-out.txt",
                            ),
                        ),
                    ),
                ),
                ExecutionRequest(
                    label="failed",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "fail")),
                ),
            )
        )

    started_job_id = FakeJobRunner.start_calls[0][3]
    assert CleanupRecordingAdapter.cleanup_calls == [
        (
            started_job_id,
            (
                ArtifactSpec(
                    name="out",
                    remote_path="/tmp/wirestride/started-out.txt",
                ),
            ),
        )
    ]
    assert FakeJobRunner.cleanup_calls == [started_job_id]


def test_batch_start_rollback_retains_workdir_when_adapter_cleanup_fails() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    FakeJobRunner.fail_on_argv = ("echo", "fail")

    with pytest.raises(RuntimeError, match="cleanup was incomplete"):
        runner.start(
            (
                ExecutionRequest(
                    label="started",
                    route=route,
                    adapter=FailingCleanupRecordingAdapter(),
                    spec=CommandSpec(argv=("echo", "started")),
                ),
                ExecutionRequest(
                    label="failed",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "fail")),
                ),
            )
        )

    started_job_id = FakeJobRunner.start_calls[0][3]
    assert FailingCleanupRecordingAdapter.cleanup_calls == [started_job_id]
    assert FakeJobRunner.cleanup_calls == []


def test_batch_planned_start_rollback_marks_supervision_after_start_failure_cleanup() -> None:
    reset_fakes()
    FailingStartFailureCleanupRecordingAdapter.cleanup_calls = []

    class RecordingSupervisor:
        collected: list[str] = []
        failed: list[tuple[str, str]] = []

        def mark_collected(self, entry, *, session) -> bool:
            del session
            self.collected.append(entry.label)
            return True

        def mark_cleanup_failed(self, entry, *, error: str) -> None:
            self.failed.append((entry.label, error))

    route = make_route("host-a")
    job_id = "planned-cleanup-fail"
    handle = JobHandle(
        job_id=job_id,
        route=route,
        tool="failing-start-failure-cleanup-command",
        remote_workdir=f"/tmp/wirestride/{job_id}",
        pid_path=f"/tmp/wirestride/{job_id}/job.pid",
        child_pid_path=f"/tmp/wirestride/{job_id}/child.pid",
        exit_path=f"/tmp/wirestride/{job_id}/job.exit",
        stdout_path=f"/tmp/wirestride/{job_id}/stdout.log",
        stderr_path=f"/tmp/wirestride/{job_id}/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(ArtifactSpec(name="external", remote_path=f"/tmp/external/{job_id}.pcap"),),
        job_token=f"{job_id}-token",
    )
    entry = ExecutionHandle(
        label="capture",
        job_handle=handle,
        local_dir_name="capture",
    )
    request = ExecutionRequest(
        label="capture",
        route=route,
        adapter=FailingStartFailureCleanupRecordingAdapter(),
        spec=CommandSpec(argv=("true",)),
    )
    supervisor = RecordingSupervisor()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    failures = runner._cleanup_started_entries(
        (entry,),
        request_context={"capture": request},
        supervisor=supervisor,
        confirmed_started_labels=set(),
    )

    assert "start-failure artifact cleanup failed" in failures["capture"]
    assert FakeJobRunner.verify_planned_calls == [job_id]
    assert FailingStartFailureCleanupRecordingAdapter.cleanup_calls == [job_id]
    assert supervisor.collected == []
    assert supervisor.failed == [("capture", "start-failure artifact cleanup failed")]
    assert FakeJobRunner.cleanup_calls == [job_id]
    assert FakeJobRunner.cleanup_artifact_flags == [False]
    assert FakeJobRunner.cleanup_planned_calls == [job_id]


def test_batch_planned_start_rollback_cleans_workdir_when_tcpdump_cleanup_fails() -> None:
    reset_fakes()

    class RecordingExecSession(FakeSession):
        exec_history: list[str] = []

        def exec(self, command: str, **kwargs) -> CommandResult:
            self.__class__.exec_history.append(command)
            return super().exec(command, **kwargs)

    class RecordingSupervisor:
        collected: list[str] = []
        failed: list[tuple[str, str]] = []

        def mark_collected(self, entry, *, session) -> bool:
            del session
            self.collected.append(entry.label)
            return True

        def mark_cleanup_failed(self, entry, *, error: str) -> None:
            self.failed.append((entry.label, error))

    route = make_route("host-a")
    job_id = "planned-tcpdump-cleanup-fail"
    remote_workdir = f"/tmp/wirestride/{job_id}"
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        sudo=True,
    )
    adapter = FailingStartFailureCleanupTcpdumpAdapter()
    handle = JobHandle(
        job_id=job_id,
        route=route,
        tool="tcpdump",
        remote_workdir=remote_workdir,
        pid_path=f"{remote_workdir}/job.pid",
        child_pid_path=f"{remote_workdir}/child.pid",
        exit_path=f"{remote_workdir}/job.exit",
        stdout_path=f"{remote_workdir}/stdout.log",
        stderr_path=f"{remote_workdir}/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=tuple(adapter.artifact_manifest(spec, remote_workdir)),
        job_token=f"{job_id}-token",
    )
    entry = ExecutionHandle(
        label="capture",
        job_handle=handle,
        local_dir_name="capture",
    )
    request = ExecutionRequest(
        label="capture",
        route=route,
        adapter=adapter,
        spec=spec,
    )
    supervisor = RecordingSupervisor()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=RecordingExecSession,
        job_runner_cls=FakeJobRunner,
    )

    failures = runner._cleanup_started_entries(
        (entry,),
        request_context={"capture": request},
        supervisor=supervisor,
        confirmed_started_labels=set(),
    )

    managed_job_dir = stable_remote_internal_name(
        remote_workdir,
        fallback="job",
        field_name="remote workdir",
    )
    assert "start-failure tcpdump cleanup failed" in failures["capture"]
    assert any(
        f"rm -rf -- /tmp/wirestride-captures/{managed_job_dir}/tcpdump" in command
        for command in RecordingExecSession.exec_history
    )
    assert FailingStartFailureCleanupTcpdumpAdapter.cleanup_calls == [job_id]
    assert FakeJobRunner.verify_planned_calls == [job_id]
    assert FakeJobRunner.cleanup_calls == [job_id]
    assert FakeJobRunner.cleanup_artifact_flags == [False]
    assert FakeJobRunner.cleanup_planned_calls == [job_id]
    assert supervisor.collected == []
    assert supervisor.failed == [("capture", "start-failure tcpdump cleanup failed")]


def test_batch_planned_start_rollback_reports_artifact_and_workdir_cleanup_failures() -> None:
    reset_fakes()

    class RecordingSupervisor:
        collected: list[str] = []
        failed: list[tuple[str, str]] = []

        def mark_collected(self, entry, *, session) -> bool:
            del session
            self.collected.append(entry.label)
            return True

        def mark_cleanup_failed(self, entry, *, error: str) -> None:
            self.failed.append((entry.label, error))

    route = make_route("host-a")
    job_id = "planned-double-cleanup-fail"
    handle = JobHandle(
        job_id=job_id,
        route=route,
        tool="failing-start-failure-cleanup-command",
        remote_workdir=f"/tmp/wirestride/{job_id}",
        pid_path=f"/tmp/wirestride/{job_id}/job.pid",
        child_pid_path=f"/tmp/wirestride/{job_id}/child.pid",
        exit_path=f"/tmp/wirestride/{job_id}/job.exit",
        stdout_path=f"/tmp/wirestride/{job_id}/stdout.log",
        stderr_path=f"/tmp/wirestride/{job_id}/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(ArtifactSpec(name="external", remote_path=f"/tmp/external/{job_id}.pcap"),),
        job_token=f"{job_id}-token",
    )
    entry = ExecutionHandle(
        label="capture",
        job_handle=handle,
        local_dir_name="capture",
    )
    request = ExecutionRequest(
        label="capture",
        route=route,
        adapter=FailingStartFailureCleanupRecordingAdapter(),
        spec=CommandSpec(argv=("true",)),
    )
    supervisor = RecordingSupervisor()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FailingPlannedCleanupJobRunner,
    )

    failures = runner._cleanup_started_entries(
        (entry,),
        request_context={"capture": request},
        supervisor=supervisor,
        confirmed_started_labels=set(),
    )

    failure = failures["capture"]
    assert "planned-start rollback cleanup was incomplete" in failure
    assert "start-failure artifact cleanup failed" in failure
    assert "planned workdir cleanup failed" in failure
    assert FailingStartFailureCleanupRecordingAdapter.cleanup_calls == [job_id]
    assert FakeJobRunner.verify_planned_calls == [job_id]
    assert FakeJobRunner.cleanup_planned_calls == [job_id]
    assert supervisor.collected == []
    assert supervisor.failed == [("capture", failure)]


def test_batch_runner_does_not_cleanup_nonzero_collected_results(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FailedResultJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="ok",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "ok")),
            ),
            ExecutionRequest(
                label="failed",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(
                    argv=("sh", "-c", "exit 1"),
                    expected_artifacts=(
                        ArtifactSpec(
                            name="out",
                            remote_path="/tmp/wirestride/failed-out.txt",
                        ),
                    ),
                ),
            ),
        )
    )
    failed_job_id = next(entry.job_handle.job_id for entry in handle.entries if entry.label == "failed")
    ok_job_id = next(entry.job_handle.job_id for entry in handle.entries if entry.label == "ok")
    FailedResultJobRunner.fail_job_ids = {failed_job_id}

    result = runner.collect(handle, local_base_dir=tmp_path)

    assert result.failures == {}
    assert result.results["failed"].exit_code == 1
    assert FakeJobRunner.cleanup_calls == [ok_job_id]
    assert runner._lookup_request(handle, "failed") is not None

    cleanup_failures = runner.cleanup(handle)

    assert cleanup_failures == {}
    assert FakeJobRunner.cleanup_calls == [ok_job_id, failed_job_id]
    assert CleanupRecordingAdapter.cleanup_calls == [
        (
            failed_job_id,
            (
                ArtifactSpec(
                    name="out",
                    remote_path="/tmp/wirestride/failed-out.txt",
                ),
            ),
        )
    ]


def test_batch_collect_seeds_trusted_context_for_external_capture_paths(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=TrustedContextRequiredJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    remote_output_dir="/tmp/recording/RCD",
                    sudo=True,
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )

    result = runner.collect(handle, local_base_dir=tmp_path, cleanup_on_success=False)

    assert result.failures == {}
    assert set(result.results) == {"capture"}
    entry = handle.entries[0]
    assert (entry.job_handle.job_id, entry.job_handle.job_token) in TrustedContextRequiredJobRunner.remembered_contexts


def test_restored_batch_collect_rejects_command_only_external_capture_from_serialized_handle(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    remote_output_dir="/tmp/recording/RCD",
                    sudo=True,
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(connector_cls=FakeConnector, session_cls=FakeSession, job_runner_cls=FakeJobRunner)
    result = collector.collect(restored, local_base_dir=tmp_path, cleanup_on_success=False)

    assert result.results == {}
    assert "requires live start context" in result.failures["capture"]
    assert FakeJobRunner.collect_calls == []


def test_restored_batch_collect_rejects_forged_external_manifest_from_serialized_spec(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    remote_output_dir="/tmp/recording/RCD",
                    sudo=True,
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    entry = handle.entries[0]
    forged_job_handle = replace(
        entry.job_handle,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/etc/passwd"),),
    )
    forged_handle = BatchHandle(
        entries=(replace(entry, job_handle=forged_job_handle),),
        batch_id=handle.batch_id,
    )
    restored = type(forged_handle).from_dict(forged_handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=TrustedContextRequiredJobRunner,
    )
    result = collector.collect(restored, local_base_dir=tmp_path, cleanup_on_success=False)

    assert "requires live start context" in result.failures["capture"]
    assert TrustedContextRequiredJobRunner.remembered_contexts == {}


def test_restored_batch_stop_and_collect_rejects_external_serialized_spec_with_runner_owned_manifest(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    remote_output_dir="/tmp/recording/RCD",
                    sudo=True,
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    entry = handle.entries[0]
    forged_job_handle = replace(
        entry.job_handle,
        artifact_manifest=(
            ArtifactSpec(
                name="capture",
                remote_path=f"{entry.job_handle.remote_workdir}/capture.pcap",
            ),
        ),
    )
    forged_handle = BatchHandle(
        entries=(replace(entry, job_handle=forged_job_handle),),
        batch_id=handle.batch_id,
    )
    restored = type(forged_handle).from_dict(forged_handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(connector_cls=FakeConnector, session_cls=FakeSession, job_runner_cls=FakeJobRunner)

    result = collector.stop_and_collect(restored, local_base_dir=tmp_path)

    assert "uses detached SUDO_COMMAND_ONLY with sudo=True" in result.failures["capture"]
    assert FakeJobRunner.stop_calls == []
    assert FakeJobRunner.collect_calls == []


def test_restored_batch_cleanup_rejects_forged_external_handle_manifest(tmp_path: Path) -> None:
    reset_fakes()
    try:
        BatchRunner.register_adapter_resume(
            CleanupRecordingAdapter,
            adapter_key="cleanup-recording-command",
            spec_cls=CommandSpec,
        )
    except RouteValidationError as exc:
        if "already registered" not in str(exc):
            raise

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(
                    argv=("true",),
                    expected_artifacts=(
                        ArtifactSpec(name="safe", remote_path="/tmp/wirestride/safe/out.txt"),
                    ),
                ),
            ),
        )
    )
    entry = handle.entries[0]
    forged_job_handle = replace(
        entry.job_handle,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/etc/passwd"),),
    )
    forged_handle = BatchHandle(
        entries=(replace(entry, job_handle=forged_job_handle),),
        batch_id=handle.batch_id,
    )
    restored = type(forged_handle).from_dict(forged_handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    result = collector.collect(restored, local_base_dir=tmp_path)

    assert "requires live start context" in result.failures["capture"]
    assert CleanupRecordingAdapter.cleanup_calls == []


def test_restored_batch_cleanup_rejects_forged_serialized_lifecycle_manifest() -> None:
    reset_fakes()
    try:
        BatchRunner.register_adapter_resume(
            CleanupRecordingAdapter,
            adapter_key="cleanup-recording-command",
            spec_cls=CommandSpec,
        )
    except RouteValidationError as exc:
        if "already registered" not in str(exc):
            raise

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=CommandSpec(argv=("true",)),
            ),
        )
    )
    entry = handle.entries[0]
    forged_spec = CommandSpec(
        argv=("true",),
        expected_artifacts=(
            ArtifactSpec(
                name="identity",
                remote_path=f"{entry.job_handle.remote_workdir}/.wirestride-private/job.identity",
            ),
        ),
    )
    forged_request = {
        "adapter": "cleanup-recording-command",
        "spec": forged_spec.to_resume_dict(include_secrets=True),
    }
    forged_handle = BatchHandle(
        entries=(
            replace(
                entry,
                serialized_request=forged_request,
                resume_serialized_request=forged_request,
            ),
        ),
        batch_id=handle.batch_id,
    )
    restored = type(forged_handle).from_dict(forged_handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    failures = collector.cleanup(restored)

    assert "requires live start context" in failures["capture"]
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == []


def test_restored_batch_stop_rejects_serialized_su_context_without_live_context() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    sudo=False,
                    su_user="root",
                    su_password="capture-secret",
                ),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    failures = collector.stop(restored)

    assert "requires live start context" in failures["capture"]
    assert FakeJobRunner.stop_calls == []


def test_restored_batch_stop_does_not_seed_live_context_for_legacy_sudo_lifecycle() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    sudo=True,
                ),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=TrustedStopContextRequiredJobRunner,
    )
    failures = collector.stop(restored)

    assert "requires live start context" in failures["capture"]


def test_batch_stop_rejects_retained_route_mismatch_before_using_spec() -> None:
    reset_fakes()

    original_route = make_route("host-a")
    forged_route = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="capture",
                route=original_route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("true",), sudo=True, sudo_password="sudo-secret"),
            ),
        )
    )
    entry = handle.entries[0]
    FakeConnector.calls = []
    forged_handle = BatchHandle(
        entries=(replace(entry, job_handle=replace(entry.job_handle, route=forged_route)),),
        batch_id=handle.batch_id,
    )

    failures = runner.stop(forged_handle)

    assert "route does not match retained request route" in failures["capture"]
    assert FakeConnector.calls == []
    assert FakeJobRunner.stop_contexts == []


def test_batch_collect_rejects_retained_job_identity_mismatch_before_seeding_context(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=TrustedContextRequiredJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    remote_output_dir="/tmp/recording/RCD",
                ),
            ),
        )
    )
    entry = handle.entries[0]
    forged_job_handle = replace(
        entry.job_handle,
        job_id="forged-job",
        job_token="forged-token",
        remote_workdir="/tmp/wirestride/forged-job",
        pid_path="/tmp/wirestride/forged-job/job.pid",
        child_pid_path="/tmp/wirestride/forged-job/child.pid",
        identity_path="/tmp/wirestride/forged-job/.wirestride-private/job.identity",
        exit_path="/tmp/wirestride/forged-job/job.exit",
        stdout_path="/tmp/wirestride/forged-job/stdout.log",
        stderr_path="/tmp/wirestride/forged-job/stderr.log",
        artifact_manifest=(ArtifactSpec(name="out", remote_path="/tmp/wirestride/forged-job/out.txt"),),
    )
    forged_handle = BatchHandle(entries=(replace(entry, job_handle=forged_job_handle),), batch_id=handle.batch_id)
    FakeConnector.calls = []
    TrustedContextRequiredJobRunner.remembered_contexts = {}

    result = runner.collect(forged_handle, local_base_dir=tmp_path, cleanup_on_success=False)

    assert "job identity does not match retained start context" in result.failures["capture"]
    assert result.results == {}
    assert FakeConnector.calls == []
    assert TrustedContextRequiredJobRunner.remembered_contexts == {}


def test_batch_collect_rejects_invalid_handle_before_opening_route(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("true",)),
            ),
        )
    )
    entry = handle.entries[0]
    forged_handle = BatchHandle(
        entries=(replace(entry, job_handle=replace(entry.job_handle, remote_workdir="/tmp/other/capture")),),
        batch_id=handle.batch_id,
    )
    FakeConnector.calls = []

    result = runner.collect(forged_handle, local_base_dir=tmp_path)

    assert "remote_workdir" in result.failures["capture"]
    assert result.results == {}
    assert FakeConnector.calls == []


def test_batch_collect_rejects_duplicate_labels_before_opening_route(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(label="capture", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),
            ExecutionRequest(label="other", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("b",))),
        )
    )
    duplicate = BatchHandle(
        entries=(handle.entries[0], replace(handle.entries[1], label="capture")),
        batch_id=handle.batch_id,
    )
    FakeConnector.calls = []

    result = runner.collect(duplicate, local_base_dir=tmp_path)

    assert "duplicate batch entry label" in result.failures["capture"]
    assert result.results == {}
    assert FakeConnector.calls == []


def test_batch_collect_rejects_unknown_retained_label_before_opening_route(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(label="capture", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),
        )
    )
    unknown = replace(handle.entries[0], label="unknown")
    forged = BatchHandle(entries=(unknown,), batch_id=handle.batch_id)
    FakeConnector.calls = []

    result = runner.collect(forged, local_base_dir=tmp_path)

    assert "no retained start context" in result.failures["unknown"]
    assert result.results == {}
    assert FakeConnector.calls == []


@pytest.mark.parametrize("operation", ("collect", "stop_and_collect"))
def test_batch_collect_subset_preserves_live_context_for_sibling(tmp_path: Path, operation: str) -> None:
    reset_fakes()
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=FakeSession, job_runner_cls=FakeJobRunner)
    route = make_route("host-a")
    handle = runner.start(
        (
            ExecutionRequest(label="first", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("true",))),
            ExecutionRequest(
                label="second", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("id",), sudo=True),
            ),
        )
    )

    first, second = handle.entries
    result = getattr(runner, operation)(replace(handle, entries=(first,)), local_base_dir=tmp_path)
    assert result.failures == {}
    assert set(result.results) == {"first"}
    assert runner._lookup_request(handle, "first") is None

    # Privileged collection requires the original batch's live context.
    remaining = runner.collect(replace(handle, entries=(second,)), local_base_dir=tmp_path)
    assert remaining.failures == {}
    assert set(remaining.results) == {"second"}
    assert runner._lookup_request(handle, "second") is None


def test_batch_cleanup_subset_forgets_only_cleaned_label(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(label="first", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("a",))),
            ExecutionRequest(label="second", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("b",))),
        )
    )
    subset = BatchHandle(entries=(handle.entries[0],), batch_id=handle.batch_id)

    failures = runner.cleanup(subset)
    retry = runner.collect(BatchHandle(entries=(handle.entries[1],), batch_id=handle.batch_id), local_base_dir=tmp_path)

    assert failures == {}
    assert retry.failures == {}
    assert set(retry.results) == {"second"}


def test_batch_runner_stop_and_collect_rejects_unknown_status_before_collect(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=UnknownJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    result = runner.stop_and_collect(handle, local_base_dir=tmp_path)

    assert result.results == {}
    assert "did not stop with an exit code" in result.failures["alpha"]
    assert FakeJobRunner.collect_calls == []


def test_batch_runner_stop_and_collect_rejects_exited_status_without_code_before_collect(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ExitedWithoutCodeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "alpha")),
            ),
        )
    )

    result = runner.stop_and_collect(handle, local_base_dir=tmp_path)

    assert result.results == {}
    assert "did not stop with an exit code" in result.failures["alpha"]
    assert FakeJobRunner.collect_calls == []


def test_batch_runner_evicts_retained_batch_context() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
        max_retained_batches=1,
    )
    first = runner.start(
        (
            ExecutionRequest(
                label="first",
                route=route,
                adapter=AlphaAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
        )
    )
    second = runner.start(
        (
            ExecutionRequest(
                label="second",
                route=route,
                adapter=BetaAdapter(),
                spec=CommandSpec(argv=("echo", "second")),
            ),
        )
    )

    assert runner._lookup_request(first, "first") is None
    assert runner._lookup_request(second, "second") is not None


def test_batch_runner_evicts_retained_harvest_state(tmp_path) -> None:
    runner = BatchRunner(max_retained_batches=1)

    runner._remember_batch_harvest_state_dir("batch-1", "capture", tmp_path / "one")
    runner._remember_batch_harvest_state_dir("batch-2", "capture", tmp_path / "two")

    # The harvest-state registry honors max_retained_batches like the other retained registries,
    # so the least-recently-used batch's harvest state is evicted.
    assert "batch-1" not in runner._harvest_state_registry
    assert "batch-2" in runner._harvest_state_registry


def test_batch_runner_collects_from_serialized_handle_without_registry_fails_loudly(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="resume/me",
                route=route,
                adapter=AlphaAdapter(),
                spec=CommandSpec(argv=("echo", "first")),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    result = collector.collect(restored, local_base_dir=tmp_path)

    assert result.results == {}
    assert "no serialized adapter context" in result.failures["resume/me"]
    assert FakeJobRunner.collect_calls == []


def test_restored_batch_stop_and_collect_does_not_seed_trusted_serialized_external_context(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    remote_output_dir="/tmp/recording/RCD",
                    sudo=True,
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                    ),
                ),
            ),
        )
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=SerializedContextLeakJobRunner,
    )

    result = collector.stop_and_collect(restored, local_base_dir=tmp_path, cleanup_on_success=False)

    assert result.results == {}
    assert "uses detached SUDO_COMMAND_ONLY with sudo=True" in result.failures["capture"]
    assert FakeJobRunner.stop_calls == []
    assert FakeJobRunner.wait_calls == []
    assert FakeJobRunner.collect_calls == []
    assert SerializedContextLeakJobRunner.remembered_contexts == set()


def test_restored_batch_collect_rejects_serialized_final_filter_without_live_context(
    tmp_path: Path,
) -> None:
    reset_fakes()

    class SerializedFinalFilterAdapter(CommandAdapter):
        tool_name = "serialized-final-filter-command"

        def final_collect_skip_remote_path(self, session, spec, handle, local_dir, **kwargs):
            del session, spec, handle, local_dir, kwargs
            return lambda remote_path: False

    try:
        BatchRunner.register_adapter_resume(
            SerializedFinalFilterAdapter,
            adapter_key="serialized-final-filter-command",
            spec_cls=CommandSpec,
        )
    except RouteValidationError as exc:
        if "already registered" not in str(exc):
            raise

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="filtered",
                route=route,
                adapter=SerializedFinalFilterAdapter(),
                spec=CommandSpec(argv=("echo", "filtered")),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = collector.collect(restored, local_base_dir=tmp_path)

    assert "requires live start context for final artifact filtering" in result.failures["filtered"]
    assert FakeJobRunner.collect_calls == []


def test_restored_batch_stop_and_collect_rejects_serialized_final_filter_before_stop(
    tmp_path: Path,
) -> None:
    reset_fakes()

    class StopCollectFinalFilterAdapter(CommandAdapter):
        tool_name = "stop-collect-final-filter-command"

        def final_collect_skip_remote_path(self, session, spec, handle, local_dir, **kwargs):
            del session, spec, handle, local_dir, kwargs
            return lambda remote_path: False

    try:
        BatchRunner.register_adapter_resume(
            StopCollectFinalFilterAdapter,
            adapter_key="stop-collect-final-filter-command",
            spec_cls=CommandSpec,
        )
    except RouteValidationError as exc:
        if "already registered" not in str(exc):
            raise

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="filtered",
                route=route,
                adapter=StopCollectFinalFilterAdapter(),
                spec=CommandSpec(argv=("echo", "filtered")),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = collector.stop_and_collect(restored, local_base_dir=tmp_path)

    assert "requires live start context for final artifact filtering" in result.failures["filtered"]
    assert FakeJobRunner.stop_calls == []
    assert FakeJobRunner.wait_calls == []
    assert FakeJobRunner.collect_calls == []


def test_restored_batch_collect_rejects_tcpdump_subclass_final_filter_without_live_context(
    tmp_path: Path,
) -> None:
    reset_fakes()

    class FilteringTcpdumpAdapter(TcpdumpAdapter):
        def final_collect_skip_remote_path(self, session, spec, handle, local_dir, **kwargs):
            del session, spec, handle, local_dir, kwargs
            return lambda remote_path: False

    try:
        BatchRunner.register_adapter_resume(
            FilteringTcpdumpAdapter,
            adapter_key="filtering-tcpdump",
            spec_cls=TcpdumpSpec,
        )
    except RouteValidationError as exc:
        if "already registered" not in str(exc):
            raise

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=FilteringTcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = collector.collect(restored, local_base_dir=tmp_path)

    assert "requires live start context for final artifact filtering" in result.failures["capture"]
    assert FakeJobRunner.collect_calls == []


def test_batch_runner_reports_unknown_serialized_adapter(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    handle = JobHandle(
        job_id="job",
        route=route,
        tool="custom",
        remote_workdir="/tmp/wirestride/job",
        pid_path="/tmp/wirestride/job/job.pid",
        child_pid_path="/tmp/wirestride/job/child.pid",
        exit_path="/tmp/wirestride/job/job.exit",
        stdout_path="/tmp/wirestride/job/stdout.log",
        stderr_path="/tmp/wirestride/job/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
        job_token="job-token",
    )
    batch = BatchHandle(
        entries=(
            ExecutionHandle(
                label="custom",
                job_handle=handle,
                local_dir_name="custom",
                serialized_request={"adapter": "unknown", "spec": {}},
            ),
        )
    )
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = collector.collect(batch, local_base_dir=tmp_path)

    assert "unknown adapter key" in result.failures["custom"]
    assert FakeJobRunner.collect_calls == []


def test_register_adapter_resume_rejects_duplicate_keys_and_classes() -> None:
    reset_fakes()

    BatchRunner.register_adapter_resume(
        GammaAdapter,
        adapter_key="gamma-command",
        spec_cls=CommandSpec,
    )

    try:
        BatchRunner.register_adapter_resume(
            BetaAdapter,
            adapter_key="gamma-command",
            spec_cls=CommandSpec,
        )
    except RouteValidationError as exc:
        assert "already registered" in str(exc)
    else:
        raise AssertionError("expected duplicate adapter key to be rejected")

    try:
        BatchRunner.register_adapter_resume(
            GammaAdapter,
            adapter_key="gamma-command-2",
            spec_cls=CommandSpec,
        )
    except RouteValidationError as exc:
        assert "already registered" in str(exc)
    else:
        raise AssertionError("expected duplicate adapter class to be rejected")


def test_batch_runner_rehydrates_builtin_adapter_for_serialized_handles(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    result = collector.collect(restored, local_base_dir=tmp_path)

    assert result.failures == {}
    assert FakeJobRunner.collect_calls[0][2] == "tcpdump"


def test_restored_batch_collect_rejects_forged_runner_owned_artifact_manifest(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=False),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    job_data = data["entries"][0]["job_handle"]
    job_data["artifact_manifest"] = (
        {
            "name": "capture",
            "remote_path": f"{job_data['remote_workdir']}/forged.pcap",
            "required": True,
        },
    )
    restored = type(handle).from_dict(data)
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = collector.collect(restored, local_base_dir=tmp_path)

    assert "artifact manifest does not match serialized request" in result.failures["capture"]
    assert FakeJobRunner.collect_calls == []


def test_restored_batch_collect_allows_unprivileged_dumpcap_without_live_context(
    tmp_path: Path,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=DumpcapAdapter(),
                spec=DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=False),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = collector.collect(restored, local_base_dir=tmp_path)

    assert result.failures == {}
    assert FakeJobRunner.collect_calls[0][2] == "dumpcap"


def test_batch_resume_preserves_tcpdump_rotation_and_common_options(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        sudo=False,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        rotation_file_duration_seconds=60,
        rotation_file_count=3,
        direction="inout",
        buffer_size_kib=4096,
        timestamp_precision="nano",
        immediate_mode=True,
    )
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=ManifestAwareFakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=spec,
            ),
        )
    )

    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))
    restored_entry = restored.entries[0]
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    restored_adapter, restored_spec = collector._resolve_request_context(restored, restored_entry)

    assert isinstance(restored_adapter, TcpdumpAdapter)
    assert restored_spec == spec
    assert restored_entry.job_handle.artifact_manifest == (
        ArtifactSpec(
            name="capture",
            remote_glob=f"{restored_entry.job_handle.remote_workdir}/capture-*-*.pcap",
        ),
    )

    result = collector.collect(restored, local_base_dir=tmp_path)

    assert result.failures == {}
    assert FakeJobRunner.collect_calls[0][2] == "tcpdump"


@pytest.mark.parametrize(
    "spec_mutation",
    (
        lambda spec_data: spec_data.update({"extra_args": ["-B", "4096"]}),
        lambda spec_data: (
            spec_data.update({"rotation_file_count": 4}),
            spec_data.pop("rotation_file_size_mb"),
            spec_data.pop("rotation_file_duration_seconds"),
        ),
    ),
)
@pytest.mark.parametrize("request_context_source", ("resume", "redacted_companion"))
@pytest.mark.parametrize("operation", ("collect", "stop", "stop_and_collect", "cleanup"))
def test_batch_resume_rejects_strict_tcpdump_serialized_specs_before_lifecycle_side_effects(
    tmp_path: Path,
    request_context_source: str,
    spec_mutation,
    operation: str,
) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    sudo=False,
                    rotation_file_duration_seconds=60,
                    rotation_file_count=3,
                    output_filename="capture-%Y%m%d-%H%M%S.pcap",
                ),
            ),
        )
    )
    data = handle.to_resume_dict(include_secrets=True)
    entry_data = data["entries"][0]
    if request_context_source == "resume":
        spec_mutation(entry_data["serialized_request"]["spec"])
    elif request_context_source == "redacted_companion":
        spec_mutation(entry_data["redacted_serialized_request"]["spec"])
        entry_data.pop("serialized_request")
    else:  # pragma: no cover - parametrization guard
        raise AssertionError(f"unknown request context source {request_context_source!r}")
    restored = type(handle).from_dict(data)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    if operation == "collect":
        result = runner.collect(restored, local_base_dir=tmp_path)
        failures = result.failures
    elif operation == "stop":
        failures = runner.stop(restored)
    elif operation == "stop_and_collect":
        result = runner.stop_and_collect(restored, local_base_dir=tmp_path)
        failures = result.failures
    elif operation == "cleanup":
        failures = runner.cleanup(restored)
    else:  # pragma: no cover - parametrization guard
        raise AssertionError(f"unknown operation {operation!r}")

    assert "could not restore spec" in failures["capture"]
    assert FakeJobRunner.stop_calls == []
    assert FakeJobRunner.wait_calls == []
    assert FakeJobRunner.collect_calls == []
    assert FakeJobRunner.cleanup_calls == []


def test_batch_runner_serializes_sudo_password_for_builtin_resume_paths() -> None:
    reset_fakes()

    route = make_route("host-a")
    requests = (
        ExecutionRequest(
            label="command",
            route=route,
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=("id", "-u"), sudo=True, sudo_password="command-secret"),
        ),
        ExecutionRequest(
            label="script",
            route=route,
            adapter=ScriptAdapter(),
            spec=ScriptSpec(content="echo ok", sudo=True, sudo_password="script-secret"),
        ),
        ExecutionRequest(
            label="tcpdump",
            route=route,
            adapter=TcpdumpAdapter(),
            spec=TcpdumpSpec(interface="eth0", packet_count=1, sudo=True, sudo_password="tcpdump-secret"),
        ),
        ExecutionRequest(
            label="dumpcap",
            route=route,
            adapter=DumpcapAdapter(),
            spec=DumpcapSpec(interfaces=("eth0",), packet_count=1, sudo=True, sudo_password="dumpcap-secret"),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(requests)

    assert all("sudo_password" not in entry.serialized_request["spec"] for entry in handle.entries)  # type: ignore[index]
    redacted = handle.to_dict()
    sensitive = handle.to_resume_dict(include_secrets=True)
    assert "sudo_password" not in redacted["entries"][0]["serialized_request"]["spec"]
    assert sensitive["entries"][0]["serialized_request"]["spec"]["sudo_password"] == "command-secret"
    assert "sudo_password" not in sensitive["entries"][0]["redacted_serialized_request"]["spec"]


@pytest.mark.parametrize(
    ("adapter", "spec"),
    [
        (CommandAdapter(), CommandSpec(argv=("true",), env={"TOKEN": "private-value"})),
        (ScriptAdapter(), ScriptSpec(content="echo private-script", env={"TOKEN": "private-value"})),
        (TcpdumpAdapter(), TcpdumpSpec(interface="eth0", packet_count=1, sudo=False, env={"TOKEN": "private-value"})),
        (DumpcapAdapter(), DumpcapSpec(interfaces=("eth0",), packet_count=1, env={"TOKEN": "private-value"})),
    ],
)
def test_builtin_resume_preserves_payload_and_rejects_redacted_spec_execution(tmp_path, adapter, spec) -> None:
    reset_fakes()
    collected_specs = []

    class PayloadRecordingRunner(FakeJobRunner):
        def collect(self, handle, *, local_dir, adapter=None, spec=None, cleanup_on_success=True):
            collected_specs.append(spec)
            return super().collect(
                handle, local_dir=local_dir, adapter=adapter, spec=spec, cleanup_on_success=cleanup_on_success,
            )

    def make_runner():
        return BatchRunner(
            connector_cls=FakeConnector, session_cls=FakeSession, job_runner_cls=PayloadRecordingRunner,
        )

    request = ExecutionRequest(label="payload", route=make_route("host-a"), adapter=adapter, spec=spec)
    handle = make_runner().start((request,))
    default_export = json.loads(json.dumps(handle.to_dict()))
    assert "private-value" not in str(default_export)
    assert "private-script" not in str(default_export)
    assert BatchHandle.from_dict(default_export).entries[0].label == "payload"
    # Observation still requires identity authority; a redacted spec must not
    # prevent it when the caller separately retained the original job handle.
    default_export["entries"][0]["job_handle"] = handle.entries[0].job_handle.to_resume_dict(include_secrets=True)
    diagnostic_handle = BatchHandle.from_dict(default_export)
    assert make_runner().observe(diagnostic_handle).jobs["payload"].outcome is ObservationOutcome.OBSERVED

    rejected = make_runner().collect(diagnostic_handle, local_base_dir=tmp_path)
    assert "cannot restore a spec with redacted" in rejected.failures["payload"]
    assert collected_specs == []

    restored = BatchHandle.from_dict(json.loads(json.dumps(handle.to_resume_dict(include_secrets=True))))
    result = make_runner().collect(restored, local_base_dir=tmp_path)
    assert result.failures == {}
    assert collected_specs == [spec]

    guardian_payload = supervision_module.serialize_execution_request(request, include_secrets=True)
    assert supervision_module.deserialize_execution_request(json.loads(json.dumps(guardian_payload))).spec == spec
    with pytest.raises(RouteValidationError, match="cannot restore a spec with redacted"):
        supervision_module.deserialize_execution_request(
            supervision_module.serialize_execution_request(request, include_secrets=False),
        )


def test_batch_runner_collect_rejects_restored_privileged_builtin_request(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("id", "-u"), sudo=True, sudo_password="capture-secret"),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    result = collector.collect(restored, local_base_dir=tmp_path)

    assert result.failures == {"capture": "requires live start context for privileged artifact collection"}
    assert FakeJobRunner.collect_calls == []


def test_batch_runner_uses_custom_serializer_secret_level_for_resume(tmp_path: Path) -> None:
    reset_fakes()

    BatchRunner.register_adapter_resume(
        SecretAdapter,
        adapter_key="secret-command",
        spec_cls=SecretSpec,
    )
    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=SecretRecordingJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="custom-secret",
                route=route,
                adapter=SecretAdapter(),
                spec=SecretSpec(public="visible", api_token="custom-secret"),
            ),
        )
    )

    entry = handle.entries[0]
    assert entry.serialized_request["spec"] == {"public": "visible"}  # type: ignore[index]
    redacted = handle.to_dict()
    sensitive = handle.to_resume_dict(include_secrets=True)
    assert redacted["entries"][0]["serialized_request"]["spec"] == {"public": "visible"}
    assert sensitive["entries"][0]["serialized_request"]["spec"]["api_token"] == "custom-secret"
    assert sensitive["entries"][0]["redacted_serialized_request"]["spec"] == {"public": "visible"}

    restored = type(handle).from_dict(sensitive)
    assert restored.to_dict()["entries"][0]["serialized_request"]["spec"] == {"public": "visible"}

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=SecretRecordingJobRunner,
    )
    result = collector.collect(restored, local_base_dir=tmp_path)

    assert result.failures == {}
    assert SecretRecordingJobRunner.collected_tokens == ["custom-secret"]


def test_batch_runner_calls_custom_serializer_include_secrets_as_keyword(tmp_path: Path) -> None:
    reset_fakes()

    class KeywordSecretAdapter(SecretAdapter):
        tool_name = "keyword-secret-command"

    def serialize_secret_spec(spec: SecretSpec, *, include_secrets: bool = False):
        return spec.to_dict(include_secrets=include_secrets)

    BatchRunner.register_adapter_resume(
        KeywordSecretAdapter,
        adapter_key="keyword-secret-command",
        spec_cls=SecretSpec,
        spec_to_dict=serialize_secret_spec,
    )
    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=SecretRecordingJobRunner,
    )

    handle = runner.start(
        (
                ExecutionRequest(
                    label="custom-secret",
                    route=route,
                    adapter=KeywordSecretAdapter(),
                    spec=SecretSpec(public="visible", api_token="custom-secret"),
                ),
            )
    )

    assert handle.entries[0].serialized_request["spec"] == {"public": "visible"}  # type: ignore[index]


def test_batch_runner_supports_positional_only_include_secrets_serializer(tmp_path: Path) -> None:
    reset_fakes()

    class PositionalSecretAdapter(SecretAdapter):
        tool_name = "positional-secret-command"

    def serialize_secret_spec(spec: SecretSpec, include_secrets: bool = False, /):
        return spec.to_dict(include_secrets=include_secrets)

    BatchRunner.register_adapter_resume(
        PositionalSecretAdapter,
        adapter_key="positional-secret-command",
        spec_cls=SecretSpec,
        spec_to_dict=serialize_secret_spec,
    )
    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=SecretRecordingJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="custom-secret",
                route=route,
                adapter=PositionalSecretAdapter(),
                spec=SecretSpec(public="visible", api_token="custom-secret"),
            ),
        )
    )

    assert handle.entries[0].serialized_request["spec"] == {"public": "visible"}  # type: ignore[index]


def test_batch_runner_restores_custom_adapter_with_factory(tmp_path: Path) -> None:
    reset_fakes()

    class FactoryMarkerAdapter(MarkerAdapter):
        tool_name = "factory-marker-command"

    BatchRunner.register_adapter_resume(
        FactoryMarkerAdapter,
        adapter_key="factory-marker-command",
        spec_cls=SecretSpec,
        adapter_factory=lambda: FactoryMarkerAdapter("restored-marker"),
    )
    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="marker",
                route=route,
                adapter=FactoryMarkerAdapter("start-marker"),
                spec=SecretSpec(public="visible"),
            ),
        )
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=MarkerRecordingJobRunner,
    )

    result = collector.collect(restored, local_base_dir=tmp_path)

    assert result.failures == {}
    assert MarkerRecordingJobRunner.collected_markers == ["restored-marker"]


def test_batch_runner_does_not_start_remote_job_when_request_serialization_fails() -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(RouteValidationError, match="expects spec SecretSpec, got SecretSpecSubclass"):
        runner.start(
            (
                ExecutionRequest(
                    label="custom-secret",
                    route=route,
                    adapter=SecretAdapter(),
                    spec=SecretSpecSubclass(public="visible", api_token="custom-secret"),
                ),
            )
        )

    assert FakeJobRunner.start_calls == []
    assert FakeJobRunner.stop_calls == []
    assert FakeJobRunner.wait_calls == []
    assert FakeJobRunner.cleanup_calls == []


def test_batch_runner_serializes_su_credentials_for_builtin_resume_paths() -> None:
    reset_fakes()

    route = make_route("host-a")
    requests = (
        ExecutionRequest(
            label="command",
            route=route,
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=("id", "-u"), su_user="root", su_password="command-secret"),
        ),
        ExecutionRequest(
            label="script",
            route=route,
            adapter=ScriptAdapter(),
            spec=ScriptSpec(content="echo ok", su_user="root", su_password="script-secret"),
        ),
        ExecutionRequest(
            label="tcpdump",
            route=route,
            adapter=TcpdumpAdapter(),
            spec=TcpdumpSpec(
                interface="eth0",
                packet_count=1,
                sudo=False,
                su_user="root",
                su_password="tcpdump-secret",
            ),
        ),
        ExecutionRequest(
            label="dumpcap",
            route=route,
            adapter=DumpcapAdapter(),
            spec=DumpcapSpec(interfaces=("eth0",), packet_count=1, su_user="root", su_password="dumpcap-secret"),
        ),
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(requests)

    assert all("su_user" not in entry.serialized_request["spec"] for entry in handle.entries)  # type: ignore[index]
    assert all("su_password" not in entry.serialized_request["spec"] for entry in handle.entries)  # type: ignore[index]
    sensitive = handle.to_resume_dict(include_secrets=True)
    assert {
        entry["label"]: (
            entry["serialized_request"]["spec"]["su_user"],
            entry["serialized_request"]["spec"]["su_password"],
        )
        for entry in sensitive["entries"]
    } == {
        "command": ("root", "command-secret"),
        "script": ("root", "script-secret"),
        "tcpdump": ("root", "tcpdump-secret"),
        "dumpcap": ("root", "dumpcap-secret"),
    }


def test_batch_runner_collect_rejects_serialized_su_builtin_request_without_live_context(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    sudo=False,
                    su_user="root",
                    su_password="capture-secret",
                ),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    result = collector.collect(restored, local_base_dir=tmp_path)

    assert "requires live start context" in result.failures["capture"]
    assert FakeJobRunner.collect_calls == []


def test_batch_runner_stop_rejects_serialized_su_builtin_request_without_live_context() -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    sudo=False,
                    su_user="root",
                    su_password="capture-secret",
                ),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    failures = collector.stop(restored)

    assert "requires live start context" in failures["capture"]
    assert FakeJobRunner.stop_calls == []


def test_batch_runner_stop_and_collect_rejects_privileged_serialized_collect_before_stop(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    packet_count=1,
                    sudo=False,
                    su_user="root",
                    su_password="capture-secret",
                ),
            ),
        )
    )
    restored = type(handle).from_dict(handle.to_resume_dict(include_secrets=True))

    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    result = collector.stop_and_collect(restored, local_base_dir=tmp_path)

    assert "requires live start context" in result.failures["capture"]
    assert FakeJobRunner.stop_contexts == []
    assert FakeJobRunner.collect_calls == []


def test_batch_runner_stop_and_collect_rejects_glob_dotdot_before_stop(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    starter = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = starter.start(
        (
            ExecutionRequest(
                label="capture",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "capture")),
            ),
        )
    )
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    entry = restored.entries[0]
    forged_job_handle = replace(
        entry.job_handle,
        artifact_manifest=(
            ArtifactSpec(
                name="capture",
                remote_glob=f"{entry.job_handle.remote_workdir}/.[.]/secret.pcap",
            ),
        ),
    )
    forged = replace(restored, entries=(replace(entry, job_handle=forged_job_handle),))
    collector = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    result = collector.stop_and_collect(forged, local_base_dir=tmp_path)

    assert "requires live start context for external artifact collection" in result.failures["capture"]
    assert FakeJobRunner.stop_calls == []
    assert FakeJobRunner.wait_calls == []
    assert FakeJobRunner.collect_calls == []


def test_batch_runner_avoids_local_dir_collisions_for_safe_name_matches(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(label="a/b", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "a"))),
            ExecutionRequest(label="a:b", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "b"))),
        )
    )
    result = runner.collect(handle, local_base_dir=tmp_path)

    assert result.failures == {}
    assert [entry.local_dir_name for entry in handle.entries] == ["a_b", "a_b-2"]
    assert FakeJobRunner.collect_calls[0][1] == tmp_path / "a_b"
    assert FakeJobRunner.collect_calls[1][1] == tmp_path / "a_b-2"


def test_batch_runner_uses_full_job_id_entropy(monkeypatch) -> None:
    reset_fakes()
    generated_ids = iter(("b" * 32, "c" * 32))
    monkeypatch.setattr(batch_module, "build_job_id", lambda: next(generated_ids))
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("true",)),
            ),
        )
    )

    assert handle.batch_id == "b" * 32
    assert handle.entries[0].job_handle.job_id == f"alpha-{'c' * 32}"


@pytest.mark.parametrize("label", ("a" * 224, "界" * 100))
def test_batch_runner_bounds_generated_job_id_to_posix_name_max(monkeypatch, label: str) -> None:
    reset_fakes()
    generated_ids = iter(("b" * 32, "c" * 32))
    monkeypatch.setattr(batch_module, "build_job_id", lambda: next(generated_ids))
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label=label,
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("true",)),
            ),
        )
    )

    job_id = handle.entries[0].job_handle.job_id
    assert len(job_id.encode("utf-8")) <= 214
    assert job_id.endswith(f"-{'c' * 32}")


def test_supervised_batch_job_id_leaves_room_for_watchdog_temp_suffix(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    label = "a" * 182
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label=label,
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("true",)),
            ),
        ),
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            auto_start_guardian=False,
        ),
    )

    job_id = handle.entries[0].job_handle.job_id
    job_uploads = [
        remote_path
        for remote_path in WatchdogFakeSession.uploads
        if "/.wirestride-watchdog/jobs/" in remote_path
    ]
    assert len(job_id.encode("utf-8")) <= 214
    assert job_uploads
    assert all(len(remote_path.rsplit("/", 1)[-1].encode("utf-8")) <= 255 for remote_path in job_uploads)
    runner.forget(handle.batch_id)


def test_batch_runner_avoids_global_local_dir_collisions_across_suffixes(tmp_path: Path) -> None:
    reset_fakes()

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(label="foo", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "a"))),
            ExecutionRequest(label="foo!", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "b"))),
            ExecutionRequest(
                label="foo-2",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "c")),
            ),
        )
    )
    result = runner.collect(handle, local_base_dir=tmp_path)

    assert result.failures == {}
    assert [entry.local_dir_name for entry in handle.entries] == ["foo", "foo-2", "foo-2-2"]
    assert FakeJobRunner.collect_calls[0][1] == tmp_path / "foo"
    assert FakeJobRunner.collect_calls[1][1] == tmp_path / "foo-2"
    assert FakeJobRunner.collect_calls[2][1] == tmp_path / "foo-2-2"


def test_batch_runner_rolls_back_started_jobs_when_later_start_fails() -> None:
    reset_fakes()
    FakeJobRunner.fail_on_argv = ("echo", "boom")

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    try:
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "ok")),
                ),
                ExecutionRequest(
                    label="beta",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "boom")),
                ),
            )
        )
    except RuntimeError as exc:
        assert "failed to start" in str(exc)
    else:
        raise AssertionError("expected batch start to fail")

    assert len(FakeJobRunner.start_calls) == 1
    started_job_id = FakeJobRunner.start_calls[0][3]
    assert FakeJobRunner.stop_calls == [started_job_id]
    assert FakeJobRunner.cleanup_calls == [started_job_id]
    assert FakeJobRunner.wait_calls[0][0] == started_job_id


def test_batch_runner_supervision_persists_each_started_job_immediately(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    requests = (
        ExecutionRequest(label="alpha", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "a"))),
        ExecutionRequest(label="beta", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "b"))),
    )

    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        recovery_targets={
            "alpha": RecoveryTarget(label="alpha", local_dir=tmp_path / "out" / "alpha"),
            "beta": RecoveryTarget(label="beta", local_dir=tmp_path / "out" / "beta"),
        },
    )

    journal = GuardianJournal(tmp_path)
    alpha = journal.get_job(handle.batch_id, "alpha")
    beta = journal.get_job(handle.batch_id, "beta")
    assert alpha.state == SupervisionState.RUNNING
    assert beta.state == SupervisionState.RUNNING
    assert alpha.snapshot is not None
    assert beta.snapshot is not None
    assert alpha.recovery_target.local_dir == tmp_path / "out" / "alpha"
    assert beta.recovery_target.local_dir == tmp_path / "out" / "beta"
    runner.forget(handle.batch_id)


def test_batch_runner_supervision_journals_explicit_unlimited_transfer_limits(
    monkeypatch, tmp_path: Path
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    observed_capabilities: list[tuple[str, ...]] = []
    mark_guardian_running(monkeypatch, observed_capabilities)

    route = make_route("host-a")
    transfer_limits = TransferLimits()
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
        transfer_limits=transfer_limits,
    )
    requests = (
        ExecutionRequest(label="alpha", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "a"))),
    )

    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )

    record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert record.state == SupervisionState.RUNNING
    assert record.remote_registry["remote_watchdog_enabled"] is True
    assert record.remote_registry["transfer_limits"] == {"max_bytes_per_second": None}
    assert observed_capabilities == [
        (
            RECOVERY_BACKOFF_CAPABILITY,
            SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY,
            TRANSFER_LIMITS_RECOVERY_CAPABILITY,
        )
    ]
    runner.forget(handle.batch_id)


@pytest.mark.parametrize(
    "transfer_limits",
    (
        TransferLimits(),
        TransferLimits(max_bytes_per_second=4096),
    ),
    ids=("explicit-unlimited", "capped"),
)
def test_batch_runner_requires_transfer_capable_guardian_for_explicit_limits(
    monkeypatch,
    tmp_path: Path,
    transfer_limits: TransferLimits,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    observed_capabilities: list[tuple[str, ...]] = []

    def incompatible_guardian(policy, *, required_capabilities=()):
        del policy
        observed_capabilities.append(tuple(required_capabilities))
        return type(
            "GuardianResult",
            (),
            {
                "running": False,
                "warnings": ("guardian capability mismatch",),
            },
        )()

    monkeypatch.setattr("wirestride.guardian.ensure_guardian_running", incompatible_guardian)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
        transfer_limits=transfer_limits,
    )

    with pytest.raises(
        UnsupportedSupervisionError,
        match="local guardian is unavailable or incompatible: guardian capability mismatch",
    ):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path),
        )

    assert observed_capabilities == [
        (
            RECOVERY_BACKOFF_CAPABILITY,
            SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY,
            TRANSFER_LIMITS_RECOVERY_CAPABILITY,
        )
    ]
    assert FakeConnector.calls == []
    assert GuardianJournal(tmp_path).list_jobs() == ()


@pytest.mark.parametrize(
    "transfer_limits",
    (
        TransferLimits(),
        TransferLimits(max_bytes_per_second=4096),
    ),
    ids=("explicit-unlimited", "capped"),
)
def test_batch_runner_best_effort_falls_back_when_guardian_lacks_transfer_capability(
    monkeypatch,
    tmp_path: Path,
    transfer_limits: TransferLimits,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    observed_capabilities: list[tuple[str, ...]] = []

    def incompatible_guardian(policy, *, required_capabilities=()):
        del policy
        observed_capabilities.append(tuple(required_capabilities))
        return type(
            "GuardianResult",
            (),
            {
                "running": False,
                "warnings": ("running guardian lacks transfer recovery",),
            },
        )()

    monkeypatch.setattr("wirestride.guardian.ensure_guardian_running", incompatible_guardian)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
        transfer_limits=transfer_limits,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, mode="best_effort"),
    )

    assert len(handle.entries) == 1
    assert observed_capabilities == [
        (
            RECOVERY_BACKOFF_CAPABILITY,
            SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY,
            TRANSFER_LIMITS_RECOVERY_CAPABILITY,
        )
    ]
    assert runner.last_supervision_status is not None
    assert runner.last_supervision_status.active is False
    assert runner.last_supervision_status.warnings == (
        "crash supervision disabled: local guardian is unavailable or incompatible: "
        "running guardian lacks transfer recovery",
    )
    assert GuardianJournal(tmp_path).list_jobs() == ()


def test_batch_runner_supervision_omits_default_download_limits(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    observed_capabilities: list[tuple[str, ...]] = []
    mark_guardian_running(monkeypatch, observed_capabilities)

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    requests = (
        ExecutionRequest(label="alpha", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "a"))),
    )

    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )

    record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert record.state == SupervisionState.RUNNING
    assert record.remote_registry["remote_watchdog_enabled"] is True
    assert "artifact_limits" not in record.remote_registry
    assert "transfer_limits" not in record.remote_registry
    assert observed_capabilities == [
        (RECOVERY_BACKOFF_CAPABILITY, SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY)
    ]
    runner.forget(handle.batch_id)


def test_batch_runner_supervision_journals_capped_transfer_limits(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    observed_capabilities: list[tuple[str, ...]] = []
    mark_guardian_running(monkeypatch, observed_capabilities)

    route = make_route("host-a")
    transfer_limits = TransferLimits(max_bytes_per_second=4096)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
        transfer_limits=transfer_limits,
    )
    requests = (
        ExecutionRequest(label="alpha", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "a"))),
    )

    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )

    record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert record.state == SupervisionState.RUNNING
    assert record.remote_registry["remote_watchdog_enabled"] is True
    assert record.remote_registry["transfer_limits"] == {"max_bytes_per_second": 4096}
    assert observed_capabilities == [
        (
            RECOVERY_BACKOFF_CAPABILITY,
            SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY,
            TRANSFER_LIMITS_RECOVERY_CAPABILITY,
        )
    ]
    runner.forget(handle.batch_id)


@pytest.mark.parametrize(
    ("artifact_limits", "expected_payload"),
    (
        (
            ArtifactLimits(),
            {
                "max_files": 100,
                "max_file_bytes": 512 * 1024 * 1024,
                "max_total_bytes": 1024 * 1024 * 1024,
            },
        ),
        (
            ArtifactLimits(max_files=2, max_file_bytes=1024, max_total_bytes=2048),
            {"max_files": 2, "max_file_bytes": 1024, "max_total_bytes": 2048},
        ),
        (
            ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=None),
            {"max_files": None, "max_file_bytes": None, "max_total_bytes": None},
        ),
    ),
    ids=("explicit-default", "capped", "explicit-unlimited"),
)
def test_batch_runner_supervision_journals_explicit_artifact_limits(
    monkeypatch,
    tmp_path: Path,
    artifact_limits: ArtifactLimits,
    expected_payload: dict[str, int | None],
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    observed_capabilities: list[tuple[str, ...]] = []
    mark_guardian_running(monkeypatch, observed_capabilities)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
        artifact_limits=artifact_limits,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )

    record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert record.remote_registry["artifact_limits"] == expected_payload
    assert observed_capabilities == [
        (
            RECOVERY_BACKOFF_CAPABILITY,
            SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY,
            ARTIFACT_LIMITS_RECOVERY_CAPABILITY,
        )
    ]
    assert "artifact_limits" not in json.dumps(handle.to_resume_dict(include_secrets=True))
    runner.forget(handle.batch_id)


def test_batch_runner_required_rejects_guardian_without_artifact_recovery_before_ssh(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    observed_capabilities: list[tuple[str, ...]] = []

    def incompatible_guardian(policy, *, required_capabilities=()):
        del policy
        observed_capabilities.append(tuple(required_capabilities))
        return type(
            "GuardianResult",
            (),
            {"running": False, "warnings": ("guardian capability mismatch",)},
        )()

    monkeypatch.setattr("wirestride.guardian.ensure_guardian_running", incompatible_guardian)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
        artifact_limits=ArtifactLimits(max_files=2, max_file_bytes=1024, max_total_bytes=2048),
    )

    with pytest.raises(UnsupportedSupervisionError, match="guardian capability mismatch"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path),
        )

    assert observed_capabilities == [
        (
            RECOVERY_BACKOFF_CAPABILITY,
            SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY,
            ARTIFACT_LIMITS_RECOVERY_CAPABILITY,
        )
    ]
    assert FakeConnector.calls == []
    assert GuardianJournal(tmp_path).list_jobs() == ()


def test_batch_runner_best_effort_falls_back_without_artifact_recovery_capability(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    observed_capabilities: list[tuple[str, ...]] = []

    def incompatible_guardian(policy, *, required_capabilities=()):
        del policy
        observed_capabilities.append(tuple(required_capabilities))
        return type(
            "GuardianResult",
            (),
            {"running": False, "warnings": ("running guardian lacks artifact recovery",)},
        )()

    monkeypatch.setattr("wirestride.guardian.ensure_guardian_running", incompatible_guardian)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
        artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=None),
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, mode="best_effort"),
    )

    assert len(handle.entries) == 1
    assert observed_capabilities == [
        (
            RECOVERY_BACKOFF_CAPABILITY,
            SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY,
            ARTIFACT_LIMITS_RECOVERY_CAPABILITY,
        )
    ]
    assert runner.last_supervision_status is not None
    assert runner.last_supervision_status.active is False
    assert runner.last_supervision_status.warnings == (
        "crash supervision disabled: local guardian is unavailable or incompatible: "
        "running guardian lacks artifact recovery",
    )
    assert GuardianJournal(tmp_path).list_jobs() == ()


def test_batch_runner_requests_recovery_capabilities_for_all_explicit_limits(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    observed_capabilities: list[tuple[str, ...]] = []
    mark_guardian_running(monkeypatch, observed_capabilities)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
        artifact_limits=ArtifactLimits(),
        transfer_limits=TransferLimits(),
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )

    assert observed_capabilities == [
        (
            RECOVERY_BACKOFF_CAPABILITY,
            SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY,
            ARTIFACT_LIMITS_RECOVERY_CAPABILITY,
            TRANSFER_LIMITS_RECOVERY_CAPABILITY,
        )
    ]
    runner.forget(handle.batch_id)


def test_batch_runner_supervision_retire_after_successful_stop_and_collect(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    requests = (
        ExecutionRequest(label="alpha", route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("echo", "a"))),
    )

    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )
    result = runner.stop_and_collect(handle, local_base_dir=tmp_path / "collect")

    assert result.failures == {}
    assert GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha").state == SupervisionState.COLLECTED


@pytest.mark.parametrize("operation", ("collect", "stop_and_collect"))
def test_supervised_subset_keeps_heartbeat_until_last_collection(monkeypatch, tmp_path: Path, operation: str) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    runner = BatchRunner(connector_cls=FakeConnector, session_cls=WatchdogFakeSession, job_runner_cls=FakeJobRunner)
    route = make_route("host-a")
    requests = tuple(
        ExecutionRequest(label=label, route=route, adapter=CommandAdapter(), spec=CommandSpec(argv=("true",)))
        for label in ("first", "second")
    )
    policy = SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False)
    handle = runner.start(requests, supervision=policy)
    heartbeat = runner._supervision_registry[handle.batch_id]._heartbeat_thread
    journal = GuardianJournal(tmp_path)
    try:
        assert heartbeat is not None and heartbeat.is_alive()
        first, second = handle.entries
        result = getattr(runner, operation)(replace(handle, entries=(first,)), local_base_dir=tmp_path / "collect")
        assert result.failures == {}
        assert journal.get_job(handle.batch_id, "first").state == SupervisionState.COLLECTED
        assert journal.get_job(handle.batch_id, "second").state == SupervisionState.RUNNING
        assert heartbeat.is_alive()

        remaining = runner.stop_and_collect(replace(handle, entries=(second,)), local_base_dir=tmp_path / "collect")
        assert remaining.failures == {}
        assert journal.get_job(handle.batch_id, "second").state == SupervisionState.COLLECTED
        assert not heartbeat.is_alive()
    finally:
        runner.forget(handle.batch_id)


@pytest.mark.parametrize("operation", ("collect", "stop_and_collect"))
def test_batch_runner_defers_final_artifacts_until_process_group_is_terminal(
    monkeypatch,
    tmp_path: Path,
    operation: str,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    request = ExecutionRequest(
        label="alpha",
        route=make_route("host-a"),
        adapter=CommandAdapter(),
        spec=CommandSpec(argv=("echo", "a")),
    )
    handle = runner.start(
        (request,),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )
    supervisor = runner._supervision_registry[handle.batch_id]
    verify_terminal_group = supervisor.verify_terminal_group_for_cleanup
    verification_attempts = 0

    def reject_remaining_group_once(*args, **kwargs) -> bool:
        nonlocal verification_attempts
        verification_attempts += 1
        if verification_attempts == 1:
            if operation == "stop_and_collect":
                raise RemoteCommandError(
                    "terminal group proof",
                    69,
                    "WATCHDOG_TERMINAL_GROUP_PENDING\n",
                )
            raise RuntimeError("remote process group still has a live member")
        return verify_terminal_group(*args, **kwargs)

    monkeypatch.setattr(
        supervisor,
        "verify_terminal_group_for_cleanup",
        reject_remaining_group_once,
    )

    result = getattr(runner, operation)(
        handle,
        local_base_dir=tmp_path / "collect",
        cleanup_on_success=False,
        forget_on_complete=False,
    )

    if operation == "collect":
        assert result.failures == {"alpha": "remote process group still has a live member"}
        assert result.results == {}
        record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
        assert record.state is SupervisionState.RUNNING
        assert record.remote_registry["remote_watchdog_enabled"] is True
        assert record.remote_registry["remote_unregister_required"] is True
        assert "terminal_group_verified" not in record.remote_registry
        assert "artifact_sources" not in record.remote_registry
        assert FakeJobRunner.collect_calls == []
        assert FakeJobRunner.cleanup_calls == []

        result = runner.collect(
            handle,
            local_base_dir=tmp_path / "collect",
            cleanup_on_success=False,
            forget_on_complete=False,
        )

    assert result.failures == {}
    assert tuple(result.results) == ("alpha",)
    recovered = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert verification_attempts == 2
    assert recovered.remote_registry["terminal_group_verified"] is True
    assert recovered.remote_registry["artifact_sources"] == [
        str(tmp_path / "collect" / "alpha" / "out.txt")
    ]
    assert len(FakeJobRunner.collect_calls) == 1


def test_batch_runner_pending_terminal_group_respects_stop_timeout(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            auto_start_guardian=False,
        ),
    )
    supervisor = runner._supervision_registry[handle.batch_id]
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

    monkeypatch.setattr(
        supervisor,
        "verify_terminal_group_for_cleanup",
        pending_terminal_group,
    )

    result = runner.stop_and_collect(
        handle,
        local_base_dir=tmp_path / "collect",
        timeout=0,
        poll_interval=0,
        cleanup_on_success=False,
        forget_on_complete=False,
    )

    assert proof_attempts == 1
    assert result.results == {}
    assert "WATCHDOG_TERMINAL_GROUP_PENDING" in result.failures["alpha"]
    assert FakeJobRunner.collect_calls == []
    record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert record.state is SupervisionState.CLEANUP_FAILED
    assert "artifact_sources" not in record.remote_registry


@pytest.mark.parametrize(
    "proof_error",
    (
        pytest.param(
            RemoteCommandError("terminal group proof", 70, "WATCHDOG_TERMINAL_GROUP_PENDING\n"),
            id="wrong-exit",
        ),
        pytest.param(
            RemoteCommandError("terminal group proof", 69, "unexpected proof failure\n"),
            id="wrong-stderr",
        ),
        pytest.param(
            RemoteCommandError(
                "terminal group proof",
                69,
                "WATCHDOG_TERMINAL_GROUP_PENDING\nunexpected extra line\n",
            ),
            id="extra-stderr",
        ),
        pytest.param(RuntimeError("WATCHDOG_TERMINAL_GROUP_PENDING"), id="wrong-error-type"),
    ),
)
def test_batch_runner_does_not_retry_nonpending_terminal_group_errors(
    proof_error: Exception,
) -> None:
    class RejectingSupervisor:
        attempts = 0
        cleanup_errors: list[str] = []

        def verify_terminal_group_for_cleanup(self, entry, *, session) -> None:
            del entry, session
            self.attempts += 1
            raise proof_error

        def mark_cleanup_failed(self, entry, *, error: str) -> None:
            del entry
            self.cleanup_errors.append(error)

    supervisor = RejectingSupervisor()

    with pytest.raises(type(proof_error), match=str(proof_error)):
        BatchRunner._verify_supervised_terminal_group_for_collection(
            supervisor,
            object(),
            session=object(),
            record_cleanup_failure=True,
            retry_pending=True,
            deadline=time.monotonic() + 1.0,
            poll_interval=0,
        )

    assert supervisor.attempts == 1
    assert supervisor.cleanup_errors == [str(proof_error)]


@pytest.mark.parametrize(
    ("stored_boot_id", "current_boot_id", "terminal_group_preverified", "cleanup_succeeds"),
    (
        (
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            False,
            True,
        ),
        (
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            False,
            False,
        ),
        (None, "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", False, False),
        ("not-a-canonical-boot-id", "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", False, False),
        ("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "not-a-canonical-boot-id", False, False),
        (
            "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            True,
            True,
        ),
    ),
)
def test_batch_runner_cleanup_reaches_reboot_proof_before_remote_workdir_gates(
    monkeypatch,
    tmp_path: Path,
    stored_boot_id: str | None,
    current_boot_id: str,
    terminal_group_preverified: bool,
    cleanup_succeeds: bool,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    registration_boot_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    changed_boot_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"

    class RebootedWorkdirSession(WatchdogFakeSession):
        current_boot_id = registration_boot_id

        def exec(self, command: str, **kwargs) -> CommandResult:
            if "expected_identity_digest=" in command:
                if "terminal_only=0;" in command:
                    return CommandResult(command, 0, f"{registration_boot_id}\n", "")
                expected_is_registration = (
                    f"expected_host_boot_id={registration_boot_id};" in command
                )
                if expected_is_registration and self.__class__.current_boot_id == changed_boot_id:
                    return CommandResult(command, 0, "HOST_REBOOTED\n", "")
                raise RuntimeError("shell exited 69")
            if "REMOTE_PATH_ABSENT" in command:
                return CommandResult(command, 0, "REMOTE_PATH_ABSENT\n", "")
            if "current_host_boot_id=$(cat" in command:
                stdout = "HOST_REBOOTED\n" if self.__class__.current_boot_id == changed_boot_id else ""
                return CommandResult(command, 0, stdout, "")
            return super().exec(command, **kwargs)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=RebootedWorkdirSession,
        job_runner_cls=FakeJobRunner,
    )
    request = ExecutionRequest(
        label="alpha",
        route=make_route("host-a"),
        adapter=CommandAdapter(),
        spec=CommandSpec(argv=("echo", "a")),
    )
    handle = runner.start(
        (request,),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )
    journal = GuardianJournal(tmp_path)
    record = journal.get_job(handle.batch_id, "alpha")
    registry = dict(record.remote_registry)
    if stored_boot_id is None:
        registry.pop("host_boot_id", None)
    else:
        registry["host_boot_id"] = stored_boot_id
    if terminal_group_preverified:
        registry["terminal_group_verified"] = True
    journal.transition(
        handle.batch_id,
        "alpha",
        record.state,
        remote_registry=registry,
    )
    RebootedWorkdirSession.current_boot_id = current_boot_id
    remote_gate_calls: list[str] = []

    def reject_remote_gate(self, job_handle) -> None:
        del self, job_handle
        remote_gate_calls.append("remote gate")
        raise AssertionError("remote identity/status/cleanup gates must follow the reboot proof")

    monkeypatch.setattr(FakeJobRunner, "verify_cleanup_identity", reject_remote_gate)
    monkeypatch.setattr(FakeJobRunner, "status", reject_remote_gate)
    monkeypatch.setattr(FakeJobRunner, "cleanup", reject_remote_gate)

    failures = runner.cleanup(handle)

    final = journal.get_job(handle.batch_id, "alpha")
    assert remote_gate_calls == []
    if cleanup_succeeds:
        assert failures == {}
        assert final.state is SupervisionState.COLLECTED
        assert final.remote_registry["terminal_group_verified"] is True
        assert final.remote_registry["host_reboot_verified"] is True
        assert final.remote_registry["remote_workdir_lost_after_reboot"] is True
    else:
        assert failures == {"alpha": "shell exited 69"}
        assert final.state is SupervisionState.CLEANUP_FAILED
        assert "terminal_group_verified" not in final.remote_registry


def test_batch_runner_supervision_collect_reports_watchdog_unregister_failure(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    WatchdogFakeSession.fail_watchdog_rm = True

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    requests = (
        ExecutionRequest(
            label="alpha",
            route=make_route("host-a"),
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )

    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )
    result = runner.stop_and_collect(handle, local_base_dir=tmp_path / "collect")

    assert result.failures == {"alpha": "remote watchdog unregister failed"}
    assert GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha").state == SupervisionState.CLEANUP_FAILED
    assert runner._snapshot_batch_requests(handle.batch_id) is not None
    assert FakeJobRunner.cleanup_calls == []

    WatchdogFakeSession.fail_watchdog_rm = False
    cleanup_failures = runner.cleanup(handle)

    assert cleanup_failures == {}
    assert GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha").state == SupervisionState.COLLECTED
    assert FakeJobRunner.cleanup_calls == [handle.entries[0].job_handle.job_id]


def test_batch_runner_supervision_records_artifact_sources_before_cleanup_failure(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    register_cleanup_recording_resume()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    WatchdogFakeSession.fail_watchdog_rm = True

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    requests = (
        ExecutionRequest(
            label="alpha",
            route=make_route("host-a"),
            adapter=CleanupRecordingAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )

    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )
    result = runner.stop_and_collect(handle, local_base_dir=tmp_path / "collect")

    assert result.failures == {"alpha": "remote watchdog unregister failed"}
    record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert record.state == SupervisionState.CLEANUP_FAILED
    assert record.remote_registry["artifact_sources"] == [str(tmp_path / "collect" / "alpha" / "out.txt")]
    assert record.remote_registry["artifacts_moved"] is False
    assert CleanupRecordingAdapter.cleanup_calls[0][0] == handle.entries[0].job_handle.job_id


def test_batch_runner_supervision_records_artifact_sources_when_cleanup_is_deferred(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    register_cleanup_recording_resume()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    requests = (
        ExecutionRequest(
            label="alpha",
            route=make_route("host-a"),
            adapter=CleanupRecordingAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )

    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )
    result = runner.stop_and_collect(
        handle,
        local_base_dir=tmp_path / "collect",
        cleanup_on_success=False,
        forget_on_complete=False,
    )

    assert result.failures == {}
    record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert record.state == SupervisionState.RUNNING
    assert record.remote_registry["artifact_sources"] == [str(tmp_path / "collect" / "alpha" / "out.txt")]
    assert record.remote_registry["artifacts_moved"] is False
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == []


def test_batch_runner_collect_supervision_records_artifact_sources_when_cleanup_is_deferred(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    register_cleanup_recording_resume()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    requests = (
        ExecutionRequest(
            label="alpha",
            route=make_route("host-a"),
            adapter=CleanupRecordingAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )

    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )
    result = runner.collect(
        handle,
        local_base_dir=tmp_path / "collect",
        cleanup_on_success=False,
        forget_on_complete=False,
    )

    assert result.failures == {}
    record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert record.state == SupervisionState.RUNNING
    assert record.remote_registry["artifact_sources"] == [str(tmp_path / "collect" / "alpha" / "out.txt")]
    assert record.remote_registry["artifacts_moved"] is False
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == []


def test_batch_runner_supervision_records_success_artifacts_when_other_label_fails(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    register_cleanup_recording_resume()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FailingOnceBetaCollectJobRunner,
    )
    requests = (
        ExecutionRequest(
            label="alpha",
            route=make_route("host-a"),
            adapter=CleanupRecordingAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
        ExecutionRequest(
            label="beta",
            route=make_route("host-a"),
            adapter=CleanupRecordingAdapter(),
            spec=CommandSpec(argv=("echo", "b")),
        ),
    )

    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )
    result = runner.stop_and_collect(handle, local_base_dir=tmp_path / "collect")

    assert result.failures == {"beta": "transient beta collect failure"}
    alpha = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert alpha.state == SupervisionState.RUNNING
    assert alpha.remote_registry["artifact_sources"] == [str(tmp_path / "collect" / "alpha" / "out.txt")]
    assert alpha.remote_registry["artifacts_moved"] is False
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == []


def test_batch_runner_supervision_records_absolute_artifact_sources(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    register_cleanup_recording_resume()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    WatchdogFakeSession.fail_watchdog_rm = True

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )
    requests = (
        ExecutionRequest(
            label="alpha",
            route=make_route("host-a"),
            adapter=CleanupRecordingAdapter(),
            spec=CommandSpec(argv=("echo", "a")),
        ),
    )

    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path / "state", auto_start_guardian=False),
    )
    result = runner.stop_and_collect(handle, local_base_dir=Path("collect"))

    assert result.failures == {"alpha": "remote watchdog unregister failed"}
    record = GuardianJournal(tmp_path / "state").get_job(handle.batch_id, "alpha")
    assert record.remote_registry["artifact_sources"] == [str(tmp_path / "collect" / "alpha" / "out.txt")]


def test_batch_runner_supervision_planned_handle_hook_is_idempotent(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=DoublePlannedHookJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )

    assert [entry.label for entry in handle.entries] == ["alpha"]
    rows = GuardianJournal(tmp_path).list_jobs()
    assert [(row.label, row.state) for row in rows] == [("alpha", SupervisionState.RUNNING)]
    assert rows[0].remote_registry["start_confirmed"] is True
    runner.forget(handle.batch_id)


def test_batch_runner_publishes_planned_capture_lease_after_slow_watchdog_start(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    virtual_now = {"value": 1_000.0}
    events: list[tuple[str, float]] = []

    class LeaseAwareWatchdogSession(WatchdogFakeSession):
        uploads: dict[str, tuple[str, object]] = {}
        exec_history: list[str] = []
        staged_registry: str | None = None
        active_registry: str | None = None
        terminal_marker: str | None = None
        capture_running = False
        capture_stopped = False

        def upload_text(self, remote_path: str, content: str, *, mode=None) -> None:
            super().upload_text(remote_path, content, mode=mode)
            if content.startswith("JOB_ID="):
                self.__class__.staged_registry = content

        def exec(self, command: str, **kwargs) -> CommandResult:
            result = super().exec(command, **kwargs)
            if (
                self.__class__.staged_registry is not None
                and 'mv -f -T -- "$tmp_file" "$job_file"' in command
            ):
                lease_seconds_match = re.search(r"lease_seconds=([0-9]+);", command)
                assert lease_seconds_match is not None
                lease_until = int(virtual_now["value"]) + int(lease_seconds_match.group(1))
                self.__class__.active_registry = (
                    self.__class__.staged_registry + f"LEASE_UNTIL={lease_until}\n"
                )
                self.__class__.staged_registry = None
                events.append(("publish", virtual_now["value"]))
                return CommandResult(
                    command=command,
                    exit_code=0,
                    stdout=watchdog_publish_ack(command, lease_until),
                    stderr="",
                )
            return result

        @classmethod
        def scan_once(cls) -> None:
            events.append(("scan", virtual_now["value"]))
            assert cls.capture_running
            assert cls.active_registry is not None
            fields = dict(line.split("=", 1) for line in cls.active_registry.splitlines())
            if virtual_now["value"] < int(fields["LEASE_UNTIL"]):
                return
            cls.capture_running = False
            cls.capture_stopped = True
            cls.terminal_marker = (
                f"JOB_ID={fields['JOB_ID']}\n"
                f"REGISTRATION_ID={fields['REGISTRATION_ID']}\n"
                "STATUS=remote_stopped\n"
            )
            cls.active_registry = None

    class PlannedCaptureJobRunner(FakeJobRunner):
        def start_tool(
            self,
            adapter,
            spec,
            *,
            job_id: str | None = None,
            preflight: bool = True,
            on_planned_handle=None,
        ) -> JobHandle:
            handle = super().start_tool(
                adapter,
                spec,
                job_id=job_id,
                preflight=preflight,
                on_planned_handle=on_planned_handle,
            )
            events.append(("runner-start", virtual_now["value"]))
            LeaseAwareWatchdogSession.capture_running = True
            LeaseAwareWatchdogSession.scan_once()
            return handle

    def slow_ensure(session, *, remote_base_dir: str, scan_interval: float) -> None:
        assert isinstance(session, LeaseAwareWatchdogSession)
        assert remote_base_dir == "/tmp/wirestride"
        assert scan_interval == 2.0
        events.append(("ensure", virtual_now["value"]))
        virtual_now["value"] += 90.0

    monkeypatch.setattr(RemoteWatchdog, "ensure_running", slow_ensure)
    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        lambda *args, **kwargs: None,
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=LeaseAwareWatchdogSession,
        job_runner_cls=PlannedCaptureJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="capture",
                route=make_route("host-a"),
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="lo",
                    timeout=300.0,
                    sudo=False,
                    strategy=ExecutionStrategy(
                        lifecycle=ExecutionLifecycle.DETACHED,
                        privilege=PrivilegeStrategy.NONE,
                    ),
                ),
            ),
        ),
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            auto_start_guardian=False,
            remote_lease=60.0,
        ),
    )

    assert events == [
        ("ensure", 1_000.0),
        ("publish", 1_090.0),
        ("runner-start", 1_090.0),
        ("scan", 1_090.0),
        ("publish", 1_090.0),
    ]
    assert LeaseAwareWatchdogSession.active_registry is not None
    remote_fields = dict(
        line.split("=", 1) for line in LeaseAwareWatchdogSession.active_registry.splitlines()
    )
    assert remote_fields["LEASE_UNTIL"] == "1151"
    assert remote_fields["STATUS"] == "running"
    assert LeaseAwareWatchdogSession.capture_running is True
    assert LeaseAwareWatchdogSession.capture_stopped is False
    assert LeaseAwareWatchdogSession.terminal_marker is None
    record = GuardianJournal(tmp_path).get_job(handle.batch_id, "capture")
    assert record.remote_registry["sensor_lease_until"] == 1_151
    assert record.remote_registry["remote_publish_confirmed"] is True
    assert "lease_until" not in record.remote_registry
    assert record.remote_registry["start_confirmed"] is True
    assert sum(
        'mv -f -T -- "$tmp_file" "$job_file"' in command
        for command in LeaseAwareWatchdogSession.exec_history
    ) == 2
    runner.forget(handle.batch_id)


def test_batch_runner_supervision_rejects_mismatched_planned_handle(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=MismatchedPlannedHookJobRunner,
    )

    with pytest.raises(RuntimeError, match="different handle"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    rows = GuardianJournal(tmp_path).list_jobs()
    assert [(row.label, row.state) for row in rows] == [
        ("alpha", SupervisionState.CLEANUP_FAILED)
    ]
    assert rows[0].remote_registry.get("remote_unregister_required", True) is True
    assert FakeJobRunner.cleanup_calls == []


def test_batch_runner_supervision_retires_planned_launch_failure_without_artifact_cleanup(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    monkeypatch.setattr(
        CommandAdapter,
        "cleanup_artifacts",
        lambda self, session, spec, handle, artifact_manifest: (_ for _ in ()).throw(
            RuntimeError("cleanup cannot find removed workdir")
        ),
    )

    class NeverDispatchedAfterPlannedHookJobRunner(FailingAfterPlannedHookJobRunner):
        def start_tool(
            self,
            adapter,
            spec,
            *,
            job_id: str | None = None,
            preflight: bool = True,
            on_planned_handle=None,
            on_start_not_dispatched=None,
        ) -> JobHandle:
            try:
                return super().start_tool(
                    adapter,
                    spec,
                    job_id=job_id,
                    preflight=preflight,
                    on_planned_handle=on_planned_handle,
                )
            except RuntimeError:
                assert on_start_not_dispatched is not None
                on_start_not_dispatched()
                raise

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=NeverDispatchedAfterPlannedHookJobRunner,
    )

    with pytest.raises(RuntimeError, match="remote start failed after planning"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    rows = GuardianJournal(tmp_path).list_jobs()
    assert [(row.label, row.state) for row in rows] == [("alpha", SupervisionState.COLLECTED)]
    assert any(
        ".wirestride-watchdog/jobs/" in command
        and "expected_template_digest=" in command
        and "ACTIVE_GENERATION_UNREGISTERED=" in command
        for command in WatchdogFakeSession.exec_history
    )
    assert FakeJobRunner.cleanup_calls


@pytest.mark.parametrize("stale_marker", (False, True))
@pytest.mark.parametrize("retain_private_proof", (False, True))
def test_batch_public_supervised_cleanup_retries_fenced_never_dispatched_entry(
    monkeypatch,
    tmp_path: Path,
    stale_marker: bool,
    retain_private_proof: bool,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    class NeverDispatchedAfterPlannedHookJobRunner(FailingAfterPlannedHookJobRunner):
        def start_tool(
            self,
            adapter,
            spec,
            *,
            job_id: str | None = None,
            preflight: bool = True,
            on_planned_handle=None,
            on_start_not_dispatched=None,
        ) -> JobHandle:
            try:
                return super().start_tool(
                    adapter,
                    spec,
                    job_id=job_id,
                    preflight=preflight,
                    on_planned_handle=on_planned_handle,
                )
            except RuntimeError:
                assert on_start_not_dispatched is not None
                on_start_not_dispatched()
                raise

    WatchdogFakeSession.fail_watchdog_rm = True
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=NeverDispatchedAfterPlannedHookJobRunner,
        max_retained_batches=0,
    )
    with pytest.raises(RuntimeError, match="cleanup was incomplete"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    handle = runner.last_start_recovery_handle
    assert handle is not None
    # Prove that the public path uses the fenced journal snapshot, not this
    # process's cache, after an interrupted rollback.
    if not retain_private_proof:
        runner._never_dispatched_entry_registry.pop(handle.batch_id, None)
    WatchdogFakeSession.fail_watchdog_rm = False

    if stale_marker:
        record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
        registry = dict(record.remote_registry)
        marker = dict(registry["runner_start_never_dispatched"])
        marker["snapshot_sha256"] = "f" * 64
        registry["runner_start_never_dispatched"] = marker
        GuardianJournal(tmp_path).transition(
            handle.batch_id,
            "alpha",
            record.state,
            remote_registry=registry,
        )
        failures = runner.cleanup(handle)
        assert "never-dispatched" in failures["alpha"]
        assert GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha").state is not SupervisionState.COLLECTED
        return

    assert runner.cleanup(handle) == {}
    record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert record.state is SupervisionState.COLLECTED


def test_batch_runner_preserves_unconfirmed_remote_lease_without_terminal_group_proof(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    def reject_unconfirmed_group(*args, terminal_only: bool = False, **kwargs) -> None:
        del args, kwargs
        if terminal_only:
            raise RuntimeError("remote process group still has a live child")

    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        reject_unconfirmed_group,
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FailingAfterPlannedHookJobRunner,
    )

    with pytest.raises(RuntimeError, match="cleanup was incomplete"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    rows = GuardianJournal(tmp_path).list_jobs()
    assert len(rows) == 1
    record = rows[0]
    assert record.label == "alpha"
    assert record.state is SupervisionState.CLEANUP_FAILED
    assert record.remote_registry["remote_watchdog_enabled"] is True
    assert record.remote_registry["remote_unregister_required"] is True
    assert record.remote_registry["start_confirmed"] is False
    assert FakeJobRunner.cleanup_calls == []


def test_batch_runner_supervision_planned_launch_failure_preserves_external_artifacts(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    register_cleanup_recording_resume()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FailingAfterPlannedExternalManifestJobRunner,
    )

    with pytest.raises(RuntimeError, match="remote start failed after planning"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CleanupRecordingAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == [FakeJobRunner.start_calls[0][3]]


def test_batch_runner_supervision_planned_launch_failure_cleans_managed_rotated_tcpdump(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FailingAfterPlannedHookJobRunner,
    )
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )

    with pytest.raises(RuntimeError, match="remote start failed after planning"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=TcpdumpAdapter(),
                    spec=spec,
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    job_id = FakeJobRunner.start_calls[0][3]
    managed_job_dir = stable_remote_internal_name(
        f"/tmp/wirestride/{job_id}",
        fallback="job",
        field_name="remote workdir",
    )
    assert any(
        f"rm -rf -- /tmp/wirestride-captures/{managed_job_dir}/tcpdump" in command
        for command in WatchdogFakeSession.exec_history
    )
    assert FakeJobRunner.cleanup_calls == [job_id]


def test_batch_runner_supervision_planned_launch_failure_cleans_managed_rotated_dumpcap(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FailingAfterPlannedHookJobRunner,
    )
    spec = DumpcapSpec(
        interfaces=("eth0",),
        rotation_file_size_mb=1,
        rotation_file_count=2,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )

    with pytest.raises(RuntimeError, match="remote start failed after planning"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=DumpcapAdapter(),
                    spec=spec,
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    job_id = FakeJobRunner.start_calls[0][3]
    managed_job_dir = stable_remote_internal_name(
        f"/tmp/wirestride/{job_id}",
        fallback="job",
        field_name="remote workdir",
    )
    assert any(
        f"rm -rf -- /tmp/wirestride-captures/{managed_job_dir}/dumpcap" in command
        for command in WatchdogFakeSession.exec_history
    )
    assert FakeJobRunner.cleanup_calls == [job_id]


def test_batch_runner_supervision_planned_launch_failure_checks_status_before_artifact_cleanup(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    register_cleanup_recording_resume()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=RunningAfterPlannedExternalManifestJobRunner,
    )

    with pytest.raises(RuntimeError, match="cleanup was incomplete"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CleanupRecordingAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    assert CleanupRecordingAdapter.cleanup_calls == []
    assert FakeJobRunner.cleanup_calls == []


def test_batch_runner_supervision_retires_journal_after_start_rollback(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    FakeJobRunner.fail_on_argv = ("echo", "boom")

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(RuntimeError, match="failed to start"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "ok")),
                ),
                ExecutionRequest(
                    label="beta",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "boom")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    rows = GuardianJournal(tmp_path).list_jobs()
    assert {row.label: row.state for row in rows} == {
        "alpha": SupervisionState.COLLECTED,
        "beta": SupervisionState.COLLECTED,
    }


def test_batch_runner_supervision_preflight_failure_leaves_no_journal(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    def fail_preflight(self, session, spec) -> None:
        del self, session, spec
        raise ToolPreflightError("preflight failed for host-a")

    monkeypatch.setattr(CommandAdapter, "preflight", fail_preflight)

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(RuntimeError, match="preflight failed"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    assert GuardianJournal(tmp_path).list_jobs() == ()


def test_batch_runner_supervision_rejects_unsupported_before_preflight(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: False)

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(Exception, match="Linux"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    assert FakeConnector.calls == []
    assert FakeJobRunner.start_calls == []
    assert GuardianJournal(tmp_path).list_jobs() == ()


def test_batch_runner_required_supervision_rejects_ssh_agent_before_connect(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    route = RouteSpec.direct(
        HopSpec(
            host="host-a",
            user="hopper",
            auth=AuthSpec(allow_agent=True),
        )
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(
        UnsupportedSupervisionError,
        match="SSH agent authentication.*cannot be bounded or cancelled",
    ):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path),
        )

    assert FakeConnector.calls == []
    assert FakeJobRunner.start_calls == []
    assert GuardianJournal(tmp_path).list_jobs() == ()


def test_batch_runner_best_effort_disables_supervision_for_ssh_agent_route(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    route = RouteSpec.direct(
        HopSpec(
            host="host-a",
            user="hopper",
            auth=AuthSpec(allow_agent=True),
        )
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            mode="best_effort",
        ),
    )

    assert len(handle.entries) == 1
    assert runner.last_supervision_status is not None
    assert runner.last_supervision_status.active is False
    assert runner.last_supervision_status.warnings == (
        "crash supervision disabled: crash supervision does not support SSH agent authentication "
        "because agent identity queries cannot be bounded or cancelled",
    )
    assert FakeJobRunner.start_calls
    assert GuardianJournal(tmp_path).list_jobs() == ()


def test_batch_runner_best_effort_disables_supervision_on_unsupported_platform(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: False)

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            mode="best_effort",
        ),
    )

    assert len(handle.entries) == 1
    assert runner.last_supervision_status is not None
    assert runner.last_supervision_status.requested is True
    assert runner.last_supervision_status.active is False
    assert runner.last_supervision_status.local_guardian is False
    assert runner.last_supervision_status.remote_watchdog is False
    assert runner.last_supervision_status.mode == "best_effort"
    assert runner.last_supervision_status.warnings == (
        "crash supervision disabled: crash supervision is supported only on Linux in v1",
    )
    assert FakeJobRunner.start_calls
    assert GuardianJournal(tmp_path).list_jobs() == ()


def test_batch_runner_best_effort_disables_supervision_when_guardian_unavailable(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    monkeypatch.setattr(
        "wirestride.guardian.ensure_guardian_running",
        lambda policy: type(
            "GuardianResult",
            (),
            {
                "running": False,
                "warnings": ("local guardian auto-start failed: denied",),
            },
        )(),
    )

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            mode="best_effort",
        ),
    )

    assert len(handle.entries) == 1
    assert runner.last_supervision_status is not None
    assert runner.last_supervision_status.active is False
    assert runner.last_supervision_status.local_guardian is False
    assert runner.last_supervision_status.remote_watchdog is False
    assert runner.last_supervision_status.warnings == (
        "crash supervision disabled: local guardian is unavailable or incompatible: "
        "local guardian auto-start failed: denied",
    )
    assert WatchdogFakeSession.exec_history == []
    assert GuardianJournal(tmp_path).list_jobs() == ()


def test_batch_runner_best_effort_disables_supervision_when_local_journal_setup_fails(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    def fail_create(**kwargs):
        del kwargs
        raise PermissionError("journal denied")

    monkeypatch.setattr("wirestride.supervision.SupervisionCoordinator.create", fail_create)

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            mode="best_effort",
        ),
    )

    assert len(handle.entries) == 1
    assert runner.last_supervision_status is not None
    assert runner.last_supervision_status.active is False
    assert runner.last_supervision_status.local_guardian is False
    assert runner.last_supervision_status.remote_watchdog is False
    assert runner.last_supervision_status.warnings == (
        "crash supervision disabled: journal denied",
    )
    assert FakeJobRunner.start_calls
    assert WatchdogFakeSession.exec_history == []


def test_batch_runner_best_effort_removes_partial_pending_journal_when_setup_fails(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    def partial_pending(self, *, requests, local_dir_names):
        first = requests[0]
        self.journal.record_pending(
            batch_id=self.batch_id,
            label=first.label,
            request=first,
            recovery_target=RecoveryTarget(
                label=first.label,
                local_dir=tmp_path / "out" / local_dir_names[first.label],
            ),
            owner_pid=self.owner_pid,
            owner_start_time=self.owner_start_time,
        )
        raise PermissionError("pending denied")

    monkeypatch.setattr("wirestride.supervision.SupervisionCoordinator.record_pending", partial_pending)

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
            ExecutionRequest(
                label="beta",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "b")),
            ),
        ),
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            mode="best_effort",
        ),
    )

    assert len(handle.entries) == 2
    assert GuardianJournal(tmp_path).list_jobs() == ()
    assert runner.last_supervision_status is not None
    assert runner.last_supervision_status.active is False
    assert runner.last_supervision_status.warnings == (
        "crash supervision disabled: pending denied",
    )


def test_batch_runner_required_supervision_fails_when_guardian_unavailable(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    monkeypatch.setattr(
        "wirestride.guardian.ensure_guardian_running",
        lambda policy: type(
            "GuardianResult",
            (),
            {
                "running": False,
                "warnings": ("local guardian auto-start failed: denied",),
            },
        )(),
    )

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(UnsupportedSupervisionError, match="local guardian is unavailable or incompatible"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path),
        )

    assert FakeConnector.calls == []
    assert WatchdogFakeSession.exec_history == []
    assert GuardianJournal(tmp_path).list_jobs() == ()


def test_batch_runner_required_supervision_rejects_masked_modern_time_namespaces_before_ssh(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    namespace_dir = type("NamespaceDirectory", (), {"st_mode": 0o040000})()

    def fake_stat(path: str) -> object:
        if path in (
            "/proc/self/ns/time",
            "/proc/self/ns/time_for_children",
            "/proc/self/timens_offsets",
        ):
            raise FileNotFoundError(path)
        assert path == "/proc/self/ns"
        return namespace_dir

    class SupervisionProcPath(type(tmp_path)):
        def read_text(self, *args, **kwargs) -> str:
            if self == Path("/proc/sys/kernel/random/boot_id"):
                assert kwargs == {"encoding": "ascii"}
                return "test-boot-id\n"
            if self == Path("/proc/sys/kernel/osrelease"):
                assert kwargs == {"encoding": "ascii"}
                return "6.12.1-masked\n"
            return super().read_text(*args, **kwargs)

    monkeypatch.setattr("wirestride.guardian._is_linux", lambda: True)
    monkeypatch.setattr(supervision_module, "is_linux_platform", lambda: True)
    monkeypatch.setattr(supervision_module.time, "CLOCK_BOOTTIME", 7, raising=False)
    monkeypatch.setattr(supervision_module.time, "clock_gettime", lambda clock: 42.5, raising=False)
    supervision_os = types.SimpleNamespace(**vars(supervision_module.os))
    supervision_os.stat = fake_stat
    monkeypatch.setattr(supervision_module, "os", supervision_os)
    monkeypatch.setattr(supervision_module, "Path", SupervisionProcPath)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(
        UnsupportedSupervisionError,
        match="time-namespace identity is unavailable",
    ):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path),
        )

    assert FakeConnector.calls == []
    assert WatchdogFakeSession.exec_history == []


def test_batch_runner_best_effort_continues_local_only_when_remote_watchdog_fails(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    monkeypatch.setattr(
        "wirestride.guardian.ensure_guardian_running",
        lambda policy: type("GuardianResult", (), {"running": True, "warnings": ()})(),
    )
    WatchdogFakeSession.fail_watchdog_start = True

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )

    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            mode="best_effort",
        ),
    )

    record = GuardianJournal(tmp_path).get_job(handle.batch_id, "alpha")
    assert record.state == SupervisionState.RUNNING
    assert record.remote_registry["remote_watchdog_enabled"] is False
    assert record.remote_registry["remote_unregister_required"] is False
    assert runner.last_supervision_status is not None
    assert runner.last_supervision_status.active is True
    assert runner.last_supervision_status.local_guardian is True
    assert runner.last_supervision_status.remote_watchdog is False
    assert runner.last_supervision_status.warnings == (
        "remote watchdog disabled for alpha: watchdog start failed",
    )
    runner.forget(handle.batch_id)


@pytest.mark.parametrize("failed_asset", ("wrapper", "row"))
def test_batch_runner_pre_mutation_upload_failure_is_strictly_fenced(
    monkeypatch,
    tmp_path: Path,
    failed_asset: str,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    class PlannedUploadFailureSession(WatchdogFakeSession):
        failed = False
        uploads: dict[str, tuple[str, object]] = {}
        exec_history: list[str] = []

        def upload_text(self, remote_path: str, content: str, *, mode=None) -> None:
            marker = ".wrapper-upload-" if failed_asset == "wrapper" else ".row-"
            if not self.__class__.failed and marker in remote_path:
                self.__class__.failed = True
                raise RuntimeError(f"watchdog {failed_asset} upload failed")
            super().upload_text(remote_path, content, mode=mode)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=PlannedUploadFailureSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(RuntimeError, match=f"watchdog {failed_asset} upload failed"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                mode="best_effort",
            ),
        )

    records = GuardianJournal(tmp_path).list_jobs()
    assert len(records) == 1
    record = records[0]
    assert record.state is SupervisionState.COLLECTED
    assert record.remote_registry["remote_watchdog_enabled"] is False
    assert record.remote_registry["remote_unregister_required"] is False
    assert "runner_start_never_dispatched" not in record.remote_registry
    assert PlannedUploadFailureSession.failed is True
    assert not any(
        "WIRESTRIDE_LEASE_PUBLISHED_V1=" in command
        for command in PlannedUploadFailureSession.exec_history
    )
    strict_commands = [
        command
        for command in PlannedUploadFailureSession.exec_history
        if "expected_template_digest=" in command
        and "ACTIVE_GENERATION_UNREGISTERED=" in command
    ]
    assert len(strict_commands) == 1
    assert "allow_absent_generation=1;" in strict_commands[0]
    assert "ensure_current_strict_intent || exit 75;" in strict_commands[0]
    assert not any(
        "runner.sh start" in command
        for command in PlannedUploadFailureSession.exec_history
    )


def test_batch_runner_planned_clock_rollback_preserves_original_clock_error(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    current_snapshot: list[tuple[str, float] | None] = [("clock-a", 100.0)]

    def strict_snapshot() -> tuple[str, float]:
        snapshot = current_snapshot[0]
        if snapshot is None:
            raise supervision_module._ControllerLeaseClockError(
                "test clock unavailable"
            )
        return snapshot

    real_claim = SupervisionCoordinator._claim_planned_handle_recovery

    def claim_then_lose_clock(
        self: SupervisionCoordinator,
        entry: ExecutionHandle,
    ) -> None:
        real_claim(self, entry)
        current_snapshot[0] = None

    def admit(
        cls,
        session,
        registry,
        *,
        _limit=None,
        _validate_only: bool = False,
    ) -> None:
        del cls, session, _limit
        if not _validate_only:
            registry["remote_generation_admitted"] = True

    monkeypatch.setattr(supervision_module, "is_linux_platform", lambda: True)
    monkeypatch.setattr(
        supervision_module,
        "_linux_controller_lease_clock_snapshot",
        lambda: current_snapshot[0],
    )
    monkeypatch.setattr(
        supervision_module,
        "_strict_controller_lease_clock_snapshot",
        strict_snapshot,
    )
    mark_guardian_running(monkeypatch)
    monkeypatch.setattr(
        SupervisionCoordinator,
        "_claim_planned_handle_recovery",
        claim_then_lose_clock,
    )
    monkeypatch.setattr(RemoteWatchdog, "_admit_generation", classmethod(admit))
    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        BatchRunner,
        "_cleanup_started_entries",
        lambda *args, **kwargs: {},
    )

    class PlannedClockSession(WatchdogFakeSession):
        uploads: dict[str, tuple[str, object]] = {}
        exec_history: list[str] = []

        def remove_tree(self, remote_path: str) -> None:
            del remote_path

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=PlannedClockSession,
        job_runner_cls=JobRunner,
    )

    with pytest.raises(supervision_module._ControllerLeaseClockError) as exc_info:
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
            ),
        )

    assert "no ambiguous active watchdog publication" not in str(exc_info.value)
    assert not any(
        "runner.sh start" in command for command in PlannedClockSession.exec_history
    )


def test_batch_runner_ambiguous_active_publication_fails_without_handle(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    WatchdogFakeSession.fail_watchdog_activation_after_publish = True
    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        lambda *args, **kwargs: None,
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=JobRunner,
    )

    with pytest.raises(RuntimeError, match="transport lost after watchdog publish"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="best_effort",
            ),
        )

    record = GuardianJournal(tmp_path).list_jobs()[0]
    assert record.state is SupervisionState.CLEANUP_FAILED
    assert record.remote_registry["start_confirmed"] is False
    assert record.remote_registry["remote_publish_attempted"] is True
    assert record.remote_registry["remote_watchdog_enabled"] is True
    assert record.remote_registry["remote_unregister_required"] is True
    assert "runner_start_never_dispatched" not in record.remote_registry
    assert any("runner.sh start" in command for command in WatchdogFakeSession.exec_history)


@pytest.mark.parametrize("mode", ("required", "best_effort"))
def test_batch_runner_ambiguous_planned_publish_never_dispatches_and_remains_recoverable(
    monkeypatch,
    tmp_path: Path,
    mode: str,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    class AmbiguousPlannedSession(WatchdogFakeSession):
        removed_workdirs: list[str] = []
        events: list[str] = []
        fail_watchdog_register_after_publish = True

        def exec(self, command: str, **kwargs) -> CommandResult:
            if (
                ".wirestride-watchdog/jobs/" in command
                and "expected_template_digest=" in command
                and "ACTIVE_GENERATION_UNREGISTERED=" in command
            ):
                self.__class__.events.append("unregister")
            return super().exec(command, **kwargs)

        def remove_tree(self, remote_path: str) -> None:
            self.__class__.events.append("remove-workdir")
            self.__class__.removed_workdirs.append(remote_path)

    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)

    def reject_unproven_terminal_group(*args, **kwargs) -> None:
        del args, kwargs
        raise RuntimeError("planned process group is not terminally proven")

    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        reject_unproven_terminal_group,
    )
    real_transition_if_current = GuardianJournal.transition_if_current
    remaining_fence_cas_failures = 1

    def fail_first_fence_cas(self, *args, **kwargs) -> bool:
        nonlocal remaining_fence_cas_failures
        registry = kwargs.get("remote_registry")
        is_never_dispatched_fence = (
            isinstance(registry, dict)
            and "runner_start_never_dispatched" in registry
            and registry.get("remote_watchdog_enabled") is False
            and registry.get("remote_unregister_required") is False
        )
        if is_never_dispatched_fence:
            assert kwargs.get("expected_snapshot") is not None
        if remaining_fence_cas_failures and is_never_dispatched_fence:
            remaining_fence_cas_failures -= 1
            return False
        return real_transition_if_current(self, *args, **kwargs)

    monkeypatch.setattr(GuardianJournal, "transition_if_current", fail_first_fence_cas)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=AmbiguousPlannedSession,
        job_runner_cls=JobRunner,
    )

    with pytest.raises(
        RuntimeError,
        match="supervision record changed while fencing never-dispatched registration",
    ):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode=mode,
            ),
        )

    assert AmbiguousPlannedSession.removed_workdirs == []
    rows = GuardianJournal(tmp_path).list_jobs()
    assert len(rows) == 1
    planned = rows[0]
    assert planned.state is SupervisionState.CLEANUP_FAILED
    assert planned.snapshot is not None
    assert planned.remote_registry["start_confirmed"] is False
    assert planned.remote_registry["remote_publish_attempted"] is True
    assert planned.remote_registry["remote_watchdog_enabled"] is True
    assert planned.remote_registry["remote_unregister_required"] is True
    marker = planned.remote_registry["runner_start_never_dispatched"]
    assert marker["registration_id"] == planned.remote_registry["registration_id"]
    assert len(marker["snapshot_sha256"]) == 64
    assert AmbiguousPlannedSession.events == ["unregister"]
    assert not any("runner.sh start" in command for command in AmbiguousPlannedSession.exec_history)
    assert any(
        'mv -f -T -- "$tmp_file" "$job_file"' in command
        for command in AmbiguousPlannedSession.exec_history
    )
    unregister_commands = [
        command
        for command in AmbiguousPlannedSession.exec_history
        if ".wirestride-watchdog/jobs/" in command
        and "expected_template_digest=" in command
        and "ACTIVE_GENERATION_UNREGISTERED=" in command
    ]
    assert len(unregister_commands) == 1
    assert f"registration_id={marker['registration_id']};" in unregister_commands[0]

    class PlannedRecoveryBatchRunner:
        cleanup_calls: list[str] = []

        def __init__(self, **kwargs) -> None:
            del kwargs

        def _remember_batch_requests(self, *args, **kwargs) -> None:
            del args, kwargs

        def _entry_status(self, batch: BatchHandle, label: str) -> JobStatus:
            del label
            return JobStatus(
                job_id=batch.entries[0].job_handle.job_id,
                state=JobState.UNKNOWN,
            )

        def _cleanup_planned_start_failures(self, batch: BatchHandle) -> dict[str, str]:
            assert AmbiguousPlannedSession.removed_workdirs == []
            assert AmbiguousPlannedSession.events == ["unregister", "unregister"]
            AmbiguousPlannedSession.events.append("cleanup")
            self.__class__.cleanup_calls.append(batch.entries[0].job_handle.job_id)
            return {}

    monkeypatch.setattr("wirestride.batch.BatchRunner", PlannedRecoveryBatchRunner)
    service = LocalGuardianService(tmp_path, owner_timeout=0.01)

    @contextmanager
    def recovery_remote_session(
        route: RouteSpec,
        *,
        deadline: supervision_module._ControllerLeaseDeadline,
    ):
        assert deadline.clock_id == service._controller_lease_clock_id
        assert deadline.value > 0
        with AmbiguousPlannedSession(FakeConnectedRoute(route)) as recovery_session:
            yield recovery_session

    monkeypatch.setattr(service, "_lease_remote_session", recovery_remote_session)

    failures = service.recover_once()

    assert failures == {}
    assert PlannedRecoveryBatchRunner.cleanup_calls == [planned.snapshot.job_handle.job_id]
    assert AmbiguousPlannedSession.events == ["unregister", "unregister", "cleanup"]
    unregister_commands = [
        command
        for command in AmbiguousPlannedSession.exec_history
        if ".wirestride-watchdog/jobs/" in command
        and "expected_template_digest=" in command
        and "ACTIVE_GENERATION_UNREGISTERED=" in command
    ]
    assert len(unregister_commands) == 2
    assert all(
        f"registration_id={marker['registration_id']};" in command
        for command in unregister_commands
    )
    recovered = GuardianJournal(tmp_path).get_job(planned.batch_id, "alpha")
    assert recovered.state is SupervisionState.COLLECTED
    assert recovered.remote_registry["remote_unregister_required"] is False
    assert recovered.remote_registry["remote_watchdog_enabled"] is False
    assert "runner_start_never_dispatched" not in recovered.remote_registry


@pytest.mark.parametrize(
    "start_failure",
    [
        RuntimeError("second stop context upload failed"),
        KeyboardInterrupt("batch start interrupted"),
        SystemExit(24),
    ],
    ids=["ordinary-exception", "keyboard-interrupt", "system-exit"],
)
def test_local_rollback_cleans_fenced_post_publication_failure(
    monkeypatch,
    tmp_path: Path,
    start_failure: BaseException,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    class LocalPostCallbackFailureSession(WatchdogFakeSession):
        uploads: dict[str, tuple[str, object]] = {}
        exec_history: list[str] = []
        events: list[str] = []
        removed_workdirs: list[str] = []
        stop_context_uploads = 0

        def upload_text(self, remote_path: str, content: str, *, mode=None) -> None:
            super().upload_text(remote_path, content, mode=mode)
            if remote_path.endswith("/stop.context.json"):
                self.__class__.stop_context_uploads += 1
                if self.__class__.stop_context_uploads == 2:
                    self.__class__.events.append("stop-context-failed")
                    raise start_failure

        def exec(self, command: str, **kwargs) -> CommandResult:
            if (
                ".wirestride-watchdog/jobs/" in command
                and "expected_template_digest=" in command
                and "ACTIVE_GENERATION_UNREGISTERED=" in command
            ):
                self.__class__.events.append("unregister")
            return super().exec(command, **kwargs)

        def remove_tree(self, remote_path: str) -> None:
            self.__class__.events.append("remove-workdir")
            self.__class__.removed_workdirs.append(remote_path)

    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)

    def reject_unexpected_terminal_group_proof(*args, **kwargs) -> None:
        del args, kwargs
        raise AssertionError("fenced never-dispatched cleanup requested terminal group proof")

    monkeypatch.setattr(
        JobRunner,
        "_verify_terminal_group_for_finalization",
        reject_unexpected_terminal_group_proof,
    )
    real_transition_if_current = GuardianJournal.transition_if_current

    def record_never_dispatched_transitions(self, *args, **kwargs) -> bool:
        registry = kwargs.get("remote_registry")
        expected_registry = kwargs.get("expected_remote_registry")
        marker = registry.get("runner_start_never_dispatched") if isinstance(registry, dict) else None
        marker_created = (
            isinstance(marker, dict)
            and isinstance(expected_registry, dict)
            and "runner_start_never_dispatched" not in expected_registry
        )
        fence_requested = (
            isinstance(marker, dict)
            and registry.get("remote_watchdog_enabled") is False
            and registry.get("remote_unregister_required") is False
        )
        updated = real_transition_if_current(self, *args, **kwargs)
        if updated and marker_created:
            LocalPostCallbackFailureSession.events.append("marker")
        if updated and fence_requested:
            LocalPostCallbackFailureSession.events.append("fence")
        return updated

    monkeypatch.setattr(
        GuardianJournal,
        "transition_if_current",
        record_never_dispatched_transitions,
    )
    real_retire_labels = SupervisionCoordinator.retire_labels

    def record_retire_labels(self, labels) -> None:
        LocalPostCallbackFailureSession.events.append("retire")
        real_retire_labels(self, labels)

    monkeypatch.setattr(SupervisionCoordinator, "retire_labels", record_retire_labels)
    real_stop_heartbeat = SupervisionCoordinator.stop_heartbeat

    def record_stop_heartbeat(self) -> None:
        LocalPostCallbackFailureSession.events.append("heartbeat-stop")
        real_stop_heartbeat(self)

    monkeypatch.setattr(SupervisionCoordinator, "stop_heartbeat", record_stop_heartbeat)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=LocalPostCallbackFailureSession,
        job_runner_cls=JobRunner,
    )

    with pytest.raises(type(start_failure)) as raised:
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="required",
            ),
        )

    assert raised.value is start_failure
    assert LocalPostCallbackFailureSession.events == [
        "stop-context-failed",
        "marker",
        "unregister",
        "fence",
        "remove-workdir",
        "retire",
        "heartbeat-stop",
    ]
    assert len(LocalPostCallbackFailureSession.removed_workdirs) == 1
    assert not any(
        "runner.sh start" in command
        for command in LocalPostCallbackFailureSession.exec_history
    )
    rows = GuardianJournal(tmp_path).list_jobs()
    assert len(rows) == 1
    recovered = rows[0]
    assert recovered.state is SupervisionState.COLLECTED
    assert recovered.remote_registry["remote_watchdog_enabled"] is False
    assert recovered.remote_registry["remote_unregister_required"] is False
    assert "runner_start_never_dispatched" not in recovered.remote_registry


@pytest.mark.parametrize("mode", ("required", "best_effort"))
def test_batch_runner_expired_planned_generation_is_fenced_before_cleanup(
    monkeypatch,
    tmp_path: Path,
    mode: str,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    class ExpiredPlannedSession(WatchdogFakeSession):
        events: list[str] = []
        removed_workdirs: list[str] = []
        registration_id: str | None = None
        remote_row_active = True

        def exec(self, command: str, **kwargs) -> CommandResult:
            if (
                "create_only=1;" in command
                and ".wirestride-watchdog/jobs/" in command
                and "tmp_file=" in command
                and "WIRESTRIDE_LEASE_PUBLISHED_V1=" in command
            ):
                match = re.search(r"registration_id=([0-9a-f]{32});", command)
                nonce_match = re.search(r"publish_nonce=([0-9a-f]{32});", command)
                assert match is not None
                assert nonce_match is not None
                self.__class__.registration_id = match.group(1)
                self.__class__.events.append("expiry-ack")
                self.__class__.exec_history.append(command)
                self.exec_calls.append(command)
                return CommandResult(
                    command=command,
                    exit_code=0,
                    stdout=(
                        "WIRESTRIDE_LEASE_EXPIRED_V1="
                        f"{nonce_match.group(1)}:"
                        f"{match.group(1)}:1700000000\n"
                    ),
                    stderr="",
                )
            if (
                ".wirestride-watchdog/jobs/" in command
                and "expected_template_digest=" in command
                and "ACTIVE_GENERATION_UNREGISTERED=" in command
            ):
                registration_id = self.__class__.registration_id
                assert registration_id is not None
                assert f"registration_id={registration_id};" in command
                assert self.__class__.remote_row_active
                self.__class__.events.append("unregister")
                self.__class__.remote_row_active = False
            return super().exec(command, **kwargs)

        def remove_tree(self, remote_path: str) -> None:
            assert not self.__class__.remote_row_active
            self.__class__.events.append("remove-workdir")
            self.__class__.removed_workdirs.append(remote_path)

    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)

    def reject_unexpected_terminal_group_proof(*args, **kwargs) -> None:
        del args, kwargs
        raise AssertionError("expired never-dispatched cleanup requested terminal group proof")

    monkeypatch.setattr(
        JobRunner,
        "_verify_terminal_group_for_finalization",
        reject_unexpected_terminal_group_proof,
    )
    real_record_running = GuardianJournal.record_running

    def record_expired_never_dispatched_marker(self, *args, **kwargs) -> None:
        real_record_running(self, *args, **kwargs)
        registry = kwargs.get("remote_registry")
        if (
            isinstance(registry, dict)
            and "runner_start_never_dispatched" in registry
            and "marker" not in ExpiredPlannedSession.events
        ):
            ExpiredPlannedSession.events.append("marker")

    monkeypatch.setattr(
        GuardianJournal,
        "record_running",
        record_expired_never_dispatched_marker,
    )
    real_transition_if_current = GuardianJournal.transition_if_current

    def record_never_dispatched_transitions(self, *args, **kwargs) -> bool:
        registry = kwargs.get("remote_registry")
        expected_registry = kwargs.get("expected_remote_registry")
        marker = registry.get("runner_start_never_dispatched") if isinstance(registry, dict) else None
        marker_created = (
            isinstance(marker, dict)
            and isinstance(expected_registry, dict)
            and "runner_start_never_dispatched" not in expected_registry
        )
        fence_requested = (
            isinstance(marker, dict)
            and registry.get("remote_watchdog_enabled") is False
            and registry.get("remote_unregister_required") is False
        )
        updated = real_transition_if_current(self, *args, **kwargs)
        if updated and marker_created:
            ExpiredPlannedSession.events.append("marker")
        if updated and fence_requested:
            ExpiredPlannedSession.events.append("fence")
        return updated

    monkeypatch.setattr(
        GuardianJournal,
        "transition_if_current",
        record_never_dispatched_transitions,
    )
    real_retire_labels = SupervisionCoordinator.retire_labels

    def record_retire_labels(self, labels) -> None:
        ExpiredPlannedSession.events.append("retire")
        real_retire_labels(self, labels)

    monkeypatch.setattr(SupervisionCoordinator, "retire_labels", record_retire_labels)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=ExpiredPlannedSession,
        job_runner_cls=JobRunner,
    )

    with pytest.raises(
        supervision_module._RemoteWatchdogPlannedLeaseExpiredError,
        match="planned remote watchdog lease.*has expired",
    ):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode=mode,
            ),
        )

    assert ExpiredPlannedSession.events == [
        "expiry-ack",
        "marker",
        "unregister",
        "fence",
        "remove-workdir",
        "retire",
    ]
    assert ExpiredPlannedSession.remote_row_active is False
    assert len(ExpiredPlannedSession.removed_workdirs) == 1
    assert not any(
        "runner.sh start" in command for command in ExpiredPlannedSession.exec_history
    )
    unregister_commands = [
        command
        for command in ExpiredPlannedSession.exec_history
        if ".wirestride-watchdog/jobs/" in command
        and "expected_template_digest=" in command
        and "ACTIVE_GENERATION_UNREGISTERED=" in command
    ]
    assert len(unregister_commands) == 1
    assert ExpiredPlannedSession.registration_id is not None
    assert (
        f"registration_id={ExpiredPlannedSession.registration_id};"
        in unregister_commands[0]
    )
    assert "allow_absent_generation=1;" in unregister_commands[0]
    assert "strict_intent_file=" in unregister_commands[0]
    assert "ensure_current_strict_intent || exit 75;" in unregister_commands[0]
    rows = GuardianJournal(tmp_path).list_jobs()
    assert len(rows) == 1
    recovered = rows[0]
    assert recovered.state is SupervisionState.COLLECTED
    assert recovered.remote_registry["start_confirmed"] is False
    assert recovered.remote_registry["remote_watchdog_enabled"] is False
    assert recovered.remote_registry["remote_unregister_required"] is False
    assert recovered.remote_registry["remote_publish_attempted"] is True
    assert "remote_publish_refused" not in recovered.remote_registry
    assert recovered.remote_registry["sensor_lease_until"] == 1_700_000_000
    assert recovered.remote_registry["remote_publish_confirmed"] is True
    assert "lease_until" not in recovered.remote_registry
    assert "runner_start_never_dispatched" not in recovered.remote_registry


@pytest.mark.parametrize("token", ("REMOTE_STOPPED", "REGISTRATION_CONFLICT"))
@pytest.mark.parametrize("mode", ("required", "best_effort"))
def test_batch_runner_ambiguous_planned_refusal_is_fenced_before_cleanup(
    monkeypatch,
    tmp_path: Path,
    token: str,
    mode: str,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    class AmbiguousRefusalSession(WatchdogFakeSession):
        events: list[str] = []
        exec_history: list[str] = []
        removed_workdirs: list[str] = []
        registration_id: str | None = None
        remote_row_active = True

        def exec(self, command: str, **kwargs) -> CommandResult:
            if (
                "create_only=1;" in command
                and ".wirestride-watchdog/jobs/" in command
                and "tmp_file=" in command
                and "WIRESTRIDE_LEASE_PUBLISHED_V1=" in command
            ):
                match = re.search(r"registration_id=([0-9a-f]{32});", command)
                nonce_match = re.search(r"publish_nonce=([0-9a-f]{32});", command)
                assert match is not None
                assert nonce_match is not None
                self.__class__.registration_id = match.group(1)
                self.__class__.events.append("refusal-ack")
                self.__class__.exec_history.append(command)
                self.exec_calls.append(command)
                return CommandResult(
                    command=command,
                    exit_code=0,
                    stdout=(
                        "WIRESTRIDE_LEASE_REFUSED_V1="
                        f"{nonce_match.group(1)}:{match.group(1)}:"
                        f"{'remote_stopped' if token == 'REMOTE_STOPPED' else 'registration_conflict'}"
                        "\nnoise\n"
                    ),
                    stderr="",
                )
            if (
                ".wirestride-watchdog/jobs/" in command
                and "expected_template_digest=" in command
                and "ACTIVE_GENERATION_UNREGISTERED=" in command
            ):
                registration_id = self.__class__.registration_id
                assert registration_id is not None
                assert f"registration_id={registration_id};" in command
                record = GuardianJournal(tmp_path).list_jobs()[0]
                marker = record.remote_registry["runner_start_never_dispatched"]
                assert marker["registration_id"] == registration_id
                assert record.remote_registry["remote_watchdog_enabled"] is True
                assert record.remote_registry["remote_unregister_required"] is True
                assert self.__class__.remote_row_active
                self.__class__.events.extend(("marker", "unregister"))
                self.__class__.remote_row_active = False
            return super().exec(command, **kwargs)

        def remove_tree(self, remote_path: str) -> None:
            assert not self.__class__.remote_row_active
            assert self.__class__.events[-1] == "fence"
            self.__class__.events.append("remove-workdir")
            self.__class__.removed_workdirs.append(remote_path)

    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)

    def reject_unexpected_terminal_group_proof(*args, **kwargs) -> None:
        del args, kwargs
        raise AssertionError("ambiguous refusal cleanup requested terminal group proof")

    monkeypatch.setattr(
        JobRunner,
        "_verify_terminal_group_for_finalization",
        reject_unexpected_terminal_group_proof,
    )
    real_transition_if_current = GuardianJournal.transition_if_current

    def record_never_dispatched_fence(self, *args, **kwargs) -> bool:
        registry = kwargs.get("remote_registry")
        marker = registry.get("runner_start_never_dispatched") if isinstance(registry, dict) else None
        fence_requested = (
            isinstance(marker, dict)
            and registry.get("remote_watchdog_enabled") is False
            and registry.get("remote_unregister_required") is False
        )
        updated = real_transition_if_current(self, *args, **kwargs)
        if updated and fence_requested:
            AmbiguousRefusalSession.events.append("fence")
        return updated

    monkeypatch.setattr(
        GuardianJournal,
        "transition_if_current",
        record_never_dispatched_fence,
    )
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=AmbiguousRefusalSession,
        job_runner_cls=JobRunner,
    )

    with pytest.raises(
        supervision_module._RemoteWatchdogPlannedRefusalAcknowledgementError,
        match="refusal acknowledgement is malformed",
    ):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode=mode,
            ),
        )

    assert AmbiguousRefusalSession.events == [
        "refusal-ack",
        "marker",
        "unregister",
        "fence",
        "remove-workdir",
    ]
    assert AmbiguousRefusalSession.remote_row_active is False
    assert len(AmbiguousRefusalSession.removed_workdirs) == 1
    assert not any(
        "runner.sh start" in command for command in AmbiguousRefusalSession.exec_history
    )
    unregister_commands = [
        command
        for command in AmbiguousRefusalSession.exec_history
        if ".wirestride-watchdog/jobs/" in command
        and "expected_template_digest=" in command
        and "ACTIVE_GENERATION_UNREGISTERED=" in command
    ]
    assert len(unregister_commands) == 1
    assert AmbiguousRefusalSession.registration_id is not None
    assert (
        f"registration_id={AmbiguousRefusalSession.registration_id};"
        in unregister_commands[0]
    )
    assert "allow_absent_generation=1;" in unregister_commands[0]
    assert "strict_intent_file=" in unregister_commands[0]
    assert "ensure_current_strict_intent || exit 75;" in unregister_commands[0]
    rows = GuardianJournal(tmp_path).list_jobs()
    assert len(rows) == 1
    recovered = rows[0]
    assert recovered.state is SupervisionState.COLLECTED
    assert recovered.remote_registry["start_confirmed"] is False
    assert recovered.remote_registry["remote_watchdog_enabled"] is False
    assert recovered.remote_registry["remote_unregister_required"] is False
    assert recovered.remote_registry["remote_publish_attempted"] is True
    assert "remote_publish_refused" not in recovered.remote_registry
    assert "lease_until" not in recovered.remote_registry
    assert "controller_lease_deadline_monotonic" in recovered.remote_registry
    assert recovered.remote_registry["remote_publish_confirmed"] is False
    assert "runner_start_never_dispatched" not in recovered.remote_registry


@pytest.mark.parametrize(
    "interrupt_type",
    [KeyboardInterrupt, SystemExit],
    ids=["keyboard-interrupt", "system-exit"],
)
def test_batch_rollback_ready_interrupt_includes_confirmed_entries(
    monkeypatch,
    tmp_path: Path,
    interrupt_type: type[BaseException],
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        lambda *args, **kwargs: None,
    )
    interrupt = interrupt_type("ready rollback interrupted before dispatch")

    class ReadyInterruptJobRunner(FakeJobRunner):
        def start_tool(
            self,
            adapter,
            spec,
            *,
            job_id: str | None = None,
            preflight: bool = True,
            on_planned_handle=None,
            on_start_not_dispatched=None,
        ) -> JobHandle:
            handle = super().start_tool(
                adapter,
                spec,
                job_id=job_id,
                preflight=preflight,
                on_planned_handle=None,
            )
            handle = replace(
                handle,
                identity_path=f"{handle.remote_workdir}/job.identity",
            )
            if on_planned_handle is not None:
                on_planned_handle(handle)
            if spec.argv == ("echo", "beta"):
                assert on_start_not_dispatched is not None
                on_start_not_dispatched()
                raise interrupt
            return handle

    cleanup_calls: list[tuple[tuple[str, ...], set[str]]] = []

    def record_cleanup(
        self,
        entries,
        *,
        request_context=None,
        supervisor=None,
        confirmed_started_labels=None,
        **kwargs,
    ) -> dict[str, str]:
        del self, request_context, supervisor, kwargs
        cleanup_calls.append(
            (
                tuple(entry.label for entry in entries),
                set(confirmed_started_labels or ()),
            )
        )
        return {}

    monkeypatch.setattr(BatchRunner, "_cleanup_started_entries", record_cleanup)
    retire_calls: list[tuple[str, ...]] = []

    def record_retire_labels(self, labels) -> None:
        del self
        retire_calls.append(tuple(labels))

    monkeypatch.setattr(SupervisionCoordinator, "retire_labels", record_retire_labels)
    heartbeat_stop_calls: list[str] = []
    real_stop_heartbeat = SupervisionCoordinator.stop_heartbeat

    def record_stop_heartbeat(self) -> None:
        heartbeat_stop_calls.append("stop")
        real_stop_heartbeat(self)
        raise RuntimeError("heartbeat stop failed")

    monkeypatch.setattr(SupervisionCoordinator, "stop_heartbeat", record_stop_heartbeat)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=ReadyInterruptJobRunner,
    )

    with pytest.raises(interrupt_type) as raised:
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "alpha")),
                ),
                ExecutionRequest(
                    label="beta",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "beta")),
                ),
            ),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="required",
            ),
        )

    assert raised.value is interrupt
    assert cleanup_calls == [(("alpha", "beta"), {"alpha"})]
    assert retire_calls == [("alpha", "beta")]
    assert heartbeat_stop_calls == ["stop"]
    records = {record.label: record for record in GuardianJournal(tmp_path).list_jobs()}
    assert records["alpha"].remote_registry["start_confirmed"] is True
    assert records["beta"].remote_registry["start_confirmed"] is False
    assert "runner_start_never_dispatched" in records["beta"].remote_registry


@pytest.mark.parametrize("supervised", [False, True], ids=["unsupervised", "supervised"])
@pytest.mark.parametrize(
    "start_error_type",
    [RuntimeError, KeyboardInterrupt, SystemExit],
    ids=["ordinary-start-error", "keyboard-interrupt-start", "system-exit-start"],
)
@pytest.mark.parametrize(
    "rollback_error_type",
    [KeyboardInterrupt, SystemExit],
    ids=["keyboard-interrupt-rollback", "system-exit-rollback"],
)
def test_batch_partial_rollback_interrupt_prunes_completed_entries_before_public_retry(
    monkeypatch,
    tmp_path: Path,
    supervised: bool,
    start_error_type: type[BaseException],
    rollback_error_type: type[BaseException],
) -> None:
    reset_fakes()
    start_error = start_error_type("start failed")
    rollback_error = rollback_error_type("rollback interrupted")
    handles: dict[str, JobHandle] = {}
    cleaned_job_ids: set[str] = set()
    rollback_interrupted = False

    class PartialRollbackInterruptJobRunner(FakeJobRunner):
        def start_tool(
            self,
            adapter,
            spec,
            *,
            job_id: str | None = None,
            preflight: bool = True,
            on_planned_handle=None,
            on_start_not_dispatched=None,
        ) -> JobHandle:
            if spec.argv == ("fail",) and not supervised:
                raise start_error
            handle = super().start_tool(
                adapter,
                spec,
                job_id=job_id,
                preflight=preflight,
                on_planned_handle=on_planned_handle,
            )
            handles[spec.argv[0]] = handle
            if spec.argv == ("fail",):
                assert on_start_not_dispatched is not None
                on_start_not_dispatched()
                raise start_error
            return handle

        def stop(self, handle: JobHandle, *, spec=None) -> None:
            nonlocal rollback_interrupted
            if handle == handles["first"] and not rollback_interrupted:
                rollback_interrupted = True
                raise rollback_error
            super().stop(handle, spec=spec)

        def cleanup(self, handle: JobHandle, *, cleanup_artifacts: bool = True) -> None:
            super().cleanup(handle, cleanup_artifacts=cleanup_artifacts)
            cleaned_job_ids.add(handle.job_id)

        def verify_cleanup_identity(self, handle: JobHandle) -> None:
            if handle.job_id in cleaned_job_ids:
                raise JobStateError("lifecycle identity already removed")
            super().verify_cleanup_identity(handle)

    policy = None
    session_cls = FakeSession
    if supervised:
        monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
        mark_guardian_running(monkeypatch)
        monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)
        monkeypatch.setattr(
            RemoteWatchdog,
            "verify_dedicated_process_group",
            lambda *args, **kwargs: None,
        )
        session_cls = WatchdogFakeSession
        policy = SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            auto_start_guardian=False,
        )

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=session_cls,
        job_runner_cls=PartialRollbackInterruptJobRunner,
        max_retained_batches=0,
    )
    requests = tuple(
        ExecutionRequest(
            label=label,
            route=make_route("host-a"),
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=(label,)),
        )
        for label in ("unattempted", "first", "second", "fail")
    )

    expected_error_type = rollback_error_type if start_error_type is RuntimeError else start_error_type
    with pytest.raises(expected_error_type) as raised:
        runner.start(requests, preflight=False, supervision=policy)

    if start_error_type is RuntimeError:
        assert raised.value is rollback_error
    else:
        assert raised.value is start_error
    recovery = runner.last_start_recovery_handle
    assert recovery is not None
    assert [entry.label for entry in recovery.entries] == ["unattempted", "first"]
    expected_cleaned_labels = {"second", "fail"} if supervised else {"second"}
    assert {
        label for label, handle in handles.items() if handle.job_id in cleaned_job_ids
    } == expected_cleaned_labels
    assert handles["unattempted"].job_id not in FakeJobRunner.stop_calls
    assert handles["unattempted"].job_id not in FakeJobRunner.cleanup_calls

    snapshot = runner._snapshot_batch_context(recovery.batch_id)
    assert set(snapshot.request_context or ()) == {"unattempted", "first"}
    assert set(snapshot.artifact_context or ()) == {"unattempted", "first"}
    assert set(snapshot.identity_context or ()) == {"unattempted", "first"}
    assert recovery.batch_id not in runner._never_dispatched_entry_registry
    assert recovery.batch_id in runner._start_recovery_batch_ids
    if supervised:
        assert snapshot.supervisor is not None
        records = {
            record.label: record
            for record in GuardianJournal(tmp_path).list_jobs(batch_id=recovery.batch_id)
        }
        assert records["unattempted"].state is not SupervisionState.COLLECTED
        assert records["first"].state is not SupervisionState.COLLECTED
        assert records["second"].state is SupervisionState.COLLECTED
        assert records["fail"].state is SupervisionState.COLLECTED
        assert "runner_start_never_dispatched" not in records["fail"].remote_registry
    else:
        assert snapshot.supervisor is None

    assert runner.cleanup(recovery) == {}
    assert cleaned_job_ids == {handle.job_id for handle in handles.values()}
    assert runner.last_start_recovery_handle is None
    assert recovery.batch_id not in runner._request_registry
    assert recovery.batch_id not in runner._artifact_registry
    assert recovery.batch_id not in runner._identity_registry
    assert recovery.batch_id not in runner._supervision_registry
    assert recovery.batch_id not in runner._start_recovery_batch_ids
    if supervised:
        assert all(
            record.state is SupervisionState.COLLECTED
            for record in GuardianJournal(tmp_path).list_jobs(batch_id=recovery.batch_id)
        )


def test_batch_rollback_route_exit_failure_does_not_retain_completed_entries() -> None:
    reset_fakes()
    start_error = RuntimeError("start failed")

    class RollbackExitFailureSession(FakeSession):
        exit_calls = 0

        def __exit__(self, exc_type, exc, tb) -> None:
            super().__exit__(exc_type, exc, tb)
            self.__class__.exit_calls += 1
            if self.__class__.exit_calls == 2:
                raise RuntimeError("rollback route close failed")

    class LaterStartFailureJobRunner(FakeJobRunner):
        def start_tool(self, adapter, spec, **kwargs) -> JobHandle:
            if spec.argv == ("fail",):
                raise start_error
            return super().start_tool(adapter, spec, **kwargs)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=RollbackExitFailureSession,
        job_runner_cls=LaterStartFailureJobRunner,
        max_retained_batches=0,
    )
    requests = tuple(
        ExecutionRequest(
            label=label,
            route=make_route("host-a"),
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=(label,)),
        )
        for label in ("first", "second", "fail")
    )

    with pytest.raises(RuntimeError) as raised:
        runner.start(requests, preflight=False)

    assert raised.value is start_error
    assert RollbackExitFailureSession.exit_calls == 2
    assert FakeJobRunner.cleanup_calls == [
        FakeJobRunner.start_calls[1][3],
        FakeJobRunner.start_calls[0][3],
    ]
    assert runner.last_start_recovery_handle is None
    assert runner._request_registry == {}
    assert runner._artifact_registry == {}
    assert runner._identity_registry == {}
    assert runner._start_recovery_batch_ids == set()


@pytest.mark.parametrize(
    "interrupt_type",
    [KeyboardInterrupt, SystemExit],
    ids=["keyboard-interrupt", "system-exit"],
)
@pytest.mark.parametrize(
    "labels",
    [("alpha",), ("alpha", "beta")],
    ids=["single-ambiguous", "confirmed-then-ambiguous"],
)
@pytest.mark.parametrize(
    "failure_stage",
    ["callback-return", "marker-persistence"],
    ids=["callback-return", "marker-persistence"],
)
def test_batch_interrupt_without_rollback_ready_retains_all_entries(
    monkeypatch,
    tmp_path: Path,
    interrupt_type: type[BaseException],
    labels: tuple[str, ...],
    failure_stage: str,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    interrupt = interrupt_type("planned publication callback interrupted")

    class AmbiguousCallbackSession(WatchdogFakeSession):
        mkdir_calls: list[str] = []
        uploads: dict[str, tuple[str, object]] = {}
        exec_history: list[str] = []
        removed_workdirs: list[str] = []
        stop_context_uploads: dict[str, int] = {}

        def upload_text(self, remote_path: str, content: str, *, mode=None) -> None:
            super().upload_text(remote_path, content, mode=mode)
            if not remote_path.endswith("/stop.context.json"):
                return
            workdir = remote_path.rsplit("/.wirestride-private/stop.context.json", 1)[0]
            self.__class__.stop_context_uploads[workdir] = (
                self.__class__.stop_context_uploads.get(workdir, 0) + 1
            )
            if (
                failure_stage == "marker-persistence"
                and workdir.startswith(f"/tmp/wirestride/{labels[-1]}-")
                and self.__class__.stop_context_uploads[workdir] == 2
            ):
                raise interrupt

        def remove_tree(self, remote_path: str) -> None:
            self.__class__.removed_workdirs.append(remote_path)

    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        lambda *args, **kwargs: None,
    )
    real_record_started = SupervisionCoordinator.record_started

    def interrupt_after_publication(
        self,
        *,
        entry: ExecutionHandle,
        request: ExecutionRequest,
        session,
        start_confirmed: bool = True,
    ) -> bool:
        result = real_record_started(
            self,
            entry=entry,
            request=request,
            session=session,
            start_confirmed=start_confirmed,
        )
        if (
            failure_stage == "callback-return"
            and not start_confirmed
            and entry.label == labels[-1]
        ):
            raise interrupt
        return result

    monkeypatch.setattr(
        SupervisionCoordinator,
        "record_started",
        interrupt_after_publication,
    )
    marker_calls: list[str] = []
    if failure_stage == "marker-persistence":

        def reject_marker_persistence(self, entry: ExecutionHandle) -> None:
            del self
            marker_calls.append(entry.label)
            raise RuntimeError("never-dispatched marker persistence failed")

        monkeypatch.setattr(
            SupervisionCoordinator,
            "mark_planned_start_never_dispatched",
            reject_marker_persistence,
        )
    cleanup_calls: list[tuple[str, ...]] = []

    def record_cleanup(self, entries, **kwargs) -> dict[str, str]:
        del self, kwargs
        cleanup_calls.append(tuple(entry.label for entry in entries))
        return {}

    monkeypatch.setattr(BatchRunner, "_cleanup_started_entries", record_cleanup)
    retire_calls: list[tuple[str, ...]] = []
    real_retire_labels = SupervisionCoordinator.retire_labels

    def record_retire_labels(self, requested_labels) -> None:
        retire_calls.append(tuple(requested_labels))
        real_retire_labels(self, requested_labels)

    monkeypatch.setattr(SupervisionCoordinator, "retire_labels", record_retire_labels)
    heartbeat_stop_calls: list[str] = []
    real_stop_heartbeat = SupervisionCoordinator.stop_heartbeat

    def record_stop_heartbeat(self) -> None:
        heartbeat_stop_calls.append("stop")
        real_stop_heartbeat(self)
        raise RuntimeError("heartbeat stop failed")

    monkeypatch.setattr(SupervisionCoordinator, "stop_heartbeat", record_stop_heartbeat)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=AmbiguousCallbackSession,
        job_runner_cls=JobRunner,
    )

    with pytest.raises(interrupt_type) as raised:
        runner.start(
            tuple(
                ExecutionRequest(
                    label=label,
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", label)),
                )
                for label in labels
            ),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="required",
            ),
        )

    assert raised.value is interrupt
    assert marker_calls == ([labels[-1]] if failure_stage == "marker-persistence" else [])
    assert cleanup_calls == []
    assert retire_calls == []
    assert heartbeat_stop_calls == ["stop"]
    assert AmbiguousCallbackSession.removed_workdirs == []
    assert len(
        [command for command in AmbiguousCallbackSession.exec_history if "runner.sh start" in command]
    ) == len(labels) - 1
    records = {record.label: record for record in GuardianJournal(tmp_path).list_jobs()}
    assert set(records) == set(labels)
    for index, label in enumerate(labels):
        record = records[label]
        assert record.state is SupervisionState.RUNNING
        assert record.remote_registry["start_confirmed"] is (index < len(labels) - 1)
        assert record.remote_registry["remote_watchdog_enabled"] is True
        assert record.remote_registry["remote_unregister_required"] is True
        assert "runner_start_never_dispatched" not in record.remote_registry


@pytest.mark.parametrize(
    "start_failure",
    [
        RuntimeError("second stop context upload failed"),
        KeyboardInterrupt("batch start interrupted before dispatch"),
    ],
    ids=["ordinary-exception", "keyboard-interrupt"],
)
def test_guardian_retries_post_callback_setup_failure_as_never_dispatched(
    monkeypatch,
    tmp_path: Path,
    start_failure: BaseException,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    class PostCallbackFailureSession(WatchdogFakeSession):
        uploads: dict[str, tuple[str, object]] = {}
        exec_history: list[str] = []
        events: list[str] = []
        removed_workdirs: list[str] = []
        stop_context_uploads = 0

        def upload_text(self, remote_path: str, content: str, *, mode=None) -> None:
            super().upload_text(remote_path, content, mode=mode)
            if remote_path.endswith("/stop.context.json"):
                self.__class__.stop_context_uploads += 1
                if self.__class__.stop_context_uploads == 2:
                    self.__class__.events.append("stop-context-failed")
                    raise start_failure

        def read_text(self, remote_path: str, *, max_bytes=None, timeout=None) -> str:
            del timeout
            try:
                content = self.__class__.uploads[remote_path][0]
            except KeyError as exc:
                raise FileNotFoundError(2, "remote file is missing", remote_path) from exc
            if max_bytes is not None and len(content.encode("utf-8")) > max_bytes:
                raise ResourceLimitError(f"remote file {remote_path} exceeded max_bytes={max_bytes}")
            return content

        def exec(self, command: str, **kwargs) -> CommandResult:
            if (
                ".wirestride-watchdog/jobs/" in command
                and "expected_template_digest=" in command
                and "ACTIVE_GENERATION_UNREGISTERED=" in command
            ):
                self.__class__.events.append("unregister")
            return super().exec(command, **kwargs)

        def remove_tree(self, remote_path: str) -> None:
            self.__class__.events.append("remove-workdir")
            self.__class__.removed_workdirs.append(remote_path)

    monkeypatch.setattr(RemoteWatchdog, "ensure_running", lambda *args, **kwargs: None)

    def reject_unexpected_terminal_group_proof(*args, **kwargs) -> None:
        del args, kwargs
        raise RuntimeError("never-dispatched cleanup requested terminal group proof")

    monkeypatch.setattr(
        RemoteWatchdog,
        "verify_dedicated_process_group",
        reject_unexpected_terminal_group_proof,
    )
    real_transition_if_current = GuardianJournal.transition_if_current
    remaining_fence_cas_failures = 1
    marker_registration_ids: list[str] = []

    def fail_first_fence_cas(self, *args, **kwargs) -> bool:
        nonlocal remaining_fence_cas_failures
        registry = kwargs.get("remote_registry")
        expected_registry = kwargs.get("expected_remote_registry")
        marker = registry.get("runner_start_never_dispatched") if isinstance(registry, dict) else None
        marker_created = (
            isinstance(marker, dict)
            and isinstance(expected_registry, dict)
            and "runner_start_never_dispatched" not in expected_registry
        )
        fence_requested = (
            isinstance(marker, dict)
            and registry.get("remote_watchdog_enabled") is False
            and registry.get("remote_unregister_required") is False
        )
        if marker_created or fence_requested:
            assert kwargs.get("expected_snapshot") is not None
        if fence_requested and remaining_fence_cas_failures:
            remaining_fence_cas_failures -= 1
            return False
        updated = real_transition_if_current(self, *args, **kwargs)
        if updated and marker_created:
            marker_registration_ids.append(marker["registration_id"])
            PostCallbackFailureSession.events.append("marker")
        if updated and fence_requested:
            PostCallbackFailureSession.events.append("fence")
        return updated

    monkeypatch.setattr(GuardianJournal, "transition_if_current", fail_first_fence_cas)
    heartbeat_stop_calls: list[str] = []
    real_stop_heartbeat = SupervisionCoordinator.stop_heartbeat

    def record_stop_heartbeat(self) -> None:
        heartbeat_stop_calls.append("stop")
        real_stop_heartbeat(self)

    monkeypatch.setattr(SupervisionCoordinator, "stop_heartbeat", record_stop_heartbeat)
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=PostCallbackFailureSession,
        job_runner_cls=JobRunner,
    )

    def start_batch() -> BatchHandle:
        return runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=tmp_path,
                auto_start_guardian=False,
                mode="required",
            ),
        )

    if isinstance(start_failure, Exception):
        with pytest.raises(
            RuntimeError,
            match="supervision record changed while fencing never-dispatched registration",
        ):
            start_batch()
    else:
        with pytest.raises(type(start_failure)) as raised:
            start_batch()
        assert raised.value is start_failure

    assert heartbeat_stop_calls == ["stop"]

    assert PostCallbackFailureSession.events == [
        "stop-context-failed",
        "marker",
        "unregister",
    ]
    assert PostCallbackFailureSession.removed_workdirs == []
    assert marker_registration_ids and len(marker_registration_ids[0]) == 32
    assert not any("runner.sh start" in command for command in PostCallbackFailureSession.exec_history)
    stop_context_paths = [
        path for path in PostCallbackFailureSession.uploads if path.endswith("/stop.context.json")
    ]
    assert len(stop_context_paths) == 1
    assert '"requires_terminal_group_proof":true' in PostCallbackFailureSession.uploads[
        stop_context_paths[0]
    ][0]
    rows = GuardianJournal(tmp_path).list_jobs()
    assert len(rows) == 1
    planned = rows[0]
    assert planned.state is SupervisionState.CLEANUP_FAILED
    assert planned.remote_registry["remote_watchdog_enabled"] is True
    assert planned.remote_registry["remote_unregister_required"] is True
    assert planned.remote_registry["runner_start_never_dispatched"]["registration_id"] == (
        marker_registration_ids[0]
    )

    class RecoveryBatchRunner(BatchRunner):
        def __init__(self, **kwargs) -> None:
            super().__init__(
                connector_cls=FakeConnector,
                session_cls=PostCallbackFailureSession,
                job_runner_cls=JobRunner,
                **kwargs,
            )

    monkeypatch.setattr(batch_module, "BatchRunner", RecoveryBatchRunner)
    service = LocalGuardianService(tmp_path, owner_timeout=0.01)

    @contextmanager
    def recovery_remote_session(
        route: RouteSpec,
        *,
        deadline: supervision_module._ControllerLeaseDeadline,
    ):
        assert deadline.clock_id == service._controller_lease_clock_id
        assert deadline.value > 0
        with PostCallbackFailureSession(FakeConnectedRoute(route)) as recovery_session:
            yield recovery_session

    monkeypatch.setattr(service, "_lease_remote_session", recovery_remote_session)

    failures = service.recover_once()

    assert failures == {}
    assert PostCallbackFailureSession.events == [
        "stop-context-failed",
        "marker",
        "unregister",
        "unregister",
        "fence",
        "remove-workdir",
    ]
    assert len(PostCallbackFailureSession.removed_workdirs) == 1
    unregister_commands = [
        command
        for command in PostCallbackFailureSession.exec_history
        if ".wirestride-watchdog/jobs/" in command
        and "expected_template_digest=" in command
        and "ACTIVE_GENERATION_UNREGISTERED=" in command
    ]
    assert len(unregister_commands) == 2
    assert all(
        f"registration_id={marker_registration_ids[0]};" in command
        for command in unregister_commands
    )
    recovered = GuardianJournal(tmp_path).get_job(planned.batch_id, planned.label)
    assert recovered.state is SupervisionState.COLLECTED
    assert recovered.remote_registry["remote_watchdog_enabled"] is False
    assert recovered.remote_registry["remote_unregister_required"] is False
    assert "runner_start_never_dispatched" not in recovered.remote_registry


def test_batch_runner_required_rollback_unregisters_after_ambiguous_watchdog_publish(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)
    WatchdogFakeSession.fail_watchdog_register_after_publish = True

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(RuntimeError, match="remote watchdog unregister failed|transport lost after watchdog publish"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=make_route("host-a"),
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path),
        )

    assert any(
        ".wirestride-watchdog/jobs/" in command and "rm -f" in command
        for command in WatchdogFakeSession.exec_history
    )


def test_batch_runner_supervision_rejects_unregistered_adapter_before_preflight(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(UnsupportedSupervisionError, match="not resumable"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=route,
                    adapter=AlphaAdapter(),
                    spec=CommandSpec(argv=("echo", "a")),
                ),
            ),
            supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
        )

    assert PreflightAdapter.preflight_calls == []
    assert FakeConnector.calls == []
    assert FakeJobRunner.start_calls == []
    assert GuardianJournal(tmp_path).list_jobs() == ()


def test_batch_runner_supervision_not_evicted_while_batch_context_retained(monkeypatch, tmp_path: Path) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
        max_retained_batches=1,
    )
    first = runner.start(
        (
            ExecutionRequest(
                label="first",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )
    second = runner.start(
        (
            ExecutionRequest(
                label="second",
                route=make_route("host-b"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "b")),
            ),
        ),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )

    result = runner.stop_and_collect(first, local_base_dir=tmp_path / "collect")

    assert result.failures == {}
    assert GuardianJournal(tmp_path).get_job(first.batch_id, "first").state == SupervisionState.COLLECTED
    assert first.batch_id not in runner._supervision_registry
    runner.forget(second.batch_id)


def test_batch_runner_active_supervision_keeps_privileged_live_context_after_retention_prune(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
        max_retained_batches=1,
    )
    strategy = ExecutionStrategy(privilege=PrivilegeStrategy.SUDO_LIFECYCLE)
    first = runner.start(
        (
            ExecutionRequest(
                label="first",
                route=make_route("host-a"),
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    allow_unbounded_capture=True,
                    sudo=True,
                    strategy=strategy,
                ),
            ),
        ),
        preflight=False,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )

    second = runner.start(
        (
            ExecutionRequest(
                label="second",
                route=make_route("host-b"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "b")),
            ),
        ),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )

    result = runner.stop_and_collect(first, local_base_dir=tmp_path / "collect")

    assert result.failures == {}
    assert FakeJobRunner.collect_calls[0][2] == "tcpdump"
    assert GuardianJournal(tmp_path).get_job(first.batch_id, "first").state == SupervisionState.COLLECTED
    runner.forget(second.batch_id)


def test_batch_runner_new_supervised_batch_not_pruned_before_supervisor_registration(
    monkeypatch,
    tmp_path: Path,
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
        max_retained_batches=1,
    )
    strategy = ExecutionStrategy(privilege=PrivilegeStrategy.SUDO_LIFECYCLE)
    first = runner.start(
        (
            ExecutionRequest(
                label="first",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )
    second = runner.start(
        (
            ExecutionRequest(
                label="second",
                route=make_route("host-b"),
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(
                    interface="eth0",
                    allow_unbounded_capture=True,
                    sudo=True,
                    strategy=strategy,
                ),
            ),
        ),
        preflight=False,
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )

    result = runner.stop_and_collect(second, local_base_dir=tmp_path / "collect")

    assert result.failures == {}
    assert runner._lookup_request(second, "second") is None
    assert GuardianJournal(tmp_path).get_job(second.batch_id, "second").state == SupervisionState.COLLECTED
    runner.forget(first.batch_id)


def test_batch_runner_stops_collected_supervision_when_batch_context_is_evicted(
    monkeypatch, tmp_path: Path
) -> None:
    reset_fakes()
    monkeypatch.setattr("wirestride.supervision.is_linux_platform", lambda: True)
    mark_guardian_running(monkeypatch)

    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=WatchdogFakeSession,
        job_runner_cls=FakeJobRunner,
        max_retained_batches=1,
    )
    first = runner.start(
        (
            ExecutionRequest(
                label="first",
                route=make_route("host-a"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
        ),
        supervision=SupervisionPolicy(
            enabled=True,
            state_dir=tmp_path,
            heartbeat_interval=0.01,
            auto_start_guardian=False,
        ),
    )
    first_supervisor = runner._supervision_registry[first.batch_id]
    GuardianJournal(tmp_path).transition(first.batch_id, "first", SupervisionState.COLLECTED)

    second = runner.start(
        (
            ExecutionRequest(
                label="second",
                route=make_route("host-b"),
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "b")),
            ),
        ),
        supervision=SupervisionPolicy(enabled=True, state_dir=tmp_path, auto_start_guardian=False),
    )

    assert first.batch_id not in runner._supervision_registry
    assert first_supervisor._heartbeat_thread is not None
    assert not first_supervisor._heartbeat_thread.is_alive()
    assert second.batch_id in runner._supervision_registry
    runner.forget(second.batch_id)


def test_remember_batch_requests_prunes_collected_supervision_context_and_stops_heartbeat() -> None:
    runner = BatchRunner(max_retained_batches=1)
    first_request = ExecutionRequest(
        label="first",
        route=make_route("host-a"),
        adapter=CommandAdapter(),
        spec=CommandSpec(argv=("echo", "a")),
    )
    second_request = ExecutionRequest(
        label="second",
        route=make_route("host-b"),
        adapter=CommandAdapter(),
        spec=CommandSpec(argv=("echo", "b")),
    )

    class FakeJournal:
        def list_jobs(self):
            return [
                type(
                    "Record",
                    (),
                    {"batch_id": "first-batch", "state": SupervisionState.COLLECTED},
                )()
            ]

    class FakeSupervisor:
        batch_id = "first-batch"
        journal = FakeJournal()
        stopped = False

        def stop_heartbeat(self) -> None:
            self.stopped = True

    supervisor = FakeSupervisor()
    runner._remember_batch_requests(
        "first-batch",
        {"first": first_request},
        {"first": ()},
        {"first": ("first-job", "first-token")},
        prune=False,
    )
    runner._supervision_registry["first-batch"] = supervisor

    runner._remember_batch_requests(
        "second-batch",
        {"second": second_request},
        {"second": ()},
        {"second": ("second-job", "second-token")},
    )

    assert "first-batch" not in runner._request_registry
    assert "first-batch" not in runner._artifact_registry
    assert "first-batch" not in runner._identity_registry
    assert "first-batch" not in runner._supervision_registry
    assert supervisor.stopped is True
    assert "second-batch" in runner._request_registry


def test_batch_runner_artifact_cleanup_marker_survives_until_cleanup_completion() -> None:
    runner = BatchRunner(max_retained_batches=0)

    runner._mark_batch_artifacts_cleaned("evicted-batch", "capture")
    runner._prune_retained_batch_contexts()

    assert runner._artifact_cleanup_registry == {"evicted-batch": {"capture"}}

    runner._forget_batch_labels("evicted-batch", ("capture",))

    assert runner._artifact_cleanup_registry == {}


def test_batch_runner_prunes_empty_cleanup_marker_when_context_is_pruned() -> None:
    runner = BatchRunner(max_retained_batches=0)
    request = ExecutionRequest(
        label="capture",
        route=make_route("host-a"),
        adapter=CommandAdapter(),
        spec=CommandSpec(argv=("echo", "capture")),
    )

    runner._remember_batch_requests(
        "batch-1",
        {"capture": request},
        {"capture": ()},
        {"capture": ("job-1", "token-1")},
    )

    assert runner._request_registry == {}
    assert runner._artifact_registry == {}
    assert runner._identity_registry == {}
    assert runner._artifact_cleanup_registry == {}


def test_batch_runner_old_artifact_cleanup_marker_does_not_evict_active_context() -> None:
    runner = BatchRunner(max_retained_batches=1)
    request = ExecutionRequest(
        label="second",
        route=make_route("host-b"),
        adapter=CommandAdapter(),
        spec=CommandSpec(argv=("echo", "b")),
    )
    handle = JobHandle(
        job_id="second-job",
        route=request.route,
        tool="command",
        remote_workdir="/tmp/wirestride/second-job",
        pid_path="/tmp/wirestride/second-job/job.pid",
        child_pid_path="/tmp/wirestride/second-job/child.pid",
        exit_path="/tmp/wirestride/second-job/job.exit",
        stdout_path="/tmp/wirestride/second-job/stdout.log",
        stderr_path="/tmp/wirestride/second-job/stderr.log",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
        job_token="second-token",
    )

    runner._remember_batch_requests(
        "second-batch",
        {"second": request},
        {"second": tuple(handle.artifact_manifest)},
        {"second": (handle.job_id, handle.job_token)},
    )
    runner._mark_batch_artifacts_cleaned("second-batch", "second")

    runner._mark_batch_artifacts_cleaned("first-batch", "first")
    runner._prune_retained_batch_contexts()

    assert "second-batch" in runner._request_registry
    assert "second-batch" in runner._artifact_registry
    assert "second-batch" in runner._identity_registry
    assert runner._artifact_cleanup_registry["second-batch"] == {"second"}
    assert runner._artifact_cleanup_registry["first-batch"] == {"first"}


def test_batch_runner_active_supervision_keeps_cleanup_marker_during_prune() -> None:
    runner = BatchRunner(max_retained_batches=1)

    class FakeJournal:
        def list_jobs(self):
            return [
                type(
                    "Record",
                    (),
                    {"batch_id": "second-batch", "state": SupervisionState.RUNNING},
                )()
            ]

    class FakeSupervisor:
        batch_id = "second-batch"
        journal = FakeJournal()

        def stop_heartbeat(self) -> None:
            raise AssertionError("active supervised batch should not be stopped")

    runner._supervision_registry["second-batch"] = FakeSupervisor()
    runner._artifact_cleanup_registry["second-batch"] = {"second"}
    runner._artifact_cleanup_registry["first-batch"] = {"first"}

    runner._prune_retained_batch_contexts()

    assert runner._artifact_cleanup_registry == {"second-batch": {"second"}, "first-batch": {"first"}}
    assert "second-batch" in runner._supervision_registry


def test_batch_runner_collected_supervision_prune_preserves_non_empty_cleanup_marker() -> None:
    runner = BatchRunner(max_retained_batches=0)

    class FakeJournal:
        def list_jobs(self):
            return [
                type(
                    "Record",
                    (),
                    {"batch_id": "batch-1", "state": SupervisionState.COLLECTED},
                )()
            ]

    class FakeSupervisor:
        batch_id = "batch-1"
        journal = FakeJournal()
        stopped = False

        def stop_heartbeat(self) -> None:
            self.stopped = True

    supervisor = FakeSupervisor()
    runner._supervision_registry["batch-1"] = supervisor
    runner._artifact_cleanup_registry["batch-1"] = {"capture"}

    runner._prune_retained_batch_contexts()

    assert "batch-1" not in runner._supervision_registry
    assert supervisor.stopped is True
    assert runner._artifact_cleanup_registry == {"batch-1": {"capture"}}


def test_batch_runner_retained_harvest_state_keeps_collected_supervision(tmp_path) -> None:
    runner = BatchRunner(max_retained_batches=1)

    class FakeJournal:
        def list_jobs(self):
            return [
                type(
                    "Record",
                    (),
                    {"batch_id": "harvest-batch", "state": SupervisionState.COLLECTED},
                )()
            ]

    class FakeSupervisor:
        batch_id = "harvest-batch"
        journal = FakeJournal()
        stopped = False

        def stop_heartbeat(self) -> None:
            self.stopped = True

    supervisor = FakeSupervisor()
    runner._supervision_registry["harvest-batch"] = supervisor
    # A batch reduced to harvest-state alone (all jobs collected, request/artifact/identity
    # context already pruned) must still count as active so its supervisor and cleanup markers
    # survive until the retained harvest state is finally collected or forgotten.
    runner._remember_batch_harvest_state_dir("harvest-batch", "capture", tmp_path)

    runner._prune_retained_batch_contexts()
    runner._drop_unreferenced_supervision_contexts()

    assert supervisor.stopped is False
    assert "harvest-batch" in runner._supervision_registry
    assert "harvest-batch" in runner._harvest_state_registry


def test_batch_runner_forget_removes_harvest_state_only_supervision(tmp_path: Path) -> None:
    runner = BatchRunner(max_retained_batches=1)

    class FakeJournal:
        def list_jobs(self):
            return [
                type(
                    "Record",
                    (),
                    {"batch_id": "harvest-batch", "state": SupervisionState.COLLECTED},
                )()
            ]

    class FakeSupervisor:
        batch_id = "harvest-batch"
        journal = FakeJournal()
        stopped = False

        def stop_heartbeat(self) -> None:
            self.stopped = True

    supervisor = FakeSupervisor()
    runner._supervision_registry["harvest-batch"] = supervisor
    runner._artifact_cleanup_registry["harvest-batch"] = {"capture"}
    runner._remember_batch_harvest_state_dir("harvest-batch", "capture", tmp_path)

    removed = runner.forget("harvest-batch")

    assert removed is True
    assert "harvest-batch" not in runner._harvest_state_registry
    assert "harvest-batch" not in runner._supervision_registry
    assert "harvest-batch" not in runner._artifact_cleanup_registry
    assert supervisor.stopped is True


def test_batch_runner_rollback_uses_in_memory_context_for_unregistered_privileged_job() -> None:
    reset_fakes()
    FakeJobRunner.fail_on_argv = ("echo", "boom")

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(RuntimeError, match="failed to start"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=route,
                    adapter=AlphaAdapter(),
                    spec=CommandSpec(
                        argv=("echo", "ok"),
                        sudo=True,
                        sudo_password="rollback-secret",
                    ),
                ),
                ExecutionRequest(
                    label="beta",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "boom")),
                ),
            )
        )

    started_job_id = FakeJobRunner.start_calls[0][3]
    assert FakeJobRunner.stop_contexts == [(started_job_id, "rollback-secret", None, None)]
    assert FakeJobRunner.cleanup_calls == [started_job_id]


def test_batch_runner_rolls_back_started_jobs_in_reverse_order_when_later_start_fails() -> None:
    reset_fakes()
    FakeJobRunner.fail_on_argv = ("echo", "boom")

    route_a = make_route("host-a")
    route_b = make_route("host-b")
    route_c = make_route("host-c")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )

    with pytest.raises(RuntimeError, match="failed to start"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=route_a,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "ok-a")),
                ),
                ExecutionRequest(
                    label="beta",
                    route=route_b,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "ok-b")),
                ),
                ExecutionRequest(
                    label="gamma",
                    route=route_c,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "boom")),
                ),
            )
        )

    started_job_ids = [call[3] for call in FakeJobRunner.start_calls]
    rollback_job_ids = list(reversed(started_job_ids))
    assert FakeJobRunner.stop_calls == rollback_job_ids
    assert [call[0] for call in FakeJobRunner.wait_calls] == rollback_job_ids
    assert FakeJobRunner.cleanup_calls == rollback_job_ids


def test_batch_runner_rollback_does_not_cleanup_unknown_jobs() -> None:
    reset_fakes()
    FakeJobRunner.fail_on_argv = ("echo", "boom")

    route = make_route("host-a")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=UnknownJobRunner,
    )

    with pytest.raises(RuntimeError, match="cleanup was incomplete"):
        runner.start(
            (
                ExecutionRequest(
                    label="alpha",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "ok")),
                ),
                ExecutionRequest(
                    label="beta",
                    route=route,
                    adapter=CommandAdapter(),
                    spec=CommandSpec(argv=("echo", "boom")),
                ),
            )
        )

    assert len(FakeJobRunner.start_calls) == 1
    assert FakeJobRunner.stop_calls == [FakeJobRunner.start_calls[0][3]]
    assert FakeJobRunner.wait_calls[0][0] == FakeJobRunner.start_calls[0][3]
    assert FakeJobRunner.cleanup_calls == []


def test_batch_runner_collect_keeps_other_routes_when_one_route_cannot_open(tmp_path: Path) -> None:
    reset_fakes()

    route_ok = make_route("host-a")
    route_bad = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route_ok,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
            ExecutionRequest(
                label="beta",
                route=route_bad,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "b")),
            ),
        )
    )

    reset_fakes()
    FakeConnector.fail_hosts = {"host-b"}

    result = runner.collect(handle, local_base_dir=tmp_path)

    assert set(result.results) == {"alpha"}
    assert result.failures == {"beta": "failed to open route host-b"}
    assert FakeJobRunner.collect_calls[0][0] == handle.entries[0].job_handle.job_id
    assert FakeConnector.calls == [route_ok]


def test_batch_runner_stop_keeps_other_routes_when_one_route_cannot_open() -> None:
    reset_fakes()

    route_ok = make_route("host-a")
    route_bad = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route_ok,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
            ExecutionRequest(
                label="beta",
                route=route_bad,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "b")),
            ),
        )
    )

    reset_fakes()
    FakeConnector.fail_hosts = {"host-b"}

    failures = runner.stop(handle)

    assert failures == {"beta": "failed to open route host-b"}
    assert FakeJobRunner.stop_calls == [handle.entries[0].job_handle.job_id]
    assert FakeConnector.calls == [route_ok]


def test_batch_runner_stop_and_collect_keeps_other_routes_when_one_route_cannot_open(tmp_path: Path) -> None:
    reset_fakes()

    route_ok = make_route("host-a")
    route_bad = make_route("host-b")
    runner = BatchRunner(
        connector_cls=FakeConnector,
        session_cls=FakeSession,
        job_runner_cls=FakeJobRunner,
    )
    handle = runner.start(
        (
            ExecutionRequest(
                label="alpha",
                route=route_ok,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "a")),
            ),
            ExecutionRequest(
                label="beta",
                route=route_bad,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("echo", "b")),
            ),
        )
    )

    reset_fakes()
    FakeConnector.fail_hosts = {"host-b"}

    result = runner.stop_and_collect(handle, local_base_dir=tmp_path)

    assert set(result.results) == {"alpha"}
    assert result.failures == {"beta": "failed to open route host-b"}
    assert FakeJobRunner.stop_calls == [handle.entries[0].job_handle.job_id]
    assert FakeJobRunner.wait_calls[0][0] == handle.entries[0].job_handle.job_id
    assert FakeJobRunner.collect_calls[0][0] == handle.entries[0].job_handle.job_id
    assert FakeConnector.calls == [route_ok, route_ok]


class ObservationConnector(FakeConnector):
    attempts: list[str] = []
    calls: list[RouteSpec] = []
    timeout_caps: list[tuple[str, float]] = []
    bounded_resolution_hosts: list[str] = []
    connect_delays: dict[str, float] = {}
    errors: dict[str, Exception] = {}

    def __init__(self, route: RouteSpec) -> None:
        super().__init__(route)
        self.timeout_cap: float | None = None

    def _set_timeout_cap(self, timeout: float) -> None:
        self.timeout_cap = timeout
        self.__class__.timeout_caps.append((self.route.target.host, timeout))

    def _enable_bounded_first_hop_resolution(self) -> None:
        assert self.timeout_cap is not None
        self.__class__.bounded_resolution_hosts.append(self.route.target.host)

    def connect(self) -> FakeConnectedRoute:
        host = self.route.target.host
        self.__class__.attempts.append(host)
        delay = self.__class__.connect_delays.get(host, 0.0)
        if delay:
            time.sleep(delay)
        error = self.__class__.errors.get(host)
        if error is not None:
            raise error
        self.__class__.calls.append(self.route)
        return FakeConnectedRoute(self.route)


class ObservationJobRunner(FakeJobRunner):
    statuses: dict[str, JobStatus] = {}
    errors: dict[str, Exception] = {}
    delays: dict[str, float] = {}
    status_calls: list[tuple[str, str, float | None]] = []
    active_calls = 0
    max_active_calls = 0
    active_lock = threading.Lock()

    def status(self, handle: JobHandle, *, timeout: float | None = None) -> JobStatus:
        host = self.session.connected_route.route.target.host
        self.__class__.status_calls.append((host, handle.job_id, timeout))
        with self.__class__.active_lock:
            self.__class__.active_calls += 1
            self.__class__.max_active_calls = max(
                self.__class__.max_active_calls,
                self.__class__.active_calls,
            )
        try:
            delay = self.__class__.delays.get(handle.job_id, 0.0)
            if delay:
                if timeout is not None and delay > timeout:
                    time.sleep(timeout)
                    raise TimeoutError("status timeout contains a secret")
                time.sleep(delay)
            error = self.__class__.errors.get(handle.job_id)
            if error is not None:
                raise error
            return self.__class__.statuses.get(
                handle.job_id,
                JobStatus(job_id=handle.job_id, state=JobState.RUNNING),
            )
        finally:
            with self.__class__.active_lock:
                self.__class__.active_calls -= 1


def reset_observation_fakes() -> None:
    ObservationConnector.attempts = []
    ObservationConnector.calls = []
    ObservationConnector.timeout_caps = []
    ObservationConnector.bounded_resolution_hosts = []
    ObservationConnector.connect_delays = {}
    ObservationConnector.errors = {}
    ObservationJobRunner.statuses = {}
    ObservationJobRunner.errors = {}
    ObservationJobRunner.delays = {}
    ObservationJobRunner.status_calls = []
    ObservationJobRunner.active_calls = 0
    ObservationJobRunner.max_active_calls = 0
    FakeSession.opened_routes = []


def make_observation_entry(
    label: str,
    route: RouteSpec,
    *,
    token: str | None = None,
    tool: str = "tcpdump",
) -> ExecutionHandle:
    job_id = f"{label}-job"
    remote_workdir = f"/tmp/wirestride/{job_id}"
    return ExecutionHandle(
        label=label,
        local_dir_name=label,
        job_handle=JobHandle(
            job_id=job_id,
            route=route,
            tool=tool,
            remote_workdir=remote_workdir,
            pid_path=f"{remote_workdir}/job.pid",
            child_pid_path=f"{remote_workdir}/child.pid",
            exit_path=f"{remote_workdir}/job.exit",
            stdout_path=f"{remote_workdir}/stdout.log",
            stderr_path=f"{remote_workdir}/stderr.log",
            identity_path=f"{remote_workdir}/job.identity",
            stop_signal=StopSignal.INT,
            artifact_manifest=(),
            job_token=token if token is not None else f"{label}-identity-token",
        ),
    )


def make_observation_runner() -> BatchRunner:
    return BatchRunner(
        connector_cls=ObservationConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )


def install_observation_wall_clock(monkeypatch, *readings):
    readings_iter = iter(readings)

    class SequencedDateTime:
        calls = 0

        @classmethod
        def now(cls, tz=None):
            assert tz is batch_module.timezone.utc
            cls.calls += 1
            try:
                return next(readings_iter)
            except StopIteration as exc:
                raise AssertionError("unexpected observation wall-clock read") from exc

    monkeypatch.setattr(batch_module, "datetime", SequencedDateTime)
    return SequencedDateTime


def test_batch_runner_observe_clamps_completion_when_wall_clock_rewinds_with_results(
    monkeypatch,
) -> None:
    reset_observation_fakes()
    started_at = batch_module.datetime(
        2026,
        9,
        2,
        12,
        0,
        tzinfo=batch_module.timezone.utc,
    )
    earlier = started_at.replace(year=2025)
    clock = install_observation_wall_clock(
        monkeypatch,
        started_at,
        earlier,
        earlier,
    )
    entry = make_observation_entry("capture", make_route("host-a"))

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=(entry,), batch_id="wall-clock-results-batch"),
        timeout=1.0,
    )

    assert snapshot.started_at == started_at
    assert snapshot.completed_at == started_at
    assert snapshot.jobs["capture"].outcome is ObservationOutcome.OBSERVED
    assert snapshot.jobs["capture"].observed_at == started_at
    assert clock.calls == 3


def test_batch_runner_observe_extends_completion_to_forward_clock_jump(
    monkeypatch,
) -> None:
    reset_observation_fakes()
    started_at = batch_module.datetime(
        2026,
        9,
        2,
        12,
        0,
        tzinfo=batch_module.timezone.utc,
    )
    observed_at = started_at.replace(year=2027)
    clock = install_observation_wall_clock(
        monkeypatch,
        started_at,
        observed_at,
        started_at.replace(year=2025),
    )
    entry = make_observation_entry("capture", make_route("host-a"))

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=(entry,), batch_id="wall-clock-forward-batch"),
        timeout=1.0,
    )

    assert snapshot.started_at == started_at
    assert snapshot.jobs["capture"].observed_at == observed_at
    assert snapshot.completed_at == observed_at
    assert clock.calls == 3


def test_batch_runner_observe_clamps_empty_completion_when_wall_clock_rewinds(
    monkeypatch,
) -> None:
    reset_observation_fakes()
    started_at = batch_module.datetime(
        2026,
        9,
        2,
        12,
        0,
        tzinfo=batch_module.timezone.utc,
    )
    clock = install_observation_wall_clock(
        monkeypatch,
        started_at,
        started_at.replace(year=2025),
    )

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=(), batch_id="wall-clock-empty-batch"),
        timeout=1.0,
    )

    assert snapshot.started_at == started_at
    assert snapshot.completed_at == started_at
    assert snapshot.jobs == {}
    assert clock.calls == 2


def test_batch_runner_observe_clamps_zero_timeout_completion_when_wall_clock_rewinds(
    monkeypatch,
) -> None:
    reset_observation_fakes()
    started_at = batch_module.datetime(
        2026,
        9,
        2,
        12,
        0,
        tzinfo=batch_module.timezone.utc,
    )
    clock = install_observation_wall_clock(
        monkeypatch,
        started_at,
        started_at.replace(year=2025),
    )
    entry = make_observation_entry("capture", make_route("host-a"))

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=(entry,), batch_id="wall-clock-timeout-batch"),
        timeout=0.0,
    )

    assert snapshot.started_at == started_at
    assert snapshot.completed_at == started_at
    assert snapshot.jobs["capture"].outcome is ObservationOutcome.TIMEOUT
    assert ObservationConnector.attempts == []
    assert clock.calls == 2


def test_batch_runner_observe_reports_running_exited_and_unknown_with_one_session_per_route() -> None:
    reset_observation_fakes()
    route_a = make_route("host-a")
    equal_route_a = make_route("host-a")
    entries = (
        make_observation_entry("running", route_a),
        make_observation_entry("exited", equal_route_a),
        make_observation_entry("unknown", route_a),
    )
    ObservationJobRunner.statuses = {
        "running-job": JobStatus(job_id="running-job", state=JobState.RUNNING),
        "exited-job": JobStatus(job_id="exited-job", state=JobState.EXITED, exit_code=7),
        "unknown-job": JobStatus(job_id="unknown-job", state=JobState.UNKNOWN),
    }

    runner = make_observation_runner()
    snapshot = runner.observe(
        BatchHandle(entries=entries, batch_id="observation-batch"),
        timeout=1.0,
    )

    assert isinstance(snapshot, BatchObservation)
    assert list(snapshot.jobs) == ["running", "exited", "unknown"]
    assert [item.outcome for item in snapshot.jobs.values()] == [ObservationOutcome.OBSERVED] * 3
    assert snapshot.jobs["running"].status == ObservationJobRunner.statuses["running-job"]
    assert snapshot.jobs["exited"].status == ObservationJobRunner.statuses["exited-job"]
    assert snapshot.jobs["unknown"].status == ObservationJobRunner.statuses["unknown-job"]
    assert all(isinstance(item, JobObservation) for item in snapshot.jobs.values())
    assert all(
        item.observed_at is not None and item.observed_at.utcoffset() is not None
        for item in snapshot.jobs.values()
    )
    assert snapshot.started_at.utcoffset() is not None
    assert snapshot.completed_at.utcoffset() is not None
    assert ObservationConnector.calls == [route_a]
    assert FakeSession.opened_routes == [route_a]
    assert len(ObservationJobRunner.status_calls) == 3
    assert all(timeout is not None and 0 < timeout <= 1.0 for _, _, timeout in ObservationJobRunner.status_calls)
    assert runner._observation_workers == set()


def test_batch_runner_observe_groups_by_complete_route_spec_not_target_host() -> None:
    reset_observation_fakes()
    target = HopSpec(
        host="shared-target",
        user="capture",
        auth=AuthSpec(password="target-secret", strict_host_key_checking=False),
    )
    route_a = RouteSpec(
        hops=(
            HopSpec(
                host="jump-a",
                port=2201,
                user="hopper-a",
                auth=AuthSpec(password="jump-a-secret", strict_host_key_checking=False),
            ),
            target,
        )
    )
    route_b = RouteSpec(
        hops=(
            HopSpec(
                host="jump-b",
                port=2202,
                user="hopper-b",
                auth=AuthSpec(password="jump-b-secret", strict_host_key_checking=False),
            ),
            target,
        )
    )
    entries = (
        make_observation_entry("first", route_a),
        make_observation_entry("second", route_b),
    )

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=entries, batch_id="complete-route-grouping-batch"),
        timeout=1.0,
        max_parallel_routes=2,
    )

    assert all(item.outcome is ObservationOutcome.OBSERVED for item in snapshot.jobs.values())
    assert len(ObservationConnector.calls) == 2
    assert set(ObservationConnector.calls) == {route_a, route_b}
    assert len(FakeSession.opened_routes) == 2
    assert set(FakeSession.opened_routes) == {route_a, route_b}


def test_batch_runner_observe_runs_distinct_routes_in_parallel_and_limits_workers() -> None:
    reset_observation_fakes()
    routes = tuple(make_route(f"host-{index}") for index in range(3))
    entries = tuple(
        make_observation_entry(f"capture-{index}", route)
        for index, route in enumerate(routes)
    )
    ObservationJobRunner.delays = {entry.job_handle.job_id: 0.04 for entry in entries}

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=entries, batch_id="parallel-batch"),
        timeout=1.0,
        max_parallel_routes=2,
    )

    assert all(item.outcome is ObservationOutcome.OBSERVED for item in snapshot.jobs.values())
    assert ObservationJobRunner.max_active_calls == 2
    assert set(ObservationConnector.attempts) == {route.target.host for route in routes}


def test_batch_runner_observe_lazily_materializes_only_active_route_tasks(monkeypatch) -> None:
    reset_observation_fakes()
    original_task_cls = batch_module._ObservationRouteTask
    created_routes: list[RouteSpec] = []

    class RecordingRouteTask(original_task_cls):
        def __init__(self, route, entries, *, started_at, deadline) -> None:
            created_routes.append(route)
            super().__init__(
                route,
                entries,
                started_at=started_at,
                deadline=deadline,
            )

    class BlockingConnector:
        release = threading.Event()
        started_count = 0
        all_started = threading.Event()
        finished_count = 0
        count_lock = threading.Lock()

        def __init__(self, route: RouteSpec) -> None:
            self.route = route

        def connect(self) -> FakeConnectedRoute:
            with self.__class__.count_lock:
                self.__class__.started_count += 1
                if self.__class__.started_count == 2:
                    self.__class__.all_started.set()
            assert self.__class__.release.wait(5.0)
            with self.__class__.count_lock:
                self.__class__.finished_count += 1
            return FakeConnectedRoute(self.route)

    monkeypatch.setattr(batch_module, "_ObservationRouteTask", RecordingRouteTask)
    routes = tuple(make_route(f"lazy-host-{index}") for index in range(20))
    entries = tuple(
        make_observation_entry(f"capture-{index}", route)
        for index, route in enumerate(routes)
    )
    runner = BatchRunner(
        connector_cls=BlockingConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )

    try:
        snapshot = _observe_until_blocked(
            monkeypatch,
            runner,
            BatchHandle(entries=entries, batch_id="lazy-routes-batch"),
            BlockingConnector.all_started,
            timeout=0.01,
            max_parallel_routes=2,
        )
        workers = tuple(runner._observation_workers)
    finally:
        BlockingConnector.release.set()

    assert len(workers) == 2
    for worker in workers:
        worker.join(timeout=5.0)
        assert not worker.is_alive()
    assert BlockingConnector.finished_count == 2
    assert len(created_routes) == 2
    assert all(item.outcome is ObservationOutcome.TIMEOUT for item in snapshot.jobs.values())


def test_batch_runner_observe_keeps_stable_handle_order_when_routes_finish_out_of_order() -> None:
    reset_observation_fakes()
    slow_route = make_route("slow-host")
    fast_route = make_route("fast-host")
    entries = (
        make_observation_entry("first", slow_route),
        make_observation_entry("second", fast_route),
        make_observation_entry("third", slow_route),
    )
    ObservationJobRunner.delays = {"first-job": 0.04}

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=entries, batch_id="ordered-batch"),
        timeout=1.0,
    )

    assert list(snapshot.jobs) == ["first", "second", "third"]
    assert ObservationConnector.attempts == ["slow-host", "fast-host"]


def test_batch_runner_observe_isolates_route_failure_and_sanitizes_connection_error() -> None:
    reset_observation_fakes()
    secret = "route-password-that-must-not-leak"
    failed_route = RouteSpec(
        hops=(
            HopSpec(
                host="failed-host",
                user="hopper",
                auth=AuthSpec(password=secret, strict_host_key_checking=False),
            ),
        ),
    )
    healthy_route = make_route("healthy-host")
    failed_entry = make_observation_entry("failed", failed_route, token="identity-secret")
    healthy_entry = make_observation_entry("healthy", healthy_route)
    ObservationConnector.errors = {"failed-host": OSError(f"connection exposed {secret}")}

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=(failed_entry, healthy_entry), batch_id="partial-batch"),
        timeout=1.0,
    )

    failed = snapshot.jobs["failed"]
    assert failed.outcome is ObservationOutcome.CONNECTION_FAILED
    assert failed.status is None
    assert failed.observed_at is None
    assert failed.error_code == "connection_failed"
    assert failed.message == "remote route connection failed"
    assert snapshot.jobs["healthy"].outcome is ObservationOutcome.OBSERVED
    rendered = repr(snapshot)
    assert secret not in rendered
    assert "identity-secret" not in rendered


def test_batch_runner_observe_continues_same_route_after_remote_error_without_leaking_details() -> None:
    reset_observation_fakes()
    route = make_route("host-a")
    entries = (
        make_observation_entry("broken", route),
        make_observation_entry("healthy", route),
    )
    ObservationJobRunner.errors = {
        "broken-job": RuntimeError("remote failure contains super-secret-value"),
    }

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=entries, batch_id="entry-failure-batch"),
        timeout=1.0,
    )

    broken = snapshot.jobs["broken"]
    assert broken.outcome is ObservationOutcome.REMOTE_ERROR
    assert broken.error_code == "remote_error"
    assert broken.message == "remote job observation failed"
    assert snapshot.jobs["healthy"].outcome is ObservationOutcome.OBSERVED
    assert "super-secret-value" not in repr(snapshot)
    assert [call[1] for call in ObservationJobRunner.status_calls] == ["broken-job", "healthy-job"]


def test_batch_runner_observe_stops_route_after_status_transport_failure() -> None:
    reset_observation_fakes()
    secret = "status-transport-secret"
    route = make_route("host-a")
    entries = (
        make_observation_entry("first", route),
        make_observation_entry("broken", route),
        make_observation_entry("unreached", route),
    )
    ObservationJobRunner.errors = {
        "broken-job": EOFError(f"transport closed with {secret}"),
    }

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=entries, batch_id="status-transport-failure-batch"),
        timeout=1.0,
    )

    assert snapshot.jobs["first"].outcome is ObservationOutcome.OBSERVED
    for label in ("broken", "unreached"):
        observation = snapshot.jobs[label]
        assert observation.outcome is ObservationOutcome.CONNECTION_FAILED
        assert observation.status is None
        assert observation.observed_at is None
        assert observation.error_code == "connection_failed"
        assert observation.message == "remote route connection failed"
    assert [call[1] for call in ObservationJobRunner.status_calls] == [
        "first-job",
        "broken-job",
    ]
    assert secret not in repr(snapshot)


def test_batch_runner_observe_sanitizes_mismatched_status_identity_and_continues_route() -> None:
    reset_observation_fakes()
    route = make_route("host-a")
    entries = (
        make_observation_entry("mismatched", route),
        make_observation_entry("healthy", route),
    )
    ObservationJobRunner.statuses = {
        "mismatched-job": JobStatus(job_id="different-job", state=JobState.RUNNING),
    }

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=entries, batch_id="mismatched-status-batch"),
        timeout=1.0,
    )

    mismatched = snapshot.jobs["mismatched"]
    assert mismatched.outcome is ObservationOutcome.REMOTE_ERROR
    assert mismatched.status is None
    assert mismatched.error_code == "remote_error"
    assert mismatched.message == "remote job observation failed"
    assert snapshot.jobs["healthy"].outcome is ObservationOutcome.OBSERVED
    assert [call[1] for call in ObservationJobRunner.status_calls] == [
        "mismatched-job",
        "healthy-job",
    ]


def test_batch_runner_observe_completes_unbounded_wait_when_worker_raises_base_exception() -> None:
    reset_observation_fakes()

    class InterruptingJobRunner(ObservationJobRunner):
        def status(self, handle: JobHandle, *, timeout: float | None = None) -> JobStatus:
            del handle, timeout
            raise KeyboardInterrupt("worker interrupt contains a secret")

    entry = make_observation_entry("capture", make_route("host-a"))
    runner = BatchRunner(
        connector_cls=ObservationConnector,
        session_cls=FakeSession,
        job_runner_cls=InterruptingJobRunner,
    )

    snapshot = runner.observe(
        BatchHandle(entries=(entry,), batch_id="worker-interrupt-batch"),
        timeout=None,
    )

    observation = snapshot.jobs["capture"]
    assert observation.outcome is ObservationOutcome.REMOTE_ERROR
    assert observation.message == "remote job observation failed"
    assert "worker interrupt contains a secret" not in repr(snapshot)
    assert runner._observation_workers == set()


def test_batch_runner_observe_atomically_rejects_status_published_after_deadline(monkeypatch) -> None:
    reset_observation_fakes()
    status_started = threading.Event()
    release_status = threading.Event()
    worker_finished = threading.Event()
    accepted_publications: list[bool] = []
    clock_lock = threading.Lock()
    clock_value = 100.0
    original_wait_and_close = batch_module._ObservationResultCollector.wait_and_close
    original_publish = batch_module._ObservationResultCollector.publish
    original_worker = batch_module.BatchRunner._observation_worker

    class ControlledTime:
        @staticmethod
        def monotonic() -> float:
            with clock_lock:
                return clock_value

    class LateStatusJobRunner(ObservationJobRunner):
        def status(self, handle: JobHandle, *, timeout: float | None = None) -> JobStatus:
            del timeout
            status_started.set()
            assert release_status.wait(2.0)
            return JobStatus(job_id=handle.job_id, state=JobState.RUNNING)

    def wait_until_status_starts_then_expire(self):
        nonlocal clock_value
        # Advance only after the worker actually enters status(). A real
        # 10ms budget can otherwise expire before Windows schedules it at all.
        assert status_started.wait(2.0)
        with clock_lock:
            clock_value = 101.0
        return original_wait_and_close(self)

    def recording_publish(self, task, observations):
        accepted = original_publish(self, task, observations)
        accepted_publications.append(accepted)
        return accepted

    def recording_worker(self, *args, **kwargs):
        try:
            return original_worker(self, *args, **kwargs)
        finally:
            worker_finished.set()

    monkeypatch.setattr(batch_module, "time", ControlledTime)
    monkeypatch.setattr(
        batch_module._ObservationResultCollector,
        "wait_and_close",
        wait_until_status_starts_then_expire,
    )
    monkeypatch.setattr(batch_module._ObservationResultCollector, "publish", recording_publish)
    monkeypatch.setattr(batch_module.BatchRunner, "_observation_worker", recording_worker)
    entry = make_observation_entry("capture", make_route("host-a"))
    runner = BatchRunner(
        connector_cls=ObservationConnector,
        session_cls=FakeSession,
        job_runner_cls=LateStatusJobRunner,
    )

    try:
        snapshot = runner.observe(
            BatchHandle(entries=(entry,), batch_id="late-status-batch"),
            timeout=0.01,
        )

        observation = snapshot.jobs["capture"]
        assert observation.outcome is ObservationOutcome.TIMEOUT
        assert accepted_publications == []
        release_status.set()
        assert worker_finished.wait(2.0)
        assert accepted_publications == [False]
        assert snapshot.jobs["capture"] is observation
        assert snapshot.jobs["capture"].outcome is ObservationOutcome.TIMEOUT
        assert runner._observation_workers == set()
    finally:
        release_status.set()
        assert worker_finished.wait(2.0)
        for cancel_thread in tuple(runner._observation_cancel_threads):
            cancel_thread.join(timeout=2.0)


def test_batch_runner_observe_rejects_result_descheduled_before_task_record(
    monkeypatch,
) -> None:
    reset_observation_fakes()
    before_record = threading.Event()
    allow_record = threading.Event()
    worker_finished = threading.Event()
    accepted_records: list[bool] = []
    clock_lock = threading.Lock()
    clock_value = 100.0
    original_record = batch_module._ObservationRouteTask.record_observations
    original_worker = batch_module.BatchRunner._observation_worker

    class ControlledTime:
        @staticmethod
        def monotonic() -> float:
            with clock_lock:
                return clock_value

    def pausing_record(self, observations):
        before_record.set()
        assert allow_record.wait(2.0)
        accepted = original_record(self, observations)
        accepted_records.append(accepted)
        return accepted

    def close_at_deadline(self):
        nonlocal clock_value
        reached_record = before_record.wait(2.0)
        with clock_lock:
            clock_value = 102.0
        closed_results = self.close()
        allow_record.set()
        assert reached_record
        assert worker_finished.wait(2.0)
        return closed_results

    def recording_worker(self, *args, **kwargs):
        try:
            return original_worker(self, *args, **kwargs)
        finally:
            worker_finished.set()

    monkeypatch.setattr(batch_module, "time", ControlledTime)
    monkeypatch.setattr(
        batch_module._ObservationRouteTask,
        "record_observations",
        pausing_record,
    )
    monkeypatch.setattr(
        batch_module._ObservationResultCollector,
        "wait_and_close",
        close_at_deadline,
    )
    monkeypatch.setattr(
        batch_module.BatchRunner,
        "_observation_worker",
        recording_worker,
    )
    entry = make_observation_entry("capture", make_route("host-a"))
    runner = make_observation_runner()

    snapshot = runner.observe(
        BatchHandle(entries=(entry,), batch_id="pre-record-deadline-batch"),
        timeout=1.0,
    )

    observation = snapshot.jobs["capture"]
    assert accepted_records == [False]
    assert observation.outcome is ObservationOutcome.TIMEOUT
    assert observation.status is None
    assert observation.observed_at is None
    assert ObservationJobRunner.status_calls == [("host-a", "capture-job", 1.0)]
    assert runner._observation_workers == set()


def test_batch_runner_observe_preserves_partial_same_route_results_at_deadline(monkeypatch) -> None:
    reset_observation_fakes()

    class PartiallyBlockingJobRunner(ObservationJobRunner):
        second_started = threading.Event()
        release_second = threading.Event()
        finished = threading.Event()

        def status(self, handle: JobHandle, *, timeout: float | None = None) -> JobStatus:
            del timeout
            if handle.job_id == "second-job":
                self.__class__.second_started.set()
                assert self.__class__.release_second.wait(5.0)
                self.__class__.finished.set()
            return JobStatus(job_id=handle.job_id, state=JobState.RUNNING)

    route = make_route("host-a")
    entries = (
        make_observation_entry("first", route),
        make_observation_entry("second", route),
    )
    runner = BatchRunner(
        connector_cls=ObservationConnector,
        session_cls=FakeSession,
        job_runner_cls=PartiallyBlockingJobRunner,
    )

    try:
        snapshot = _observe_until_blocked(
            monkeypatch,
            runner,
            BatchHandle(entries=entries, batch_id="partial-route-deadline-batch"),
            PartiallyBlockingJobRunner.second_started,
            timeout=0.02,
        )

        assert PartiallyBlockingJobRunner.second_started.is_set()
        assert snapshot.jobs["first"].outcome is ObservationOutcome.OBSERVED
        assert snapshot.jobs["first"].status == JobStatus(
            job_id="first-job",
            state=JobState.RUNNING,
        )
        assert snapshot.jobs["second"].outcome is ObservationOutcome.TIMEOUT
        original_jobs = dict(snapshot.jobs)
        original_rendering = repr(snapshot)
        (worker,) = runner._observation_workers
    finally:
        PartiallyBlockingJobRunner.release_second.set()

    worker.join(timeout=5.0)
    assert not worker.is_alive()
    assert PartiallyBlockingJobRunner.finished.is_set()

    assert snapshot.jobs == original_jobs
    assert repr(snapshot) == original_rendering


def test_batch_runner_observe_applies_one_deadline_to_connect_and_remaining_status_calls(monkeypatch) -> None:
    reset_observation_fakes()
    route = make_route("slow-host")
    entries = (
        make_observation_entry("first", route),
        make_observation_entry("second", route),
    )
    ObservationConnector.connect_delays = {"slow-host": 0.02}
    ObservationJobRunner.delays = {"first-job": 0.2}
    # Charge only the fake connection and status calls to the shared budget.
    # Leave the process clock and threading primitives on real time.
    sleeps: list[float] = []
    clock = types.SimpleNamespace(monotonic=lambda: sum(sleeps), sleep=sleeps.append)
    monkeypatch.setitem(globals(), "time", clock)
    monkeypatch.setattr(batch_module, "time", clock)

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=entries, batch_id="deadline-batch"),
        timeout=0.08,
    )

    assert sleeps == pytest.approx([0.02, 0.06])
    assert clock.monotonic() == pytest.approx(0.08)
    assert [item.outcome for item in snapshot.jobs.values()] == [
        ObservationOutcome.TIMEOUT,
        ObservationOutcome.TIMEOUT,
    ]
    assert all(item.error_code == "timeout" for item in snapshot.jobs.values())
    assert all(item.message == "observation timed out" for item in snapshot.jobs.values())
    assert len(ObservationConnector.timeout_caps) == 1
    connector_timeout = ObservationConnector.timeout_caps[0][1]
    assert connector_timeout == pytest.approx(0.08)
    assert ObservationConnector.bounded_resolution_hosts == ["slow-host"]
    assert len(ObservationJobRunner.status_calls) == 1
    status_timeout = ObservationJobRunner.status_calls[0][2]
    assert status_timeout is not None
    assert status_timeout == pytest.approx(0.06)


def test_batch_runner_observe_returns_at_deadline_for_non_cooperative_connect_without_leaking_details() -> None:
    reset_observation_fakes()
    secret = "non-cooperative-connect-secret"

    class NonCooperativeConnector:
        started = threading.Event()
        finished = threading.Event()

        def __init__(self, route: RouteSpec) -> None:
            self.route = route

        def connect(self):
            self.__class__.started.set()
            time.sleep(0.12)
            self.__class__.finished.set()
            raise OSError(f"late connector failure exposed {secret}")

    entry = make_observation_entry("capture", make_route("blocked-host"))
    runner = BatchRunner(
        connector_cls=NonCooperativeConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )
    started = time.monotonic()

    snapshot = runner.observe(
        BatchHandle(entries=(entry,), batch_id="blocked-connect-batch"),
        timeout=0.02,
    )
    elapsed = time.monotonic() - started

    assert NonCooperativeConnector.started.is_set()
    assert elapsed < 0.1
    observation = snapshot.jobs["capture"]
    assert observation.outcome is ObservationOutcome.TIMEOUT
    assert observation.error_code == "timeout"
    assert observation.message == "observation timed out"
    assert secret not in repr(snapshot)
    assert runner._observation_workers
    assert all(worker.daemon for worker in runner._observation_workers)
    assert NonCooperativeConnector.finished.wait(0.3)


def test_batch_runner_observe_cancels_once_when_connect_returns_after_deadline() -> None:
    reset_observation_fakes()

    class LateConnectedRoute(FakeConnectedRoute):
        closed_event = threading.Event()
        close_calls = 0

        def close(self) -> None:
            self.__class__.close_calls += 1
            super().close()
            self.__class__.closed_event.set()

    class LateSuccessfulConnector:
        started = threading.Event()
        returned = threading.Event()
        cancel_started = threading.Event()
        release_connect = threading.Event()
        release_cancel = threading.Event()
        cancel_lock = threading.Lock()
        cancel_calls = 0
        active_cancel_calls = 0
        max_active_cancel_calls = 0

        def __init__(self, route: RouteSpec) -> None:
            self.route = route

        def _cancel(self) -> None:
            with self.__class__.cancel_lock:
                self.__class__.cancel_calls += 1
                self.__class__.active_cancel_calls += 1
                self.__class__.max_active_cancel_calls = max(
                    self.__class__.max_active_cancel_calls,
                    self.__class__.active_cancel_calls,
                )
            self.__class__.cancel_started.set()
            try:
                self.__class__.release_cancel.wait(1.0)
            finally:
                with self.__class__.cancel_lock:
                    self.__class__.active_cancel_calls -= 1

        def connect(self) -> LateConnectedRoute:
            self.__class__.started.set()
            self.__class__.release_connect.wait(1.0)
            self.__class__.returned.set()
            return LateConnectedRoute(self.route)

    entry = make_observation_entry("capture", make_route("late-success-host"))
    runner = BatchRunner(
        connector_cls=LateSuccessfulConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )

    snapshot = runner.observe(
        BatchHandle(entries=(entry,), batch_id="late-successful-connect-batch"),
        timeout=0.03,
    )
    original_observation = snapshot.jobs["capture"]

    assert LateSuccessfulConnector.started.is_set()
    assert original_observation.outcome is ObservationOutcome.TIMEOUT
    assert LateSuccessfulConnector.cancel_started.wait(0.2)
    LateSuccessfulConnector.release_connect.set()
    try:
        assert LateSuccessfulConnector.returned.wait(0.2)
        assert LateConnectedRoute.closed_event.wait(0.2)
    finally:
        LateSuccessfulConnector.release_cancel.set()
        for worker in tuple(runner._observation_workers):
            worker.join(timeout=0.2)
        for cancel_thread in tuple(runner._observation_cancel_threads):
            cancel_thread.join(timeout=0.2)

    assert LateSuccessfulConnector.cancel_calls == 1
    assert LateSuccessfulConnector.max_active_cancel_calls == 1
    assert LateConnectedRoute.close_calls == 1
    assert FakeSession.opened_routes == []
    assert ObservationJobRunner.status_calls == []
    assert snapshot.jobs["capture"] is original_observation
    assert snapshot.jobs["capture"].outcome is ObservationOutcome.TIMEOUT
    assert runner._observation_workers == set()
    assert runner._observation_cancel_threads == set()


def _observe_until_blocked(monkeypatch, runner, handle, started, *, timeout, max_parallel_routes=1):
    original_wait = batch_module._ObservationResultCollector.wait_and_close

    def wait_then_expire(collector):
        assert started.wait(5.0)
        return original_wait(collector)

    # Expire the first poll once the expected workers are blocked in connect() or status().
    clock = types.SimpleNamespace(monotonic=lambda: float(started.is_set()))
    with monkeypatch.context() as first_poll:
        first_poll.setattr(batch_module, "time", clock)
        first_poll.setattr(batch_module._ObservationResultCollector, "wait_and_close", wait_then_expire)
        return runner.observe(handle, timeout=timeout, max_parallel_routes=max_parallel_routes)


def test_batch_runner_observe_lingering_custom_worker_consumes_followup_capacity_without_accumulating(
    monkeypatch,
) -> None:
    reset_observation_fakes()

    class LingeringConnector:
        attempts = 0
        started = threading.Event()
        release = threading.Event()
        finished = threading.Event()

        def __init__(self, route: RouteSpec) -> None:
            self.route = route

        def connect(self) -> FakeConnectedRoute:
            self.__class__.attempts += 1
            self.__class__.started.set()
            assert self.__class__.release.wait(5.0)
            self.__class__.finished.set()
            return FakeConnectedRoute(self.route)

    entry = make_observation_entry("capture", make_route("lingering-host"))
    handle = BatchHandle(entries=(entry,), batch_id="lingering-worker-batch")
    runner = BatchRunner(
        connector_cls=LingeringConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )

    try:
        first = _observe_until_blocked(monkeypatch, runner, handle, LingeringConnector.started, timeout=0.01)

        assert first.jobs["capture"].outcome is ObservationOutcome.TIMEOUT
        lingering_workers = tuple(runner._observation_workers)
        assert len(lingering_workers) == 1
        assert lingering_workers[0].is_alive()
        assert lingering_workers[0].daemon is True

        second = runner.observe(handle, timeout=1.0, max_parallel_routes=1)
        assert second.jobs["capture"].outcome is ObservationOutcome.REMOTE_ERROR
        assert second.jobs["capture"].message == "remote job observation failed"
        assert LingeringConnector.attempts == 1
        assert tuple(runner._observation_workers) == lingering_workers
    finally:
        workers = tuple(runner._observation_workers)
        LingeringConnector.release.set()
        for worker in workers:
            worker.join(timeout=5.0)

    assert LingeringConnector.finished.is_set()
    assert not lingering_workers[0].is_alive()

    third = runner.observe(handle, timeout=0.5, max_parallel_routes=1)

    assert third.jobs["capture"].outcome is ObservationOutcome.OBSERVED
    assert LingeringConnector.attempts == 2
    assert runner._observation_workers == set()


def test_batch_runner_observe_lingering_canceller_consumes_followup_capacity_without_accumulating(
    monkeypatch,
) -> None:
    reset_observation_fakes()

    class BlockingCancelConnector(ObservationConnector):
        attempts = 0
        cancel_started = threading.Event()
        release_cancel = threading.Event()
        cancel_finished = threading.Event()

        def _cancel(self) -> None:
            self.__class__.cancel_started.set()
            self.__class__.release_cancel.wait(5.0)
            self.__class__.cancel_finished.set()

        def connect(self) -> FakeConnectedRoute:
            self.__class__.attempts += 1
            return FakeConnectedRoute(self.route)

    class InitiallySlowJobRunner(ObservationJobRunner):
        slow = True
        slow_started = threading.Event()
        slow_finished = threading.Event()

        def status(self, handle: JobHandle, *, timeout: float | None = None) -> JobStatus:
            del timeout
            if self.__class__.slow:
                self.__class__.slow_started.set()
                assert BlockingCancelConnector.cancel_started.wait(5.0)
                self.__class__.slow_finished.set()
            return JobStatus(job_id=handle.job_id, state=JobState.RUNNING)

    entry = make_observation_entry("capture", make_route("blocking-cancel-host"))
    handle = BatchHandle(entries=(entry,), batch_id="lingering-canceller-batch")
    runner = BatchRunner(
        connector_cls=BlockingCancelConnector,
        session_cls=FakeSession,
        job_runner_cls=InitiallySlowJobRunner,
    )

    try:
        first = _observe_until_blocked(monkeypatch, runner, handle, InitiallySlowJobRunner.slow_started, timeout=0.03)
        assert first.jobs["capture"].outcome is ObservationOutcome.TIMEOUT
        assert BlockingCancelConnector.cancel_started.wait(5.0)
        assert InitiallySlowJobRunner.slow_finished.wait(5.0)
        for worker in tuple(runner._observation_workers):
            worker.join(timeout=5.0)
        assert runner._observation_workers == set()
        lingering_cancellers = tuple(runner._observation_cancel_threads)
        assert len(lingering_cancellers) == 1
        assert lingering_cancellers[0].is_alive()
        assert lingering_cancellers[0].daemon is True

        for _index in range(3):
            followup = runner.observe(handle, timeout=0.5, max_parallel_routes=1)
            assert followup.jobs["capture"].outcome is ObservationOutcome.REMOTE_ERROR
            assert tuple(runner._observation_cancel_threads) == lingering_cancellers
            assert runner._observation_workers == set()
        assert BlockingCancelConnector.attempts == 1
    finally:
        cancel_threads = tuple(runner._observation_cancel_threads)
        BlockingCancelConnector.release_cancel.set()
        for cancel_thread in cancel_threads:
            cancel_thread.join(timeout=5.0)

    assert BlockingCancelConnector.cancel_finished.is_set()
    assert not lingering_cancellers[0].is_alive()

    InitiallySlowJobRunner.slow = False
    recovered = runner.observe(handle, timeout=0.5, max_parallel_routes=1)

    assert recovered.jobs["capture"].outcome is ObservationOutcome.OBSERVED
    assert BlockingCancelConnector.attempts == 2
    assert runner._observation_workers == set()
    assert runner._observation_cancel_threads == set()


def test_batch_runner_observe_reraises_cancel_thread_start_interrupt_after_worker_reap(
    monkeypatch,
    capsys,
) -> None:
    reset_observation_fakes()
    secret = "cancel-connector-secret"
    interrupt = KeyboardInterrupt("cancel helper start interrupted")
    original_thread_cls = batch_module.Thread

    class TrackingConnectedRoute(FakeConnectedRoute):
        closed = threading.Event()

        def close(self) -> None:
            super().close()
            self.__class__.closed.set()

    class SecretCancelConnector:
        cancel_calls = 0

        def __init__(self, route: RouteSpec) -> None:
            self.route = route

        def _cancel(self) -> None:
            self.__class__.cancel_calls += 1
            raise RuntimeError(secret)

        def connect(self) -> TrackingConnectedRoute:
            return TrackingConnectedRoute(self.route)

    class BlockingStatusJobRunner(ObservationJobRunner):
        status_started = threading.Event()
        release_status = threading.Event()

        def status(self, handle: JobHandle, *, timeout: float | None = None) -> JobStatus:
            del timeout
            self.__class__.status_started.set()
            self.__class__.release_status.wait(1.0)
            return JobStatus(job_id=handle.job_id, state=JobState.RUNNING)

    class InterruptingCancelThread:
        def start(self) -> None:
            raise interrupt

        def is_alive(self) -> bool:
            return False

    def thread_factory(*args, **kwargs):
        if kwargs.get("name") == "wirestride-observe-connector-cancel":
            return InterruptingCancelThread()
        return original_thread_cls(*args, **kwargs)

    runner = BatchRunner(
        connector_cls=SecretCancelConnector,
        session_cls=FakeSession,
        job_runner_cls=BlockingStatusJobRunner,
    )
    original_reap = runner._reap_observation_workers
    reap_calls: list[tuple[threading.Thread, ...]] = []

    def recording_reap(workers, *, deadline) -> None:
        reap_calls.append(workers)
        original_reap(workers, deadline=deadline)

    monkeypatch.setattr(batch_module, "Thread", thread_factory)
    monkeypatch.setattr(runner, "_reap_observation_workers", recording_reap)
    entry = make_observation_entry("capture", make_route("interrupt-cancel-host"))

    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            runner.observe(
                BatchHandle(entries=(entry,), batch_id="cancel-start-interrupt-batch"),
                timeout=0.1,
                max_parallel_routes=1,
            )

        assert raised.value is interrupt
        assert BlockingStatusJobRunner.status_started.is_set()
        assert len(reap_calls) == 1
        assert len(reap_calls[0]) == 1
        assert runner._observation_cancel_threads == set()
        assert SecretCancelConnector.cancel_calls == 0
    finally:
        BlockingStatusJobRunner.release_status.set()
        for worker in tuple(runner._observation_workers):
            worker.join(timeout=0.3)

    assert TrackingConnectedRoute.closed.wait(0.2)
    assert runner._observation_workers == set()
    assert runner._observation_cancel_threads == set()
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err


def test_batch_runner_observe_cancels_and_reaps_cooperative_connector_at_deadline(monkeypatch) -> None:
    reset_observation_fakes()

    class CooperativeConnector:
        started = threading.Event()
        cancelled = threading.Event()

        def __init__(self, route: RouteSpec) -> None:
            self.route = route

        def _set_timeout_cap(self, timeout: float) -> None:
            assert timeout > 0

        def _enable_bounded_first_hop_resolution(self) -> None:
            return None

        def _cancel(self) -> None:
            self.__class__.cancelled.set()

        def connect(self):
            self.__class__.started.set()
            assert self.__class__.cancelled.wait(5.0)
            raise ConnectionHopError(0, self.route.target.host, "cancelled secret")

    entry = make_observation_entry("capture", make_route("cooperative-host"))
    runner = BatchRunner(
        connector_cls=CooperativeConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )

    snapshot = _observe_until_blocked(
        monkeypatch,
        runner,
        BatchHandle(entries=(entry,), batch_id="cooperative-cancel-batch"),
        CooperativeConnector.started,
        timeout=0.02,
    )

    assert CooperativeConnector.started.is_set()
    assert CooperativeConnector.cancelled.wait(5.0)
    assert snapshot.jobs["capture"].outcome is ObservationOutcome.TIMEOUT
    assert "cancelled secret" not in repr(snapshot)
    for worker in tuple(runner._observation_workers):
        worker.join(timeout=5.0)
        assert not worker.is_alive()
    assert runner._observation_workers == set()


@pytest.mark.parametrize(
    ("failure_stage", "failure_type", "expected_outcome", "expected_calls"),
    (
        (
            "timeout_cap",
            RuntimeError,
            ObservationOutcome.REMOTE_ERROR,
            ["timeout_cap"],
        ),
        (
            "bounded_resolution",
            KeyboardInterrupt,
            ObservationOutcome.REMOTE_ERROR,
            ["timeout_cap", "bounded_resolution"],
        ),
        (
            "connect",
            OSError,
            ObservationOutcome.CONNECTION_FAILED,
            ["timeout_cap", "bounded_resolution", "connect"],
        ),
        (
            "connect",
            KeyboardInterrupt,
            ObservationOutcome.REMOTE_ERROR,
            ["timeout_cap", "bounded_resolution", "connect"],
        ),
        (
            "session_constructor",
            RuntimeError,
            ObservationOutcome.REMOTE_ERROR,
            ["timeout_cap", "bounded_resolution", "connect", "session_constructor"],
        ),
        (
            "session_enter",
            RuntimeError,
            ObservationOutcome.REMOTE_ERROR,
            [
                "timeout_cap",
                "bounded_resolution",
                "connect",
                "session_constructor",
                "session_enter",
            ],
        ),
    ),
    ids=(
        "timeout-cap-exception",
        "bounded-resolution-base-exception",
        "connect-exception",
        "connect-base-exception",
        "session-constructor-exception",
        "session-enter-exception",
    ),
)
def test_batch_runner_observe_cancels_connector_once_when_session_setup_fails(
    failure_stage: str,
    failure_type: type[BaseException],
    expected_outcome: ObservationOutcome,
    expected_calls: list[str],
    capsys,
) -> None:
    reset_observation_fakes()
    secret = f"{failure_stage}-resource-secret"

    class FailingSetupConnector:
        instances: list["FailingSetupConnector"] = []
        calls: list[str] = []
        cancel_calls = 0

        def __init__(self, route: RouteSpec) -> None:
            self.route = route
            self.resource_open = True
            self.partial_connect_resource_open = False
            self.connected_route: FakeConnectedRoute | None = None
            self.__class__.instances.append(self)

        def _set_timeout_cap(self, timeout: float) -> None:
            assert timeout > 0
            self.__class__.calls.append("timeout_cap")
            if failure_stage == "timeout_cap":
                raise failure_type(f"timeout cap failed with {secret}")

        def _enable_bounded_first_hop_resolution(self) -> None:
            self.__class__.calls.append("bounded_resolution")
            if failure_stage == "bounded_resolution":
                raise failure_type(f"bounded resolution failed with {secret}")

        def connect(self) -> FakeConnectedRoute:
            self.__class__.calls.append("connect")
            self.partial_connect_resource_open = True
            if failure_stage == "connect":
                raise failure_type(f"connect failed with {secret}")
            self.connected_route = FakeConnectedRoute(self.route)
            return self.connected_route

        def _cancel(self) -> None:
            self.__class__.cancel_calls += 1
            self.resource_open = False
            self.partial_connect_resource_open = False

    class FailingSetupSession(FakeSession):
        def __init__(self, connected_route: FakeConnectedRoute) -> None:
            FailingSetupConnector.calls.append("session_constructor")
            if failure_stage == "session_constructor":
                raise failure_type(f"session constructor failed with {secret}")
            super().__init__(connected_route)

        def __enter__(self) -> "FailingSetupSession":
            FailingSetupConnector.calls.append("session_enter")
            if failure_stage == "session_enter":
                raise failure_type(f"session enter failed with {secret}")
            return super().__enter__()

    entry = make_observation_entry("capture", make_route(f"{failure_stage}-host"))
    runner = BatchRunner(
        connector_cls=FailingSetupConnector,
        session_cls=FailingSetupSession,
        job_runner_cls=ObservationJobRunner,
    )

    snapshot = runner.observe(
        BatchHandle(entries=(entry,), batch_id=f"{failure_stage}-failure-batch"),
        timeout=1.0,
    )

    observation = snapshot.jobs["capture"]
    assert observation.outcome is expected_outcome
    assert observation.error_code == expected_outcome.value
    assert observation.message == batch_module._OBSERVATION_MESSAGES[expected_outcome]
    assert secret not in repr(snapshot)
    assert FailingSetupConnector.calls == expected_calls
    assert FailingSetupConnector.cancel_calls == 1
    assert len(FailingSetupConnector.instances) == 1
    connector = FailingSetupConnector.instances[0]
    assert connector.resource_open is False
    assert connector.partial_connect_resource_open is False
    if connector.connected_route is not None:
        assert connector.connected_route.closed is True
    assert FakeSession.opened_routes == []
    assert ObservationJobRunner.status_calls == []
    assert runner._observation_workers == set()
    assert runner._observation_cancel_threads == set()
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err


def test_batch_runner_observe_cancels_when_session_exit_suppresses_body_base_exception(
    capsys,
) -> None:
    reset_observation_fakes()
    secret = "suppressed-session-body-secret"

    class SuppressedBodyConnector(ObservationConnector):
        instances: list["SuppressedBodyConnector"] = []
        cancel_calls = 0

        def __init__(self, route: RouteSpec) -> None:
            super().__init__(route)
            self.resource_open = True
            self.connected_route: FakeConnectedRoute | None = None
            self.__class__.instances.append(self)

        def connect(self) -> FakeConnectedRoute:
            self.__class__.attempts.append(self.route.target.host)
            self.connected_route = FakeConnectedRoute(self.route)
            return self.connected_route

        def _cancel(self) -> None:
            self.__class__.cancel_calls += 1
            self.resource_open = False

    class SuppressingSession(FakeSession):
        exit_calls = 0

        def __exit__(self, exc_type, exc, tb) -> bool:
            self.__class__.exit_calls += 1
            self.connected_route.close()
            return True

    class InterruptingStatusJobRunner(ObservationJobRunner):
        calls = 0

        def status(self, handle: JobHandle, *, timeout: float | None = None) -> JobStatus:
            del handle, timeout
            self.__class__.calls += 1
            raise KeyboardInterrupt(f"status interrupted with {secret}")

    entry = make_observation_entry("capture", make_route("suppressed-body-host"))
    runner = BatchRunner(
        connector_cls=SuppressedBodyConnector,
        session_cls=SuppressingSession,
        job_runner_cls=InterruptingStatusJobRunner,
    )

    snapshot = runner.observe(
        BatchHandle(entries=(entry,), batch_id="suppressed-body-batch"),
        timeout=1.0,
    )

    observation = snapshot.jobs["capture"]
    assert observation.outcome is ObservationOutcome.REMOTE_ERROR
    assert observation.error_code == "remote_error"
    assert observation.message == "remote job observation failed"
    assert secret not in repr(snapshot)
    assert SuppressingSession.exit_calls == 1
    assert InterruptingStatusJobRunner.calls == 1
    assert SuppressedBodyConnector.cancel_calls == 1
    assert len(SuppressedBodyConnector.instances) == 1
    connector = SuppressedBodyConnector.instances[0]
    assert connector.resource_open is False
    assert connector.connected_route is not None
    assert connector.connected_route.closed is True
    assert runner._observation_workers == set()
    assert runner._observation_cancel_threads == set()
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err


def test_batch_runner_observe_cancels_once_when_session_exit_and_close_fail() -> None:
    reset_observation_fakes()
    secret = "session-exit-secret"

    class ExitAndCloseFailRoute(FakeConnectedRoute):
        close_calls = 0

        def close(self) -> None:
            self.__class__.close_calls += 1
            if self.__class__.close_calls == 1:
                raise OSError(f"close failed with {secret}")
            super().close()

    class ExitFailsSession(FakeSession):
        def __exit__(self, exc_type, exc, tb) -> None:
            raise OSError(f"session exit failed with {secret}")

    class ExitFailsConnector(ObservationConnector):
        cancel_calls = 0

        def _cancel(self) -> None:
            self.__class__.cancel_calls += 1

        def connect(self) -> ExitAndCloseFailRoute:
            self.__class__.attempts.append(self.route.target.host)
            return ExitAndCloseFailRoute(self.route)

    entry = make_observation_entry("capture", make_route("session-exit-host"))
    runner = BatchRunner(
        connector_cls=ExitFailsConnector,
        session_cls=ExitFailsSession,
        job_runner_cls=ObservationJobRunner,
    )

    snapshot = runner.observe(
        BatchHandle(entries=(entry,), batch_id="session-exit-failure-batch"),
        timeout=1.0,
    )

    assert snapshot.jobs["capture"].outcome is ObservationOutcome.OBSERVED
    assert secret not in repr(snapshot)
    assert ExitFailsConnector.cancel_calls == 1
    assert ExitAndCloseFailRoute.close_calls == 2
    assert runner._observation_workers == set()


def test_batch_runner_observe_retries_connected_route_close_in_outer_finally() -> None:
    reset_observation_fakes()
    secret = "first-close-secret"

    class NonClosingSession(FakeSession):
        def __exit__(self, exc_type, exc, tb) -> None:
            return None

    class CloseFailsOnceRoute(FakeConnectedRoute):
        close_calls = 0

        def close(self) -> None:
            self.__class__.close_calls += 1
            if self.__class__.close_calls == 1:
                raise OSError(f"close failed with {secret}")
            super().close()

    class CloseFailsOnceConnector(ObservationConnector):
        cancel_calls = 0

        def _cancel(self) -> None:
            self.__class__.cancel_calls += 1

        def connect(self) -> CloseFailsOnceRoute:
            self.__class__.attempts.append(self.route.target.host)
            return CloseFailsOnceRoute(self.route)

    entry = make_observation_entry("capture", make_route("close-host"))
    runner = BatchRunner(
        connector_cls=CloseFailsOnceConnector,
        session_cls=NonClosingSession,
        job_runner_cls=ObservationJobRunner,
    )

    snapshot = runner.observe(
        BatchHandle(entries=(entry,), batch_id="close-retry-batch"),
        timeout=1.0,
    )

    assert snapshot.jobs["capture"].outcome is ObservationOutcome.OBSERVED
    assert secret not in repr(snapshot)
    assert CloseFailsOnceRoute.close_calls == 2
    assert CloseFailsOnceConnector.cancel_calls == 1
    assert runner._observation_workers == set()


def test_batch_runner_observe_empty_batch_does_not_connect_and_supports_unbounded_timeout() -> None:
    reset_observation_fakes()

    snapshot = make_observation_runner().observe(
        BatchHandle(entries=(), batch_id="empty-observation-batch"),
        timeout=None,
    )

    assert snapshot.jobs == {}
    assert ObservationConnector.attempts == []


def test_batch_runner_observe_zero_timeout_does_not_start_remote_work() -> None:
    reset_observation_fakes()
    entry = make_observation_entry("capture", make_route("host-a"))
    runner = make_observation_runner()

    snapshot = runner.observe(
        BatchHandle(entries=(entry,), batch_id="zero-timeout-observation-batch"),
        timeout=0,
    )

    observation = snapshot.jobs["capture"]
    assert observation.outcome is ObservationOutcome.TIMEOUT
    assert observation.error_code == "timeout"
    assert observation.message == "observation timed out"
    assert ObservationConnector.attempts == []
    assert FakeSession.opened_routes == []
    assert ObservationJobRunner.status_calls == []
    assert runner._observation_workers == set()
    assert runner._observation_cancel_threads == set()


def test_batch_runner_observe_accepts_sensitive_resume_round_trip_on_fresh_runner() -> None:
    reset_observation_fakes()
    route_secret = "resume-route-secret"
    token_secret = "resume-token-secret"
    route = RouteSpec(
        hops=(
            HopSpec(
                host="resume-host",
                user="hopper",
                auth=AuthSpec(password=route_secret, strict_host_key_checking=False),
            ),
        )
    )
    entry = make_observation_entry("capture", route, token=token_secret)
    original = BatchHandle(entries=(entry,), batch_id="resume-observation-batch")
    payload = original.to_resume_dict(include_secrets=True)
    restored = BatchHandle.from_dict(payload)
    fresh_runner = make_observation_runner()

    snapshot = fresh_runner.observe(restored, timeout=1.0)

    assert restored == original
    assert restored.entries[0].job_handle.job_token == token_secret
    assert restored.entries[0].job_handle.route.target.auth.password == route_secret
    assert snapshot.jobs["capture"].outcome is ObservationOutcome.OBSERVED
    assert ObservationConnector.calls == [route]
    assert token_secret not in repr(snapshot)
    assert route_secret not in repr(snapshot)


def test_batch_runner_observe_validates_all_handles_before_connecting() -> None:
    reset_observation_fakes()
    route = make_route("host-a")
    valid = make_observation_entry("capture", route)
    duplicate = replace(make_observation_entry("other", route), label="capture")
    runner = make_observation_runner()

    with pytest.raises(RouteValidationError, match="duplicate batch entry label"):
        runner.observe(BatchHandle(entries=(valid, duplicate), batch_id="duplicate-batch"))

    redacted = replace(
        valid,
        label="redacted",
        local_dir_name="redacted",
        job_handle=replace(valid.job_handle, job_token=""),
    )
    with pytest.raises(ResumeContextError, match="identity token is required"):
        runner.observe(BatchHandle(entries=(valid, redacted), batch_id="redacted-batch"))

    assert ObservationConnector.attempts == []


@pytest.mark.parametrize(
    ("field_name", "forged_value"),
    (
        ("remote_workdir", "/tmp/outside/capture-job"),
        ("pid_path", "/tmp/outside/job.pid"),
        ("identity_path", "/tmp/outside/job.identity"),
    ),
)
def test_batch_runner_observe_rejects_forged_runner_paths_before_connecting(
    field_name: str,
    forged_value: str,
) -> None:
    reset_observation_fakes()
    route = make_route("host-a")
    valid = make_observation_entry("valid", route)
    forged_entry = make_observation_entry("forged", route)
    forged = replace(
        forged_entry,
        job_handle=replace(
            forged_entry.job_handle,
            **{field_name: forged_value},
        ),
    )

    with pytest.raises(ResumeContextError):
        make_observation_runner().observe(
            BatchHandle(entries=(valid, forged), batch_id="forged-observation-path-batch")
        )

    assert ObservationConnector.attempts == []
    assert FakeSession.opened_routes == []
    assert ObservationJobRunner.status_calls == []


@pytest.mark.parametrize(
    "job_handle",
    [
        replace(
            make_observation_entry("empty-tool", make_route("host-a")).job_handle,
            tool="",
        ),
        replace(
            make_observation_entry("invalid-token", make_route("host-a")).job_handle,
            job_token=123,
        ),
        replace(
            make_observation_entry("invalid-route", make_route("host-a")).job_handle,
            route="not-a-route",
        ),
    ],
    ids=("empty-tool", "non-string-token", "invalid-route-type"),
)
def test_batch_runner_observe_rejects_malformed_job_handle_fields_before_connecting(
    job_handle,
) -> None:
    reset_observation_fakes()
    entry = ExecutionHandle(
        label="capture",
        job_handle=job_handle,
        local_dir_name="capture",
    )

    with pytest.raises(ResumeContextError):
        make_observation_runner().observe(
            BatchHandle(entries=(entry,), batch_id="malformed-handle-batch")
        )

    assert ObservationConnector.attempts == []


def test_batch_runner_observe_cleans_up_partially_started_workers_on_interrupt(monkeypatch) -> None:
    reset_observation_fakes()
    original_thread_cls = batch_module.Thread
    thread_constructions = 0
    connector_started = threading.Event()
    connector_cancelled = threading.Event()

    class InterruptingStartThread:
        def start(self) -> None:
            assert connector_started.wait(0.2)
            raise KeyboardInterrupt("thread start interrupt contains a secret")

        def is_alive(self) -> bool:
            return False

    def thread_factory(*args, **kwargs):
        nonlocal thread_constructions
        thread_constructions += 1
        if thread_constructions == 2:
            return InterruptingStartThread()
        return original_thread_cls(*args, **kwargs)

    class CancellableConnector:
        def __init__(self, route: RouteSpec) -> None:
            self.route = route

        def _cancel(self) -> None:
            connector_cancelled.set()

        def connect(self):
            connector_started.set()
            connector_cancelled.wait(1.0)
            raise ConnectionHopError(0, self.route.target.host, "cancelled")

    monkeypatch.setattr(batch_module, "Thread", thread_factory)
    entries = (
        make_observation_entry("first", make_route("host-a")),
        make_observation_entry("second", make_route("host-b")),
    )
    runner = BatchRunner(
        connector_cls=CancellableConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )

    with pytest.raises(KeyboardInterrupt, match="thread start interrupt"):
        runner.observe(
            BatchHandle(entries=entries, batch_id="partial-worker-start-batch"),
            timeout=1.0,
            max_parallel_routes=2,
        )

    assert connector_cancelled.wait(0.2)
    for worker in tuple(runner._observation_workers):
        worker.join(timeout=0.2)
    assert runner._observation_workers == set()


@pytest.mark.parametrize(
    ("timeout", "max_parallel_routes"),
    [
        (-1.0, 1),
        pytest.param(10**1000, 1, id="oversized-positive-timeout"),
        pytest.param(-(10**1000), 1, id="oversized-negative-timeout"),
        (float("inf"), 1),
        (float("nan"), 1),
        (True, 1),
        (1.0, 0),
        (1.0, True),
        (1.0, 1.5),
    ],
)
def test_batch_runner_observe_rejects_invalid_options_before_connecting(
    timeout,
    max_parallel_routes,
) -> None:
    reset_observation_fakes()
    entry = make_observation_entry("capture", make_route("host-a"))

    with pytest.raises(ValueError):
        make_observation_runner().observe(
            BatchHandle(entries=(entry,), batch_id="invalid-options-batch"),
            timeout=timeout,
            max_parallel_routes=max_parallel_routes,
        )

    assert ObservationConnector.attempts == []


def test_batch_runner_observe_supports_large_finite_timeout(monkeypatch) -> None:
    reset_observation_fakes()
    collector_waiting = threading.Event()
    wait_timeouts: list[float] = []
    original_wait_and_close = batch_module._ObservationResultCollector.wait_and_close

    def wait_and_release_status(self):
        original_wait = self._condition.wait

        def record_wait(*, timeout):
            wait_timeouts.append(timeout)
            collector_waiting.set()
            return original_wait(timeout=timeout)

        monkeypatch.setattr(self._condition, "wait", record_wait)
        return original_wait_and_close(self)

    class WaitingJobRunner(ObservationJobRunner):
        def status(self, handle: JobHandle, *, timeout: float | None = None) -> JobStatus:
            assert collector_waiting.wait(2.0)
            return JobStatus(job_id=handle.job_id, state=JobState.RUNNING)

    monkeypatch.setattr(
        batch_module._ObservationResultCollector, "wait_and_close", wait_and_release_status
    )
    entry = make_observation_entry("capture", make_route("host-a"))
    runner = BatchRunner(
        connector_cls=ObservationConnector,
        session_cls=FakeSession,
        job_runner_cls=WaitingJobRunner,
    )
    try:
        snapshot = runner.observe(
            BatchHandle(entries=(entry,), batch_id="large-timeout-batch"),
            timeout=1e20,
        )
        assert snapshot.jobs["capture"].outcome is ObservationOutcome.OBSERVED
        assert wait_timeouts
        assert all(0 < value <= threading.TIMEOUT_MAX for value in wait_timeouts)
    finally:
        collector_waiting.set()
        for worker in tuple(runner._observation_workers):
            worker.join(timeout=2.0)


def test_batch_runner_observe_does_not_depend_on_supervision_context() -> None:
    reset_observation_fakes()
    entry = make_observation_entry("capture", make_route("host-a"))
    handle = BatchHandle(entries=(entry,), batch_id="unsupervised-observation-batch")
    runner = make_observation_runner()

    class FailingSupervisor:
        def __getattribute__(self, name):
            raise AssertionError(f"observe unexpectedly accessed supervision attribute {name}")

    runner._supervision_registry[handle.batch_id] = FailingSupervisor()

    snapshot = runner.observe(handle, timeout=1.0)

    assert snapshot.jobs["capture"].outcome is ObservationOutcome.OBSERVED


def test_batch_runner_observer_validates_eagerly_but_connects_lazily() -> None:
    reset_observation_fakes()
    route = make_route("lazy-observer-host")
    entry = make_observation_entry("capture", route)
    handle = BatchHandle(entries=(entry,), batch_id="lazy-observer-batch")
    runner = make_observation_runner()

    observer = runner.observer(handle, max_parallel_routes=1)

    assert isinstance(observer, BatchObserver)
    assert ObservationConnector.attempts == []
    assert FakeSession.opened_routes == []
    for attribute, value in (
        ("runner", make_observation_runner()),
        ("batch_handle", BatchHandle(entries=(), batch_id="replacement")),
        ("max_parallel_routes", 2),
    ):
        with pytest.raises(AttributeError):
            setattr(observer, attribute, value)

    duplicate = replace(make_observation_entry("other", route), label="capture")
    with pytest.raises(RouteValidationError, match="duplicate batch entry label"):
        runner.observer(
            BatchHandle(entries=(entry, duplicate), batch_id="invalid-observer-batch")
        )
    with pytest.raises(ValueError, match="max_parallel_routes"):
        runner.observer(handle, max_parallel_routes=0)
    with pytest.raises(ValueError, match="timeout"):
        observer.observe(timeout=-1.0)

    assert ObservationConnector.attempts == []
    assert observer.observe(timeout=1.0).jobs["capture"].outcome is ObservationOutcome.OBSERVED
    observer.close()


def test_batch_observer_binds_an_entry_snapshot_from_a_mutable_handle_list() -> None:
    reset_observation_fakes()
    original_route = make_route("bound-observer-host")
    original_entry = make_observation_entry("capture", original_route)
    entries = [original_entry]
    handle = BatchHandle(entries=entries, batch_id="bound-observer-batch")
    runner = make_observation_runner()

    observer = runner.observer(handle)

    assert observer.batch_handle is not handle
    assert observer.batch_handle.entries == (original_entry,)
    assert isinstance(observer.batch_handle.entries, tuple)
    assert observer.batch_handle.batch_id == handle.batch_id

    malformed_route = make_route("mutated-observer-host")
    malformed_base = make_observation_entry("malformed", malformed_route)
    malformed_entry = replace(
        malformed_base,
        job_handle=replace(malformed_base.job_handle, job_token=""),
    )
    entries.append(malformed_entry)

    first = observer.observe(timeout=1.0)

    entries.pop(0)
    entries[0] = make_observation_entry(
        "replacement",
        make_route("replacement-observer-host"),
    )
    second = observer.observe(timeout=1.0)
    observer.close()

    assert tuple(first.jobs) == ("capture",)
    assert tuple(second.jobs) == ("capture",)
    assert ObservationConnector.calls == [original_route]
    assert FakeSession.opened_routes == [original_route]
    assert [host for host, _, _ in ObservationJobRunner.status_calls] == [
        original_route.target.host,
        original_route.target.host,
    ]


@pytest.mark.parametrize(
    "failure_stage",
    ("connect", "session_constructor", "session_enter"),
)
def test_batch_observer_cancels_once_when_session_setup_fails(
    failure_stage: str,
    capsys,
) -> None:
    reset_observation_fakes()
    secret = f"observer-{failure_stage}-secret"

    class FailingSetupConnector:
        instances: list["FailingSetupConnector"] = []
        cancel_calls = 0

        def __init__(self, route: RouteSpec) -> None:
            self.route = route
            self.resource_open = True
            self.connected: FakeConnectedRoute | None = None
            self.__class__.instances.append(self)

        def _set_timeout_cap(self, timeout: float) -> None:
            assert timeout > 0

        def _enable_bounded_first_hop_resolution(self) -> None:
            return None

        def connect(self) -> FakeConnectedRoute:
            if failure_stage == "connect":
                raise OSError(f"connect failed with {secret}")
            self.connected = FakeConnectedRoute(self.route)
            return self.connected

        def _cancel(self) -> None:
            self.__class__.cancel_calls += 1
            self.resource_open = False

    class FailingSetupSession(FakeSession):
        def __init__(self, connected_route: FakeConnectedRoute) -> None:
            if failure_stage == "session_constructor":
                raise OSError(f"session constructor failed with {secret}")
            super().__init__(connected_route)

        def __enter__(self) -> "FailingSetupSession":
            if failure_stage == "session_enter":
                raise OSError(f"session enter failed with {secret}")
            return super().__enter__()

    route = make_route(f"observer-{failure_stage}-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id=f"observer-{failure_stage}-batch",
    )
    runner = BatchRunner(
        connector_cls=FailingSetupConnector,
        session_cls=FailingSetupSession,
        job_runner_cls=ObservationJobRunner,
    )
    observer = runner.observer(handle)

    snapshot = observer.observe(timeout=1.0)
    observer.close()

    observation = snapshot.jobs["capture"]
    assert observation.outcome is ObservationOutcome.CONNECTION_FAILED
    assert observation.error_code == "connection_failed"
    assert observation.message == "remote route connection failed"
    assert secret not in repr(snapshot)
    assert FailingSetupConnector.cancel_calls == 1
    assert len(FailingSetupConnector.instances) == 1
    connector = FailingSetupConnector.instances[0]
    assert connector.resource_open is False
    if connector.connected is not None:
        assert connector.connected.closed is True
    assert FakeSession.opened_routes == []
    assert ObservationJobRunner.status_calls == []
    assert runner._observation_workers == set()
    assert runner._observation_cancel_threads == set()
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err


def test_observation_cancellation_does_not_call_injected_connector_private_invalidate() -> None:
    route = make_route("custom-invalidate-host")
    entry = make_observation_entry("capture", route)

    class ExistingConnector:
        invalidations = 0
        cancellations = 0

        def _invalidate(self) -> None:
            self.__class__.invalidations += 1

        def _cancel(self) -> None:
            self.__class__.cancellations += 1

    connector = ExistingConnector()
    task = batch_module._ObservationRouteTask(
        route,
        (entry,),
        started_at=batch_module.datetime.now(batch_module.timezone.utc),
        deadline=None,
    )
    task.register_connector(connector)

    assert task.cancel() is connector
    task.cancel_connector(connector)

    assert ExistingConnector.invalidations == 0
    assert ExistingConnector.cancellations == 1


def test_batch_runner_observe_does_not_invalidate_injected_connector_lease_hook(monkeypatch) -> None:
    route = make_route("unrelated-lease-hook-host")
    entry = make_observation_entry("capture", route)
    clock_value = 100.0

    class ControlledTime:
        @staticmethod
        def monotonic() -> float:
            return clock_value

    monkeypatch.setattr(batch_module, "time", ControlledTime)

    class UnrelatedLeaseHookConnector:
        invalidations = 0
        cancellations = 0
        cancelled = threading.Event()

        def __init__(self, route: RouteSpec) -> None:
            self.route = route

        def _invalidate_observation_lease(self) -> None:
            self.__class__.invalidations += 1

        def _cancel(self) -> None:
            self.__class__.cancellations += 1
            self.__class__.cancelled.set()

        def connect(self) -> FakeConnectedRoute:
            return FakeConnectedRoute(self.route)

    class BlockingStatusJobRunner(ObservationJobRunner):
        status_started = threading.Event()
        release_status = threading.Event()
        status_finished = threading.Event()

        def status(self, handle: JobHandle, *, timeout: float | None = None) -> JobStatus:
            nonlocal clock_value
            del handle, timeout
            clock_value = 101.0
            self.__class__.status_started.set()
            assert self.__class__.release_status.wait(2.0)
            self.__class__.status_finished.set()
            raise TimeoutError("status released after deadline")

    runner = BatchRunner(
        connector_cls=UnrelatedLeaseHookConnector,
        session_cls=FakeSession,
        job_runner_cls=BlockingStatusJobRunner,
    )

    try:
        snapshot = runner.observe(
            BatchHandle(entries=(entry,), batch_id="unrelated-lease-hook-batch"),
            timeout=0.02,
        )

        assert BlockingStatusJobRunner.status_started.is_set()
        assert UnrelatedLeaseHookConnector.cancelled.wait(2.0)
        assert snapshot.jobs["capture"].outcome is ObservationOutcome.TIMEOUT
        assert UnrelatedLeaseHookConnector.invalidations == 0
        assert UnrelatedLeaseHookConnector.cancellations == 1
    finally:
        BlockingStatusJobRunner.release_status.set()
        assert BlockingStatusJobRunner.status_finished.wait(2.0)
        for worker in tuple(runner._observation_workers):
            worker.join(timeout=2.0)
        for cancel_thread in tuple(runner._observation_cancel_threads):
            cancel_thread.join(timeout=2.0)

    assert runner._observation_workers == set()
    assert runner._observation_cancel_threads == set()


def test_batch_observer_reuses_session_and_refreshes_status_each_poll() -> None:
    reset_observation_fakes()
    route = make_route("reused-observer-host")
    entry = make_observation_entry("capture", route)
    handle = BatchHandle(entries=(entry,), batch_id="reused-observer-batch")
    runner = make_observation_runner()
    ObservationJobRunner.statuses = {
        "capture-job": JobStatus(job_id="capture-job", state=JobState.RUNNING)
    }

    with runner.observer(handle) as observer:
        # Binary-exact durations avoid deadline subtraction exceeding the
        # asserted budget by one ULP on Windows' high-resolution clock.
        first = observer.observe(timeout=0.25)
        ObservationJobRunner.statuses = {
            "capture-job": JobStatus(
                job_id="capture-job",
                state=JobState.EXITED,
                exit_code=9,
            )
        }
        second = observer.observe(timeout=1.0)

    assert first.jobs["capture"].status is not None
    assert first.jobs["capture"].status.state is JobState.RUNNING
    assert second.jobs["capture"].status is not None
    assert second.jobs["capture"].status.state is JobState.EXITED
    assert second.jobs["capture"].status.exit_code == 9
    assert ObservationConnector.attempts == [route.target.host]
    assert ObservationConnector.calls == [route]
    assert FakeSession.opened_routes == [route]
    assert [job_id for _, job_id, _ in ObservationJobRunner.status_calls] == [
        "capture-job",
        "capture-job",
    ]
    first_timeout = ObservationJobRunner.status_calls[0][2]
    second_timeout = ObservationJobRunner.status_calls[1][2]
    assert first_timeout is not None and 0 < first_timeout <= 0.25
    assert second_timeout is not None and 0.5 < second_timeout <= 1.0


def test_batch_observer_groups_equal_routes_and_separates_distinct_routes() -> None:
    reset_observation_fakes()
    route_a = make_route("observer-host-a")
    equal_route_a = make_route("observer-host-a")
    route_b = make_route("observer-host-b")
    handle = BatchHandle(
        entries=(
            make_observation_entry("first", route_a),
            make_observation_entry("second", equal_route_a),
            make_observation_entry("third", route_b),
        ),
        batch_id="observer-route-grouping-batch",
    )

    with make_observation_runner().observer(handle, max_parallel_routes=2) as observer:
        snapshot = observer.observe(timeout=1.0)

    assert all(
        observation.outcome is ObservationOutcome.OBSERVED
        for observation in snapshot.jobs.values()
    )
    assert len(ObservationConnector.calls) == 2
    assert set(ObservationConnector.calls) == {route_a, route_b}
    assert len(FakeSession.opened_routes) == 2
    assert set(FakeSession.opened_routes) == {route_a, route_b}


def test_batch_observer_keeps_sessions_for_routes_an_expired_poll_never_starts() -> None:
    reset_observation_fakes()
    routes = (make_route("unstarted-host-a"), make_route("unstarted-host-b"))
    handle = BatchHandle(
        entries=tuple(
            make_observation_entry(f"capture-{index}", route)
            for index, route in enumerate(routes)
        ),
        batch_id="unstarted-observer-routes-batch",
    )

    with make_observation_runner().observer(handle, max_parallel_routes=1) as observer:
        initial = observer.observe(timeout=1.0)
        expired = observer.observe(timeout=0.0)
        recovered = observer.observe(timeout=1.0)

    assert all(
        observation.outcome is ObservationOutcome.OBSERVED
        for observation in initial.jobs.values()
    )
    assert all(
        observation.outcome is ObservationOutcome.TIMEOUT
        for observation in expired.jobs.values()
    )
    assert all(
        observation.outcome is ObservationOutcome.OBSERVED
        for observation in recovered.jobs.values()
    )
    assert ObservationConnector.attempts == [route.target.host for route in routes]
    assert FakeSession.opened_routes == list(routes)


@pytest.mark.parametrize(
    ("error", "expected_outcome"),
    (
        (EOFError("cached transport closed"), ObservationOutcome.CONNECTION_FAILED),
        (TimeoutError("cached status timed out"), ObservationOutcome.TIMEOUT),
    ),
    ids=("connection-failed", "timeout"),
)
def test_batch_observer_invalidates_unhealthy_session_and_reconnects_next_poll(
    error: Exception,
    expected_outcome: ObservationOutcome,
) -> None:
    reset_observation_fakes()

    class TrackingConnector(ObservationConnector):
        connected_routes: list[FakeConnectedRoute] = []

        def connect(self) -> FakeConnectedRoute:
            connected = super().connect()
            self.__class__.connected_routes.append(connected)
            return connected

    route = make_route("invalidated-observer-host")
    handle = BatchHandle(
        entries=(
            make_observation_entry("first", route),
            make_observation_entry("second", route),
        ),
        batch_id="invalidated-observer-batch",
    )
    runner = BatchRunner(
        connector_cls=TrackingConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )
    observer = runner.observer(handle)

    try:
        healthy = observer.observe(timeout=1.0)
        first_connected = TrackingConnector.connected_routes[0]
        ObservationJobRunner.errors = {"second-job": error}
        failed = observer.observe(timeout=1.0)

        assert all(
            observation.outcome is ObservationOutcome.OBSERVED
            for observation in healthy.jobs.values()
        )
        assert failed.jobs["first"].outcome is ObservationOutcome.OBSERVED
        assert failed.jobs["second"].outcome is expected_outcome
        assert ObservationConnector.attempts == [route.target.host]
        assert first_connected.closed is True

        ObservationJobRunner.errors = {}
        recovered = observer.observe(timeout=1.0)

        assert all(
            observation.outcome is ObservationOutcome.OBSERVED
            for observation in recovered.jobs.values()
        )
        assert ObservationConnector.attempts == [
            route.target.host,
            route.target.host,
        ]
        assert FakeSession.opened_routes == [route, route]
        assert len(ObservationJobRunner.status_calls) == 6
    finally:
        observer.close()


def test_batch_observer_keeps_healthy_session_after_remote_error() -> None:
    reset_observation_fakes()
    route = make_route("remote-error-observer-host")
    entry = make_observation_entry("capture", route)
    handle = BatchHandle(entries=(entry,), batch_id="remote-error-observer-batch")
    observer = make_observation_runner().observer(handle)
    ObservationJobRunner.errors = {"capture-job": RuntimeError("remote status failed")}

    try:
        first = observer.observe(timeout=1.0)
        ObservationJobRunner.errors = {}
        second = observer.observe(timeout=1.0)
    finally:
        observer.close()

    assert first.jobs["capture"].outcome is ObservationOutcome.REMOTE_ERROR
    assert second.jobs["capture"].outcome is ObservationOutcome.OBSERVED
    assert ObservationConnector.attempts == [route.target.host]
    assert ObservationConnector.calls == [route]
    assert FakeSession.opened_routes == [route]
    assert len(ObservationJobRunner.status_calls) == 2


def test_batch_observer_close_is_idempotent_and_context_manager_preserves_body_error() -> None:
    reset_observation_fakes()

    class CloseTrackingRoute(FakeConnectedRoute):
        def __init__(self, route: RouteSpec) -> None:
            super().__init__(route)
            self.close_calls = 0

        def close(self) -> None:
            self.close_calls += 1
            super().close()

    class CloseTrackingConnector(ObservationConnector):
        routes: list[CloseTrackingRoute] = []

        def connect(self) -> CloseTrackingRoute:
            self.__class__.attempts.append(self.route.target.host)
            self.__class__.calls.append(self.route)
            connected = CloseTrackingRoute(self.route)
            self.__class__.routes.append(connected)
            return connected

    route = make_route("close-observer-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="close-observer-batch",
    )
    runner = BatchRunner(
        connector_cls=CloseTrackingConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )
    observer = runner.observer(handle)
    observer.observe(timeout=1.0)
    connected = CloseTrackingConnector.routes[-1]

    observer.close()
    close_calls = connected.close_calls
    observer.close()

    assert connected.closed is True
    assert close_calls >= 1
    assert connected.close_calls == close_calls

    scoped_route = make_route("scoped-observer-host")
    scoped_handle = BatchHandle(
        entries=(make_observation_entry("scoped", scoped_route),),
        batch_id="scoped-observer-batch",
    )
    with pytest.raises(RuntimeError, match="observer body failed"):
        with runner.observer(scoped_handle) as scoped_observer:
            scoped_observer.observe(timeout=1.0)
            raise RuntimeError("observer body failed")

    assert CloseTrackingConnector.routes[-1].closed is True


def test_batch_observer_close_uses_connector_cancel_when_session_cleanup_fails(capsys) -> None:
    reset_observation_fakes()
    secret = "observer-close-secret"

    class FailingCloseRoute(FakeConnectedRoute):
        close_calls = 0
        resource_open = True

        def close(self) -> None:
            self.__class__.close_calls += 1
            raise OSError(f"route close failed with {secret}")

    class FailingCloseConnector(ObservationConnector):
        cancel_calls = 0

        def connect(self) -> FailingCloseRoute:
            self.__class__.attempts.append(self.route.target.host)
            self.__class__.calls.append(self.route)
            return FailingCloseRoute(self.route)

        def _cancel(self) -> None:
            self.__class__.cancel_calls += 1
            FailingCloseRoute.resource_open = False

    class FailingExitSession(FakeSession):
        def __exit__(self, exc_type, exc, tb) -> None:
            raise OSError(f"session exit failed with {secret}")

    route = make_route("failing-close-observer-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="failing-close-observer-batch",
    )
    runner = BatchRunner(
        connector_cls=FailingCloseConnector,
        session_cls=FailingExitSession,
        job_runner_cls=ObservationJobRunner,
    )
    observer = runner.observer(handle)
    snapshot = observer.observe(timeout=1.0)

    observer.close()
    observer.close()

    assert snapshot.jobs["capture"].outcome is ObservationOutcome.OBSERVED
    assert FailingCloseConnector.cancel_calls == 1
    assert FailingCloseRoute.close_calls == 2
    assert FailingCloseRoute.resource_open is False
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err


def test_batch_observer_unhealthy_session_and_failing_teardown_cancel_once(capsys) -> None:
    reset_observation_fakes()
    secret = "unhealthy-observer-teardown-secret"

    class FailingTeardownRoute(FakeConnectedRoute):
        close_calls = 0

        def close(self) -> None:
            self.__class__.close_calls += 1
            raise OSError(f"route close failed with {secret}")

    class TrackingConnector(ObservationConnector):
        cancel_calls = 0
        resource_open = True

        def connect(self) -> FailingTeardownRoute:
            self.__class__.attempts.append(self.route.target.host)
            self.__class__.calls.append(self.route)
            return FailingTeardownRoute(self.route)

        def _cancel(self) -> None:
            self.__class__.cancel_calls += 1
            self.__class__.resource_open = False

    class FailingExitSession(FakeSession):
        def __exit__(self, exc_type, exc, tb) -> None:
            raise OSError(f"session exit failed with {secret}")

    route = make_route("unhealthy-teardown-observer-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="unhealthy-teardown-observer-batch",
    )
    runner = BatchRunner(
        connector_cls=TrackingConnector,
        session_cls=FailingExitSession,
        job_runner_cls=ObservationJobRunner,
    )
    observer = runner.observer(handle)
    healthy = observer.observe(timeout=1.0)
    ObservationJobRunner.errors = {
        "capture-job": EOFError(f"status failed with {secret}"),
    }

    unhealthy = observer.observe(timeout=1.0)
    observer.close()

    assert healthy.jobs["capture"].outcome is ObservationOutcome.OBSERVED
    assert unhealthy.jobs["capture"].outcome is ObservationOutcome.CONNECTION_FAILED
    assert secret not in repr(unhealthy)
    assert TrackingConnector.cancel_calls == 1
    assert TrackingConnector.resource_open is False
    assert FailingTeardownRoute.close_calls == 2
    captured = capsys.readouterr()
    assert secret not in captured.out
    assert secret not in captured.err


def test_batch_observer_concurrent_close_waits_for_actual_session_cleanup() -> None:
    reset_observation_fakes()
    exit_started = threading.Event()
    release_exit = threading.Event()
    second_started = threading.Event()
    first_done = threading.Event()
    second_done = threading.Event()

    class BlockingExitSession(FakeSession):
        def __exit__(self, exc_type, exc, tb) -> None:
            exit_started.set()
            assert release_exit.wait(2.0)
            super().__exit__(exc_type, exc, tb)

    route = make_route("blocking-close-observer-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="blocking-close-observer-batch",
    )
    runner = BatchRunner(
        connector_cls=ObservationConnector,
        session_cls=BlockingExitSession,
        job_runner_cls=ObservationJobRunner,
    )
    observer = runner.observer(handle)
    observer.observe(timeout=1.0)

    first_thread = threading.Thread(
        target=lambda: (observer.close(), first_done.set()),
        daemon=True,
    )

    def close_second() -> None:
        second_started.set()
        observer.close()
        second_done.set()

    second_thread = threading.Thread(target=close_second, daemon=True)
    try:
        first_thread.start()
        assert exit_started.wait(1.0)
        second_thread.start()
        assert second_started.wait(1.0)
        assert second_done.wait(0.05) is False
    finally:
        release_exit.set()
        first_thread.join(timeout=2.0)
        second_thread.join(timeout=2.0)

    assert first_done.is_set()
    assert second_done.is_set()


def test_batch_observer_close_waits_for_lingering_lease_cancellation(monkeypatch) -> None:
    reset_observation_fakes()
    clock_lock = threading.Lock()
    clock_value = 100.0
    status_started = threading.Event()
    release_status = threading.Event()
    cancel_started = threading.Event()
    release_cancel = threading.Event()
    close_started = threading.Event()
    close_done = threading.Event()

    class ControlledTime:
        @staticmethod
        def monotonic() -> float:
            with clock_lock:
                return clock_value

    monkeypatch.setattr(batch_module, "time", ControlledTime)

    class BlockingCancelConnector(ObservationConnector):
        connected: FakeConnectedRoute | None = None

        def connect(self) -> FakeConnectedRoute:
            connected = super().connect()
            self.__class__.connected = connected
            return connected

        def _cancel(self) -> None:
            cancel_started.set()
            assert release_cancel.wait(2.0)

    class LingeringStatusRunner(ObservationJobRunner):
        def status(
            self,
            handle: JobHandle,
            *,
            timeout: float | None = None,
        ) -> JobStatus:
            nonlocal clock_value
            del timeout
            with clock_lock:
                clock_value = 101.0
            status_started.set()
            assert release_status.wait(2.0)
            return JobStatus(job_id=handle.job_id, state=JobState.RUNNING)

    route = make_route("lingering-close-observer-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="lingering-close-observer-batch",
    )
    runner = BatchRunner(
        connector_cls=BlockingCancelConnector,
        session_cls=FakeSession,
        job_runner_cls=LingeringStatusRunner,
    )
    observer = runner.observer(handle)

    try:
        snapshot = observer.observe(timeout=0.05)
        assert status_started.is_set()
        assert snapshot.jobs["capture"].outcome is ObservationOutcome.TIMEOUT
        assert cancel_started.wait(1.0)

        def close_observer() -> None:
            close_started.set()
            observer.close()
            close_done.set()

        close_thread = threading.Thread(target=close_observer, daemon=True)
        close_thread.start()
        assert close_started.wait(1.0)
        assert close_done.wait(0.05) is False

        release_cancel.set()
        close_thread.join(timeout=2.0)
        assert close_done.is_set()
        assert BlockingCancelConnector.connected is not None
        assert BlockingCancelConnector.connected.closed is True
    finally:
        release_cancel.set()
        release_status.set()
        for worker in tuple(runner._observation_workers):
            worker.join(timeout=2.0)
        for cancel_thread in tuple(runner._observation_cancel_threads):
            cancel_thread.join(timeout=2.0)


def test_batch_observer_setup_cancel_race_is_serialized_and_close_waits(monkeypatch) -> None:
    reset_observation_fakes()
    clock_lock = threading.Lock()
    clock_value = 100.0
    cancel_started = threading.Event()
    release_cancel = threading.Event()
    cancel_finished = threading.Event()
    close_started = threading.Event()
    close_done = threading.Event()
    close_errors: list[BaseException] = []

    class ControlledTime:
        @staticmethod
        def monotonic() -> float:
            with clock_lock:
                return clock_value

    class BlockingFailureConnector:
        cancel_lock = threading.Lock()
        cancel_calls = 0
        active_cancel_calls = 0
        max_active_cancel_calls = 0

        def __init__(self, route: RouteSpec) -> None:
            self.route = route

        def _set_timeout_cap(self, timeout: float) -> None:
            assert timeout > 0

        def _enable_bounded_first_hop_resolution(self) -> None:
            return None

        def connect(self) -> FakeConnectedRoute:
            nonlocal clock_value
            with clock_lock:
                clock_value = 101.0
            raise OSError("blocked setup cancellation secret")

        def _cancel(self) -> None:
            with self.__class__.cancel_lock:
                self.__class__.cancel_calls += 1
                self.__class__.active_cancel_calls += 1
                self.__class__.max_active_cancel_calls = max(
                    self.__class__.max_active_cancel_calls,
                    self.__class__.active_cancel_calls,
                )
            cancel_started.set()
            try:
                assert release_cancel.wait(2.0)
            finally:
                with self.__class__.cancel_lock:
                    self.__class__.active_cancel_calls -= 1
                cancel_finished.set()

    def close_after_setup_cancel_starts(self):
        assert cancel_started.wait(2.0)
        return self.close()

    monkeypatch.setattr(batch_module, "time", ControlledTime)
    monkeypatch.setattr(
        batch_module._ObservationResultCollector,
        "wait_and_close",
        close_after_setup_cancel_starts,
    )

    route = make_route("blocked-setup-cancel-observer-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="blocked-setup-cancel-observer-batch",
    )
    runner = BatchRunner(
        connector_cls=BlockingFailureConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )
    observer = runner.observer(handle)

    def close_observer() -> None:
        close_started.set()
        try:
            observer.close()
        except BaseException as exc:  # noqa: BLE001 - asserted below.
            close_errors.append(exc)
        finally:
            close_done.set()

    close_thread = threading.Thread(target=close_observer, daemon=True)
    close_thread_started = False
    try:
        snapshot = observer.observe(timeout=0.05)

        assert snapshot.jobs["capture"].outcome is ObservationOutcome.TIMEOUT
        assert cancel_started.is_set()
        assert cancel_finished.is_set() is False
        assert BlockingFailureConnector.cancel_calls == 1
        assert BlockingFailureConnector.active_cancel_calls == 1
        assert BlockingFailureConnector.max_active_cancel_calls == 1
        assert len(runner._observation_cancel_threads) == 1

        close_thread.start()
        close_thread_started = True
        assert close_started.wait(1.0)
        assert close_done.wait(0.05) is False
    finally:
        release_cancel.set()
        if close_thread_started:
            close_thread.join(timeout=2.0)
        else:
            observer.close()
        for worker in tuple(runner._observation_workers):
            worker.join(timeout=2.0)
        for cancel_thread in tuple(runner._observation_cancel_threads):
            cancel_thread.join(timeout=2.0)

    assert close_done.is_set()
    assert close_errors == []
    assert cancel_finished.is_set()
    assert BlockingFailureConnector.cancel_calls == 1
    assert BlockingFailureConnector.active_cancel_calls == 0
    assert BlockingFailureConnector.max_active_cancel_calls == 1
    assert runner._observation_workers == set()
    assert runner._observation_cancel_threads == set()


def test_batch_observer_close_waits_for_post_observation_publish_cleanup(monkeypatch) -> None:
    reset_observation_fakes()
    clock_lock = threading.Lock()
    clock_value = 100.0
    publish_started = threading.Event()
    release_publish = threading.Event()
    cancel_started = threading.Event()
    release_cancel = threading.Event()
    close_started = threading.Event()
    close_done = threading.Event()
    original_publish = batch_module._ObservationResultCollector.publish

    class ControlledTime:
        @staticmethod
        def monotonic() -> float:
            with clock_lock:
                return clock_value

    def pause_publish(self, task, observations):
        publish_started.set()
        assert release_publish.wait(2.0)
        return original_publish(self, task, observations)

    def close_collector_at_deadline(self):
        nonlocal clock_value
        assert publish_started.wait(2.0)
        with clock_lock:
            clock_value = 101.0
        return self.close()

    monkeypatch.setattr(batch_module, "time", ControlledTime)
    monkeypatch.setattr(
        batch_module._ObservationResultCollector,
        "publish",
        pause_publish,
    )
    monkeypatch.setattr(
        batch_module._ObservationResultCollector,
        "wait_and_close",
        close_collector_at_deadline,
    )

    class BlockingCancelConnector(ObservationConnector):
        connected: FakeConnectedRoute | None = None

        def connect(self) -> FakeConnectedRoute:
            connected = super().connect()
            self.__class__.connected = connected
            return connected

        def _cancel(self) -> None:
            cancel_started.set()
            assert release_cancel.wait(2.0)

    route = make_route("post-observation-publish-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="post-observation-publish-batch",
    )
    runner = BatchRunner(
        connector_cls=BlockingCancelConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )
    observer = runner.observer(handle)

    try:
        snapshot = observer.observe(timeout=0.05)
        assert snapshot.jobs["capture"].outcome is ObservationOutcome.OBSERVED
        assert cancel_started.wait(1.0)

        def close_observer() -> None:
            close_started.set()
            observer.close()
            close_done.set()

        close_thread = threading.Thread(target=close_observer, daemon=True)
        close_thread.start()
        assert close_started.wait(1.0)
        assert close_done.wait(0.05) is False

        release_cancel.set()
        close_thread.join(timeout=2.0)
        assert close_done.is_set()
        assert BlockingCancelConnector.connected is not None
        assert BlockingCancelConnector.connected.closed is True
    finally:
        release_cancel.set()
        release_publish.set()
        for worker in tuple(runner._observation_workers):
            worker.join(timeout=2.0)
        for cancel_thread in tuple(runner._observation_cancel_threads):
            cancel_thread.join(timeout=2.0)


def test_batch_observer_keeps_session_after_publish_before_scheduler_completion(
    monkeypatch,
) -> None:
    reset_observation_fakes()
    publish_accepted = threading.Event()
    release_publish = threading.Event()
    original_publish = batch_module._ObservationResultCollector.publish

    def pause_after_publish(self, task, observations):
        accepted = original_publish(self, task, observations)
        assert accepted is True
        publish_accepted.set()
        assert release_publish.wait(2.0)
        return accepted

    monkeypatch.setattr(
        batch_module._ObservationResultCollector,
        "publish",
        pause_after_publish,
    )

    class TrackingConnector(ObservationConnector):
        routes: list[FakeConnectedRoute] = []

        def connect(self) -> FakeConnectedRoute:
            connected = super().connect()
            self.__class__.routes.append(connected)
            return connected

    route = make_route("post-publish-pre-complete-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="post-publish-pre-complete-batch",
    )
    runner = BatchRunner(
        connector_cls=TrackingConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )
    observer = runner.observer(handle)

    try:
        first = observer.observe(timeout=1.0)
        assert publish_accepted.is_set()
        assert first.jobs["capture"].outcome is ObservationOutcome.OBSERVED
        assert len(TrackingConnector.routes) == 1
        assert TrackingConnector.routes[0].closed is False

        release_publish.set()
        for worker in tuple(runner._observation_workers):
            worker.join(timeout=2.0)

        second = observer.observe(timeout=1.0)
        assert second.jobs["capture"].outcome is ObservationOutcome.OBSERVED
        assert len(TrackingConnector.routes) == 1
    finally:
        release_publish.set()
        for worker in tuple(runner._observation_workers):
            worker.join(timeout=2.0)
        observer.close()

    assert TrackingConnector.routes[0].closed is True


def test_batch_observer_rejects_observe_after_close_without_connecting() -> None:
    reset_observation_fakes()
    route = make_route("closed-observer-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="closed-observer-batch",
    )
    observer = make_observation_runner().observer(handle)

    observer.close()
    with pytest.raises(RuntimeError):
        observer.observe(timeout=1.0)

    assert ObservationConnector.attempts == []
    assert FakeSession.opened_routes == []
    assert ObservationJobRunner.status_calls == []


def test_batch_observer_rejects_concurrent_observe_and_close_immediately() -> None:
    reset_observation_fakes()
    status_entered = threading.Event()
    release_status = threading.Event()
    first_done = threading.Event()
    second_started = threading.Event()
    second_done = threading.Event()
    first_results: list[BatchObservation] = []
    first_errors: list[BaseException] = []
    second_errors: list[BaseException] = []

    class BlockingObservationJobRunner(ObservationJobRunner):
        def status(
            self,
            handle: JobHandle,
            *,
            timeout: float | None = None,
        ) -> JobStatus:
            del timeout
            self.__class__.status_calls.append(
                (self.session.connected_route.route.target.host, handle.job_id, None)
            )
            status_entered.set()
            assert release_status.wait(2.0)
            return JobStatus(job_id=handle.job_id, state=JobState.RUNNING)

    route = make_route("concurrent-observer-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="concurrent-observer-batch",
    )
    runner = BatchRunner(
        connector_cls=ObservationConnector,
        session_cls=FakeSession,
        job_runner_cls=BlockingObservationJobRunner,
    )
    observer = runner.observer(handle)

    def observe_first() -> None:
        try:
            first_results.append(observer.observe(timeout=1.0))
        except BaseException as exc:  # noqa: BLE001 - asserted below.
            first_errors.append(exc)
        finally:
            first_done.set()

    def observe_second() -> None:
        second_started.set()
        try:
            observer.observe(timeout=1.0)
        except BaseException as exc:  # noqa: BLE001 - asserted below.
            second_errors.append(exc)
        finally:
            second_done.set()

    first_thread = threading.Thread(target=observe_first, daemon=True)
    second_thread = threading.Thread(target=observe_second, daemon=True)
    try:
        first_thread.start()
        assert status_entered.wait(1.0)
        with pytest.raises(RuntimeError, match=r"while observe\(\) is running"):
            observer.close()
        second_thread.start()
        assert second_started.wait(1.0)
        rejected_immediately = second_done.wait(0.2)
    finally:
        release_status.set()
        first_thread.join(timeout=2.0)
        second_thread.join(timeout=2.0)
        observer.close()

    assert rejected_immediately is True
    assert first_done.is_set()
    assert first_errors == []
    assert len(first_results) == 1
    assert len(second_errors) == 1
    assert isinstance(second_errors[0], RuntimeError)
    assert len(BlockingObservationJobRunner.status_calls) == 1


def test_batch_observer_does_not_cache_session_returned_after_timed_out_generation(
    monkeypatch,
) -> None:
    reset_observation_fakes()
    first_connect_started = threading.Event()
    release_first_connect = threading.Event()
    clock_lock = threading.Lock()
    clock_value = 100.0

    class ControlledTime:
        @staticmethod
        def monotonic() -> float:
            with clock_lock:
                return clock_value

    monkeypatch.setattr(batch_module, "time", ControlledTime)

    class GenerationRoute(FakeConnectedRoute):
        def __init__(self, route: RouteSpec, generation: int) -> None:
            super().__init__(route)
            self.generation = generation

    class LateConnector:
        lock = threading.Lock()
        attempts = 0
        routes: list[GenerationRoute] = []

        def __init__(self, route: RouteSpec) -> None:
            self.route = route

        def _cancel(self) -> None:
            # Deliberately non-cooperative: connect returns only when the test releases it.
            return None

        def connect(self) -> GenerationRoute:
            nonlocal clock_value
            with self.__class__.lock:
                self.__class__.attempts += 1
                generation = self.__class__.attempts
            connected = GenerationRoute(self.route, generation)
            self.__class__.routes.append(connected)
            if generation == 1:
                with clock_lock:
                    clock_value = 101.0
                first_connect_started.set()
                assert release_first_connect.wait(2.0)
            return connected

    class GenerationJobRunner(ObservationJobRunner):
        generations: list[int] = []

        def status(
            self,
            handle: JobHandle,
            *,
            timeout: float | None = None,
        ) -> JobStatus:
            del timeout
            self.__class__.generations.append(self.session.connected_route.generation)
            return JobStatus(job_id=handle.job_id, state=JobState.RUNNING)

    route = make_route("late-observer-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="late-observer-batch",
    )
    runner = BatchRunner(
        connector_cls=LateConnector,
        session_cls=FakeSession,
        job_runner_cls=GenerationJobRunner,
    )
    observer = runner.observer(handle, max_parallel_routes=3)

    try:
        first = observer.observe(timeout=0.05)
        assert first_connect_started.is_set()
        assert first.jobs["capture"].outcome is ObservationOutcome.TIMEOUT
        late_workers = tuple(runner._observation_workers)
        assert late_workers

        second = observer.observe(timeout=1.0)

        assert second.jobs["capture"].outcome is ObservationOutcome.OBSERVED
        assert LateConnector.attempts == 2
        assert GenerationJobRunner.generations == [2]

        release_first_connect.set()
        for worker in late_workers:
            worker.join(timeout=2.0)
        assert all(not worker.is_alive() for worker in late_workers)
        assert LateConnector.routes[0].closed is True
    finally:
        release_first_connect.set()
        observer.close()


def test_batch_observer_cancels_connector_constructed_after_timeout_and_close(
    monkeypatch,
) -> None:
    reset_observation_fakes()
    constructor_started = threading.Event()
    release_constructor = threading.Event()
    clock_lock = threading.Lock()
    clock_value = 100.0
    original_wait_and_close = batch_module._ObservationResultCollector.wait_and_close

    class ControlledTime:
        @staticmethod
        def monotonic() -> float:
            with clock_lock:
                return clock_value

    class BlockingConstructorConnector:
        cancel_calls = 0
        connect_calls = 0

        def __init__(self, route: RouteSpec) -> None:
            nonlocal clock_value
            self.route = route
            with clock_lock:
                clock_value = 101.0
            constructor_started.set()
            assert release_constructor.wait(2.0)

        def connect(self) -> FakeConnectedRoute:
            self.__class__.connect_calls += 1
            return FakeConnectedRoute(self.route)

        def _cancel(self) -> None:
            self.__class__.cancel_calls += 1

    def close_after_constructor_starts(self):
        assert constructor_started.wait(2.0)
        return original_wait_and_close(self)

    monkeypatch.setattr(batch_module, "time", ControlledTime)
    monkeypatch.setattr(
        batch_module._ObservationResultCollector,
        "wait_and_close",
        close_after_constructor_starts,
    )

    route = make_route("late-constructor-observer-host")
    handle = BatchHandle(
        entries=(make_observation_entry("capture", route),),
        batch_id="late-constructor-observer-batch",
    )
    runner = BatchRunner(
        connector_cls=BlockingConstructorConnector,
        session_cls=FakeSession,
        job_runner_cls=ObservationJobRunner,
    )
    observer = runner.observer(handle)

    try:
        snapshot = observer.observe(timeout=0.05)
        late_workers = tuple(runner._observation_workers)

        assert constructor_started.is_set()
        assert snapshot.jobs["capture"].outcome is ObservationOutcome.TIMEOUT
        assert len(late_workers) == 1
        assert late_workers[0].is_alive()

        observer.close()
        assert observer._sessions == {}
        assert observer._leases == set()

        release_constructor.set()
        for worker in late_workers:
            worker.join(timeout=2.0)

        assert all(not worker.is_alive() for worker in late_workers)
        assert BlockingConstructorConnector.cancel_calls == 1
        assert BlockingConstructorConnector.connect_calls == 0
        assert FakeSession.opened_routes == []
        assert ObservationJobRunner.status_calls == []
        assert observer._sessions == {}
        assert observer._leases == set()
        assert runner._observation_workers == set()
        assert runner._observation_cancel_threads == set()
    finally:
        release_constructor.set()
        for worker in tuple(runner._observation_workers):
            worker.join(timeout=2.0)
        observer.close()
