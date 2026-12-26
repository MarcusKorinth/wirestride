from __future__ import annotations

import threading
import time
import traceback
from dataclasses import dataclass, replace
from pathlib import Path

import pytest

import wirestride.attached as attached_module
from wirestride import (
    ArtifactLimits,
    ArtifactSpec,
    AttachedBatchHandle,
    AttachedBatchRunner,
    AttachedRunner,
    AuthSpec,
    BatchResult,
    CommandAdapter,
    CommandSpec,
    DumpcapAdapter,
    DumpcapSpec,
    ExecutionLifecycle,
    ExecutionRequest,
    ExecutionStrategy,
    HopSpec,
    InteractionSpec,
    InteractiveLaunchError,
    JobState,
    JobStateError,
    PrivilegeStrategy,
    RemoteStateError,
    ResumeContextError,
    RouteSpec,
    RouteValidationError,
    ScriptAdapter,
    ScriptSpec,
    TcpdumpAdapter,
    TcpdumpSpec,
    ToolAdapter,
    ToolPreflightError,
    TransferLimits,
)
from wirestride.models import CommandSpec as RawCommandSpec
from wirestride.session import DEFAULT_ARTIFACT_LIMITS
from wirestride.utils import stable_remote_internal_name


class FakeAttachedChannel:
    def __init__(
        self,
        initial_output: bytes = b"",
        *,
        exit_on_command: bool = False,
        exit_on_ctrl_c: bool = True,
    ) -> None:
        self.command = ""
        self.sent: list[bytes] = []
        self.output = bytearray(initial_output)
        self.exit_ready = False
        self.exit_code = 0
        self.closed = False
        self.pty_requested = False
        self.exit_on_command = exit_on_command
        self.exit_on_ctrl_c = exit_on_ctrl_c
        self.recv_chunk_size: int | None = None
        self.stderr_output = bytearray()
        self.recv_stderr_chunk_size: int | None = None

    def get_pty(self) -> None:
        self.pty_requested = True

    def exec_command(self, command: str) -> None:
        self.command = command

    def recv_ready(self) -> bool:
        return bool(self.output)

    def recv(self, size: int) -> bytes:
        if self.recv_chunk_size is not None:
            size = min(size, self.recv_chunk_size)
        payload = bytes(self.output[:size])
        del self.output[:size]
        return payload

    def recv_stderr_ready(self) -> bool:
        return bool(self.stderr_output)

    def recv_stderr(self, size: int) -> bytes:
        if self.recv_stderr_chunk_size is not None:
            size = min(size, self.recv_stderr_chunk_size)
        payload = bytes(self.stderr_output[:size])
        del self.stderr_output[:size]
        return payload

    def sendall(self, payload: bytes) -> None:
        self.sent.append(payload)
        if payload in (b"root-secret\n", b"capture-secret\n"):
            if " su " in f" {self.command} " and " -c " in self.command:
                self.exit_ready = True
                return
            self.output.extend(b"# ")
        elif b"tcpdump" in payload and b"exit \"$rc\"" in payload:
            self.exit_ready = True
        elif b"exit \"$rc\"" in payload and self.exit_on_command:
            self.exit_ready = True
        elif b"tcpdump" in payload and self.exit_on_command:
            self.exit_ready = True
        elif payload == b"exit\n":
            self.exit_ready = True
        elif b"\x03" in payload and self.exit_on_ctrl_c:
            self.exit_ready = True

    def exit_status_ready(self) -> bool:
        return self.exit_ready

    def recv_exit_status(self) -> int:
        return self.exit_code

    def close(self) -> None:
        self.closed = True


class NoisyAttachedChannel(FakeAttachedChannel):
    def __init__(self) -> None:
        super().__init__(exit_on_ctrl_c=True)
        self.recv_count = 0

    def recv_ready(self) -> bool:
        return not self.exit_ready

    def recv(self, size: int) -> bytes:
        del size
        self.recv_count += 1
        time.sleep(0.001)
        return b"x" * 128


class ExitDuringStopSendChannel(FakeAttachedChannel):
    def __init__(self) -> None:
        super().__init__(exit_on_ctrl_c=False)
        self._send_failed = False

    def sendall(self, payload: bytes) -> None:
        self.sent.append(payload)
        self._send_failed = True
        raise OSError("channel is closing")

    def exit_status_ready(self) -> bool:
        return self._send_failed


class StopControlledSuPromptChannel(FakeAttachedChannel):
    def sendall(self, payload: bytes) -> None:
        if payload == b"root-secret\n":
            self.sent.append(payload)
            return
        if payload == b"\x03":
            self.sent.append(payload)
            self.exit_ready = True
            return
        return super().sendall(payload)


class LeakySendFailureChannel(FakeAttachedChannel):
    def sendall(self, payload: bytes) -> None:
        self.sent.append(payload)
        raise OSError(f"send failed with payload {payload.decode('utf-8', errors='replace')}")


class EchoToolCommandChannel(FakeAttachedChannel):
    def sendall(self, payload: bytes) -> None:
        self.sent.append(payload)
        if payload == b"root-secret\n":
            self.output.extend(self.command.encode("utf-8"))
            self.exit_ready = True
            return
        if b"API_TOKEN" in payload:
            self.output.extend(payload)
            self.exit_ready = True
            return
        return super().sendall(payload)


class BlockingSuPasswordChannel(FakeAttachedChannel):
    def __init__(self) -> None:
        super().__init__(b"Password: ", exit_on_ctrl_c=True)
        self.password_send_started = threading.Event()
        self.release_password_send = threading.Event()

    def sendall(self, payload: bytes) -> None:
        if payload == b"root-secret\n":
            self.sent.append(payload)
            self.password_send_started.set()
            self.release_password_send.wait(timeout=1.0)
            self.output.extend(b"# ")
            return
        return super().sendall(payload)


class OrderedStopChannel(FakeAttachedChannel):
    stop_order: list[str] = []

    def __init__(self, name: str) -> None:
        super().__init__()
        self.name = name

    def sendall(self, payload: bytes) -> None:
        if payload == b"\x03":
            self.__class__.stop_order.append(self.name)
        return super().sendall(payload)


class FakeTransport:
    def __init__(self, channels: list[FakeAttachedChannel]) -> None:
        self.channels = channels

    def open_session(self) -> FakeAttachedChannel:
        return self.channels.pop(0)


class FailingTransport(FakeTransport):
    def open_session(self) -> FakeAttachedChannel:
        raise RuntimeError("cannot open TOKEN=secret-value channel")


class FakeClient:
    def __init__(self, channels: list[FakeAttachedChannel]) -> None:
        self.transport = FakeTransport(channels)

    def get_transport(self) -> FakeTransport:
        return self.transport


class FailingClient(FakeClient):
    def __init__(self) -> None:
        self.transport = FailingTransport([])


class FakeConnectedRoute:
    def __init__(self, route: RouteSpec, channels: list[FakeAttachedChannel]) -> None:
        self.route = route
        self.target_client = FakeClient(channels)
        self.closed = False

    def close(self) -> None:
        self.closed = True


class FailingConnectedRoute(FakeConnectedRoute):
    def __init__(self, route: RouteSpec) -> None:
        self.route = route
        self.target_client = FailingClient()
        self.closed = False


class CloseFailingConnectedRoute(FakeConnectedRoute):
    def close(self) -> None:
        super().close()
        raise RuntimeError("connected close failed")


class RecordingAttachedRunner(AttachedRunner):
    stop_calls = 0
    wait_calls = 0
    collect_calls = 0

    def stop(self, *args, **kwargs) -> None:
        self.__class__.stop_calls += 1
        return super().stop(*args, **kwargs)

    def wait(self, *args, **kwargs):
        self.__class__.wait_calls += 1
        return super().wait(*args, **kwargs)

    def collect(self, *args, **kwargs):
        self.__class__.collect_calls += 1
        return super().collect(*args, **kwargs)


_TRANSFER_LIMITS_OMITTED = object()


class TransferLimitRecordingAttachedRunner(AttachedRunner):
    init_kwargs: list[dict[str, object]] = []

    def __init__(
        self,
        session,
        *,
        remote_base_dir: str = "/tmp/wirestride",
        transfer_limits=_TRANSFER_LIMITS_OMITTED,
        **kwargs,
    ) -> None:
        init_kwargs = {"remote_base_dir": remote_base_dir}
        if transfer_limits is not _TRANSFER_LIMITS_OMITTED:
            init_kwargs["transfer_limits"] = transfer_limits
        self.__class__.init_kwargs.append(init_kwargs)
        effective_transfer_limits = None if transfer_limits is _TRANSFER_LIMITS_OMITTED else transfer_limits
        super().__init__(
            session,
            remote_base_dir=remote_base_dir,
            transfer_limits=effective_transfer_limits,
            **kwargs,
        )


class RecordingStopOrderAttachedRunner(AttachedRunner):
    stop_order: list[str] = []

    def stop(self, handle, *args, **kwargs) -> None:
        self.__class__.stop_order.append(handle.job_id)
        return super().stop(handle, *args, **kwargs)


class FailingStartAdapter(TcpdumpAdapter):
    def prepare_remote_assets(self, session, spec, remote_workdir) -> None:
        del session, spec, remote_workdir
        raise RuntimeError("start adapter failed")


class LateFailingStartAdapter(TcpdumpAdapter):
    def prepare_remote_assets(self, session, spec, remote_workdir) -> None:
        del session, spec, remote_workdir
        raise RuntimeError("late start adapter failed")


class FailingCleanupAdapter(TcpdumpAdapter):
    def cleanup_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec, handle, artifact_manifest
        raise RuntimeError("artifact cleanup failed")


class CleanupRecordingAdapter(TcpdumpAdapter):
    cleanup_calls: list[str] = []

    def cleanup_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec, artifact_manifest
        self.__class__.cleanup_calls.append(handle.remote_workdir)


class SlowCleanupAdapter(TcpdumpAdapter):
    cleanup_calls: list[str] = []
    cleanup_started = threading.Event()
    release_cleanup = threading.Event()

    def cleanup_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec, artifact_manifest
        self.__class__.cleanup_calls.append(handle.remote_workdir)
        self.__class__.cleanup_started.set()
        self.__class__.release_cleanup.wait(timeout=1.0)


@dataclass(frozen=True)
class StagingSpec:
    strategy: ExecutionStrategy
    sudo: bool = True
    sudo_password: str | None = None
    su_user: str | None = None
    su_password: str | None = None


class StagingAdapter(ToolAdapter[StagingSpec]):
    tool_name = "staging"
    prepared: list[str] = []
    staged: list[str] = []
    cleaned: list[str] = []

    def prepare_remote_assets(self, session, spec: StagingSpec, remote_workdir: str) -> None:
        del session, spec
        self.__class__.prepared.append(remote_workdir)

    def build_command(self, spec: StagingSpec, remote_workdir: str) -> CommandSpec:
        del spec
        return CommandSpec(
            argv=("true",),
            expected_artifacts=(ArtifactSpec(name="capture", remote_path=f"{remote_workdir}/capture.pcap"),),
        )

    def stage_artifacts(
        self,
        session,
        spec: StagingSpec,
        handle,
        *,
        timeout: float | None = None,
    ) -> tuple[ArtifactSpec, ...]:
        del session, spec, timeout
        self.__class__.staged.append(handle.remote_workdir)
        return (ArtifactSpec(name="capture", remote_path=f"{handle.remote_workdir}/staged.pcap"),)

    def cleanup_artifacts(self, session, spec: StagingSpec, handle, artifact_manifest) -> None:
        del session, spec, artifact_manifest
        self.__class__.cleaned.append(handle.remote_workdir)

    def cleanup_start_failure_artifacts(self, session, spec: StagingSpec, handle, artifact_manifest) -> None:
        self.cleanup_artifacts(session, spec, handle, artifact_manifest)


@dataclass(frozen=True)
class NonRootSuNoArtifactSpec:
    strategy: ExecutionStrategy
    su_user: str
    su_password: str


@dataclass(frozen=True)
class NonRootSuArtifactSpec:
    strategy: ExecutionStrategy
    su_user: str
    su_password: str
    remote_path: str


class NonRootSuNoArtifactAdapter(ToolAdapter[NonRootSuNoArtifactSpec]):
    tool_name = "non-root-su-no-artifact"

    def build_command(self, spec: NonRootSuNoArtifactSpec, remote_workdir: str) -> CommandSpec:
        del remote_workdir
        return CommandSpec(
            argv=("true",),
            su_user=spec.su_user,
            su_password=spec.su_password,
        )

    def artifact_manifest(
        self,
        spec: NonRootSuNoArtifactSpec,
        remote_workdir: str,
    ) -> tuple[ArtifactSpec, ...]:
        del spec, remote_workdir
        return ()


class NonRootSuArtifactAdapter(ToolAdapter[NonRootSuArtifactSpec]):
    tool_name = "non-root-su-artifact"

    def build_command(self, spec: NonRootSuArtifactSpec, remote_workdir: str) -> CommandSpec:
        del remote_workdir
        return CommandSpec(
            argv=("true",),
            su_user=spec.su_user,
            su_password=spec.su_password,
            expected_artifacts=(ArtifactSpec(name="capture", remote_path=spec.remote_path),),
        )

    def artifact_manifest(
        self,
        spec: NonRootSuArtifactSpec,
        remote_workdir: str,
    ) -> tuple[ArtifactSpec, ...]:
        del remote_workdir
        return (ArtifactSpec(name="capture", remote_path=spec.remote_path),)


class SpecRecordingCleanupAdapter(TcpdumpAdapter):
    cleanup_remote_dirs: list[str | None] = []

    def cleanup_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, handle, artifact_manifest
        self.__class__.cleanup_remote_dirs.append(spec.remote_output_dir)


class FailingStartFailureCleanupTcpdumpAdapter(TcpdumpAdapter):
    def cleanup_start_failure_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        del session, spec, handle, artifact_manifest
        raise RuntimeError("start-failure cleanup failed")


class FailingAfterStartFailureCleanupTcpdumpAdapter(TcpdumpAdapter):
    def cleanup_start_failure_artifacts(self, session, spec, handle, artifact_manifest) -> None:
        super().cleanup_start_failure_artifacts(session, spec, handle, artifact_manifest)
        raise RuntimeError("managed capture cleanup failed")


class FakeSession:
    def __init__(self, route: RouteSpec, channels: list[FakeAttachedChannel]) -> None:
        self.connected_route = FakeConnectedRoute(route, channels)
        self.target_user = route.target.user
        self.mkdir_calls: list[str] = []
        self.exec_calls: list[str] = []
        self.exec_kwargs: list[dict[str, object]] = []
        self.download_calls: list[tuple[tuple[ArtifactSpec, ...], Path]] = []
        self.download_kwargs: list[dict[str, object]] = []
        self.removed: list[str] = []
        self.closed_contexts = 0

    def mkdir(self, remote_path: str, **kwargs) -> None:
        del kwargs
        self.mkdir_calls.append(remote_path)

    def exec(self, command: str, **kwargs):
        self.exec_calls.append(command)
        self.exec_kwargs.append(dict(kwargs))

        class Result:
            exit_code = 0
            stdout = ""
            stderr = ""

        return Result()

    def download_artifacts(self, artifacts: tuple[ArtifactSpec, ...], local_dir: Path, **kwargs):
        self.download_kwargs.append(kwargs)
        self.download_calls.append((artifacts, local_dir))
        return {"capture": (local_dir / "capture.pcap",)}

    def remove_tree(self, remote_path: str, **kwargs) -> None:
        del kwargs
        self.removed.append(remote_path)


class SlowRemoveSession(FakeSession):
    remove_started = threading.Event()
    release_remove = threading.Event()

    def remove_tree(self, remote_path: str, **kwargs) -> None:
        self.__class__.remove_started.set()
        self.__class__.release_remove.wait(timeout=1.0)
        return super().remove_tree(remote_path, **kwargs)


class ChmodFailingSession(FakeSession):
    def exec(self, command: str, **kwargs):
        if command.startswith("chmod 0700 "):
            self.exec_calls.append(command)
            raise RuntimeError("chmod failed")
        return super().exec(command, **kwargs)


class ManagedCapturePrepareFailingSession(FakeSession):
    def __init__(self, route: RouteSpec, channels: list[FakeAttachedChannel]) -> None:
        super().__init__(route, channels)
        self.failed_prepare = False

    def exec(self, command: str, **kwargs):
        if (
            not self.failed_prepare
            and "/tmp/wirestride-captures/" in command
            and "ensure_dir" in command
        ):
            self.failed_prepare = True
            self.exec_calls.append(command)
            self.exec_kwargs.append(dict(kwargs))
            raise RuntimeError("managed capture prepare failed")
        return super().exec(command, **kwargs)


class FakeBatchConnector:
    sessions: dict[RouteSpec, FakeSession] = {}

    def __init__(self, route: RouteSpec) -> None:
        self.route = route

    def connect(self):
        return self.sessions[self.route].connected_route


class FakeBatchSession:
    sessions: dict[RouteSpec, FakeSession] = {}
    exit_failures: dict[RouteSpec, str] = {}

    def __init__(self, connected_route, **kwargs) -> None:
        del kwargs
        self._session = self.sessions[connected_route.route]

    def __enter__(self) -> FakeSession:
        return self._session

    def __exit__(self, exc_type, exc, tb) -> None:
        del exc_type, exc, tb
        self._session.closed_contexts += 1
        message = self.exit_failures.get(self._session.connected_route.route)
        if message is not None:
            raise RuntimeError(message)


class TransferLimitRecordingBatchSession(FakeBatchSession):
    init_kwargs: list[dict[str, object]] = []

    def __init__(self, connected_route, *, transfer_limits=_TRANSFER_LIMITS_OMITTED, **kwargs) -> None:
        init_kwargs = {}
        if transfer_limits is not _TRANSFER_LIMITS_OMITTED:
            init_kwargs["transfer_limits"] = transfer_limits
        self.__class__.init_kwargs.append(init_kwargs)
        super().__init__(connected_route, **kwargs)


class BlockingExitBatchSession(FakeBatchSession):
    exit_started = threading.Event()
    release_exit = threading.Event()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.__class__.exit_started.set()
        self.__class__.release_exit.wait(timeout=1.0)
        return super().__exit__(exc_type, exc, tb)


class ConstructorFailingBatchSession:
    def __init__(self, connected_route, **kwargs) -> None:
        del kwargs
        self.connected_route = connected_route
        raise RuntimeError("session construction failed")


def make_route(host: str = "target") -> RouteSpec:
    return RouteSpec.direct(HopSpec(host=host, user="hopper", auth=AuthSpec()))


def attached_sudo_spec() -> TcpdumpSpec:
    return TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )


def test_attached_runner_stop_sends_ctrl_c_to_same_pty() -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session, max_log_bytes=4)

    handle = runner.start_tool(TcpdumpAdapter(), attached_sudo_spec(), job_id="attached-job")
    runner.stop(handle)
    status = runner.wait(handle, timeout=1.0)

    assert channel.pty_requested is True
    assert channel.command.startswith("sh -c ")
    assert "sudo -n -- tcpdump -i eth0 -w -" in channel.command
    assert ' > "$out"' in channel.command
    assert b"\x03" in channel.sent
    assert status.state is JobState.EXITED


def test_attached_sudo_command_only_runs_adapter_preflight_before_starting() -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)

    runner.start_tool(TcpdumpAdapter(), attached_sudo_spec(), job_id="attached-preflight")

    assert session.exec_calls[0] == "sudo -n -- tcpdump --version >/dev/null 2>&1"
    assert session.exec_kwargs[0].get("get_pty") is True
    assert channel.command.startswith("sh -c ")
    assert " tcpdump -i eth0 " in channel.command


def test_attached_runner_cleans_workdir_when_chmod_fails() -> None:
    route = make_route()
    session = ChmodFailingSession(route, [FakeAttachedChannel()])
    runner = AttachedRunner(session)

    with pytest.raises(RuntimeError, match="chmod failed"):
        runner.start_tool(TcpdumpAdapter(), attached_sudo_spec(), job_id="chmod-fail")

    assert session.mkdir_calls == ["/tmp/wirestride"]
    assert "umask 077; mkdir -- /tmp/wirestride/chmod-fail" in session.exec_calls
    assert session.removed == ["/tmp/wirestride/chmod-fail"]


def test_attached_start_refuses_existing_workdir_without_deleting_it() -> None:
    class ExistingWorkdirSession(FakeSession):
        def exec(self, command: str, **kwargs):
            if command.startswith("umask 077; mkdir -- /tmp/wirestride/collision"):
                self.exec_calls.append(command)
                self.exec_kwargs.append(dict(kwargs))

                class Result:
                    exit_code = 1
                    stdout = ""
                    stderr = "File exists"

                return Result()
            return super().exec(command, **kwargs)

    route = make_route()
    session = ExistingWorkdirSession(route, [FakeAttachedChannel()])
    runner = AttachedRunner(session)

    with pytest.raises(RemoteStateError, match="remote workdir already exists or cannot be reserved"):
        runner.start_command(CommandSpec(argv=("true",)), job_id="collision")

    assert session.mkdir_calls == ["/tmp/wirestride"]
    assert session.removed == []
    assert not any(command.startswith("chmod 0700 -- /tmp/wirestride/collision") for command in session.exec_calls)


@pytest.mark.parametrize("interrupt", [KeyboardInterrupt(), SystemExit(2)])
def test_attached_interrupted_pty_start_cleans_ring_and_preserves_interrupt(interrupt) -> None:
    class InterruptedChannel(FakeAttachedChannel):
        def get_pty(self):
            raise interrupt

        def close(self):
            super().close()
            raise OSError("channel close failed")

    channel = InterruptedChannel()
    session = FakeSession(make_route(), [channel])
    spec = DumpcapSpec(
        interfaces=("eth0",),
        rotation_file_size_mb=1,
        rotation_file_count=2,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )
    with pytest.raises(type(interrupt)) as raised:
        AttachedRunner(session).start_tool(DumpcapAdapter(), spec, job_id="ring", preflight=False)

    assert raised.value is interrupt
    assert channel.closed
    assert session.removed == ["/tmp/wirestride/ring"]
    assert any("rm -rf -- /tmp/wirestride-captures/" in command for command in session.exec_calls)


def test_attached_interrupt_after_worker_start_preserves_start_error(monkeypatch) -> None:
    interrupt = KeyboardInterrupt()
    channel = FakeAttachedChannel()
    session = FakeSession(make_route(), [channel])
    start = attached_module._AttachedWorker.start
    workers = []

    def interrupt_after_start(worker):
        workers.append(worker)
        start(worker)
        raise interrupt

    def fail_cleanup(path, **kwargs):
        raise SystemExit(3)

    monkeypatch.setattr(attached_module._AttachedWorker, "start", interrupt_after_start)
    monkeypatch.setattr(session, "remove_tree", fail_cleanup)
    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            AttachedRunner(session).start_command(CommandSpec(argv=("true",)), preflight=False)
        assert raised.value is interrupt
        assert channel.closed and channel.sent == [b"\x03"]
        assert not workers[0].running
    finally:
        channel.exit_ready = True
        for worker in workers:
            worker.join(1)


@pytest.mark.parametrize("phase", ["second-pty", "entry", "register"])
def test_attached_batch_interrupted_start_rolls_back_before_handoff(monkeypatch, phase: str) -> None:
    interrupt = KeyboardInterrupt()

    class InterruptSecondChannel(FakeAttachedChannel):
        def get_pty(self):
            if phase == "second-pty":
                raise interrupt
            super().get_pty()

    first = FakeAttachedChannel()
    second = InterruptSecondChannel()
    route = make_route()
    session = FakeSession(route, [first, second])
    monkeypatch.setattr(FakeBatchConnector, "sessions", {route: session})
    monkeypatch.setattr(FakeBatchSession, "sessions", {route: session})
    monkeypatch.setattr(FakeBatchSession, "exit_failures", {route: "secondary close error"})
    batch = AttachedBatchRunner(connector_cls=FakeBatchConnector, session_cls=FakeBatchSession)
    requests = [
        ExecutionRequest(label=label, route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())
        for label in ("first", "second")
    ]
    remember = batch._remember_batch_requests
    entry_type = attached_module.AttachedExecutionHandle

    def interrupt_registration(handle):
        remember(handle)
        if phase == "register":
            raise interrupt

    def make_entry(**kwargs):
        if phase == "entry" and kwargs["label"] == "second":
            raise interrupt
        return entry_type(**kwargs)

    monkeypatch.setattr(batch, "_remember_batch_requests", interrupt_registration)
    monkeypatch.setattr(attached_module, "AttachedExecutionHandle", make_entry)
    try:
        with pytest.raises(KeyboardInterrupt) as raised:
            batch.start(requests, preflight=False)
        assert raised.value is interrupt
        assert first.closed and second.closed
        assert first.sent == [b"\x03"]
        if phase != "second-pty":
            assert second.sent == [b"\x03"]
        assert len(session.removed) == 2
        assert session.closed_contexts == 1
        assert not batch._request_registry and not batch._local_dir_registry and not batch._cleaned_registry
    finally:
        first.exit_ready = second.exit_ready = True


def test_attached_batch_interrupt_during_session_entry_closes_connected_route(monkeypatch) -> None:
    interrupt = SystemExit(4)

    class InterruptedSession(FakeBatchSession):
        def __enter__(self):
            raise interrupt

    route = make_route()
    session = FakeSession(route, [])
    session.connected_route = CloseFailingConnectedRoute(route, [])
    monkeypatch.setattr(FakeBatchConnector, "sessions", {route: session})
    monkeypatch.setattr(InterruptedSession, "sessions", {route: session})
    runner = AttachedBatchRunner(connector_cls=FakeBatchConnector, session_cls=InterruptedSession)
    request = ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())
    with pytest.raises(SystemExit) as raised:
        runner.start([request], preflight=False)
    assert raised.value is interrupt
    assert session.connected_route.closed


def test_attached_collect_observes_worker_failure_during_status_check(monkeypatch, tmp_path: Path) -> None:
    release = threading.Event()

    class FailingChannel(FakeAttachedChannel):
        def recv_ready(self):
            assert release.wait(5)
            raise OSError("read failed")

    session = FakeSession(make_route(), [FailingChannel()])
    runner = AttachedRunner(session)
    handle = runner.start_command(CommandSpec(argv=("true",)))

    def finish_during_probe(worker):
        release.set()
        assert worker.join(1)
        return False

    monkeypatch.setattr(attached_module._AttachedWorker, "running", property(finish_during_probe))
    with pytest.raises(JobStateError, match="read failed"):
        runner.collect(handle, local_dir=tmp_path)
    assert not session.download_calls and not session.removed


def test_attached_status_rejects_missing_exit_code_before_collect(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    channel.exit_code = None
    channel.exit_ready = True
    session = FakeSession(make_route(), [channel])
    runner = AttachedRunner(session)
    handle = runner.start_command(CommandSpec(argv=("true",)))
    assert handle._worker.join(1)
    with pytest.raises(JobStateError, match="exit code"):
        runner.status(handle)
    with pytest.raises(JobStateError, match="exit code"):
        runner.collect(handle, local_dir=tmp_path)
    assert not session.download_calls and not session.removed


def test_attached_runner_treats_stop_send_race_with_exit_as_success() -> None:
    channel = ExitDuringStopSendChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)

    handle = runner.start_tool(TcpdumpAdapter(), attached_sudo_spec())
    runner.stop(handle)
    status = runner.wait(handle, timeout=1.0)

    assert status.exit_code == 0
    assert handle._worker.error is None
    assert channel.sent == [b"\x03"]


def test_attached_runner_ctrl_c_is_not_starved_by_noisy_output() -> None:
    channel = NoisyAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session, max_log_bytes=1024)
    handle = runner.start_tool(TcpdumpAdapter(), attached_sudo_spec(), job_id="noisy-job")

    runner.stop(handle)
    status = runner.wait(handle, timeout=0.25)
    if status.state is JobState.RUNNING:
        channel.exit_ready = True
        runner.wait(handle, timeout=1.0)

    assert status.state is JobState.EXITED
    assert b"\x03" in channel.sent


def test_attached_start_command_defaults_to_ctrl_c_stop() -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)

    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="command-job")
    runner.stop(handle)
    status = runner.wait(handle, timeout=1.0)

    assert b"\x03" in channel.sent
    assert status.state is JobState.EXITED


def test_attached_timeout_preserves_foreground_ctrl_c_semantics() -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)

    runner.start_command(CommandSpec(argv=("sleep", "30"), timeout=60.0), job_id="timeout-command")

    assert channel.command == "timeout --foreground 60 sleep 30"


def test_attached_sudo_command_with_cwd_renders_cd_before_sudo() -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)

    runner.start_command(CommandSpec(argv=("true",), cwd="/work dir", sudo=True), job_id="sudo-cwd")

    assert channel.command == "cd '/work dir' && sudo -n -- true"


def test_attached_runner_rejects_detached_strategy() -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(lifecycle=ExecutionLifecycle.DETACHED, privilege=PrivilegeStrategy.NONE),
        sudo=False,
    )

    with pytest.raises(RouteValidationError, match="ATTACHED_PTY"):
        runner.start_tool(TcpdumpAdapter(), spec, job_id="wrong-lifecycle")


def test_attached_sudo_command_only_rejects_password_before_remote_setup() -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])

    with pytest.raises(RouteValidationError, match="passwordless sudo"):
        TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.ATTACHED_PTY,
                privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
            ),
            sudo=True,
            sudo_password="sudo-secret",
        )

    assert session.mkdir_calls == []
    assert session.removed == []


def test_attached_rejects_any_sudo_password_before_remote_setup() -> None:
    route = make_route()
    session = FakeSession(route, [FakeAttachedChannel()])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
        sudo_password="secret",
    )

    with pytest.raises(RouteValidationError, match="passwordless sudo"):
        runner.start_tool(TcpdumpAdapter(), spec, job_id="sudo-lifecycle-password", preflight=False)

    assert session.mkdir_calls == []
    assert session.exec_calls == []


def test_attached_rejects_invalid_job_id_before_preflight() -> None:
    route = make_route()
    session = FakeSession(route, [FakeAttachedChannel()])
    runner = AttachedRunner(session)

    with pytest.raises(RouteValidationError, match="job_id"):
        runner.start_tool(TcpdumpAdapter(), attached_sudo_spec(), job_id="../bad")

    assert session.exec_calls == []
    assert session.mkdir_calls == []


def test_attached_rejects_interaction_before_remote_setup() -> None:
    route = make_route()
    session = FakeSession(route, [FakeAttachedChannel()])
    runner = AttachedRunner(session)

    with pytest.raises(RouteValidationError, match="do not support CommandSpec.interaction"):
        runner.start_command(
            CommandSpec(
                argv=("echo", "hello"),
                interaction=InteractionSpec.from_inputs(("ignored",)),
            ),
            job_id="interactive-attached",
            preflight=False,
        )

    assert session.mkdir_calls == []
    assert session.exec_calls == []


def test_attached_runner_su_login_shell_enters_password_and_command() -> None:
    channel = FakeAttachedChannel(b"Localized password prompt is irrelevant: ", exit_on_command=True)
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-login")
    status = runner.wait(handle, timeout=1.0)

    assert channel.command.startswith("env LC_ALL=C LANG=C su - root -c ")
    assert "tcpdump -i eth0 " in channel.command
    assert channel.sent == [b"root-secret\n"]
    assert status.state is JobState.EXITED
    assert session.exec_calls[0] == 'sh -c \'exec su "$1" -c "$2"\' -- root \'tcpdump --version >/dev/null 2>&1\''
    assert "chmod 0700 -- /tmp/wirestride/su-login" in session.exec_calls


def test_attached_runner_su_login_shell_does_not_send_password_without_prompt() -> None:
    channel = FakeAttachedChannel()
    original_exec_command = channel.exec_command

    def exec_and_exit(command: str) -> None:
        original_exec_command(command)
        channel.exit_ready = True

    channel.exec_command = exec_and_exit  # type: ignore[method-assign]
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-login-no-prompt")
    status = runner.wait(handle, timeout=1.0)

    assert channel.command.startswith("env LC_ALL=C LANG=C su - root -c ")
    assert channel.sent == []
    assert status.state is JobState.EXITED


def test_attached_worker_errors_are_sanitized_before_reraising() -> None:
    channel = LeakySendFailureChannel(b"Password: ")
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="leaky-worker")
    with pytest.raises(JobStateError) as exc_info:
        runner.wait(handle, timeout=1.0)

    rendered = "".join(traceback.format_exception(exc_info.value))
    assert "root-secret" not in str(exc_info.value)
    assert "root-secret" not in rendered
    assert "tcpdump -i eth0" not in rendered


def test_attached_worker_errors_redact_overlapping_values_longest_first() -> None:
    channel = FakeAttachedChannel(exit_on_ctrl_c=False)
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    handle = runner.start_command(
        CommandSpec(
            argv=("true",),
            env={"SHORT": "secret", "LONG": "secret-suffix"},
        ),
        job_id="overlapping-worker-error",
    )
    channel.exit_ready = True
    assert handle._worker.join(1.0)
    handle._worker.error = OSError(f"failed to launch {handle._worker.command}")

    with pytest.raises(JobStateError) as exc_info:
        runner._raise_worker_error(handle)

    message = str(exc_info.value)
    assert "secret" not in message
    assert "suffix" not in message
    assert "SHORT" not in message
    assert "LONG" not in message
    assert "[REDACTED]" in message


def test_attached_su_login_detection_uses_control_tail_when_logs_are_capped() -> None:
    channel = FakeAttachedChannel(b"long-bannerPassword: ", exit_on_command=True)
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session, max_log_bytes=4)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-capped-log")
    status = runner.wait(handle, timeout=1.0)

    assert bytes(handle._worker.stdout) == b"long"
    assert b"root-secret\n" in channel.sent
    assert "tcpdump -i eth0 " in channel.command
    assert status.state is JobState.EXITED


def test_attached_su_login_redacts_echoed_password_from_result(tmp_path: Path) -> None:
    channel = FakeAttachedChannel(b"Password: root-secret\r\n# ", exit_on_command=True)
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-redact")
    runner.wait(handle, timeout=1.0)
    result = runner.collect(handle, local_dir=tmp_path, adapter=TcpdumpAdapter(), spec=spec, cleanup_on_success=False)

    assert "root-secret" not in result.stdout
    assert "[REDACTED]" in result.stdout


def test_attached_su_login_redacts_echoed_tool_command_from_result(tmp_path: Path) -> None:
    route = make_route()
    session = FakeSession(route, [EchoToolCommandChannel(b"Password: ")])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        env={"API_TOKEN": "secret-value"},
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-command-redact")
    runner.wait(handle, timeout=1.0)
    result = runner.collect(handle, local_dir=tmp_path, cleanup_on_success=False)

    assert "API_TOKEN" not in result.stdout
    assert "secret-value" not in result.stdout
    assert "tcpdump" not in result.stdout
    assert "[REDACTED]" in result.stdout


def test_attached_su_login_redacts_password_before_log_truncation(tmp_path: Path) -> None:
    channel = FakeAttachedChannel(b"Password: root-secret\r\n# ", exit_on_command=True)
    channel.recv_chunk_size = 1
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session, max_log_bytes=16)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-redact-truncated")
    runner.wait(handle, timeout=1.0)
    result = runner.collect(handle, local_dir=tmp_path, adapter=TcpdumpAdapter(), spec=spec, cleanup_on_success=False)

    assert "root" not in result.stdout
    assert "root-secret" not in result.stdout


def test_attached_su_login_redacts_split_password_from_stderr(tmp_path: Path) -> None:
    channel = FakeAttachedChannel(b"Password: ", exit_on_command=True)
    channel.stderr_output.extend(b"root-secret\n")
    channel.recv_stderr_chunk_size = 2
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session, max_log_bytes=64)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-redact-stderr")
    runner.wait(handle, timeout=1.0)
    result = runner.collect(handle, local_dir=tmp_path, adapter=TcpdumpAdapter(), spec=spec, cleanup_on_success=False)

    assert result.stderr
    assert "root" not in result.stderr
    assert "ot" not in result.stderr
    assert "se" not in result.stderr
    assert "cr" not in result.stderr
    assert "root-secret" not in result.stderr


def test_attached_su_login_redaction_preserves_unrelated_output(tmp_path: Path) -> None:
    channel = FakeAttachedChannel(b"Password: normal output without secret words\r\n# ", exit_on_command=True)
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-redact-readable")
    runner.wait(handle, timeout=1.0)
    result = runner.collect(handle, local_dir=tmp_path, adapter=TcpdumpAdapter(), spec=spec, cleanup_on_success=False)

    assert "normal output without secret words" in result.stdout
    assert "[REDACTED]" not in result.stdout


def test_attached_su_login_stop_cancels_remaining_handshake() -> None:
    channel = StopControlledSuPromptChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-stop-before-prompt")
    runner.stop(handle)
    channel.output.extend(b"Password: # ")
    status = runner.wait(handle, timeout=1.0)

    assert status.state is JobState.EXITED
    assert b"\x03" in channel.sent
    assert not any(b"tcpdump -i eth0 " in payload for payload in channel.sent)


def test_attached_su_login_stop_does_not_wait_for_blocked_send() -> None:
    channel = BlockingSuPasswordChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-stop-blocked-send")
    assert channel.password_send_started.wait(timeout=1.0)

    started = time.monotonic()
    runner.stop(handle)
    elapsed = time.monotonic() - started

    channel.release_password_send.set()
    status = runner.wait(handle, timeout=1.0)

    assert elapsed < 0.2
    assert status.state is JobState.EXITED
    assert b"\x03" in channel.sent


def test_attached_su_login_stop_exits_shell_after_password_login() -> None:
    channel = StopControlledSuPromptChannel(b"Password: ")
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-stop-after-login")
    while b"root-secret\n" not in channel.sent:
        time.sleep(0.01)
    runner.stop(handle)
    status = runner.wait(handle, timeout=1.0)

    assert status.state is JobState.EXITED
    assert b"\x03" in channel.sent
    assert b"exit\n" not in channel.sent
    assert not any(payload.startswith(b"tcpdump -i eth0 ") for payload in channel.sent)


def test_attached_stdout_respects_log_cap_above_control_tail() -> None:
    channel = FakeAttachedChannel(b"a" * 9000)
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session, max_log_bytes=9000)

    handle = runner.start_command(CommandSpec(argv=("echo", "large")), job_id="large-stdout")
    runner.stop(handle)
    runner.wait(handle, timeout=1.0)

    assert len(handle._worker.stdout) == 9000


def test_attached_runner_su_login_shell_uses_requested_non_root_user() -> None:
    channel = FakeAttachedChannel(b"Password: ", exit_on_command=True)
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = NonRootSuNoArtifactSpec(
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        su_user="capture",
        su_password="capture-secret",
    )

    handle = runner.start_tool(NonRootSuNoArtifactAdapter(), spec, job_id="su-login-capture")
    status = runner.wait(handle, timeout=1.0)

    assert channel.command.startswith("env LC_ALL=C LANG=C su - capture -c ")
    assert channel.sent == [b"capture-secret\n"]
    assert status.state is JobState.EXITED
    assert not any("chmod 0666" in command for command in session.exec_calls)


def test_attached_runner_rejects_non_root_su_capture_artifact_handoff() -> None:
    channel = FakeAttachedChannel(b"Password: ", exit_on_command=True)
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="capture",
        su_password="capture-secret",
    )

    with pytest.raises(RouteValidationError, match="non-root su artifact handoff"):
        runner.start_tool(TcpdumpAdapter(), spec, job_id="su-login-capture")

    assert not any("chmod 0666" in command for command in session.exec_calls)


@pytest.mark.parametrize(
    "remote_path",
    (
        "/tmp/wirestride/su-reserved/.wirestride-private/job.pid",
        "/tmp/wirestride/su-reserved/.wirestride-private/../capture.pcap",
        "/tmp/wirestride/su-reserved/stdout.log",
        "/tmp/wirestride/su-reserved/stdout.log/capture.pcap",
        "/tmp/wirestride/su-reserved/artifacts/../capture.pcap",
    ),
)
def test_attached_runner_rejects_non_root_su_handoff_to_runner_lifecycle_paths(remote_path: str) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)

    with pytest.raises(RouteValidationError, match="lifecycle files"):
        runner.start_tool(
            NonRootSuArtifactAdapter(),
            NonRootSuArtifactSpec(
                strategy=ExecutionStrategy(
                    lifecycle=ExecutionLifecycle.ATTACHED_PTY,
                    privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
                ),
                su_user="capture",
                su_password="capture-secret",
                remote_path=remote_path,
            ),
            job_id="su-reserved",
    )

    assert not any("chmod 0666" in command for command in session.exec_calls)
    assert session.exec_calls == []
    assert session.removed == []


def test_attached_runner_su_login_shell_exits_after_tool_finishes() -> None:
    channel = FakeAttachedChannel(b"Password: ")
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-login-exit")
    status = runner.wait(handle, timeout=1.0)

    tool_payloads = [payload for payload in channel.sent if b"tcpdump -i eth0 " in payload]
    assert not tool_payloads
    assert channel.command.startswith("env LC_ALL=C LANG=C su - root -c ")
    assert "tcpdump -i eth0 " in channel.command
    assert status.state is JobState.EXITED


def test_attached_remote_output_dir_artifacts_are_removed_after_collect(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = attached_sudo_spec()
    spec = TcpdumpSpec(
        interface=spec.interface,
        packet_count=spec.packet_count,
        remote_output_dir="/tmp/recording/RCD",
        strategy=spec.strategy,
        sudo=spec.sudo,
    )
    adapter = TcpdumpAdapter()

    handle = runner.start_tool(adapter, spec, job_id="remote-output-cleanup")
    result = runner.stop_and_collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)

    assert result.exit_code == 0
    assert "rm -f -- /tmp/recording/RCD/capture.pcap" in session.exec_calls


def test_attached_remote_output_dir_cleanup_uses_start_adapter_when_omitted(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = attached_sudo_spec()
    spec = TcpdumpSpec(
        interface=spec.interface,
        packet_count=spec.packet_count,
        remote_output_dir="/tmp/recording/RCD",
        strategy=spec.strategy,
        sudo=spec.sudo,
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="remote-output-cleanup-default")
    result = runner.stop_and_collect(handle, local_dir=tmp_path)

    assert result.exit_code == 0
    assert "rm -f -- /tmp/recording/RCD/capture.pcap" in session.exec_calls


def test_attached_runner_cleanup_removes_remote_output_dir_after_deferred_collect(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = attached_sudo_spec()
    spec = TcpdumpSpec(
        interface=spec.interface,
        packet_count=spec.packet_count,
        remote_output_dir="/tmp/recording/RCD",
        strategy=spec.strategy,
        sudo=spec.sudo,
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="remote-output-deferred-cleanup")
    result = runner.stop_and_collect(handle, local_dir=tmp_path, cleanup_on_success=False)

    assert result.exit_code == 0
    assert "rm -f -- /tmp/recording/RCD/capture.pcap" not in session.exec_calls

    runner.cleanup(handle)

    assert "rm -f -- /tmp/recording/RCD/capture.pcap" in session.exec_calls
    assert "/tmp/wirestride/remote-output-deferred-cleanup" in session.removed


def test_attached_unbounded_capture_uses_default_download_budget_by_default(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        allow_unbounded_capture=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec)
    runner.stop_and_collect(handle, local_dir=tmp_path)

    limits = session.download_kwargs[-1]["artifact_limits"]
    assert isinstance(limits, ArtifactLimits)
    assert limits.max_file_bytes is not None


def test_attached_collect_uses_explicit_unbounded_download_budget(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(
        session,
        artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=None),
    )
    spec = TcpdumpSpec(
        interface="eth0",
        allow_unbounded_capture=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec)
    runner.stop_and_collect(handle, local_dir=tmp_path)

    limits = session.download_kwargs[-1]["artifact_limits"]
    assert limits.max_files is None
    assert limits.max_file_bytes is None
    assert limits.max_total_bytes is None


def test_attached_unbounded_capture_respects_explicit_download_budget(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    limits = ArtifactLimits(max_files=2, max_file_bytes=5, max_total_bytes=9)
    runner = AttachedRunner(session, artifact_limits=limits)
    spec = TcpdumpSpec(
        interface="eth0",
        allow_unbounded_capture=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec)
    runner.stop_and_collect(handle, local_dir=tmp_path)

    assert session.download_kwargs[-1]["artifact_limits"] is limits


def test_attached_collect_forwards_transfer_limits(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    transfer_limits = TransferLimits(max_bytes_per_second=2048)
    runner = AttachedRunner(session, transfer_limits=transfer_limits)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec)
    runner.stop_and_collect(handle, local_dir=tmp_path)

    assert session.download_kwargs[-1]["transfer_limits"] is transfer_limits


def test_attached_collect_omits_unset_transfer_limits(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec)
    runner.stop_and_collect(handle, local_dir=tmp_path)

    assert "transfer_limits" not in session.download_kwargs[-1]


def test_attached_collect_forwards_explicit_unlimited_transfer_limits(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    transfer_limits = TransferLimits()
    runner = AttachedRunner(session, transfer_limits=transfer_limits)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec)
    runner.stop_and_collect(handle, local_dir=tmp_path)

    assert session.download_kwargs[-1]["transfer_limits"] is transfer_limits


def test_attached_unbounded_capture_respects_explicit_default_download_budget(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session, artifact_limits=ArtifactLimits())
    spec = TcpdumpSpec(
        interface="eth0",
        allow_unbounded_capture=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec)
    runner.stop_and_collect(handle, local_dir=tmp_path)

    limits = session.download_kwargs[-1]["artifact_limits"]
    assert limits == ArtifactLimits()
    assert limits.max_file_bytes is not None


def test_attached_unbounded_capture_respects_explicit_default_limits_singleton(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session, artifact_limits=DEFAULT_ARTIFACT_LIMITS)
    spec = TcpdumpSpec(
        interface="eth0",
        allow_unbounded_capture=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec)
    runner.stop_and_collect(handle, local_dir=tmp_path)

    assert session.download_kwargs[-1]["artifact_limits"] is DEFAULT_ARTIFACT_LIMITS


def test_attached_su_login_collects_without_non_pty_su_staging(tmp_path: Path) -> None:
    channel = FakeAttachedChannel(b"Password: ", exit_on_command=True)
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    handle = runner.start_tool(TcpdumpAdapter(), spec, job_id="su-stage")
    result = runner.stop_and_collect(handle, local_dir=tmp_path, adapter=TcpdumpAdapter(), spec=spec)

    artifacts, _ = session.download_calls[-1]
    assert result.exit_code == 0
    assert artifacts[0].remote_path is not None
    assert artifacts[0].remote_path.startswith("/tmp/wirestride/su-stage/staged_")
    assert artifacts[0].remote_path.endswith("_0_capture/capture.pcap")
    managed_job_dir = stable_remote_internal_name(
        "/tmp/wirestride/su-stage",
        fallback="job",
        field_name="capture workdir",
    )
    assert any(f"/tmp/wirestride-captures/{managed_job_dir}/tcpdump" in command for command in session.exec_calls)
    assert any("_0_capture" in command for command in session.exec_calls)


def test_attached_collect_uses_start_manifest_when_handle_manifest_is_forged(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)

    handle = runner.start_command(
        CommandSpec(
            argv=("echo", "hello"),
            expected_artifacts=(
                ArtifactSpec(name="capture", remote_path="/tmp/recording/expected.pcap"),
            ),
        ),
        job_id="forged-manifest",
    )
    runner.stop(handle)
    runner.wait(handle, timeout=1.0)
    forged = replace(
        handle,
        artifact_manifest=(ArtifactSpec(name="capture", remote_path="/tmp/secret/capture.pcap"),),
    )

    runner.collect(forged, local_dir=tmp_path)

    artifacts, _ = session.download_calls[-1]
    assert artifacts == (
        ArtifactSpec(name="capture", remote_path="/tmp/recording/expected.pcap"),
    )


def test_attached_collect_uses_start_spec_for_trusted_cleanup(tmp_path: Path) -> None:
    SpecRecordingCleanupAdapter.cleanup_remote_dirs = []
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    adapter = SpecRecordingCleanupAdapter()
    original_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/original",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )
    forged_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/forged",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    handle = runner.start_tool(adapter, original_spec, job_id="trusted-cleanup")
    runner.stop(handle)
    runner.wait(handle, timeout=1.0)
    runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=forged_spec)

    assert SpecRecordingCleanupAdapter.cleanup_remote_dirs == ["/tmp/original"]


def test_attached_collect_uses_start_strategy_not_forged_collect_spec(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    start_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )
    forged_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )
    adapter = TcpdumpAdapter()
    handle = runner.start_tool(adapter, start_spec, job_id="retained-attached-collect")
    runner.stop(handle)
    runner.wait(handle, timeout=1.0)

    runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=forged_spec, cleanup_on_success=False)

    artifacts, _ = session.download_calls[-1]
    assert artifacts[0].remote_path == "/tmp/wirestride/retained-attached-collect/capture.pcap"
    assert all("/staged/" not in command for command in session.exec_calls)
    assert all("sudo -n sh -c" not in command for command in session.exec_calls)


def test_attached_collect_rejects_handle_with_swapped_session(tmp_path: Path) -> None:
    route = make_route()
    first_session = FakeSession(route, [FakeAttachedChannel()])
    second_session = FakeSession(route, [FakeAttachedChannel()])
    first_runner = AttachedRunner(first_session)
    second_runner = AttachedRunner(second_session)
    handle = first_runner.start_tool(TcpdumpAdapter(), attached_sudo_spec(), job_id="swapped-session")
    first_runner.stop(handle)
    first_runner.wait(handle, timeout=1.0)
    handle._session = second_session

    with pytest.raises(ResumeContextError, match="original session"):
        second_runner.collect(handle, local_dir=tmp_path)

    assert second_session.download_calls == []


def test_attached_collect_rejects_forged_route(tmp_path: Path) -> None:
    route = make_route()
    session = FakeSession(route, [FakeAttachedChannel()])
    runner = AttachedRunner(session)
    handle = runner.start_tool(TcpdumpAdapter(), attached_sudo_spec(), job_id="forged-route")
    runner.stop(handle)
    runner.wait(handle, timeout=1.0)
    forged = replace(handle, route=make_route("other-target"))

    with pytest.raises(ResumeContextError, match="different route"):
        runner.collect(forged, local_dir=tmp_path)

    assert session.download_calls == []


def test_attached_collect_stages_adapter_managed_artifacts_for_sudo_command_only(tmp_path: Path) -> None:
    StagingAdapter.prepared = []
    StagingAdapter.staged = []
    StagingAdapter.cleaned = []
    route = make_route()
    session = FakeSession(route, [FakeAttachedChannel()])
    runner = AttachedRunner(session)
    spec = StagingSpec(
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        )
    )
    handle = runner.start_tool(StagingAdapter(), spec, job_id="stage-direct")
    runner.stop(handle)
    runner.wait(handle, timeout=1.0)

    runner.collect(handle, local_dir=tmp_path, cleanup_on_success=False)

    assert StagingAdapter.staged == ["/tmp/wirestride/stage-direct"]
    assert session.download_calls[0][0] == (
        ArtifactSpec(name="capture", remote_path="/tmp/wirestride/stage-direct/staged.pcap"),
    )


def test_attached_cleanup_rejects_running_worker_without_removing_workdir() -> None:
    route = make_route()
    channel = FakeAttachedChannel(exit_on_ctrl_c=False)
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    handle = runner.start_command(CommandSpec(argv=("sleep", "30")), job_id="running-cleanup")

    with pytest.raises(JobStateError, match="still running"):
        runner.cleanup(handle)

    assert session.removed == []
    runner.stop(handle)
    channel.exit_ready = True
    runner.wait(handle, timeout=1.0)


def test_attached_start_failure_cleans_adapter_artifacts_after_prepare() -> None:
    StagingAdapter.prepared = []
    StagingAdapter.staged = []
    StagingAdapter.cleaned = []
    route = make_route()
    session = FakeSession(route, [])
    session.connected_route = FailingConnectedRoute(route)
    runner = AttachedRunner(session)
    spec = StagingSpec(
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        )
    )

    with pytest.raises(InteractiveLaunchError):
        runner.start_tool(StagingAdapter(), spec, job_id="launch-fails", preflight=False)

    assert StagingAdapter.prepared == ["/tmp/wirestride/launch-fails"]
    assert StagingAdapter.cleaned == ["/tmp/wirestride/launch-fails"]
    assert session.removed == ["/tmp/wirestride/launch-fails"]


def test_attached_start_failure_preserves_remote_output_dir_artifacts_after_prepare() -> None:
    route = make_route()
    session = FakeSession(route, [])
    session.connected_route = FailingConnectedRoute(route)
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    with pytest.raises(InteractiveLaunchError):
        runner.start_tool(TcpdumpAdapter(), spec, job_id="remote-output-launch-fails", preflight=False)

    assert "rm -f -- /tmp/recording/RCD/capture.pcap" not in session.exec_calls
    assert session.removed == ["/tmp/wirestride/remote-output-launch-fails"]


def test_attached_start_failure_surfaces_cleanup_errors_after_tcpdump_prepare() -> None:
    route = make_route()
    session = FakeSession(route, [])
    session.connected_route = FailingConnectedRoute(route)
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        rotation_file_count=2,
        output_filename="ROT-%Y%m%d-%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )

    with pytest.raises(RuntimeError, match="rollback cleanup was incomplete") as exc_info:
        runner.start_tool(
            FailingStartFailureCleanupTcpdumpAdapter(),
            spec,
            job_id="managed-rotation-launch-fails",
            preflight=False,
        )

    assert isinstance(exc_info.value.__cause__, InteractiveLaunchError)
    assert "start-failure cleanup failed" in str(exc_info.value)
    assert session.removed == ["/tmp/wirestride/managed-rotation-launch-fails"]


def test_attached_start_failure_during_tcpdump_prepare_surfaces_cleanup_errors() -> None:
    route = make_route()
    session = ManagedCapturePrepareFailingSession(route, [])
    runner = AttachedRunner(session)
    spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        rotation_file_count=2,
        output_filename="ROT-%Y%m%d-%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )

    with pytest.raises(RuntimeError, match="rollback cleanup was incomplete") as exc_info:
        runner.start_tool(
            FailingAfterStartFailureCleanupTcpdumpAdapter(),
            spec,
            job_id="managed-rotation-prepare-fails",
            preflight=False,
        )

    managed_job_dir = stable_remote_internal_name(
        "/tmp/wirestride/managed-rotation-prepare-fails",
        fallback="job",
        field_name="capture workdir",
    )
    assert any(
        f"rm -rf -- /tmp/wirestride-captures/{managed_job_dir}/tcpdump" in command
        for command in session.exec_calls
    )
    assert "managed capture cleanup failed" in str(exc_info.value)
    assert isinstance(exc_info.value.__cause__, RuntimeError)
    assert "managed capture prepare failed" in str(exc_info.value.__cause__)
    assert session.removed == ["/tmp/wirestride/managed-rotation-prepare-fails"]


def test_attached_start_failure_during_dumpcap_prepare_cleans_managed_output_dir() -> None:
    route = make_route()
    session = ManagedCapturePrepareFailingSession(route, [])
    runner = AttachedRunner(session)
    spec = DumpcapSpec(
        interfaces=("eth0",),
        rotation_file_size_mb=1,
        rotation_file_count=2,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )

    with pytest.raises(RuntimeError, match="managed capture prepare failed"):
        runner.start_tool(
            DumpcapAdapter(),
            spec,
            job_id="dumpcap-rotation-prepare-fails",
            preflight=False,
        )

    managed_job_dir = stable_remote_internal_name(
        "/tmp/wirestride/dumpcap-rotation-prepare-fails",
        fallback="job",
        field_name="remote workdir",
    )
    assert any(
        f"rm -rf -- /tmp/wirestride-captures/{managed_job_dir}/dumpcap" in command
        for command in session.exec_calls
    )
    assert any(
        f"rmdir -- /tmp/wirestride-captures/{managed_job_dir}" in command
        for command in session.exec_calls
    )
    assert session.removed == ["/tmp/wirestride/dumpcap-rotation-prepare-fails"]


def test_attached_start_failure_after_channel_open_closes_channel_and_cleans_artifacts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    StagingAdapter.prepared = []
    StagingAdapter.staged = []
    StagingAdapter.cleaned = []
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = StagingSpec(
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        )
    )
    original_start = threading.Thread.start

    def fail_attached_worker_start(thread: threading.Thread) -> None:
        if thread.name.startswith("wirestride-attached-start-fails"):
            raise RuntimeError("thread start failed")
        original_start(thread)

    monkeypatch.setattr(threading.Thread, "start", fail_attached_worker_start)

    with pytest.raises(RuntimeError, match="thread start failed"):
        runner.start_tool(StagingAdapter(), spec, job_id="start-fails", preflight=False)

    assert channel.closed is True
    assert StagingAdapter.prepared == ["/tmp/wirestride/start-fails"]
    assert StagingAdapter.cleaned == ["/tmp/wirestride/start-fails"]
    assert session.removed == ["/tmp/wirestride/start-fails"]


def test_attached_start_failure_after_channel_open_reports_channel_close_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    StagingAdapter.prepared = []
    StagingAdapter.staged = []
    StagingAdapter.cleaned = []
    channel = CloseFailingChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    spec = StagingSpec(
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        )
    )
    original_start = threading.Thread.start

    def fail_attached_worker_start(thread: threading.Thread) -> None:
        if thread.name.startswith("wirestride-attached-start-close-fails"):
            raise RuntimeError("thread start failed with TOKEN=secret-value")
        original_start(thread)

    monkeypatch.setattr(threading.Thread, "start", fail_attached_worker_start)

    with pytest.raises(RuntimeError, match="channel close failed") as exc_info:
        runner.start_tool(StagingAdapter(), spec, job_id="start-close-fails", preflight=False)

    assert "TOKEN" not in str(exc_info.value)
    assert channel.closed is True
    assert StagingAdapter.cleaned == ["/tmp/wirestride/start-close-fails"]
    assert session.removed == ["/tmp/wirestride/start-close-fails"]


def test_attached_launch_error_does_not_echo_sensitive_command() -> None:
    route = make_route()
    session = FakeSession(route, [])
    session.connected_route = FailingConnectedRoute(route)
    runner = AttachedRunner(session)
    secret = "secret-" + "value"
    env_name = "API_" + "TOKEN"

    with pytest.raises(Exception) as exc_info:
        runner.start_command(
            CommandSpec(argv=("echo", secret), env={env_name: secret}),
            job_id="launch-secret",
        )

    message = str(exc_info.value)
    formatted = "".join(traceback.format_exception(exc_info.value))
    assert secret not in message
    assert env_name not in message
    assert exc_info.value.__cause__ is None
    assert secret not in formatted
    assert env_name not in formatted


def test_attached_handle_repr_and_thread_name_do_not_expose_rendered_command() -> None:
    route = make_route()
    channel = FakeAttachedChannel(exit_on_ctrl_c=False)
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)

    handle = runner.start_command(
        CommandSpec(argv=("echo", "secret-value"), env={"API_TOKEN": "secret-value"}),
        job_id="repr-secret",
    )

    assert "secret-value" not in repr(handle)
    assert "API_TOKEN" not in repr(handle)
    assert "secret-value" not in handle._worker.thread.name
    assert "API_TOKEN" not in handle._worker.thread.name
    runner.stop(handle)
    channel.exit_ready = True
    runner.wait(handle, timeout=1.0)


def test_attached_batch_runner_starts_requests_in_parallel_and_returns_label_results(tmp_path: Path) -> None:
    route = make_route()
    first_channel = FakeAttachedChannel()
    second_channel = FakeAttachedChannel()
    session = FakeSession(route, [first_channel, second_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    requests = [
        ExecutionRequest(label="first", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
        ExecutionRequest(label="second", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
    ]

    handle = batch.start(requests)
    time.sleep(0.05)
    assert first_channel.command.startswith("sh -c ")
    assert second_channel.command.startswith("sh -c ")
    assert " tcpdump -i eth0 " in first_channel.command
    assert " tcpdump -i eth0 " in second_channel.command

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0)

    assert isinstance(result, BatchResult)
    assert set(result.results) == {"first", "second"}
    assert result.failures == {}
    assert b"\x03" in first_channel.sent
    assert b"\x03" in second_channel.sent


def test_attached_batch_runner_uses_full_job_id_entropy(monkeypatch, tmp_path: Path) -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    generated_ids = iter(("c" * 32, "b" * 32, "d" * 32))
    monkeypatch.setattr(attached_module, "build_job_id", lambda: next(generated_ids))
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )

    handle = batch.start(
        [
            ExecutionRequest(
                label="alpha",
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("true",)),
            )
        ]
    )

    assert handle.batch_id == "b" * 32
    assert handle.entries[0].handle.job_id == f"alpha-{'c' * 32}"
    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0)
    assert result.failures == {}


@pytest.mark.parametrize("label", ("a" * 224, "界" * 100))
def test_attached_batch_runner_bounds_generated_job_id_to_posix_name_max(
    monkeypatch,
    tmp_path: Path,
    label: str,
) -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    generated_ids = iter(("c" * 32, "b" * 32, "d" * 32))
    monkeypatch.setattr(attached_module, "build_job_id", lambda: next(generated_ids))
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )

    handle = batch.start(
        [
            ExecutionRequest(
                label=label,
                route=route,
                adapter=CommandAdapter(),
                spec=CommandSpec(argv=("true",)),
            )
        ]
    )

    job_id = handle.entries[0].handle.job_id
    assert len(job_id.encode("utf-8")) <= 214
    assert job_id.endswith(f"-{'c' * 32}")
    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0)
    assert result.failures == {}


def test_attached_batch_preflight_rejects_sudo_password_without_remote_preflight() -> None:
    route = make_route()
    session = FakeSession(route, [FakeAttachedChannel()])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    spec = CommandSpec(argv=("true",), sudo=True, sudo_password="secret")

    failures = batch.preflight(
        [ExecutionRequest(label="bad", route=route, adapter=CommandAdapter(), spec=spec)]
    )

    assert failures == {"bad": "attached sudo command execution requires passwordless sudo"}
    assert session.exec_calls == []
    assert session.closed_contexts == 0


def test_attached_batch_start_validates_all_requests_before_starting_any() -> None:
    route = make_route()
    first_channel = FakeAttachedChannel()
    second_channel = FakeAttachedChannel()
    session = FakeSession(route, [first_channel, second_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    requests = [
        ExecutionRequest(label="first", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
        ExecutionRequest(
            label="bad",
            route=route,
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=("true",), sudo=True, sudo_password="secret"),
        ),
    ]

    with pytest.raises(RouteValidationError, match="passwordless sudo"):
        batch.start(requests, preflight=False)

    assert first_channel.command == ""
    assert second_channel.command == ""
    assert session.mkdir_calls == []
    assert session.exec_calls == []
    assert session.closed_contexts == 0


def test_attached_batch_start_validates_non_root_su_handoff_before_starting_any() -> None:
    route = make_route()
    first_channel = FakeAttachedChannel()
    second_channel = FakeAttachedChannel()
    session = FakeSession(route, [first_channel, second_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    requests = [
        ExecutionRequest(label="first", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
        ExecutionRequest(
            label="bad",
            route=route,
            adapter=NonRootSuArtifactAdapter(),
            spec=NonRootSuArtifactSpec(
                strategy=ExecutionStrategy(
                    lifecycle=ExecutionLifecycle.ATTACHED_PTY,
                    privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
                ),
                su_user="capture",
                su_password="capture-secret",
                remote_path="/tmp/external/capture.pcap",
            ),
        ),
    ]

    with pytest.raises(RouteValidationError, match="non-root su artifact handoff"):
        batch.start(requests, preflight=False)

    assert first_channel.command == ""
    assert second_channel.command == ""
    assert session.mkdir_calls == []
    assert session.exec_calls == []
    assert session.closed_contexts == 0


def test_attached_batch_start_remote_preflights_all_requests_before_starting_any() -> None:
    route = make_route()
    first_channel = FakeAttachedChannel()
    second_channel = FakeAttachedChannel()
    session = FakeSession(route, [first_channel, second_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    su_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )
    requests = [
        ExecutionRequest(label="first", route=route, adapter=TcpdumpAdapter(), spec=su_spec),
        ExecutionRequest(
            label="bad",
            route=route,
            adapter=TcpdumpAdapter(),
            spec=su_spec,
        ),
    ]
    session.exec_calls.append("pre-existing")

    def fail_second_preflight(command: str, **kwargs):
        session.exec_calls.append(command)

        class Result:
            exit_code = 1 if len(session.exec_calls) == 3 else 0
            stdout = ""
            stderr = ""

        return Result()

    session.exec = fail_second_preflight

    with pytest.raises(ToolPreflightError, match="password-backed su"):
        batch.start(requests, preflight=True)

    assert first_channel.command == ""
    assert second_channel.command == ""
    assert session.mkdir_calls == []


def test_attached_batch_su_login_preflight_failure_does_not_start_any() -> None:
    route = make_route()
    first_channel = FakeAttachedChannel()
    second_channel = FakeAttachedChannel()
    session = FakeSession(route, [first_channel, second_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    su_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SU_LOGIN_SHELL,
        ),
        sudo=False,
        su_user="root",
        su_password="root-secret",
    )

    def fail_preflight(command: str, **kwargs):
        session.exec_calls.append(command)
        is_su_preflight = 'exec su "$1" -c "$2"' in command

        class Result:
            exit_code = 1 if is_su_preflight else 0
            stdout = ""
            stderr = ""

        return Result()

    session.exec = fail_preflight

    with pytest.raises(ToolPreflightError, match="password-backed su"):
        batch.start(
            [
                ExecutionRequest(label="first", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
                ExecutionRequest(label="bad-su", route=route, adapter=TcpdumpAdapter(), spec=su_spec),
            ]
        )

    assert first_channel.command == ""
    assert second_channel.command == ""
    assert session.mkdir_calls == []


def test_attached_batch_close_contexts_continues_after_context_exit_failure() -> None:
    first_route = make_route("first")
    second_route = make_route("second")
    first_session = FakeSession(first_route, [FakeAttachedChannel()])
    second_session = FakeSession(second_route, [FakeAttachedChannel()])
    FakeBatchSession.sessions = {first_route: first_session, second_route: second_session}
    FakeBatchSession.exit_failures = {second_route: "second close failed"}

    try:
        with pytest.raises(RuntimeError, match="second close failed"):
            AttachedBatchRunner._close_contexts(
                [
                    FakeBatchSession(first_session.connected_route),
                    FakeBatchSession(second_session.connected_route),
                ]
            )
    finally:
        FakeBatchSession.exit_failures = {}

    assert first_session.closed_contexts == 1
    assert second_session.closed_contexts == 1


def test_attached_batch_closes_connected_route_when_session_construction_fails() -> None:
    route = make_route()
    session = FakeSession(route, [FakeAttachedChannel()])
    FakeBatchConnector.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=ConstructorFailingBatchSession,
    )

    with pytest.raises(RuntimeError, match="session construction failed"):
        batch.start(
            [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())],
            preflight=False,
        )

    assert session.connected_route.closed is True


def test_attached_batch_session_construction_failure_preserves_close_failure() -> None:
    route = make_route()
    session = FakeSession(route, [FakeAttachedChannel()])
    session.connected_route = CloseFailingConnectedRoute(route, [FakeAttachedChannel()])
    FakeBatchConnector.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=ConstructorFailingBatchSession,
    )

    with pytest.raises(RuntimeError) as exc_info:
        batch.start(
            [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())],
            preflight=False,
        )

    assert "session construction failed" in str(exc_info.value)
    assert "connected close failed" in str(exc_info.value)
    assert exc_info.value.__cause__ is not None


def test_attached_runner_rejects_group_writable_script_for_non_root_su_user() -> None:
    adapter = ScriptAdapter()
    spec = ScriptSpec(content="echo secret", su_user="capture", su_password="capture-secret", mode=0o777)
    remote_workdir = "/tmp/wirestride/attached-script-su-writable"
    command = RawCommandSpec(
        argv=("/bin/sh", f"{remote_workdir}/script.sh"),
        env={"WIRESTRIDE_WORKDIR": remote_workdir},
        su_user="capture",
        su_password="capture-secret",
    )

    with pytest.raises(RouteValidationError, match="not group/other writable"):
        AttachedRunner._validate_non_root_su_script_for_start(
            adapter,
            spec,
            command,
            target_user="hopper",
        )


def test_attached_batch_stop_honors_reverse_entry_order() -> None:
    RecordingStopOrderAttachedRunner.stop_order = []
    OrderedStopChannel.stop_order = []
    route = make_route()
    first_channel = OrderedStopChannel("first")
    second_channel = OrderedStopChannel("second")
    session = FakeSession(route, [first_channel, second_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
        attached_runner_cls=RecordingStopOrderAttachedRunner,
    )
    handle = batch.start(
        [
            ExecutionRequest(label="first", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
            ExecutionRequest(label="second", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
        ]
    )

    failures = batch.stop(handle, entry_order="reverse")
    wait_failures = batch.wait(handle, timeout=1.0, entry_order="reverse")

    assert failures == {}
    assert wait_failures == {}
    assert RecordingStopOrderAttachedRunner.stop_order[0].startswith("second-")
    assert RecordingStopOrderAttachedRunner.stop_order[1].startswith("first-")


def test_attached_batch_stop_and_collect_honors_reverse_collect_order(tmp_path: Path) -> None:
    route = make_route()
    first_channel = FakeAttachedChannel()
    second_channel = FakeAttachedChannel()
    session = FakeSession(route, [first_channel, second_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [
            ExecutionRequest(label="first", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
            ExecutionRequest(label="second", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
        ]
    )

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0, entry_order="reverse")

    assert tuple(result.results) == ("second", "first")
    assert result.failures == {}


def test_attached_batch_collect_uses_trusted_local_dir_when_entry_is_mutated(tmp_path: Path) -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())]
    )
    handle.entries[0].local_dir_name = "../escape"

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0)

    assert result.failures == {}
    assert session.download_calls[-1][1] == tmp_path / "capture"


def test_attached_batch_runner_collects_successful_entries_when_one_wait_fails(tmp_path: Path) -> None:
    route = make_route()
    first_channel = FakeAttachedChannel()
    second_channel = FakeAttachedChannel(exit_on_ctrl_c=False)
    session = FakeSession(route, [first_channel, second_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    requests = [
        ExecutionRequest(label="first", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
        ExecutionRequest(label="second", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
    ]
    handle = batch.start(requests)

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=0.05)

    assert set(result.results) == {"first"}
    assert set(result.failures) == {"second"}
    assert len(session.removed) == 1
    assert session.removed[0].startswith("/tmp/wirestride/first-")


def test_attached_batch_runner_does_not_cleanup_nonzero_results(tmp_path: Path) -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    channel.exit_code = 1
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())]
    )

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0)

    assert result.failures == {}
    assert result.results["capture"].exit_code == 1
    assert session.removed == []


def test_attached_batch_runner_keeps_session_open_when_cleanup_is_deferred(tmp_path: Path) -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())]
    )

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0, cleanup_on_success=False)

    assert result.failures == {}
    assert set(result.results) == {"capture"}
    assert session.closed_contexts == 0

    cleanup_failures = batch.cleanup(handle)

    assert cleanup_failures == {}
    assert session.closed_contexts == 1


def test_attached_batch_cleanup_can_preserve_remote_output_dir_artifacts_and_live_context(tmp_path: Path) -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    spec = attached_sudo_spec()
    spec = TcpdumpSpec(
        interface=spec.interface,
        packet_count=spec.packet_count,
        remote_output_dir="/tmp/recording/RCD",
        strategy=spec.strategy,
        sudo=spec.sudo,
    )
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=spec)]
    )

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0, cleanup_on_success=False)
    cleanup_failures = batch.cleanup(handle, cleanup_artifacts=False)

    assert result.failures == {}
    assert cleanup_failures == {}
    assert "rm -f -- /tmp/recording/RCD/capture.pcap" not in session.exec_calls
    assert len(session.removed) == 1
    assert session.closed_contexts == 0

    final_cleanup_failures = batch.cleanup(handle)

    assert final_cleanup_failures == {}
    assert "rm -f -- /tmp/recording/RCD/capture.pcap" in session.exec_calls
    assert session.closed_contexts == 1


def test_attached_batch_cleanup_does_not_delete_artifacts_for_running_worker() -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    channel = FakeAttachedChannel(exit_on_ctrl_c=False)
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec())]
    )

    cleanup_failures = batch.cleanup(handle)

    assert "still running" in cleanup_failures["capture"]
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert session.removed == []
    batch.stop(handle)
    channel.exit_ready = True
    assert batch.wait(handle, timeout=1.0) == {}


def test_attached_batch_start_failure_can_preserve_remote_output_dir_artifacts() -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    session = FakeSession(route, [FakeAttachedChannel()])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    first_spec = attached_sudo_spec()
    second_spec = attached_sudo_spec()
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
        cleanup_artifacts_on_start_failure=False,
    )

    with pytest.raises(RuntimeError, match="late start adapter failed"):
        batch.start(
            [
                ExecutionRequest(
                    label="first",
                    route=route,
                    adapter=CleanupRecordingAdapter(),
                    spec=first_spec,
                ),
                ExecutionRequest(
                    label="second",
                    route=route,
                    adapter=LateFailingStartAdapter(),
                    spec=second_spec,
                ),
            ]
        )

    assert CleanupRecordingAdapter.cleanup_calls == []
    assert session.removed
    assert session.closed_contexts == 1


def test_attached_batch_start_failure_cleans_managed_rotation_when_full_cleanup_disabled() -> None:
    route = make_route()
    session = FakeSession(route, [FakeAttachedChannel()])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    rotated_spec = TcpdumpSpec(
        interface="eth0",
        rotation_file_duration_seconds=60,
        output_filename="capture-%Y%m%d-%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
        cleanup_artifacts_on_start_failure=False,
    )

    with pytest.raises(RuntimeError, match="late start adapter failed"):
        batch.start(
            [
                ExecutionRequest(
                    label="first",
                    route=route,
                    adapter=TcpdumpAdapter(),
                    spec=rotated_spec,
                ),
                ExecutionRequest(
                    label="second",
                    route=route,
                    adapter=LateFailingStartAdapter(),
                    spec=attached_sudo_spec(),
                ),
            ]
        )

    assert any(
        "rm -rf -- /tmp/wirestride-captures/tmp_wirestride_first-" in command and "/tcpdump" in command
        for command in session.exec_calls
    )
    assert session.removed
    assert session.closed_contexts == 1


def test_attached_batch_runner_respects_forget_on_complete_false(tmp_path: Path) -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())]
    )

    result = batch.stop_and_collect(
        handle,
        local_base_dir=tmp_path,
        timeout=1.0,
        forget_on_complete=False,
    )

    assert result.failures == {}
    assert session.closed_contexts == 0

    cleanup_failures = batch.cleanup(handle)

    assert cleanup_failures == {}
    assert session.closed_contexts == 1


def test_attached_batch_runner_does_not_repeat_cleanup_when_forget_is_false(tmp_path: Path) -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec())]
    )

    result = batch.stop_and_collect(
        handle,
        local_base_dir=tmp_path,
        timeout=1.0,
        forget_on_complete=False,
    )
    cleanup_failures = batch.cleanup(handle)

    assert result.failures == {}
    assert cleanup_failures == {}
    assert len(CleanupRecordingAdapter.cleanup_calls) == 1
    assert session.closed_contexts == 1


def test_attached_batch_cleanup_is_idempotent_after_full_cleanup(tmp_path: Path) -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec())]
    )

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0)
    retry_failures = batch.cleanup(handle)

    assert result.failures == {}
    assert retry_failures == {}
    assert len(CleanupRecordingAdapter.cleanup_calls) == 1
    assert session.closed_contexts == 1


def test_attached_batch_stop_and_collect_skips_wait_for_stop_failures(tmp_path: Path) -> None:
    route = make_route()
    failed_channel = FakeAttachedChannel(exit_on_ctrl_c=False)
    ok_channel = FakeAttachedChannel()
    session = FakeSession(route, [failed_channel, ok_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [
            ExecutionRequest(label="failed", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
            ExecutionRequest(label="ok", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
        ]
    )
    handle.entries[0].handle._session = FakeSession(route, [FakeAttachedChannel()])

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0, cleanup_on_success=False)

    assert "does not match its original session" in result.failures["failed"]
    assert "failed" not in result.results
    assert "ok" in result.results
    assert failed_channel.exit_ready is False
    assert ok_channel.exit_ready is True


def test_attached_batch_stop_and_collect_requires_collect_context_before_ctrl_c(tmp_path: Path) -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())]
    )
    batch._forget_batch(handle.batch_id)

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0)

    assert result.results == {}
    assert "trusted live request context" in result.failures["capture"]
    assert b"\x03" not in channel.sent
    assert channel.exit_ready is False


def test_attached_batch_cleanup_forgets_contexts_after_close_failure(tmp_path: Path) -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec())]
    )
    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0, cleanup_on_success=False)
    FakeBatchSession.exit_failures = {route: "close failed"}

    try:
        cleanup_failures = batch.cleanup(handle)
    finally:
        FakeBatchSession.exit_failures = {}
    retry_failures = batch.cleanup(handle)

    assert result.failures == {}
    assert cleanup_failures == {"context-0": "close failed"}
    assert retry_failures == {}
    assert len(CleanupRecordingAdapter.cleanup_calls) == 1
    assert session.closed_contexts == 2


def test_attached_batch_collect_keeps_contexts_after_close_failure(tmp_path: Path) -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec())]
    )
    batch.stop(handle)
    assert batch.wait(handle, timeout=1.0) == {}
    FakeBatchSession.exit_failures = {route: "close failed"}

    try:
        result = batch.collect(handle, local_base_dir=tmp_path)
    finally:
        FakeBatchSession.exit_failures = {}
    retry_failures = batch.cleanup(handle)

    assert result.failures == {"context-0": "close failed"}
    assert retry_failures == {}
    assert len(CleanupRecordingAdapter.cleanup_calls) == 1
    assert session.closed_contexts == 2


def test_attached_batch_cleanup_claims_context_close() -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    BlockingExitBatchSession.sessions = {route: session}
    BlockingExitBatchSession.exit_failures = {}
    BlockingExitBatchSession.exit_started = threading.Event()
    BlockingExitBatchSession.release_exit = threading.Event()
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=BlockingExitBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec())]
    )
    batch.stop(handle)
    assert batch.wait(handle, timeout=1.0) == {}
    failures: list[dict[str, str]] = []

    def cleanup() -> None:
        failures.append(batch.cleanup(handle))

    first = threading.Thread(target=cleanup)
    second = threading.Thread(target=cleanup)
    first.start()
    assert BlockingExitBatchSession.exit_started.wait(timeout=1.0)
    second.start()
    time.sleep(0.05)
    BlockingExitBatchSession.release_exit.set()
    first.join(timeout=1.0)
    second.join(timeout=1.0)

    assert not first.is_alive()
    assert not second.is_alive()
    assert any(failure == {} for failure in failures)
    busy_failures = [failure for failure in failures if failure]
    assert busy_failures == [{"capture": "context close already in progress"}]
    assert session.closed_contexts == 1


def test_attached_batch_stop_and_collect_filters_missing_context_and_continues(tmp_path: Path) -> None:
    route = make_route()
    missing_channel = FakeAttachedChannel()
    ok_channel = FakeAttachedChannel()
    session = FakeSession(route, [missing_channel, ok_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [
            ExecutionRequest(label="missing", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
            ExecutionRequest(label="ok", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
        ]
    )
    batch._request_registry.pop(batch._request_key(handle, handle.entries[0]))

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0, cleanup_on_success=False)

    assert "trusted live request context" in result.failures["missing"]
    assert set(result.results) == {"ok"}
    assert b"\x03" not in missing_channel.sent
    assert b"\x03" in ok_channel.sent


def test_attached_batch_stop_and_collect_checks_worker_context_before_ctrl_c(tmp_path: Path) -> None:
    route = make_route()
    missing_channel = FakeAttachedChannel()
    ok_channel = FakeAttachedChannel()
    session = FakeSession(route, [missing_channel, ok_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [
            ExecutionRequest(label="missing", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
            ExecutionRequest(label="ok", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec()),
        ]
    )
    handle.entries[0].handle._worker.trusted_context = None

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0, cleanup_on_success=False)

    assert "trusted live start context" in result.failures["missing"]
    assert set(result.results) == {"ok"}
    assert b"\x03" not in missing_channel.sent
    assert b"\x03" in ok_channel.sent


def test_attached_runner_stop_and_collect_requires_context_before_ctrl_c(tmp_path: Path) -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    handle = runner.start_tool(TcpdumpAdapter(), attached_sudo_spec(), job_id="missing-context")
    handle._worker.trusted_context = None

    with pytest.raises(ResumeContextError, match="trusted live start context"):
        runner.stop_and_collect(handle, local_dir=tmp_path)

    assert b"\x03" not in channel.sent
    assert channel.exit_ready is False


def test_attached_batch_cleanup_targets_only_retained_labels_after_partial_cleanup(tmp_path: Path) -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    ok_channel = FakeAttachedChannel()
    failed_channel = FakeAttachedChannel()
    failed_channel.exit_code = 1
    session = FakeSession(route, [ok_channel, failed_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [
            ExecutionRequest(label="ok", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec()),
            ExecutionRequest(
                label="failed",
                route=route,
                adapter=CleanupRecordingAdapter(),
                spec=attached_sudo_spec(),
            ),
        ]
    )

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0)
    cleanup_failures = batch.cleanup(handle)

    assert result.failures == {}
    assert result.results["failed"].exit_code == 1
    assert cleanup_failures == {}
    assert len(CleanupRecordingAdapter.cleanup_calls) == 2
    assert session.closed_contexts == 1


def test_attached_batch_cleanup_subset_keeps_other_retained_labels_live(tmp_path: Path) -> None:
    del tmp_path
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    first_channel = FakeAttachedChannel()
    second_channel = FakeAttachedChannel()
    session = FakeSession(route, [first_channel, second_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [
            ExecutionRequest(label="first", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec()),
            ExecutionRequest(label="second", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec()),
        ]
    )
    subset = AttachedBatchHandle(
        entries=(handle.entries[0],),
        batch_id=handle.batch_id,
        _session_contexts=handle._session_contexts,
    )
    batch.stop(handle)
    assert batch.wait(handle, timeout=1.0) == {}

    first_failures = batch.cleanup(subset)
    second_failures = batch.cleanup(handle)

    assert first_failures == {}
    assert second_failures == {}
    assert len(CleanupRecordingAdapter.cleanup_calls) == 2
    assert session.closed_contexts == 1


def test_attached_runner_cleanup_rejects_handle_outside_runner_workdir() -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    handle = runner.start_tool(TcpdumpAdapter(), attached_sudo_spec(), job_id="cleanup-escape")
    forged = replace(handle, remote_workdir="/tmp/other/cleanup-escape")

    with pytest.raises(ResumeContextError, match="remote_workdir"):
        runner.cleanup(forged)

    assert session.removed == []


def test_attached_runner_cleanup_rejects_forged_in_base_handle() -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    handle = runner.start_tool(TcpdumpAdapter(), attached_sudo_spec(), job_id="owned")
    forged = replace(handle, job_id="victim", remote_workdir="/tmp/wirestride/victim")

    with pytest.raises(ResumeContextError, match="live worker identity"):
        runner.cleanup(forged)

    assert session.removed == []


def test_attached_runner_rejects_handle_from_other_session() -> None:
    route = make_route()
    first_session = FakeSession(route, [FakeAttachedChannel()])
    second_session = FakeSession(route, [FakeAttachedChannel()])
    first_runner = AttachedRunner(first_session)
    second_runner = AttachedRunner(second_session)
    handle = first_runner.start_tool(TcpdumpAdapter(), attached_sudo_spec(), job_id="foreign-session")

    with pytest.raises(ResumeContextError, match="different runner session"):
        second_runner.stop(handle)

    assert first_session.removed == []
    assert second_session.removed == []


def test_attached_runner_cleans_workdir_when_artifact_cleanup_fails(tmp_path: Path) -> None:
    channel = FakeAttachedChannel()
    route = make_route()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)
    adapter = FailingCleanupAdapter()
    spec = attached_sudo_spec()
    handle = runner.start_tool(adapter, spec, job_id="cleanup-fails")

    runner.stop(handle)
    runner.wait(handle, timeout=1.0)
    with pytest.raises(RuntimeError, match="artifact cleanup failed"):
        runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)

    assert "/tmp/wirestride/cleanup-fails" in session.removed


def test_attached_batch_cleanup_removes_workdir_when_artifact_cleanup_fails(tmp_path: Path) -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=FailingCleanupAdapter(), spec=attached_sudo_spec())]
    )

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0, cleanup_on_success=False)
    cleanup_failures = batch.cleanup(handle)

    assert result.failures == {}
    assert cleanup_failures == {"capture": "artifact cleanup failed"}
    assert len(session.removed) == 1
    assert session.removed[0].startswith("/tmp/wirestride/capture-")


def test_attached_batch_forwards_transfer_limits_to_session_and_runner() -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    transfer_limits = TransferLimits(max_bytes_per_second=4096)
    TransferLimitRecordingBatchSession.init_kwargs = []
    TransferLimitRecordingAttachedRunner.init_kwargs = []
    FakeBatchConnector.sessions = {route: session}
    TransferLimitRecordingBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=TransferLimitRecordingBatchSession,
        attached_runner_cls=TransferLimitRecordingAttachedRunner,
        transfer_limits=transfer_limits,
    )

    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())],
        preflight=False,
    )

    assert len(handle.entries) == 1
    assert TransferLimitRecordingBatchSession.init_kwargs == [{"transfer_limits": transfer_limits}]
    assert TransferLimitRecordingAttachedRunner.init_kwargs == [
        {"remote_base_dir": "/tmp/wirestride", "transfer_limits": transfer_limits}
    ]


def test_attached_batch_omits_unset_transfer_limits_from_session_and_runner() -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    TransferLimitRecordingBatchSession.init_kwargs = []
    TransferLimitRecordingAttachedRunner.init_kwargs = []
    FakeBatchConnector.sessions = {route: session}
    TransferLimitRecordingBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=TransferLimitRecordingBatchSession,
        attached_runner_cls=TransferLimitRecordingAttachedRunner,
    )

    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())],
        preflight=False,
    )

    assert len(handle.entries) == 1
    assert TransferLimitRecordingBatchSession.init_kwargs == [{}]
    assert TransferLimitRecordingAttachedRunner.init_kwargs == [{"remote_base_dir": "/tmp/wirestride"}]


def test_attached_batch_forwards_explicit_unlimited_transfer_limits_to_session_and_runner() -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    transfer_limits = TransferLimits()
    TransferLimitRecordingBatchSession.init_kwargs = []
    TransferLimitRecordingAttachedRunner.init_kwargs = []
    FakeBatchConnector.sessions = {route: session}
    TransferLimitRecordingBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=TransferLimitRecordingBatchSession,
        attached_runner_cls=TransferLimitRecordingAttachedRunner,
        transfer_limits=transfer_limits,
    )

    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())],
        preflight=False,
    )

    assert len(handle.entries) == 1
    assert TransferLimitRecordingBatchSession.init_kwargs == [{"transfer_limits": transfer_limits}]
    assert TransferLimitRecordingAttachedRunner.init_kwargs == [
        {"remote_base_dir": "/tmp/wirestride", "transfer_limits": transfer_limits}
    ]


def test_attached_batch_forwards_transfer_limits_to_lifecycle_runner(tmp_path: Path) -> None:
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    transfer_limits = TransferLimits(max_bytes_per_second=4096)
    TransferLimitRecordingAttachedRunner.init_kwargs = []
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
        attached_runner_cls=TransferLimitRecordingAttachedRunner,
        transfer_limits=transfer_limits,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())],
        preflight=False,
    )

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0)

    assert result.failures == {}
    assert len(TransferLimitRecordingAttachedRunner.init_kwargs) > 1
    assert all(
        kwargs == {"remote_base_dir": "/tmp/wirestride", "transfer_limits": transfer_limits}
        for kwargs in TransferLimitRecordingAttachedRunner.init_kwargs
    )


def test_attached_batch_runner_uses_custom_runner_for_lifecycle_after_start(tmp_path: Path) -> None:
    RecordingAttachedRunner.stop_calls = 0
    RecordingAttachedRunner.wait_calls = 0
    RecordingAttachedRunner.collect_calls = 0
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
        attached_runner_cls=RecordingAttachedRunner,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())]
    )

    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=1.0)

    assert result.failures == {}
    assert RecordingAttachedRunner.stop_calls == 1
    assert RecordingAttachedRunner.wait_calls == 1
    assert RecordingAttachedRunner.collect_calls == 1


def test_attached_batch_start_rollback_invokes_adapter_cleanup() -> None:
    route = make_route()
    first_channel = FakeAttachedChannel()
    session = FakeSession(route, [first_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/recording/RCD",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    with pytest.raises(RuntimeError, match="start adapter failed"):
        batch.start(
            [
                ExecutionRequest(label="started", route=route, adapter=TcpdumpAdapter(), spec=spec),
                ExecutionRequest(label="failed", route=route, adapter=FailingStartAdapter(), spec=attached_sudo_spec()),
            ]
    )

    assert "rm -f -- /tmp/recording/RCD/capture.pcap" in session.exec_calls
    assert any(path.startswith("/tmp/wirestride/started-") for path in session.removed)


def test_attached_batch_start_rollback_uses_reverse_entry_order() -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    first_channel = FakeAttachedChannel()
    second_channel = FakeAttachedChannel()
    session = FakeSession(route, [first_channel, second_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )

    with pytest.raises(RuntimeError, match="late start adapter failed"):
        batch.start(
            [
                ExecutionRequest(
                    label="first",
                    route=route,
                    adapter=CleanupRecordingAdapter(),
                    spec=attached_sudo_spec(),
                ),
                ExecutionRequest(
                    label="second",
                    route=route,
                    adapter=CleanupRecordingAdapter(),
                    spec=attached_sudo_spec(),
                ),
                ExecutionRequest(
                    label="failed",
                    route=route,
                    adapter=LateFailingStartAdapter(),
                    spec=attached_sudo_spec(),
                ),
            ]
        )

    cleanup_labels = [
        "second" if remote_workdir.startswith("/tmp/wirestride/second-") else "first"
        for remote_workdir in CleanupRecordingAdapter.cleanup_calls
    ]
    assert cleanup_labels == ["second", "first"]


class ExitAfterCloseChannel(FakeAttachedChannel):
    def __init__(self) -> None:
        super().__init__(exit_on_ctrl_c=False)

    def close(self) -> None:
        super().close()
        self.exit_ready = True


class CloseFailingChannel(FakeAttachedChannel):
    def exec_command(self, command: str) -> None:
        super().exec_command(command)
        self.exit_ready = True

    def close(self) -> None:
        super().close()
        raise RuntimeError("channel close failed")


class PtyFailingCloseFailingChannel(FakeAttachedChannel):
    def get_pty(self) -> None:
        super().get_pty()
        raise RuntimeError("pty failed with TOKEN=secret-value")

    def close(self) -> None:
        super().close()
        raise RuntimeError("close failed with TOKEN=secret-value")


class StuckCloseFailingChannel(FakeAttachedChannel):
    def __init__(self) -> None:
        super().__init__(exit_on_ctrl_c=False)

    def close(self) -> None:
        super().close()
        self.exit_ready = True
        raise RuntimeError("forced close failed")


def test_attached_worker_records_channel_close_failure() -> None:
    route = make_route()
    channel = CloseFailingChannel(exit_on_command=True)
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)

    handle = runner.start_command(CommandSpec(argv=("true",)), job_id="close-failure")

    with pytest.raises(JobStateError, match="channel close failed"):
        runner.wait(handle, timeout=1.0)
    assert channel.closed is True


def test_attached_open_pty_failure_preserves_sanitized_launch_error_when_channel_close_fails() -> None:
    route = make_route()
    channel = PtyFailingCloseFailingChannel()
    session = FakeSession(route, [channel])
    runner = AttachedRunner(session)

    with pytest.raises(InteractiveLaunchError) as exc_info:
        runner.start_command(CommandSpec(argv=("true",)), job_id="pty-close-failure", preflight=False)

    assert str(exc_info.value) == "failed to launch attached command; channel close failed"
    assert "TOKEN" not in str(exc_info.value)
    assert channel.closed is True
    assert session.removed == ["/tmp/wirestride/pty-close-failure"]


def test_attached_batch_start_rollback_continues_after_forced_channel_close_failure() -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    channel = StuckCloseFailingChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )

    with pytest.raises(RuntimeError, match="cleanup was incomplete"):
        batch.start(
            [
                ExecutionRequest(
                    label="started",
                    route=route,
                    adapter=CleanupRecordingAdapter(),
                    spec=attached_sudo_spec(),
                ),
                ExecutionRequest(
                    label="failed",
                    route=route,
                    adapter=LateFailingStartAdapter(),
                    spec=attached_sudo_spec(),
                ),
            ],
            preflight=False,
        )

    assert channel.closed is True
    assert CleanupRecordingAdapter.cleanup_calls
    assert any(path.startswith("/tmp/wirestride/started-") for path in session.removed)
    assert session.closed_contexts == 1


def test_attached_batch_start_rollback_joins_after_forced_channel_close() -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    first_channel = ExitAfterCloseChannel()
    session = FakeSession(route, [first_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )

    with pytest.raises(RuntimeError, match="late start adapter failed"):
        batch.start(
            [
                ExecutionRequest(
                    label="started",
                    route=route,
                    adapter=CleanupRecordingAdapter(),
                    spec=attached_sudo_spec(),
                ),
                ExecutionRequest(
                    label="failed",
                    route=route,
                    adapter=LateFailingStartAdapter(),
                    spec=attached_sudo_spec(),
                ),
            ]
        )

    assert first_channel.closed is True
    assert CleanupRecordingAdapter.cleanup_calls
    assert any(path.startswith("/tmp/wirestride/started-") for path in session.removed)


def test_attached_batch_start_surfaces_rollback_cleanup_failures() -> None:
    route = make_route()
    first_channel = FakeAttachedChannel()
    session = FakeSession(route, [first_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )

    with pytest.raises(RuntimeError, match="cleanup was incomplete") as exc_info:
        batch.start(
            [
                ExecutionRequest(
                    label="started",
                    route=route,
                    adapter=FailingCleanupAdapter(),
                    spec=attached_sudo_spec(),
                ),
                ExecutionRequest(
                    label="failed",
                    route=route,
                    adapter=LateFailingStartAdapter(),
                    spec=attached_sudo_spec(),
                ),
            ]
        )

    assert "start error:" in str(exc_info.value)
    assert "started: artifact cleanup failed" in str(exc_info.value)
    assert any(path.startswith("/tmp/wirestride/started-") for path in session.removed)


def test_attached_batch_start_surfaces_rollback_context_close_failures() -> None:
    route = make_route()
    first_channel = FakeAttachedChannel()
    session = FakeSession(route, [first_channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    FakeBatchSession.exit_failures = {route: "session close failed"}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )

    try:
        with pytest.raises(RuntimeError, match="cleanup was incomplete") as exc_info:
            batch.start(
                [
                    ExecutionRequest(
                        label="started",
                        route=route,
                        adapter=CleanupRecordingAdapter(),
                        spec=attached_sudo_spec(),
                    ),
                    ExecutionRequest(
                        label="failed",
                        route=route,
                        adapter=LateFailingStartAdapter(),
                        spec=attached_sudo_spec(),
                    ),
                ]
            )
    finally:
        FakeBatchSession.exit_failures = {}

    assert "context-0: session close failed" in str(exc_info.value)
    assert session.closed_contexts == 1


def test_attached_batch_cleanup_validates_handle_before_adapter_cleanup() -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec())]
    )
    handle.entries[0].handle.remote_workdir = "/tmp/other/capture"

    cleanup_failures = batch.cleanup(handle)

    assert "remote_workdir" in cleanup_failures["capture"]
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert session.removed == []


def test_attached_batch_cleanup_uses_original_request_context() -> None:
    SpecRecordingCleanupAdapter.cleanup_remote_dirs = []
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    original_spec = TcpdumpSpec(
        interface="eth0",
        packet_count=1,
        remote_output_dir="/tmp/original",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=SpecRecordingCleanupAdapter(), spec=original_spec)]
    )
    handle.entries[0].request = ExecutionRequest(
        label="capture",
        route=route,
        adapter=SpecRecordingCleanupAdapter(),
        spec=TcpdumpSpec(
            interface="eth0",
            packet_count=1,
            remote_output_dir="/tmp/forged",
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.ATTACHED_PTY,
                privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
            ),
            sudo=True,
        ),
    )
    batch.stop(handle)
    assert batch.wait(handle, timeout=1.0) == {}

    cleanup_failures = batch.cleanup(handle)

    assert cleanup_failures == {}
    assert SpecRecordingCleanupAdapter.cleanup_remote_dirs == ["/tmp/original"]


def test_attached_batch_cleanup_claims_entries_before_side_effects() -> None:
    SlowCleanupAdapter.cleanup_calls = []
    SlowCleanupAdapter.cleanup_started = threading.Event()
    SlowCleanupAdapter.release_cleanup = threading.Event()
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=SlowCleanupAdapter(), spec=attached_sudo_spec())]
    )
    batch.stop(handle)
    assert batch.wait(handle, timeout=1.0) == {}
    failures: list[dict[str, str]] = []

    def cleanup() -> None:
        failures.append(batch.cleanup(handle))

    first = threading.Thread(target=cleanup)
    second = threading.Thread(target=cleanup)
    first.start()
    assert SlowCleanupAdapter.cleanup_started.wait(timeout=1.0)
    second.start()
    time.sleep(0.05)
    SlowCleanupAdapter.release_cleanup.set()
    first.join(timeout=1.0)
    second.join(timeout=1.0)

    assert not first.is_alive()
    assert not second.is_alive()
    assert any(failure == {} for failure in failures)
    busy_failures = [failure for failure in failures if failure]
    assert busy_failures == [{"capture": "cleanup already in progress"}]
    assert len(SlowCleanupAdapter.cleanup_calls) == 1


def test_attached_batch_full_cleanup_reports_busy_during_preserve_artifact_cleanup() -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    SlowRemoveSession.remove_started = threading.Event()
    SlowRemoveSession.release_remove = threading.Event()
    route = make_route()
    channel = FakeAttachedChannel()
    session = SlowRemoveSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec())]
    )
    batch.stop(handle)
    assert batch.wait(handle, timeout=1.0) == {}
    preserve_failures: list[dict[str, str]] = []

    def preserve_artifacts_cleanup() -> None:
        preserve_failures.append(batch.cleanup(handle, cleanup_artifacts=False))

    preserve_thread = threading.Thread(target=preserve_artifacts_cleanup)
    preserve_thread.start()
    assert SlowRemoveSession.remove_started.wait(timeout=1.0)

    full_cleanup_failures = batch.cleanup(handle, cleanup_artifacts=True)

    SlowRemoveSession.release_remove.set()
    preserve_thread.join(timeout=1.0)

    assert not preserve_thread.is_alive()
    assert preserve_failures == [{}]
    assert full_cleanup_failures == {"capture": "cleanup already in progress"}
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert session.closed_contexts == 0

    retry_failures = batch.cleanup(handle, cleanup_artifacts=True)

    assert retry_failures == {}
    assert len(CleanupRecordingAdapter.cleanup_calls) == 1
    assert session.closed_contexts == 1


def test_attached_batch_finalize_preserves_artifacts_but_closes_context() -> None:
    CleanupRecordingAdapter.cleanup_calls = []
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec())]
    )
    batch.stop(handle)
    assert batch.wait(handle, timeout=1.0) == {}

    cleanup_failures = batch.cleanup(handle, cleanup_artifacts=False, finalize=True)

    assert cleanup_failures == {}
    assert CleanupRecordingAdapter.cleanup_calls == []
    assert len(session.removed) == 1
    assert session.closed_contexts == 1


def test_attached_batch_cleanup_reports_context_close_in_progress() -> None:
    BlockingExitBatchSession.exit_started = threading.Event()
    BlockingExitBatchSession.release_exit = threading.Event()
    FakeBatchSession.exit_failures = {}
    BlockingExitBatchSession.exit_failures = {}
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    BlockingExitBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=BlockingExitBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec())]
    )
    batch.stop(handle)
    assert batch.wait(handle, timeout=1.0) == {}
    failures: list[dict[str, str]] = []

    def cleanup() -> None:
        failures.append(batch.cleanup(handle, cleanup_artifacts=False, finalize=True))

    first = threading.Thread(target=cleanup)
    first.start()
    assert BlockingExitBatchSession.exit_started.wait(timeout=1.0)

    second_failures = batch.cleanup(handle, cleanup_artifacts=False, finalize=True)

    BlockingExitBatchSession.release_exit.set()
    first.join(timeout=1.0)

    assert not first.is_alive()
    assert second_failures == {"capture": "context close already in progress"}
    assert failures == [{}]
    assert session.closed_contexts == 1


def test_attached_batch_cleanup_reports_context_close_busy_even_if_first_close_fails() -> None:
    BlockingExitBatchSession.exit_started = threading.Event()
    BlockingExitBatchSession.release_exit = threading.Event()
    route = make_route()
    channel = FakeAttachedChannel()
    session = FakeSession(route, [channel])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    BlockingExitBatchSession.sessions = {route: session}
    FakeBatchSession.exit_failures = {}
    BlockingExitBatchSession.exit_failures = {route: "close failed"}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=BlockingExitBatchSession,
    )
    handle = batch.start(
        [ExecutionRequest(label="capture", route=route, adapter=CleanupRecordingAdapter(), spec=attached_sudo_spec())]
    )
    batch.stop(handle)
    assert batch.wait(handle, timeout=1.0) == {}
    failures: list[dict[str, str]] = []

    def cleanup() -> None:
        failures.append(batch.cleanup(handle, cleanup_artifacts=False, finalize=True))

    first = threading.Thread(target=cleanup)
    try:
        first.start()
        assert BlockingExitBatchSession.exit_started.wait(timeout=1.0)

        second_failures = batch.cleanup(handle, cleanup_artifacts=False, finalize=True)

        BlockingExitBatchSession.release_exit.set()
        first.join(timeout=1.0)
    finally:
        FakeBatchSession.exit_failures = {}
        BlockingExitBatchSession.exit_failures = {}

    assert not first.is_alive()
    assert second_failures == {"capture": "context close already in progress"}
    assert failures == [{"context-0": "close failed"}]
    assert session.closed_contexts == 1


def test_attached_batch_runner_preflight_returns_label_failures() -> None:
    route = make_route()
    session = FakeSession(route, [])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    spec = attached_sudo_spec()
    requests = [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=spec)]

    failures = batch.preflight(requests)

    assert failures == {}
    assert session.exec_calls == ["sudo -n -- tcpdump --version >/dev/null 2>&1"]


def test_attached_batch_runner_preflight_returns_context_close_failures() -> None:
    route = make_route()
    session = FakeSession(route, [])
    FakeBatchConnector.sessions = {route: session}
    FakeBatchSession.sessions = {route: session}
    FakeBatchSession.exit_failures = {route: "close failed"}
    batch = AttachedBatchRunner(
        connector_cls=FakeBatchConnector,
        session_cls=FakeBatchSession,
    )
    requests = [ExecutionRequest(label="capture", route=route, adapter=TcpdumpAdapter(), spec=attached_sudo_spec())]

    try:
        failures = batch.preflight(requests)
    finally:
        FakeBatchSession.exit_failures = {}

    assert "session close failed: context-0: close failed" in failures["capture"]


@pytest.mark.parametrize("phase", ["staging", "download"])
@pytest.mark.parametrize("cleanup_on_success", [True, False])
def test_attached_collect_rejects_normalized_success_after_artifact_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, phase: str, cleanup_on_success: bool,
) -> None:
    class InterruptAwareAdapter(TcpdumpAdapter):
        def parse_result(self, spec, handle, result):
            assert result.exit_code == 130
            return replace(result, exit_code=0)

    channel = FakeAttachedChannel()
    channel.exit_code = 130
    session = FakeSession(make_route(), [channel])
    runner = AttachedRunner(session)
    adapter = InterruptAwareAdapter()
    handle = runner.start_tool(adapter, attached_sudo_spec(), job_id="interrupt")

    def fail_transfer(*args, **kwargs):
        raise OSError(28, "private transfer details")

    with monkeypatch.context() as patch:
        if phase == "staging":
            patch.setattr(adapter, "stage_artifacts", fail_transfer)
        else:
            patch.setattr(session, "download_artifacts", fail_transfer)
        with pytest.raises(JobStateError, match=f"artifact {phase} failed") as exc:
            runner.stop_and_collect(handle, local_dir=tmp_path, cleanup_on_success=cleanup_on_success)

    assert "private" not in str(exc.value)
    assert exc.value.__context__ is None
    assert session.removed == []
    result = runner.collect(handle, local_dir=tmp_path)
    assert result.exit_code == 0
    assert result.downloaded_artifacts == {"capture": (tmp_path / "capture.pcap",)}
    assert session.removed == [handle.remote_workdir]
