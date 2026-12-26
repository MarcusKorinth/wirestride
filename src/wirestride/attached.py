"""Attached PTY execution lifecycle."""

from __future__ import annotations

import posixpath
import queue
import threading
import time
from collections import OrderedDict
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from threading import RLock
from typing import Any, Literal

from wirestride._handle_validation import validate_job_handle_for_runner
from wirestride.errors import (
    InteractiveLaunchError,
    JobStateError,
    RemoteCommandError,
    RemoteStateError,
    ResumeContextError,
    RouteValidationError,
)
from wirestride.models import (
    ArtifactLimits,
    ArtifactSpec,
    BatchResult,
    CommandSpec,
    ExecutionLifecycle,
    ExecutionRequest,
    ExecutionStrategy,
    JobHandle,
    JobResult,
    JobState,
    JobStatus,
    PrivilegeStrategy,
    RouteSpec,
    StopSignal,
    TransferLimits,
)
from wirestride.route import RouteConnector
from wirestride.session import DEFAULT_ARTIFACT_LIMITS, DEFAULT_TRANSFER_LIMITS, RemoteSession
from wirestride.tools.base import CommandAdapter, ToolAdapter, _PreflightSkippedAdapter, _skip_adapter_preflight
from wirestride.tools.script import ScriptAdapter
from wirestride.utils import (
    DEFAULT_MAX_LOG_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_TRANSCRIPT_BYTES,
    DEFAULT_OPERATION_TIMEOUT,
    DEFAULT_TRANSFER_IDLE_TIMEOUT,
    MAX_GENERATED_JOB_ID_BYTES,
    bounded_safe_name,
    build_job_id,
    call_with_optional_kwargs,
    env_assignment_argv,
    normalize_local_artifact_name,
    normalize_timeout_seconds,
    safe_name,
    shell_join,
    supports_explicit_keyword,
    validate_remote_base_dir,
    validate_remote_leaf_name,
)

EntryOrder = Literal["as_started", "reverse"]

_ETX = b"\x03"
_CONTROL_POLL_SECONDS = 0.01


@contextmanager
def _rollback_step(original: BaseException, errors: dict[str, str], label: str) -> Iterator[None]:
    """Keep unwinding after secondary failures while preserving the original interrupt."""
    try:
        yield
    except BaseException as error:
        if isinstance(original, Exception):
            if not isinstance(error, Exception):
                raise
            errors[label] = str(error)


@dataclass
class AttachedHandle:
    """Live-only handle for a PTY-owned remote command."""

    job_id: str
    route: RouteSpec
    tool: str
    remote_workdir: str
    command: str = field(repr=False, compare=False)
    stop_signal: StopSignal
    artifact_manifest: tuple[ArtifactSpec, ...]
    _worker: _AttachedWorker = field(repr=False, compare=False)
    _session: Any = field(repr=False, compare=False)
    _owner_token: str = field(repr=False, compare=False)

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        del include_secrets
        raise ResumeContextError("attached handles are live-only and cannot be serialized")

    def to_resume_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return self.to_dict(include_secrets=include_secrets)


@dataclass(frozen=True)
class _AttachedHandleValidationView:
    job_id: str
    remote_workdir: str
    pid_path: str
    child_pid_path: str
    exit_path: str
    stdout_path: str
    stderr_path: str
    identity_path: str
    payload_path: str


@dataclass(frozen=True)
class _AttachedTrustedContext:
    adapter: ToolAdapter
    spec: object
    artifact_manifest: tuple[ArtifactSpec, ...]
    session: Any


@dataclass(frozen=True)
class _AttachedStartPlan:
    adapter: ToolAdapter
    strategy: ExecutionStrategy | None
    job_id: str
    remote_workdir: str
    command: CommandSpec
    artifact_manifest: tuple[ArtifactSpec, ...]
    launch_command: str
    su_tool_command: str | None
    send_su_password_immediately: bool = False


def _attached_handle_validation_view(handle: AttachedHandle) -> _AttachedHandleValidationView:
    return _AttachedHandleValidationView(
        job_id=handle.job_id,
        remote_workdir=handle.remote_workdir,
        pid_path=f"{handle.remote_workdir}/job.pid",
        child_pid_path=f"{handle.remote_workdir}/child.pid",
        exit_path=f"{handle.remote_workdir}/job.exit",
        stdout_path=f"{handle.remote_workdir}/stdout.log",
        stderr_path=f"{handle.remote_workdir}/stderr.log",
        identity_path=f"{handle.remote_workdir}/job.identity",
        payload_path=f"{handle.remote_workdir}/payload.sh",
    )


@dataclass
class AttachedExecutionHandle:
    """Live batch entry for a labeled attached request."""

    label: str
    handle: AttachedHandle
    local_dir_name: str
    request: ExecutionRequest = field(repr=False, compare=False)
    _request: ExecutionRequest = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "local_dir_name",
            normalize_local_artifact_name(
                self.local_dir_name,
                fallback=safe_name(self.label),
            ),
        )
        object.__setattr__(self, "_request", self.request)


@dataclass
class AttachedBatchHandle:
    """Live-only batch handle for attached executions."""

    entries: tuple[AttachedExecutionHandle, ...]
    batch_id: str = field(default_factory=build_job_id)
    _session_contexts: tuple[Any, ...] = field(default=(), repr=False, compare=False)

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        del include_secrets
        raise ResumeContextError("attached batch handles are live-only and cannot be serialized")

    def to_resume_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return self.to_dict(include_secrets=include_secrets)


class _AttachedWorker:
    def __init__(
        self,
        channel,
        *,
        job_id: str,
        remote_workdir: str,
        command: str,
        su_password: str | None = None,
        su_tool_command: str | None = None,
        send_su_password_immediately: bool = False,
        secrets: tuple[str, ...] = (),
        max_log_bytes: int | None = DEFAULT_MAX_LOG_BYTES,
    ) -> None:
        self.channel = channel
        self.job_id = job_id
        self.remote_workdir = remote_workdir
        self.command = command
        self.su_password = su_password
        self.su_tool_command = su_tool_command
        self.send_su_password_immediately = send_su_password_immediately
        self.secrets = tuple(secret for secret in secrets if secret)
        self.max_log_bytes = max_log_bytes
        self.owner_token = build_job_id()
        self.controls: queue.Queue[bytes] = queue.Queue()
        self.thread = threading.Thread(
            target=self._run,
            name=f"wirestride-attached-{safe_name(job_id)[:40]}",
            daemon=True,
        )
        self.stdout = bytearray()
        self.stderr = bytearray()
        self._control_stdout_tail = bytearray()
        self._raw_stdout = bytearray()
        self._raw_stderr = bytearray()
        self.exit_code: int | None = None
        self.error: BaseException | None = None
        self._password_sent = False
        self._tool_command_sent = su_tool_command is None
        self._stop_requested = False
        self._state_lock = threading.RLock()
        self.trusted_context: _AttachedTrustedContext | None = None

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        with self._state_lock:
            self._stop_requested = True
        self.controls.put(_ETX)

    def join(self, timeout: float | None) -> bool:
        self.thread.join(timeout)
        return not self.thread.is_alive()

    @property
    def running(self) -> bool:
        return self.thread.is_alive()

    def _run(self) -> None:
        try:
            while True:
                try:
                    self._drain_controls()
                except Exception:
                    if self._capture_exit_if_ready():
                        break
                    raise
                self._drain_output(max_chunks=16)
                if self._capture_exit_if_ready():
                    break
                try:
                    self._drive_su_login()
                except Exception:
                    if self._capture_exit_if_ready():
                        break
                    raise
                if self._capture_exit_if_ready():
                    break
                time.sleep(_CONTROL_POLL_SECONDS)
        except BaseException as exc:  # noqa: BLE001 - worker must retain transport failures for wait/collect
            self.error = exc
        finally:
            close = getattr(self.channel, "close", None)
            if callable(close):
                try:
                    close()
                except BaseException as exc:  # noqa: BLE001 - retain transport close failures for caller inspection
                    if self.error is None:
                        self.error = exc

    def _send_initial_su_password(self) -> None:
        if not self.send_su_password_immediately:
            return
        with self._state_lock:
            if self._stop_requested or self._password_sent:
                return
            if self.su_password is None:
                raise RouteValidationError("SU_LOGIN_SHELL requires su_password")
            payload = self.su_password.encode("utf-8") + b"\n"
        self.channel.sendall(payload)
        with self._state_lock:
            self._password_sent = True

    def _capture_exit_if_ready(self) -> bool:
        if not self.channel.exit_status_ready():
            return False
        self.exit_code = self.channel.recv_exit_status()
        self._drain_output()
        return True

    def _drain_controls(self) -> None:
        while True:
            try:
                payload = self.controls.get_nowait()
            except queue.Empty:
                return
            self.channel.sendall(payload)
            if (
                payload == _ETX
                and self.su_tool_command is not None
                and self._password_sent
                and not self._tool_command_sent
            ):
                self.channel.sendall(b"exit\n")
                self._tool_command_sent = True

    def _drain_output(self, *, max_chunks: int | None = None) -> None:
        chunks = 0
        while self.channel.recv_ready() and (max_chunks is None or chunks < max_chunks):
            payload = self.channel.recv(4096)
            chunks += 1
            self._raw_stdout.extend(payload)
            self._trim_raw_stream(self._raw_stdout)
            self._append_control_tail(payload)
            self._refresh_redacted_output(self.stdout, self._raw_stdout)
        recv_stderr_ready = getattr(self.channel, "recv_stderr_ready", None)
        recv_stderr = getattr(self.channel, "recv_stderr", None)
        if callable(recv_stderr_ready) and callable(recv_stderr):
            chunks = 0
            while recv_stderr_ready() and (max_chunks is None or chunks < max_chunks):
                payload = recv_stderr(4096)
                chunks += 1
                self._raw_stderr.extend(payload)
                self._trim_raw_stream(self._raw_stderr)
                self._refresh_redacted_output(self.stderr, self._raw_stderr)

    def _redact_for_storage(self, payload: bytes) -> bytes:
        secrets = tuple(
            sorted(
                (
                    *self.secrets,
                    *(
                        secret
                        for secret in (self.command, self.su_password, self.su_tool_command)
                        if secret
                    ),
                ),
                key=len,
                reverse=True,
            )
        )
        if not secrets:
            return payload
        redacted = payload
        for value in secrets:
            secret = value.encode("utf-8")
            redacted = redacted.replace(secret, b"[REDACTED]")
        return redacted

    def _append_limited(self, target: bytearray, payload: bytes) -> None:
        if self.max_log_bytes is None:
            target.extend(payload)
            return
        remaining = self.max_log_bytes - len(target)
        if remaining > 0:
            target.extend(payload[:remaining])

    def _refresh_redacted_output(self, target: bytearray, raw_output: bytearray) -> None:
        redacted = self._redact_for_storage(bytes(raw_output))
        if self.max_log_bytes is not None:
            redacted = redacted[: self.max_log_bytes]
        target.clear()
        target.extend(redacted)

    def _append_control_tail(self, payload: bytes) -> None:
        self._control_stdout_tail.extend(payload)
        if len(self._control_stdout_tail) > 8192:
            del self._control_stdout_tail[:-8192]

    def _trim_raw_stream(self, raw_output: bytearray) -> None:
        if self.max_log_bytes is None:
            return
        overlap = max(
            (
                len(secret.encode("utf-8")) - 1
                for secret in (*self.secrets, self.command, self.su_password, self.su_tool_command)
                if secret
            ),
            default=0,
        )
        limit = self.max_log_bytes + max(0, overlap)
        if len(raw_output) > limit:
            del raw_output[limit:]

    def _drive_su_login(self) -> None:
        payload: bytes | None = None
        sent_password = False
        sent_tool_command = False
        with self._state_lock:
            if self._stop_requested:
                return
            transcript = bytes(self._control_stdout_tail).lower()
            if self.su_password is not None and not self._password_sent and b"password" in transcript:
                payload = self.su_password.encode("utf-8") + b"\n"
                sent_password = True
            elif (
                self.su_tool_command is not None
                and self._password_sent
                and not self._tool_command_sent
                and self._looks_like_shell_prompt(bytes(self._control_stdout_tail))
            ):
                command = f'{self.su_tool_command}; rc=$?; exit "$rc"'
                payload = command.encode("utf-8") + b"\n"
                sent_tool_command = True
        if payload is None:
            return

        self.channel.sendall(payload)

        with self._state_lock:
            if sent_password:
                self._password_sent = True
            if sent_tool_command:
                self._tool_command_sent = True

    @staticmethod
    def _looks_like_shell_prompt(output: bytes) -> bool:
        stripped = output.rstrip()
        return stripped.endswith((b"#", b"$"))


def _join_stopping_worker(
    worker: _AttachedWorker,
    original: BaseException,
    errors: dict[str, str],
    label: str,
) -> None:
    with _rollback_step(original, errors, label):
        if worker.join(2.0):
            return
    with _rollback_step(original, errors, label):
        close = getattr(worker.channel, "close", None)
        if callable(close):
            close()
    with _rollback_step(original, errors, label):
        worker.join(2.0)


class AttachedRunner:
    """Run a remote command inside a live PTY and stop it with Ctrl+C."""

    _RESERVED_REMOTE_NAMES = frozenset(
        {
            "runner.sh",
            "payload.sh",
            ".wirestride-private",
            "sudo.password",
            "su.password",
            "job.pid",
            "child.pid",
            "job.identity",
            "stop.signal",
            "job.exit",
            "stdout.log",
            "stderr.log",
        }
    )

    def __init__(
        self,
        session,
        *,
        remote_base_dir: str = "/tmp/wirestride",
        operation_timeout: float | None = DEFAULT_OPERATION_TIMEOUT,
        transfer_idle_timeout: float | None = DEFAULT_TRANSFER_IDLE_TIMEOUT,
        max_log_bytes: int | None = DEFAULT_MAX_LOG_BYTES,
        artifact_limits: ArtifactLimits | None = None,
        transfer_limits: TransferLimits | None = None,
    ) -> None:
        self.session = session
        self.remote_base_dir = validate_remote_base_dir(remote_base_dir)
        self.operation_timeout = operation_timeout
        self.transfer_idle_timeout = transfer_idle_timeout
        self.max_log_bytes = max_log_bytes
        self._artifact_limits_omitted = artifact_limits is None
        self.artifact_limits: ArtifactLimits = (
            DEFAULT_ARTIFACT_LIMITS if artifact_limits is None else artifact_limits
        )
        self._transfer_limits_omitted = transfer_limits is None
        self.transfer_limits: TransferLimits = (
            DEFAULT_TRANSFER_LIMITS if transfer_limits is None else transfer_limits
        )

    def start_command(self, spec: CommandSpec, *, job_id: str | None = None, preflight: bool = True) -> AttachedHandle:
        adapter: ToolAdapter[CommandSpec] = CommandAdapter()
        return self.start_tool(adapter, spec, job_id=job_id, preflight=preflight)

    def start_tool(
        self,
        adapter: ToolAdapter,
        spec,
        *,
        job_id: str | None = None,
        preflight: bool = True,
    ) -> AttachedHandle:
        plan = self._build_start_plan(
            adapter,
            spec,
            raw_job_id=job_id or build_job_id(),
            remote_base_dir=self.remote_base_dir,
            target_user=self.session.target_user,
        )
        if preflight:
            self._preflight(adapter, spec, plan.strategy)
        prepare_attempted = False
        channel = None
        worker = None
        workdir_reserved = False
        self._mkdir(self.remote_base_dir)
        try:
            reservation_command = f"umask 077; {shell_join(['mkdir', '--', plan.remote_workdir])}"
            reservation_result = self._exec(reservation_command)
            if reservation_result.exit_code != 0:
                raise RemoteStateError(
                    f"refusing to start job {plan.job_id}: remote workdir already exists or cannot be reserved"
                )
            workdir_reserved = True
            self._exec(shell_join(["chmod", "0700", "--", plan.remote_workdir]), check=True)
            prepare_attempted = True
            plan.adapter.prepare_remote_assets(self.session, spec, plan.remote_workdir)
            self._prepare_shared_su_workspace(
                plan.adapter,
                spec,
                plan.command,
                plan.remote_workdir,
                plan.artifact_manifest,
            )
            channel = self._open_pty_channel(plan.launch_command)
            worker = _AttachedWorker(
                channel,
                job_id=plan.job_id,
                remote_workdir=plan.remote_workdir,
                command=plan.launch_command,
                su_password=plan.command.su_password,
                su_tool_command=plan.su_tool_command,
                send_su_password_immediately=plan.send_su_password_immediately,
                secrets=self._command_redaction_secrets(plan.command),
                max_log_bytes=self.max_log_bytes,
            )
            handle = AttachedHandle(
                job_id=plan.job_id,
                route=self.session.connected_route.route,
                tool=plan.adapter.tool_name,
                remote_workdir=plan.remote_workdir,
                command=plan.launch_command,
                stop_signal=StopSignal.INT,
                artifact_manifest=plan.artifact_manifest,
                _worker=worker,
                _session=self.session,
                _owner_token=worker.owner_token,
            )
            worker.trusted_context = _AttachedTrustedContext(
                adapter=plan.adapter,
                spec=spec,
                artifact_manifest=plan.artifact_manifest,
                session=self.session,
            )
            worker.start()
            return handle
        except BaseException as exc:
            cleanup_errors: dict[str, str] = {}
            if worker is not None and worker.running:
                with _rollback_step(exc, cleanup_errors, "stop"):
                    worker.stop()
                _join_stopping_worker(worker, exc, cleanup_errors, "channel")
                if worker.running:
                    # Preserve the workspace of a worker that might still be writing.
                    raise
            elif channel is not None:
                close = getattr(channel, "close", None)
                if callable(close):
                    with _rollback_step(exc, cleanup_errors, "channel"):
                        close()
            if prepare_attempted:
                with _rollback_step(exc, cleanup_errors, "artifacts"):
                    plan.adapter.cleanup_start_failure_artifacts(
                        self.session, spec, self._provisional_handle(plan), plan.artifact_manifest,
                    )
            if workdir_reserved:
                with _rollback_step(exc, cleanup_errors, "workdir"):
                    self._remove_tree(plan.remote_workdir)
            close_failed = cleanup_errors.pop("channel", None) is not None
            if cleanup_errors:
                details = "\n".join(cleanup_errors.values())
                raise RuntimeError(
                    "attached start failed and rollback cleanup was incomplete:\n"
                    f"cleanup errors:\n{details}"
                ) from exc
            if close_failed:
                raise RuntimeError("failed to start attached command; channel close failed") from None
            raise

    def status(self, handle: AttachedHandle) -> JobStatus:
        self._validate_handle(handle)
        # A stopped worker has published its final error and exit code.
        running = handle._worker.running
        self._raise_worker_error(handle)
        if running:
            return JobStatus(job_id=handle.job_id, state=JobState.RUNNING)
        if handle._worker.exit_code is None:
            raise JobStateError(f"job {handle.job_id} did not expose an exit code")
        return JobStatus(
            job_id=handle.job_id,
            state=JobState.EXITED,
            exit_code=handle._worker.exit_code,
        )

    def stop(self, handle: AttachedHandle, *, signal: StopSignal | None = None) -> None:
        self._validate_handle(handle)
        chosen_signal = signal or StopSignal.INT
        if chosen_signal is not StopSignal.INT:
            raise RouteValidationError("AttachedRunner.stop currently supports only SIGINT/Ctrl+C")
        if handle._worker.running:
            handle._worker.stop()

    def wait(
        self,
        handle: AttachedHandle,
        *,
        timeout: float | None = 30.0,
        poll_interval: float = 0.25,
    ) -> JobStatus:
        self._validate_handle(handle)
        del poll_interval
        if timeout is not None and timeout < 0:
            raise ValueError("timeout must be non-negative or None")
        handle._worker.join(timeout)
        self._raise_worker_error(handle)
        return self.status(handle)

    def collect(
        self,
        handle: AttachedHandle,
        *,
        local_dir: Path,
        adapter: ToolAdapter | None = None,
        spec=None,
        cleanup_on_success: bool = True,
    ) -> JobResult:
        status = self.status(handle)
        if status.state is JobState.RUNNING:
            raise JobStateError(f"job {handle.job_id} is still running")
        if status.exit_code is None:
            raise JobStateError(f"job {handle.job_id} did not expose an exit code")
        trusted_context = self._trusted_context(handle)
        active_adapter = trusted_context.adapter
        active_spec = trusted_context.spec
        artifact_manifest = trusted_context.artifact_manifest
        # A nonzero exit permits best-effort collection only while the parsed result still reports failure.
        failed_artifact_phase: str | None = None
        if active_adapter is not None and active_adapter.requires_trusted_stage_context(active_spec):
            try:
                staged_manifest = call_with_optional_kwargs(
                    active_adapter.stage_artifacts,
                    self.session,
                    active_spec,
                    handle,
                    optional_kwargs={"timeout": self.transfer_idle_timeout},
                )
            except (RemoteCommandError, OSError):
                if status.exit_code == 0:
                    raise
                failed_artifact_phase = "staging"
                staged_manifest = tuple(artifact_manifest) if isinstance(active_adapter, ScriptAdapter) else ()
            if staged_manifest is not None:
                artifact_manifest = tuple(staged_manifest)
        try:
            downloaded_artifacts = self._download_artifacts(tuple(artifact_manifest), local_dir, spec=active_spec)
        except (RemoteCommandError, OSError):
            if status.exit_code == 0:
                raise
            failed_artifact_phase = "download"
            downloaded_artifacts = {}
        result = JobResult(
            job_id=handle.job_id,
            tool=handle.tool,
            route=handle.route,
            remote_workdir=handle.remote_workdir,
            exit_code=status.exit_code,
            stdout=self._decode_worker_output(handle, handle._worker.stdout),
            stderr=self._decode_worker_output(handle, handle._worker.stderr),
            downloaded_artifacts=downloaded_artifacts,
        )
        if active_adapter is not None:
            result = active_adapter.parse_result(active_spec, handle, result)
        if result.exit_code == 0 and failed_artifact_phase is not None:
            raise JobStateError(f"artifact {failed_artifact_phase} failed for job {handle.job_id!r}")
        if cleanup_on_success and result.exit_code == 0:
            self.cleanup(handle)
        return result

    def stop_and_collect(
        self,
        handle: AttachedHandle,
        *,
        local_dir: Path,
        signal: StopSignal | None = None,
        timeout: float = 30.0,
        poll_interval: float = 0.25,
        adapter: ToolAdapter | None = None,
        spec=None,
        cleanup_on_success: bool = True,
    ) -> JobResult:
        self._trusted_context(handle)
        self.stop(handle, signal=signal)
        status = self.wait(handle, timeout=timeout, poll_interval=poll_interval)
        if status.state is JobState.RUNNING:
            raise JobStateError(f"job {handle.job_id} did not stop before the timeout expired")
        return self.collect(
            handle,
            local_dir=local_dir,
            adapter=adapter,
            spec=spec,
            cleanup_on_success=cleanup_on_success,
        )

    def cleanup(self, handle: AttachedHandle, *, cleanup_artifacts: bool = True) -> None:
        self._validate_handle(handle)
        if handle._worker.running:
            raise JobStateError(f"job {handle.job_id} is still running")
        cleanup_error: Exception | None = None
        try:
            if cleanup_artifacts:
                trusted_context = self._trusted_context(handle)
                trusted_context.adapter.cleanup_artifacts(
                    self.session,
                    trusted_context.spec,
                    handle,
                    trusted_context.artifact_manifest,
                )
        except Exception as exc:
            cleanup_error = exc
        finally:
            self._remove_tree(handle.remote_workdir)
        if cleanup_error is not None:
            raise cleanup_error

    def _open_pty_channel(self, command: str):
        transport = self.session.connected_route.target_client.get_transport()
        if transport is None:
            raise InteractiveLaunchError("failed to launch attached command")
        channel = None
        try:
            channel = transport.open_session()
            channel.get_pty()
            channel.exec_command(command)
            return channel
        except BaseException as exc:
            cleanup_errors: dict[str, str] = {}
            if channel is not None:
                close = getattr(channel, "close", None)
                if callable(close):
                    with _rollback_step(exc, cleanup_errors, "channel"):
                        close()
            if not isinstance(exc, Exception):
                raise
            message = "failed to launch attached command"
            if cleanup_errors:
                message = f"{message}; channel close failed"
            raise InteractiveLaunchError(message) from None

    @staticmethod
    def _build_start_plan(
        adapter: ToolAdapter,
        spec,
        *,
        raw_job_id: str,
        remote_base_dir: str,
        target_user: str,
    ) -> _AttachedStartPlan:
        strategy = AttachedRunner._execution_strategy(spec)
        if strategy is not None and strategy.lifecycle is not ExecutionLifecycle.ATTACHED_PTY:
            raise RouteValidationError("AttachedRunner requires ExecutionLifecycle.ATTACHED_PTY")
        AttachedRunner._validate_strategy_for_start(spec, strategy)
        run_adapter = AttachedRunner._unwrap_adapter(adapter)
        try:
            resolved_job_id = validate_remote_leaf_name(raw_job_id, field_name="job_id")
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        remote_workdir = f"{remote_base_dir}/{resolved_job_id}"
        command = run_adapter.build_command(spec, remote_workdir)
        artifact_manifest = AttachedRunner._manifest_for_handle(run_adapter, spec, remote_workdir, command)
        launch_command, su_tool_command, send_su_password_immediately = AttachedRunner._render_launch_command(
            command,
            strategy,
        )
        AttachedRunner._validate_non_root_su_script_for_start(run_adapter, spec, command, target_user=target_user)
        AttachedRunner._validate_shared_su_workspace_for_start(
            command,
            artifact_manifest,
            remote_workdir,
            target_user=target_user,
        )
        return _AttachedStartPlan(
            adapter=run_adapter,
            strategy=strategy,
            job_id=resolved_job_id,
            remote_workdir=remote_workdir,
            command=command,
            artifact_manifest=artifact_manifest,
            launch_command=launch_command,
            su_tool_command=su_tool_command,
            send_su_password_immediately=send_su_password_immediately,
        )

    @staticmethod
    def _render_launch_command(
        command: CommandSpec,
        strategy: ExecutionStrategy | None,
    ) -> tuple[str, str | None, bool]:
        if strategy is not None and strategy.privilege is PrivilegeStrategy.SU_LOGIN_SHELL:
            if command.sudo:
                raise RouteValidationError("SU_LOGIN_SHELL cannot be combined with sudo=True")
            if command.su_user is None or command.su_password is None:
                raise RouteValidationError("SU_LOGIN_SHELL requires su_user and su_password")
            tool_command = AttachedRunner._render_tool_command(command, include_command_privilege=False)
            su_command = shell_join(["env", "LC_ALL=C", "LANG=C", "su", "-", command.su_user, "-c", tool_command])
            return su_command, None, False
        return AttachedRunner._render_tool_command(command, include_command_privilege=True), None, False

    @staticmethod
    def _render_tool_command(command: CommandSpec, *, include_command_privilege: bool) -> str:
        if command.interaction is not None:
            raise RouteValidationError("attached jobs own the PTY and do not support CommandSpec.interaction")
        if command.sudo_password is not None:
            raise RouteValidationError("attached sudo command execution requires passwordless sudo")
        if command.su_user is not None and include_command_privilege:
            raise RouteValidationError("attached su execution requires PrivilegeStrategy.SU_LOGIN_SHELL")
        argv = list(command.argv)
        if command.env:
            argv = ["env", *env_assignment_argv(command.env), *argv]
        command_line = shell_join(argv)
        umask_applied_in_privilege = False
        if include_command_privilege and command.sudo:
            if command.umask:
                command_line = shell_join(
                    [
                        "sudo",
                        "-n",
                        "--",
                        "sh",
                        "-c",
                        'umask "$1" && shift && exec "$@"',
                        "sh",
                        command.umask,
                        *argv,
                    ]
                )
                umask_applied_in_privilege = True
            else:
                command_line = f"sudo -n -- {command_line}"
        timeout_seconds = normalize_timeout_seconds(command.timeout)
        if timeout_seconds is not None:
            command_line = f"timeout --foreground {shell_join([format(timeout_seconds, '.15g')])} {command_line}"
        if command.umask and not umask_applied_in_privilege:
            command_line = f"umask {shell_join([command.umask])} && {command_line}"
        if command.cwd:
            command_line = f"cd {shell_join([command.cwd])} && {command_line}"
        return command_line

    def _mkdir(self, remote_path: str) -> None:
        self._call_with_optional_timeout(self.session.mkdir, remote_path, timeout=self.operation_timeout)

    def _download_artifacts(self, artifacts: tuple[ArtifactSpec, ...], local_dir: Path, *, spec=None):
        optional_kwargs: dict[str, object] = {
            "artifact_limits": self._effective_artifact_limits(spec),
            "timeout": self.transfer_idle_timeout,
        }
        if not self._transfer_limits_omitted:
            optional_kwargs["transfer_limits"] = self.transfer_limits
        return call_with_optional_kwargs(
            self.session.download_artifacts,
            artifacts,
            local_dir,
            optional_kwargs=optional_kwargs,
        )

    def _effective_artifact_limits(self, spec) -> ArtifactLimits:
        del spec
        return self.artifact_limits

    def _remove_tree(self, remote_path: str) -> None:
        self._call_with_optional_timeout(self.session.remove_tree, remote_path, timeout=self.operation_timeout)

    def _validate_handle(self, handle: AttachedHandle) -> None:
        if handle._session is not self.session:
            raise ResumeContextError(f"attached handle {handle.job_id!r} belongs to a different runner session")
        if handle.route != self.session.connected_route.route:
            raise ResumeContextError(f"attached handle {handle.job_id!r} belongs to a different route")
        validate_job_handle_for_runner(_attached_handle_validation_view(handle), remote_base_dir=self.remote_base_dir)
        if (
            handle._owner_token != handle._worker.owner_token
            or handle.job_id != handle._worker.job_id
            or handle.remote_workdir != handle._worker.remote_workdir
        ):
            raise ResumeContextError(f"attached handle {handle.job_id!r} does not match its live worker identity")
        trusted_context = handle._worker.trusted_context
        if trusted_context is not None and handle._session is not trusted_context.session:
            raise ResumeContextError(f"attached handle {handle.job_id!r} does not match its original session")

    def _trusted_context(self, handle: AttachedHandle) -> _AttachedTrustedContext:
        self._validate_handle(handle)
        trusted_context = handle._worker.trusted_context
        if trusted_context is None:
            raise ResumeContextError(f"attached handle {handle.job_id!r} has no trusted live start context")
        return trusted_context

    def _trusted_artifact_manifest(self, handle: AttachedHandle) -> tuple[ArtifactSpec, ...]:
        return self._trusted_context(handle).artifact_manifest

    @staticmethod
    def _decode_worker_output(handle: AttachedHandle, output: bytearray) -> str:
        text = bytes(output).decode("utf-8", errors="replace")
        su_password = handle._worker.su_password
        if su_password:
            text = text.replace(su_password, "[REDACTED]")
        return text

    def _exec(self, command: str, **kwargs):
        if kwargs.get("timeout") is None:
            kwargs["timeout"] = self.operation_timeout
        return self.session.exec(command, **kwargs)

    def _prepare_shared_su_workspace(
        self,
        adapter: ToolAdapter,
        spec,
        command: CommandSpec,
        remote_workdir: str,
        artifact_manifest: tuple[ArtifactSpec, ...],
    ) -> None:
        if not self._needs_shared_su_workspace(command):
            return
        self._validate_shared_su_artifact_handoffs(artifact_manifest, remote_workdir)
        self._exec(shell_join(["chmod", "0755", "--", self.remote_base_dir]), check=True)
        self._exec(shell_join(["chmod", "0755", "--", remote_workdir]), check=True)

    def _needs_shared_su_workspace(self, command: CommandSpec) -> bool:
        return self._needs_shared_su_workspace_for_target(command, target_user=self.session.target_user)

    @staticmethod
    def _needs_shared_su_workspace_for_target(command: CommandSpec, *, target_user: str) -> bool:
        su_user = command.su_user
        return su_user is not None and su_user not in {target_user, "root"}

    @staticmethod
    def _validate_non_root_su_script_for_start(
        adapter: ToolAdapter,
        spec,
        command: CommandSpec,
        *,
        target_user: str,
    ) -> None:
        if not isinstance(adapter, ScriptAdapter):
            return
        if not AttachedRunner._needs_shared_su_workspace_for_target(command, target_user=target_user):
            return
        if getattr(spec, "mode", 0) & 0o004:
            if not getattr(spec, "mode", 0) & 0o022:
                return
            raise RouteValidationError(
                "non-root su ScriptAdapter execution requires a script mode that is not group/other writable"
            )
        raise RouteValidationError(
            "non-root su ScriptAdapter execution requires a world-readable script mode"
        )

    @classmethod
    def _validate_shared_su_workspace_for_start(
        cls,
        command: CommandSpec,
        artifact_manifest: tuple[ArtifactSpec, ...],
        remote_workdir: str,
        *,
        target_user: str,
    ) -> None:
        if not cls._needs_shared_su_workspace_for_target(command, target_user=target_user):
            return
        cls._validate_shared_su_artifact_handoffs(artifact_manifest, remote_workdir)

    @classmethod
    def _validate_shared_su_artifact_handoffs(
        cls,
        artifact_manifest: tuple[ArtifactSpec, ...],
        remote_workdir: str,
    ) -> None:
        owned_root = posixpath.normpath(remote_workdir.rstrip("/"))
        owned_prefix = f"{owned_root}/"
        has_artifact = False
        for artifact in artifact_manifest:
            remote_path = artifact.remote_path
            remote_glob = artifact.remote_glob
            if remote_path is not None and cls._remote_reference_is_owned(
                remote_path,
                owned_root=owned_root,
                owned_prefix=owned_prefix,
            ):
                cls._validate_shared_su_artifact_handoff_path(remote_path)
                has_artifact = True
                continue
            if remote_glob is not None and cls._remote_reference_is_owned(
                remote_glob,
                owned_root=owned_root,
                owned_prefix=owned_prefix,
            ):
                raise RouteValidationError(
                    "non-root su artifacts inside the runner workdir must use explicit file paths; "
                    "use an external output directory for rotated/glob captures"
                )
            if remote_path is not None or remote_glob is not None:
                has_artifact = True
        if has_artifact:
            raise RouteValidationError(
                "non-root su artifact handoff requires ACL or shared-group support; "
                "use root su, the SSH target user, or an artifact-free command"
            )

    @staticmethod
    def _remote_reference_is_owned(reference: str, *, owned_root: str, owned_prefix: str) -> bool:
        if not reference.startswith("/"):
            return False
        if any(ord(char) < 32 or ord(char) == 127 for char in reference):
            return False
        normalized_reference = posixpath.normpath(reference)
        return normalized_reference == owned_root or normalized_reference.startswith(owned_prefix)

    @classmethod
    def _validate_shared_su_artifact_handoff_path(cls, remote_path: str) -> None:
        raw_parts = tuple(part for part in remote_path.split("/") if part)
        if ".." in raw_parts or any(part in cls._RESERVED_REMOTE_NAMES for part in raw_parts):
            raise RouteValidationError(
                "non-root su artifacts inside the runner workdir must not target runner lifecycle files"
            )
        normalized = posixpath.normpath(remote_path)
        parts = tuple(part for part in normalized.split("/") if part)
        if any(part in cls._RESERVED_REMOTE_NAMES for part in parts):
            raise RouteValidationError(
                "non-root su artifacts inside the runner workdir must not target runner lifecycle files"
            )

    def _provisional_handle(self, plan: _AttachedStartPlan) -> JobHandle:
        private_path = f"{plan.remote_workdir}/.wirestride-private"
        return JobHandle(
            job_id=plan.job_id,
            route=self.session.connected_route.route,
            tool=plan.adapter.tool_name,
            remote_workdir=plan.remote_workdir,
            pid_path=f"{private_path}/job.pid",
            child_pid_path=f"{private_path}/child.pid",
            exit_path=f"{private_path}/job.exit",
            stdout_path=f"{private_path}/stdout.log",
            stderr_path=f"{private_path}/stderr.log",
            stop_signal=StopSignal.INT,
            artifact_manifest=plan.artifact_manifest,
            identity_path=f"{private_path}/job.identity",
            payload_path=f"{plan.remote_workdir}/payload.sh",
        )

    @staticmethod
    def _call_with_optional_timeout(method, *args, timeout: float | None, **kwargs):
        if timeout is None:
            return method(*args, **kwargs)
        return call_with_optional_kwargs(
            method,
            *args,
            required_kwargs=kwargs,
            optional_kwargs={"timeout": timeout},
        )

    @staticmethod
    def _raise_worker_error(handle: AttachedHandle) -> None:
        error = handle._worker.error
        if error is None:
            return
        message = str(error)
        sensitive_values = sorted(
            (
                secret
                for secret in (
                    *handle._worker.secrets,
                    handle._worker.su_password,
                    handle._worker.command,
                    handle._worker.su_tool_command,
                )
                if secret
            ),
            key=len,
            reverse=True,
        )
        for secret in sensitive_values:
            message = message.replace(secret, "[REDACTED]")
        raise JobStateError(f"attached worker for job {handle.job_id!r} failed: {message}") from None

    @staticmethod
    def _command_redaction_secrets(command: CommandSpec) -> tuple[str, ...]:
        return tuple(value for value in command.env.values() if value)

    @staticmethod
    def _execution_strategy(spec) -> ExecutionStrategy | None:
        strategy = getattr(spec, "strategy", None)
        if strategy is not None and not isinstance(strategy, ExecutionStrategy):
            return ExecutionStrategy.from_dict(strategy)
        return strategy

    @staticmethod
    def _validate_strategy_for_start(spec, strategy: ExecutionStrategy | None) -> None:
        del strategy
        if getattr(spec, "sudo_password", None) is not None:
            raise RouteValidationError("attached sudo command execution requires passwordless sudo")

    def _preflight(self, adapter: ToolAdapter, spec, strategy: ExecutionStrategy | None) -> None:
        del strategy
        adapter.preflight(self.session, spec)

    @staticmethod
    def _manifest_for_handle(
        adapter: ToolAdapter,
        spec,
        remote_workdir: str,
        command: CommandSpec,
    ) -> tuple[ArtifactSpec, ...]:
        if command.expected_artifacts:
            return tuple(command.expected_artifacts)
        return tuple(adapter.artifact_manifest(spec, remote_workdir))

    @staticmethod
    def _unwrap_adapter(adapter: ToolAdapter) -> ToolAdapter:
        if isinstance(adapter, _PreflightSkippedAdapter):
            return adapter.wrapped
        return adapter


class AttachedBatchRunner:
    """Start and collect many attached PTY jobs while keeping sessions live."""

    def __init__(
        self,
        *,
        remote_base_dir: str = "/tmp/wirestride",
        connector_cls=RouteConnector,
        session_cls=RemoteSession,
        attached_runner_cls=AttachedRunner,
        operation_timeout: float | None = DEFAULT_OPERATION_TIMEOUT,
        transfer_idle_timeout: float | None = DEFAULT_TRANSFER_IDLE_TIMEOUT,
        max_output_bytes: int | None = DEFAULT_MAX_OUTPUT_BYTES,
        max_transcript_bytes: int | None = DEFAULT_MAX_TRANSCRIPT_BYTES,
        max_log_bytes: int | None = DEFAULT_MAX_LOG_BYTES,
        artifact_limits: ArtifactLimits | None = None,
        transfer_limits: TransferLimits | None = None,
        cleanup_artifacts_on_start_failure: bool = True,
    ) -> None:
        self.remote_base_dir = validate_remote_base_dir(remote_base_dir)
        self.connector_cls = connector_cls
        self.session_cls = session_cls
        self.attached_runner_cls = attached_runner_cls
        self.operation_timeout = operation_timeout
        self.transfer_idle_timeout = transfer_idle_timeout
        self.max_output_bytes = max_output_bytes
        self.max_transcript_bytes = max_transcript_bytes
        self.max_log_bytes = max_log_bytes
        self._artifact_limits_omitted = artifact_limits is None
        self.artifact_limits: ArtifactLimits = (
            DEFAULT_ARTIFACT_LIMITS if artifact_limits is None else artifact_limits
        )
        self._transfer_limits_omitted = transfer_limits is None
        self.transfer_limits: TransferLimits = (
            DEFAULT_TRANSFER_LIMITS if transfer_limits is None else transfer_limits
        )
        self.cleanup_artifacts_on_start_failure = cleanup_artifacts_on_start_failure
        self._request_registry: dict[tuple[str, str, str], ExecutionRequest] = {}
        self._local_dir_registry: dict[tuple[str, str, str], str] = {}
        self._cleaned_registry: dict[str, set[str]] = {}
        self._cleaning_registry: dict[str, set[str]] = {}
        self._closing_registry: set[str] = set()
        self._request_registry_lock = RLock()

    def preflight(self, requests: tuple[ExecutionRequest, ...] | list[ExecutionRequest]) -> dict[str, str]:
        requests_tuple = tuple(requests)
        failures: dict[str, str] = {}
        valid_requests: list[ExecutionRequest] = []
        for request in requests_tuple:
            try:
                AttachedRunner._build_start_plan(
                    request.adapter,
                    request.spec,
                    raw_job_id=f"{safe_name(request.label)}-preflight",
                    remote_base_dir=self.remote_base_dir,
                    target_user=request.route.target.user,
                )
            except Exception as exc:
                failures[request.label] = str(exc)
            else:
                valid_requests.append(request)
        for route, route_requests in self._group_requests(tuple(valid_requests)).items():
            contexts: list[Any] = []
            try:
                session = self._open_live_session(route, contexts)
                runner = self._make_attached_runner(session)
                for request in route_requests:
                    try:
                        plan = AttachedRunner._build_start_plan(
                            request.adapter,
                            request.spec,
                            raw_job_id=f"{safe_name(request.label)}-preflight",
                            remote_base_dir=self.remote_base_dir,
                            target_user=request.route.target.user,
                        )
                        runner._preflight(request.adapter, request.spec, plan.strategy)
                    except Exception as exc:
                        failures[request.label] = str(exc)
            except Exception as exc:
                for request in route_requests:
                    failures[request.label] = str(exc)
            finally:
                close_failures = self._close_contexts(contexts, raise_on_error=False)
                if close_failures:
                    close_details = "; ".join(
                        f"{label}: {message}" for label, message in close_failures.items()
                    )
                    for request in route_requests:
                        existing = failures.get(request.label)
                        failures[request.label] = (
                            f"{existing}; session close failed: {close_details}"
                            if existing
                            else f"session close failed: {close_details}"
                        )
        return failures

    def start(
        self,
        requests: tuple[ExecutionRequest, ...] | list[ExecutionRequest],
        *,
        preflight: bool = True,
    ) -> AttachedBatchHandle:
        requests_tuple = tuple(requests)
        grouped = self._group_requests(requests_tuple)
        local_dir_names = self._build_local_dir_names(requests_tuple)
        job_ids: dict[str, str] = {}
        for request in requests_tuple:
            unique_id = build_job_id()
            label_prefix = bounded_safe_name(
                request.label,
                max_bytes=MAX_GENERATED_JOB_ID_BYTES - len(unique_id.encode("utf-8")) - 1,
            )
            job_ids[request.label] = f"{label_prefix}-{unique_id}"
        for request in requests_tuple:
            AttachedRunner._build_start_plan(
                request.adapter,
                request.spec,
                raw_job_id=job_ids[request.label],
                remote_base_dir=self.remote_base_dir,
                target_user=request.route.target.user,
            )
        batch_id = build_job_id()
        started: list[tuple[ExecutionRequest, AttachedHandle]] = []
        batch_handle: AttachedBatchHandle | None = None
        session_contexts: list[Any] = []
        route_runners: list[tuple[list[ExecutionRequest], AttachedRunner]] = []
        try:
            for route, route_requests in grouped.items():
                session = self._open_live_session(route, session_contexts)
                runner = self._make_attached_runner(session)
                route_runners.append((route_requests, runner))

            if preflight:
                for route_requests, runner in route_runners:
                    for request in route_requests:
                        plan = AttachedRunner._build_start_plan(
                            request.adapter,
                            request.spec,
                            raw_job_id=job_ids[request.label],
                            remote_base_dir=self.remote_base_dir,
                            target_user=request.route.target.user,
                        )
                        runner._preflight(request.adapter, request.spec, plan.strategy)

            for route_requests, runner in route_runners:
                for request in route_requests:
                    job_id = job_ids[request.label]
                    adapter = request.adapter

                    def restore_adapter() -> None:
                        return None

                    if not supports_explicit_keyword(runner.start_tool, "preflight"):
                        adapter, restore_adapter = _skip_adapter_preflight(adapter)
                    try:
                        handle = call_with_optional_kwargs(
                            runner.start_tool,
                            adapter,
                            request.spec,
                            required_kwargs={"job_id": job_id},
                            optional_kwargs={"preflight": False},
                        )
                        # Take ownership before adapter restoration or entry construction can fail.
                        started.append((request, handle))
                    finally:
                        restore_adapter()
            batch_handle = AttachedBatchHandle(
                entries=tuple(
                    AttachedExecutionHandle(
                        label=request.label,
                        handle=handle,
                        local_dir_name=local_dir_names[request.label],
                        request=request,
                    )
                    for request, handle in started
                ),
                batch_id=batch_id,
                _session_contexts=tuple(session_contexts),
            )
            self._remember_batch_requests(batch_handle)
            return batch_handle
        except BaseException as exc:
            cleanup_failures: dict[str, str] = {}
            if batch_handle is not None:
                with _rollback_step(exc, cleanup_failures, "registry"):
                    self._forget_batch(batch_id)
            for request, handle in reversed(started):
                with _rollback_step(exc, cleanup_failures, request.label):
                    handle._worker.stop()
            for request, handle in reversed(started):
                _join_stopping_worker(handle._worker, exc, cleanup_failures, request.label)
            for request, handle in reversed(started):
                with _rollback_step(exc, cleanup_failures, request.label):
                    runner = self._make_attached_runner_for_handle(handle)
                    runner._validate_handle(handle)
                    if handle._worker.running:
                        raise JobStateError(f"job {handle.job_id} is still running") from exc
                    try:
                        if self.cleanup_artifacts_on_start_failure:
                            cleanup = request.adapter.cleanup_artifacts
                        else:
                            cleanup = request.adapter.cleanup_start_failure_artifacts
                        cleanup(handle._session, request.spec, handle, runner._trusted_artifact_manifest(handle))
                    finally:
                        runner.cleanup(handle, cleanup_artifacts=False)
            for index in reversed(range(len(session_contexts))):
                with _rollback_step(exc, cleanup_failures, f"context-{index}"):
                    session_contexts[index].__exit__(None, None, None)
            if cleanup_failures:
                details = "\n".join(f"{label}: {message}" for label, message in cleanup_failures.items())
                raise RuntimeError(
                    "attached batch start failed and cleanup was incomplete:\n"
                    f"start error: {exc}\n"
                    f"cleanup errors:\n{details}"
                ) from exc
            raise

    def stop(
        self,
        batch_handle: AttachedBatchHandle,
        *,
        entry_order: EntryOrder = "as_started",
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        for entry in self._ordered_entries(batch_handle, entry_order=entry_order):
            try:
                self._make_attached_runner_for_handle(entry.handle).stop(entry.handle)
            except Exception as exc:
                failures[entry.label] = str(exc)
        return failures

    def wait(
        self,
        batch_handle: AttachedBatchHandle,
        *,
        timeout: float = 30.0,
        poll_interval: float = 0.25,
        entry_order: EntryOrder = "as_started",
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        deadline = time.monotonic() + timeout if timeout is not None else None
        for entry in self._ordered_entries(batch_handle, entry_order=entry_order):
            try:
                remaining = None if deadline is None else max(0.0, deadline - time.monotonic())
                status = self._make_attached_runner_for_handle(entry.handle).wait(
                    entry.handle,
                    timeout=remaining,
                    poll_interval=poll_interval,
                )
                if status.state is not JobState.EXITED or status.exit_code is None:
                    raise RuntimeError(f"job {entry.handle.job_id} did not exit before timeout")
            except Exception as exc:
                failures[entry.label] = str(exc)
        return failures

    def collect(
        self,
        batch_handle: AttachedBatchHandle,
        *,
        local_base_dir: Path,
        cleanup_on_success: bool = True,
        forget_on_complete: bool = True,
        entry_order: EntryOrder = "as_started",
    ) -> BatchResult:
        results: dict[str, JobResult] = {}
        failures: dict[str, str] = {}
        ordered_entries = self._ordered_entries(batch_handle, entry_order=entry_order)
        for entry in ordered_entries:
            try:
                request = self._trusted_request(batch_handle, entry)
                result = self._make_attached_runner_for_handle(entry.handle).collect(
                    entry.handle,
                    local_dir=local_base_dir / self._trusted_local_dir_name(batch_handle, entry),
                    adapter=request.adapter,
                    spec=request.spec,
                    cleanup_on_success=False,
                )
                results[entry.label] = result
            except Exception as exc:
                failures[entry.label] = str(exc)
        if cleanup_on_success:
            successful_labels = tuple(label for label, result in results.items() if result.exit_code == 0)
            cleanup_failures = self._cleanup_entries(
                batch_handle,
                labels=successful_labels,
                close_contexts=(
                    forget_on_complete
                    and len(successful_labels) == len(ordered_entries)
                    and not failures
                ),
            )
            entry_cleanup_failures = {
                label: message
                for label, message in cleanup_failures.items()
                if label in successful_labels
            }
            context_close_failed = bool(cleanup_failures) and len(entry_cleanup_failures) != len(cleanup_failures)
            if forget_on_complete and not context_close_failed:
                self._forget_batch_labels(
                    batch_handle.batch_id,
                    tuple(label for label in successful_labels if label not in entry_cleanup_failures),
                )
            failures.update(cleanup_failures)
            for label in cleanup_failures:
                results.pop(label, None)
        return BatchResult(results=results, failures=failures)

    def stop_and_collect(
        self,
        batch_handle: AttachedBatchHandle,
        *,
        local_base_dir: Path,
        timeout: float = 30.0,
        poll_interval: float = 0.25,
        cleanup_on_success: bool = True,
        forget_on_complete: bool = True,
        entry_order: EntryOrder = "as_started",
    ) -> BatchResult:
        failures = self._collect_context_failures(batch_handle, entry_order=entry_order)
        active_handle = self._without_failed_entries(batch_handle, failures)
        failures.update(self.stop(active_handle, entry_order=entry_order))
        wait_handle = self._without_failed_entries(batch_handle, failures)
        wait_failures = self.wait(
            wait_handle,
            timeout=timeout,
            poll_interval=poll_interval,
            entry_order=entry_order,
        )
        for label, message in wait_failures.items():
            failures.setdefault(label, message)
        if not failures:
            return self.collect(
                batch_handle,
                local_base_dir=local_base_dir,
                cleanup_on_success=cleanup_on_success,
                forget_on_complete=forget_on_complete,
                entry_order=entry_order,
            )
        results: dict[str, JobResult] = {}
        for entry in self._ordered_entries(batch_handle, entry_order=entry_order):
            if entry.label in failures:
                continue
            try:
                request = self._trusted_request(batch_handle, entry)
                result = self._make_attached_runner_for_handle(entry.handle).collect(
                    entry.handle,
                    local_dir=local_base_dir / self._trusted_local_dir_name(batch_handle, entry),
                    adapter=request.adapter,
                    spec=request.spec,
                    cleanup_on_success=False,
                )
                results[entry.label] = result
            except Exception as exc:
                failures[entry.label] = str(exc)
        if cleanup_on_success:
            successful_labels = tuple(label for label, result in results.items() if result.exit_code == 0)
            cleanup_failures = self._cleanup_entries(
                batch_handle,
                labels=successful_labels,
                close_contexts=False,
            )
            entry_cleanup_failures = {
                label: message
                for label, message in cleanup_failures.items()
                if label in successful_labels
            }
            context_close_failed = bool(cleanup_failures) and len(entry_cleanup_failures) != len(cleanup_failures)
            if forget_on_complete and not context_close_failed:
                self._forget_batch_labels(
                    batch_handle.batch_id,
                    tuple(label for label in successful_labels if label not in entry_cleanup_failures),
                )
            failures.update(cleanup_failures)
            for label in cleanup_failures:
                results.pop(label, None)
        return BatchResult(results=results, failures=failures)

    def _collect_context_failures(
        self,
        batch_handle: AttachedBatchHandle,
        *,
        entry_order: EntryOrder,
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        for entry in self._ordered_entries(batch_handle, entry_order=entry_order):
            try:
                self._trusted_request(batch_handle, entry)
                self._trusted_local_dir_name(batch_handle, entry)
                self._make_attached_runner_for_handle(entry.handle)._trusted_context(entry.handle)
            except Exception as exc:
                failures[entry.label] = str(exc)
        return failures

    def cleanup(
        self,
        batch_handle: AttachedBatchHandle,
        *,
        cleanup_artifacts: bool = True,
        finalize: bool = False,
    ) -> dict[str, str]:
        retained_labels = self._retained_batch_labels(batch_handle.batch_id)
        if not retained_labels and batch_handle.batch_id not in self._cleaned_registry:
            return {}
        return self._cleanup_entries(
            batch_handle,
            labels=retained_labels or tuple(entry.label for entry in batch_handle.entries),
            close_contexts=True,
            cleanup_artifacts=cleanup_artifacts,
            finalize=finalize,
        )

    def _cleanup_entries(
        self,
        batch_handle: AttachedBatchHandle,
        *,
        labels: tuple[str, ...],
        close_contexts: bool,
        cleanup_artifacts: bool = True,
        finalize: bool = False,
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        selected_labels, busy_labels = self._claim_cleanup_labels(batch_handle.batch_id, labels)
        for label in busy_labels:
            failures[label] = "cleanup already in progress"
        cleaned_now: list[str] = []
        for entry in batch_handle.entries:
            if entry.label not in selected_labels:
                continue
            try:
                runner = self._make_attached_runner_for_handle(entry.handle)
                runner._validate_handle(entry.handle)
                if entry.handle._worker.running:
                    raise JobStateError(f"job {entry.handle.job_id} is still running")
                request = self._trusted_request(batch_handle, entry)
                artifact_manifest = runner._trusted_artifact_manifest(entry.handle)
                try:
                    if cleanup_artifacts:
                        request.adapter.cleanup_artifacts(
                            entry.handle._session,
                            request.spec,
                            entry.handle,
                            artifact_manifest,
                        )
                finally:
                    runner.cleanup(entry.handle, cleanup_artifacts=False)
                if cleanup_artifacts or finalize:
                    cleaned_now.append(entry.label)
            except Exception as exc:
                failures[entry.label] = str(exc)
        self._finish_cleanup_labels(batch_handle.batch_id, selected_labels, tuple(cleaned_now))
        if close_contexts and not failures:
            should_close, close_busy = self._claim_context_close_if_ready(batch_handle.batch_id)
            if should_close:
                close_failures = self._close_contexts(list(batch_handle._session_contexts), raise_on_error=False)
                failures.update(close_failures)
                if not close_failures:
                    self._forget_batch(batch_handle.batch_id)
                else:
                    self._finish_context_close(batch_handle.batch_id)
            elif close_busy:
                for label in labels:
                    failures.setdefault(label, "context close already in progress")
        return failures

    def _remember_batch_requests(self, batch_handle: AttachedBatchHandle) -> None:
        with self._request_registry_lock:
            for entry in batch_handle.entries:
                key = self._request_key(batch_handle, entry)
                self._request_registry[key] = entry._request
                self._local_dir_registry[key] = entry.local_dir_name
            self._cleaned_registry.setdefault(batch_handle.batch_id, set())

    def _forget_batch(self, batch_id: str) -> None:
        with self._request_registry_lock:
            for key in tuple(self._request_registry):
                if key[0] == batch_id:
                    self._request_registry.pop(key, None)
            for key in tuple(self._local_dir_registry):
                if key[0] == batch_id:
                    self._local_dir_registry.pop(key, None)
            self._cleaned_registry.pop(batch_id, None)
            self._cleaning_registry.pop(batch_id, None)
            self._closing_registry.discard(batch_id)

    def _forget_batch_labels(self, batch_id: str, labels: tuple[str, ...]) -> None:
        if not labels:
            return
        label_set = set(labels)
        with self._request_registry_lock:
            for key in tuple(self._request_registry):
                if key[0] == batch_id and key[1] in label_set:
                    self._request_registry.pop(key, None)
            for key in tuple(self._local_dir_registry):
                if key[0] == batch_id and key[1] in label_set:
                    self._local_dir_registry.pop(key, None)
            cleaned_labels = self._cleaned_registry.get(batch_id)
            if cleaned_labels is not None:
                cleaned_labels.difference_update(label_set)
                if not cleaned_labels:
                    self._cleaned_registry.pop(batch_id, None)
            cleaning_labels = self._cleaning_registry.get(batch_id)
            if cleaning_labels is not None:
                cleaning_labels.difference_update(label_set)
                if not cleaning_labels:
                    self._cleaning_registry.pop(batch_id, None)

    def _retained_batch_labels(self, batch_id: str) -> tuple[str, ...]:
        with self._request_registry_lock:
            return tuple({key[1] for key in self._request_registry if key[0] == batch_id})

    def _cleaned_labels(self, batch_id: str) -> set[str]:
        with self._request_registry_lock:
            return set(self._cleaned_registry.get(batch_id, set()))

    def _cleaning_labels(self, batch_id: str) -> set[str]:
        with self._request_registry_lock:
            return set(self._cleaning_registry.get(batch_id, set()))

    def _claim_context_close_if_ready(self, batch_id: str) -> tuple[bool, bool]:
        with self._request_registry_lock:
            retained_labels = {key[1] for key in self._request_registry if key[0] == batch_id}
            cleaned_labels = self._cleaned_registry.get(batch_id, set())
            cleaning_labels = self._cleaning_registry.get(batch_id, set())
            if not retained_labels and batch_id not in self._cleaned_registry:
                return False, False
            if retained_labels - cleaned_labels or cleaning_labels:
                return False, False
            if batch_id in self._closing_registry:
                return False, True
            self._closing_registry.add(batch_id)
            return True, False

    def _finish_context_close(self, batch_id: str) -> None:
        with self._request_registry_lock:
            self._closing_registry.discard(batch_id)

    def _claim_cleanup_labels(self, batch_id: str, labels: tuple[str, ...]) -> tuple[set[str], set[str]]:
        label_set = set(labels)
        if not label_set:
            return set(), set()
        with self._request_registry_lock:
            cleaned_labels = self._cleaned_registry.setdefault(batch_id, set())
            cleaning_labels = self._cleaning_registry.setdefault(batch_id, set())
            busy_labels = label_set & cleaning_labels
            selected_labels = label_set - cleaned_labels - cleaning_labels
            cleaning_labels.update(selected_labels)
            if not cleaning_labels:
                self._cleaning_registry.pop(batch_id, None)
            return selected_labels, busy_labels

    def _finish_cleanup_labels(
        self,
        batch_id: str,
        claimed_labels: set[str],
        cleaned_labels: tuple[str, ...],
    ) -> None:
        if not claimed_labels:
            return
        cleaned_set = set(cleaned_labels)
        with self._request_registry_lock:
            cleaning_labels = self._cleaning_registry.get(batch_id)
            if cleaning_labels is not None:
                cleaning_labels.difference_update(claimed_labels)
                if not cleaning_labels:
                    self._cleaning_registry.pop(batch_id, None)
            if cleaned_set:
                self._cleaned_registry.setdefault(batch_id, set()).update(cleaned_set)

    def _trusted_request(self, batch_handle: AttachedBatchHandle, entry: AttachedExecutionHandle) -> ExecutionRequest:
        key = self._request_key(batch_handle, entry)
        with self._request_registry_lock:
            request = self._request_registry.get(key)
        if request is None:
            raise ResumeContextError(
                f"attached batch entry {entry.label!r} has no trusted live request context; "
                "use the AttachedBatchRunner instance that started the batch"
            )
        return request

    def _trusted_local_dir_name(self, batch_handle: AttachedBatchHandle, entry: AttachedExecutionHandle) -> str:
        key = self._request_key(batch_handle, entry)
        with self._request_registry_lock:
            local_dir_name = self._local_dir_registry.get(key)
        if local_dir_name is None:
            raise ResumeContextError(
                f"attached batch entry {entry.label!r} has no trusted live local directory context"
            )
        return local_dir_name

    @staticmethod
    def _ordered_entries(
        batch_handle: AttachedBatchHandle,
        *,
        entry_order: EntryOrder,
    ) -> tuple[AttachedExecutionHandle, ...]:
        if entry_order == "as_started":
            return tuple(batch_handle.entries)
        if entry_order == "reverse":
            return tuple(reversed(batch_handle.entries))
        raise RouteValidationError("entry_order must be 'as_started' or 'reverse'")

    @staticmethod
    def _without_failed_entries(
        batch_handle: AttachedBatchHandle,
        failures: dict[str, str],
    ) -> AttachedBatchHandle:
        if not failures:
            return batch_handle
        failed_labels = set(failures)
        return AttachedBatchHandle(
            entries=tuple(entry for entry in batch_handle.entries if entry.label not in failed_labels),
            batch_id=batch_handle.batch_id,
            _session_contexts=batch_handle._session_contexts,
        )

    @staticmethod
    def _request_key(batch_handle: AttachedBatchHandle, entry: AttachedExecutionHandle) -> tuple[str, str, str]:
        return batch_handle.batch_id, entry.label, entry.handle._owner_token

    def _open_live_session(self, route: RouteSpec, contexts: list[Any]):
        connected = self.connector_cls(route).connect()
        optional_kwargs: dict[str, Any] = {
            "default_timeout": self.operation_timeout,
            "transfer_idle_timeout": self.transfer_idle_timeout,
            "max_output_bytes": self.max_output_bytes,
            "max_transcript_bytes": self.max_transcript_bytes,
        }
        if not self._artifact_limits_omitted:
            optional_kwargs["artifact_limits"] = self.artifact_limits
        if not self._transfer_limits_omitted:
            optional_kwargs["transfer_limits"] = self.transfer_limits
        try:
            session_context = call_with_optional_kwargs(
                self.session_cls,
                connected,
                optional_kwargs=optional_kwargs,
            )
            session = session_context.__enter__()
        except BaseException as exc:
            cleanup_errors: dict[str, str] = {}
            close = getattr(connected, "close", None)
            if callable(close):
                with _rollback_step(exc, cleanup_errors, "connection"):
                    close()
            if cleanup_errors:
                raise RuntimeError(
                    f"session open failed: {exc}; connected close failed: {cleanup_errors['connection']}"
                ) from exc
            raise
        contexts.append(session_context)
        return session

    def _make_attached_runner(self, session):
        optional_kwargs: dict[str, Any] = {
            "operation_timeout": self.operation_timeout,
            "transfer_idle_timeout": self.transfer_idle_timeout,
            "max_log_bytes": self.max_log_bytes,
        }
        if not self._artifact_limits_omitted:
            optional_kwargs["artifact_limits"] = self.artifact_limits
        if not self._transfer_limits_omitted:
            optional_kwargs["transfer_limits"] = self.transfer_limits
        return call_with_optional_kwargs(
            self.attached_runner_cls,
            session,
            required_kwargs={"remote_base_dir": self.remote_base_dir},
            optional_kwargs=optional_kwargs,
        )

    def _make_attached_runner_for_handle(self, handle: AttachedHandle):
        optional_kwargs: dict[str, Any] = {
            "operation_timeout": self.operation_timeout,
            "transfer_idle_timeout": self.transfer_idle_timeout,
            "max_log_bytes": self.max_log_bytes,
        }
        if not self._artifact_limits_omitted:
            optional_kwargs["artifact_limits"] = self.artifact_limits
        if not self._transfer_limits_omitted:
            optional_kwargs["transfer_limits"] = self.transfer_limits
        return call_with_optional_kwargs(
            self.attached_runner_cls,
            handle._session,
            required_kwargs={"remote_base_dir": self.remote_base_dir},
            optional_kwargs=optional_kwargs,
        )

    @staticmethod
    def _group_requests(requests: tuple[ExecutionRequest, ...]) -> dict[RouteSpec, list[ExecutionRequest]]:
        seen: set[str] = set()
        grouped: OrderedDict[RouteSpec, list[ExecutionRequest]] = OrderedDict()
        for request in requests:
            if request.label in seen:
                raise RouteValidationError(f"duplicate execution request label: {request.label}")
            seen.add(request.label)
            grouped.setdefault(request.route, []).append(request)
        return grouped

    @staticmethod
    def _build_local_dir_names(requests: tuple[ExecutionRequest, ...]) -> dict[str, str]:
        collisions: dict[str, int] = {}
        used_names: set[str] = set()
        local_dir_names: dict[str, str] = {}
        for request in requests:
            base_name = safe_name(request.label)
            candidate = base_name
            count = collisions.get(base_name, 1)
            while candidate in used_names:
                count += 1
                candidate = f"{base_name}-{count}"
            collisions[base_name] = count
            used_names.add(candidate)
            local_dir_names[request.label] = candidate
        return local_dir_names

    @staticmethod
    def _close_contexts(contexts: list[Any], *, raise_on_error: bool = True) -> dict[str, str]:
        failures: dict[str, str] = {}
        for index, context in enumerate(reversed(contexts)):
            exit_method = getattr(context, "__exit__", None)
            if callable(exit_method):
                try:
                    exit_method(None, None, None)
                except Exception as exc:
                    failures[f"context-{len(contexts) - index - 1}"] = str(exc)
        if failures and raise_on_error:
            details = "\n".join(f"{label}: {message}" for label, message in failures.items())
            raise RuntimeError("errors occurred while closing attached batch sessions:\n" + details)
        return failures
