"""Batch orchestration on top of the job runner."""

from __future__ import annotations

import math
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from threading import TIMEOUT_MAX, Condition, Event, Lock, RLock, Thread, current_thread
from typing import Any, Literal

import paramiko

from wirestride._handle_validation import validate_job_handle_for_runner
from wirestride.errors import (
    ConnectionHopError,
    JobIdentityError,
    ResourceLimitError,
    ResumeContextError,
    RouteValidationError,
    UnsupportedSupervisionError,
)
from wirestride.models import (
    ArtifactLimits,
    ArtifactSpec,
    BatchHandle,
    BatchObservation,
    BatchResult,
    CommandSpec,
    DumpcapSpec,
    ExecutionHandle,
    ExecutionRequest,
    JobHandle,
    JobObservation,
    JobState,
    JobStatus,
    ObservationOutcome,
    RecoveryTarget,
    RouteSpec,
    ScriptSpec,
    SupervisionPolicy,
    SupervisionStartStatus,
    TcpdumpSpec,
    TransferLimits,
)
from wirestride.route import RouteConnector
from wirestride.runner import (
    JobRunner,
    _CompletedInterruptedStartCleanup,
    _InterruptedStartCleanup,
    _PlannedHandleHandoff,
    _PlannedHandleRecoveryOwnedError,
)
from wirestride.session import DEFAULT_ARTIFACT_LIMITS, DEFAULT_TRANSFER_LIMITS, RemoteSession
from wirestride.tools.base import CommandAdapter, ToolAdapter, _skip_adapter_preflight
from wirestride.tools.dumpcap import DumpcapAdapter
from wirestride.tools.script import ScriptAdapter
from wirestride.tools.tcpdump import TcpdumpAdapter
from wirestride.utils import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_TRANSCRIPT_BYTES,
    DEFAULT_OPERATION_TIMEOUT,
    DEFAULT_TRANSFER_IDLE_TIMEOUT,
    MAX_GENERATED_JOB_ID_BYTES,
    bounded_safe_name,
    build_job_id,
    call_with_optional_kwargs,
    safe_name,
    supports_explicit_keyword,
    supports_keyword,
    validate_remote_base_dir,
)

SpecSerializer = Callable[..., dict[str, Any]]
SpecDeserializer = Callable[[dict[str, Any]], Any]
AdapterFactory = Callable[[], ToolAdapter]
EntryOrder = Literal["as_started", "reverse"]

_OBSERVATION_MESSAGES = {
    ObservationOutcome.TIMEOUT: "observation timed out",
    ObservationOutcome.CONNECTION_FAILED: "remote route connection failed",
    ObservationOutcome.REMOTE_ERROR: "remote job observation failed",
}
_OBSERVATION_WORKER_REAP_TIMEOUT = 0.05


class _ObservationRouteTask:
    """Track one route probe and its actively cancellable connector."""

    def __init__(
        self,
        route: RouteSpec,
        entries: tuple[ExecutionHandle, ...],
        *,
        started_at: datetime,
        deadline: float | None,
    ) -> None:
        self.route = route
        self.entries = entries
        self.started_at = started_at
        self.deadline = deadline
        self._lock = Lock()
        self._connector: Any | None = None
        self._connector_cancellation_claimed = False
        self._cancelled = False
        self._observations: dict[str, JobObservation] = {}

    def register_connector(self, connector: Any) -> None:
        with self._lock:
            self._connector = connector
            cancelled = self._cancelled
        if cancelled:
            self.cancel_connector(connector)

    def clear_connector(self, connector: Any) -> None:
        with self._lock:
            if self._connector is connector:
                self._connector = None

    def record_observations(self, observations: dict[str, JobObservation]) -> bool:
        with self._lock:
            if self._cancelled:
                return False
            if self.deadline is not None and time.monotonic() >= self.deadline:
                return False
            for label, observation in observations.items():
                self._observations.setdefault(label, observation)
            return True

    def snapshot_observations(self) -> dict[str, JobObservation]:
        with self._lock:
            return dict(self._observations)

    def cancel(self) -> Any | None:
        with self._lock:
            self._cancelled = True
            connector = self._connector
        if connector is not None:
            self._invalidate_observation_lease(connector)
        return connector

    def cancel_connector(self, connector: Any) -> None:
        self._invalidate_observation_lease(connector)
        if self.claim_connector_cancellation(connector):
            self._cancel_connector(connector)

    @staticmethod
    def _invalidate_observation_lease(connector: Any) -> None:
        if isinstance(connector, _BatchObserverSessionLease):
            with suppress(BaseException):
                connector._invalidate_observation_lease()

    def claim_connector_cancellation(self, connector: Any) -> bool:
        with self._lock:
            if self._connector is not connector or self._connector_cancellation_claimed:
                return False
            self._connector_cancellation_claimed = True
            return True

    @staticmethod
    def _cancel_connector(connector: Any) -> None:
        cancel = getattr(connector, "_cancel", getattr(connector, "cancel", None))
        if callable(cancel):
            with suppress(BaseException):
                cancel()


class _ObservationResultCollector:
    """Bounded, atomically closeable result sink for one observation call."""

    def __init__(self, *, expected_results: int, deadline: float | None) -> None:
        self._expected_results = expected_results
        self._deadline = deadline
        self._condition = Condition()
        self._closed = False
        self._results: dict[_ObservationRouteTask, dict[str, JobObservation]] = {}

    def publish(
        self,
        task: _ObservationRouteTask,
        observations: dict[str, JobObservation],
    ) -> bool:
        with self._condition:
            if self._closed:
                return False
            if self._deadline is not None and time.monotonic() >= self._deadline:
                return False
            self._results.setdefault(task, observations)
            self._condition.notify_all()
            return True

    def wait_and_close(self) -> dict[_ObservationRouteTask, dict[str, JobObservation]]:
        with self._condition:
            while len(self._results) < self._expected_results:
                wait_seconds = None
                if self._deadline is not None:
                    wait_seconds = max(0.0, self._deadline - time.monotonic())
                    if wait_seconds <= 0.0:
                        break
                    wait_seconds = min(wait_seconds, TIMEOUT_MAX)
                self._condition.wait(timeout=wait_seconds)
            self._closed = True
            return dict(self._results)

    def close(self) -> dict[_ObservationRouteTask, dict[str, JobObservation]]:
        with self._condition:
            self._closed = True
            self._condition.notify_all()
            return dict(self._results)


class _ObservationTaskScheduler:
    """Lazily materialize at most one route task per active worker."""

    def __init__(
        self,
        grouped: tuple[tuple[RouteSpec, tuple[ExecutionHandle, ...]], ...],
        *,
        started_at: datetime,
        deadline: float | None,
    ) -> None:
        self._grouped = grouped
        self._started_at = started_at
        self._deadline = deadline
        self._lock = Lock()
        self._next_index = 0
        self._closed = False
        self._active: set[_ObservationRouteTask] = set()

    @property
    def route_count(self) -> int:
        return len(self._grouped)

    def claim(self) -> _ObservationRouteTask | None:
        with self._lock:
            if self._closed or self._next_index >= len(self._grouped):
                return None
            if self._deadline is not None and time.monotonic() >= self._deadline:
                self._closed = True
                return None
            route, entries = self._grouped[self._next_index]
            self._next_index += 1
            task = _ObservationRouteTask(
                route,
                entries,
                started_at=self._started_at,
                deadline=self._deadline,
            )
            self._active.add(task)
            return task

    def complete(self, task: _ObservationRouteTask) -> None:
        with self._lock:
            self._active.discard(task)

    def close(self) -> tuple[_ObservationRouteTask, ...]:
        with self._lock:
            self._closed = True
            return tuple(self._active)


class _UnsetHarvestStateContext:
    pass


_HARVEST_STATE_CONTEXT_UNSET = _UnsetHarvestStateContext()


@dataclass(frozen=True)
class AdapterResumeRegistration:
    """Public adapter resume metadata used by serialized batch handles."""

    adapter_key: str
    adapter_cls: type
    adapter_factory: AdapterFactory
    spec_cls: type
    spec_to_dict: SpecSerializer
    spec_from_dict: SpecDeserializer


@dataclass(frozen=True)
class _BatchContextSnapshot:
    request_context: dict[str, ExecutionRequest] | None = None
    artifact_context: dict[str, tuple[ArtifactSpec, ...]] | None = None
    identity_context: dict[str, tuple[str, str]] | None = None
    harvest_state_context: dict[str, Path] | None = None
    supervisor: Any | None = None


@dataclass(frozen=True)
class _PendingStartRetirement:
    anchor: ExecutionHandle
    labels: tuple[str, ...]


@dataclass(frozen=True)
class _RetainedInterruptedStart:
    entry: ExecutionHandle
    cleanup: _InterruptedStartCleanup
    pending_labels: tuple[str, ...]


class _PendingStartRetirementError(RuntimeError):
    def __init__(self, failures: dict[str, str]) -> None:
        self.failures = dict(failures)
        super().__init__("; ".join(f"{label}: {message}" for label, message in failures.items()))


_ADAPTER_RESUME_BY_TYPE: dict[type, AdapterResumeRegistration] = {}
_ADAPTER_RESUME_BY_KEY: dict[str, AdapterResumeRegistration] = {}


def _default_spec_to_dict(spec: Any, *, include_secrets: bool) -> dict[str, Any]:
    to_resume_dict = getattr(spec, "to_resume_dict", None)
    if callable(to_resume_dict):
        return to_resume_dict(include_secrets=include_secrets)
    return spec.to_dict(include_secrets=include_secrets)


def register_adapter_resume(
    adapter_cls: type,
    *,
    adapter_key: str,
    spec_cls: type,
    adapter_factory: AdapterFactory | None = None,
    spec_to_dict: SpecSerializer | None = None,
    spec_from_dict: SpecDeserializer | None = None,
) -> None:
    """Register an adapter/spec pair that can be restored from a serialized batch handle."""

    if not adapter_key:
        raise RouteValidationError("adapter_key must not be empty")
    if adapter_key in _ADAPTER_RESUME_BY_KEY:
        raise RouteValidationError(f"adapter resume key already registered: {adapter_key}")
    if adapter_cls in _ADAPTER_RESUME_BY_TYPE:
        raise RouteValidationError(f"adapter resume class already registered: {adapter_cls.__name__}")
    if spec_from_dict is None:
        spec_from_dict = spec_cls.from_dict  # type: ignore[attr-defined]
    if adapter_factory is None:
        adapter_factory = adapter_cls
    registration = AdapterResumeRegistration(
        adapter_key=adapter_key,
        adapter_cls=adapter_cls,
        adapter_factory=adapter_factory,
        spec_cls=spec_cls,
        spec_to_dict=spec_to_dict or _default_spec_to_dict,
        spec_from_dict=spec_from_dict,
    )
    _ADAPTER_RESUME_BY_TYPE[adapter_cls] = registration
    _ADAPTER_RESUME_BY_KEY[adapter_key] = registration


register_adapter_resume(CommandAdapter, adapter_key="command", spec_cls=CommandSpec)
register_adapter_resume(DumpcapAdapter, adapter_key="dumpcap", spec_cls=DumpcapSpec)
register_adapter_resume(ScriptAdapter, adapter_key="script", spec_cls=ScriptSpec)
register_adapter_resume(TcpdumpAdapter, adapter_key="tcpdump", spec_cls=TcpdumpSpec)


class BatchRunner:
    """Start, stop, and collect many labeled requests while reusing routes."""

    def __init__(
        self,
        *,
        remote_base_dir: str = "/tmp/wirestride",
        connector_cls=RouteConnector,
        session_cls=RemoteSession,
        job_runner_cls=JobRunner,
        operation_timeout: float | None = DEFAULT_OPERATION_TIMEOUT,
        transfer_idle_timeout: float | None = DEFAULT_TRANSFER_IDLE_TIMEOUT,
        max_output_bytes: int | None = DEFAULT_MAX_OUTPUT_BYTES,
        max_transcript_bytes: int | None = DEFAULT_MAX_TRANSCRIPT_BYTES,
        artifact_limits: ArtifactLimits | None = None,
        transfer_limits: TransferLimits | None = None,
        max_retained_batches: int = 1024,
    ) -> None:
        self.remote_base_dir = validate_remote_base_dir(remote_base_dir)
        self.connector_cls = connector_cls
        self.session_cls = session_cls
        self.job_runner_cls = job_runner_cls
        self.operation_timeout = operation_timeout
        self.transfer_idle_timeout = transfer_idle_timeout
        self.max_output_bytes = max_output_bytes
        self.max_transcript_bytes = max_transcript_bytes
        self._artifact_limits_omitted = artifact_limits is None
        self.artifact_limits: ArtifactLimits = (
            DEFAULT_ARTIFACT_LIMITS if artifact_limits is None else artifact_limits
        )
        self._transfer_limits_omitted = transfer_limits is None
        self.transfer_limits: TransferLimits = (
            DEFAULT_TRANSFER_LIMITS if transfer_limits is None else transfer_limits
        )
        if max_retained_batches < 0:
            raise RouteValidationError("max_retained_batches must be non-negative")
        self.max_retained_batches = max_retained_batches
        self._request_registry: OrderedDict[str, dict[str, ExecutionRequest]] = OrderedDict()
        self._artifact_registry: OrderedDict[str, dict[str, tuple[ArtifactSpec, ...]]] = OrderedDict()
        self._identity_registry: OrderedDict[str, dict[str, tuple[str, str]]] = OrderedDict()
        self._artifact_cleanup_registry: OrderedDict[str, set[str]] = OrderedDict()
        self._cleanup_retry_registry: OrderedDict[str, dict[str, tuple[JobHandle, bool]]] = OrderedDict()
        self._harvest_state_registry: OrderedDict[str, dict[str, Path]] = OrderedDict()
        self._supervision_registry: OrderedDict[str, Any] = OrderedDict()
        # This is deliberately in-process only.  The explicit
        # on_start_not_dispatched callback records positive evidence for its
        # exact entry, but it must never become part of a resumable handle.
        self._never_dispatched_entry_registry: dict[str, dict[str, ExecutionHandle]] = {}
        self._interrupted_start_registry: dict[str, dict[str, _RetainedInterruptedStart]] = {}
        self._pending_start_retirement_registry: dict[str, _PendingStartRetirement] = {}
        self._request_registry_lock = RLock()
        self._observation_worker_lock = RLock()
        self._observation_workers: set[Thread] = set()
        self._observation_cancel_threads: set[Thread] = set()
        self.last_supervision_status: SupervisionStartStatus | None = None
        self.last_start_recovery_handle: BatchHandle | None = None
        self._start_recovery_batch_ids: set[str] = set()
        self.last_harvest_failures: dict[str, str] = {}

    @staticmethod
    def register_adapter_resume(
        adapter_cls: type,
        *,
        adapter_key: str,
        spec_cls: type,
        adapter_factory: AdapterFactory | None = None,
        spec_to_dict: SpecSerializer | None = None,
        spec_from_dict: SpecDeserializer | None = None,
    ) -> None:
        register_adapter_resume(
            adapter_cls,
            adapter_key=adapter_key,
            spec_cls=spec_cls,
            adapter_factory=adapter_factory,
            spec_to_dict=spec_to_dict,
            spec_from_dict=spec_from_dict,
        )

    def start(
        self,
        requests: tuple[ExecutionRequest, ...] | list[ExecutionRequest],
        *,
        preflight: bool = True,
        supervision: SupervisionPolicy | None = None,
        recovery_targets: dict[str, RecoveryTarget] | None = None,
    ) -> BatchHandle:
        """Start a batch; supervision telemetry describes the last successful start."""
        previous_status = self.last_supervision_status
        self.last_start_recovery_handle = None
        try:
            return self._start(
                requests,
                preflight=preflight,
                supervision=supervision,
                recovery_targets=recovery_targets,
            )
        except BaseException:
            self.last_supervision_status = previous_status
            raise

    def _start(
        self,
        requests: tuple[ExecutionRequest, ...] | list[ExecutionRequest],
        *,
        preflight: bool,
        supervision: SupervisionPolicy | None,
        recovery_targets: dict[str, RecoveryTarget] | None,
    ) -> BatchHandle:
        requests_tuple = tuple(requests)
        if not requests_tuple:
            batch_id = build_job_id()
            supervision_requested = supervision is not None and supervision.enabled
            self.last_supervision_status = SupervisionStartStatus(
                requested=bool(supervision_requested),
                mode=supervision.mode if supervision is not None else "required",
            )
            return BatchHandle(entries=(), batch_id=batch_id)

        grouped = self._group_requests(requests_tuple)
        local_dir_names = self._build_local_dir_names(requests_tuple)
        batch_id = build_job_id()
        supervisor = None
        start_preflight = preflight
        supervision_requested = supervision is not None and supervision.enabled
        supervision_warnings: list[str] = []
        self.last_supervision_status = SupervisionStartStatus(
            requested=bool(supervision_requested),
            mode=supervision.mode if supervision is not None else "required",
        )
        if supervision_requested:
            assert supervision is not None
            policy = supervision
            from wirestride.guardian import (
                ARTIFACT_LIMITS_RECOVERY_CAPABILITY,
                RECOVERY_BACKOFF_CAPABILITY,
                SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY,
                TRANSFER_LIMITS_RECOVERY_CAPABILITY,
                ensure_guardian_running,
            )
            from wirestride.supervision import (
                SupervisionCoordinator,
                ensure_supervised_spec_supported,
                serialize_execution_request,
            )

            supervision_available = False
            try:
                for request in requests_tuple:
                    ensure_supervised_spec_supported(policy, request.spec)
                    serialize_execution_request(request, include_secrets=True)

                required_capabilities = [
                    RECOVERY_BACKOFF_CAPABILITY,
                    SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY,
                ]
                if not self._artifact_limits_omitted:
                    required_capabilities.append(ARTIFACT_LIMITS_RECOVERY_CAPABILITY)
                if not self._transfer_limits_omitted:
                    required_capabilities.append(TRANSFER_LIMITS_RECOVERY_CAPABILITY)
                guardian_kwargs: dict[str, Any] = {
                    "required_capabilities": tuple(required_capabilities),
                }
                guardian_result = call_with_optional_kwargs(
                    ensure_guardian_running,
                    policy,
                    optional_kwargs=guardian_kwargs,
                )
                if not guardian_result.running:
                    guardian_error = "local guardian is unavailable or incompatible"
                    if guardian_result.warnings:
                        guardian_error += ": " + "; ".join(guardian_result.warnings)
                    raise UnsupportedSupervisionError(guardian_error)
                supervision_warnings.extend(guardian_result.warnings)
                controller_lease_clock_id = getattr(
                    guardian_result,
                    "_controller_lease_clock_id",
                    None,
                )
                supervision_available = True
            except Exception as exc:
                if policy.mode != "best_effort":
                    raise
                supervision_warnings.append(f"crash supervision disabled: {exc}")
                supervisor = None
                self.last_supervision_status = SupervisionStartStatus(
                    requested=True,
                    active=False,
                    local_guardian=False,
                    remote_watchdog=False,
                    mode=policy.mode,
                    warnings=tuple(supervision_warnings),
                )
            if supervision_available:
                if preflight:
                    preflight_failures = self.preflight(requests_tuple)
                    if preflight_failures:
                        details = "\n".join(f"{label}: {message}" for label, message in preflight_failures.items())
                        raise RuntimeError("batch preflight failed:\n" + details)
                    start_preflight = False
                try:
                    supervisor = call_with_optional_kwargs(
                        SupervisionCoordinator.create,
                        required_kwargs={
                            "policy": policy,
                            "batch_id": batch_id,
                            "remote_base_dir": self.remote_base_dir,
                            "recovery_targets": recovery_targets,
                            "artifact_limits": (
                                None
                                if self._artifact_limits_omitted
                                else self.artifact_limits
                            ),
                            "transfer_limits": (
                                None
                                if self._transfer_limits_omitted
                                else self.transfer_limits
                            ),
                        },
                        optional_kwargs={
                            "_expected_controller_lease_clock_id": (
                                controller_lease_clock_id
                            )
                        },
                    )
                    if supervisor is not None:
                        supervisor.add_warnings(supervision_warnings)
                        supervisor.record_pending(requests=requests_tuple, local_dir_names=local_dir_names)
                        self.last_supervision_status = supervisor.start_status()
                except Exception as exc:
                    if policy.mode != "best_effort":
                        raise
                    if supervisor is not None:
                        supervisor.stop_heartbeat()
                        try:
                            supervisor.discard_labels(tuple(request.label for request in requests_tuple))
                        except Exception as cleanup_exc:  # noqa: BLE001 - fallback should still run unsupervised
                            supervision_warnings.append(
                                f"crash supervision cleanup failed: {cleanup_exc}"
                            )
                    supervision_warnings.append(f"crash supervision disabled: {exc}")
                    supervisor = None
                    start_preflight = preflight
                    self.last_supervision_status = SupervisionStartStatus(
                        requested=True,
                        active=False,
                        local_guardian=False,
                        remote_watchdog=False,
                        mode=policy.mode,
                        warnings=tuple(supervision_warnings),
                    )
        entries: list[ExecutionHandle] = []
        request_map: dict[str, ExecutionRequest] = {}
        artifact_map: dict[str, tuple[ArtifactSpec, ...]] = {}
        identity_map: dict[str, tuple[str, str]] = {}
        confirmed_started_labels: set[str] = set()
        rollback_ready_labels: set[str] = set()
        immediate_interrupted_cleanup_labels: set[str] = set()
        pending_start_handoff: Callable[[], bool] | None = None
        pending_start_primary_exc: BaseException | None = None
        precallback_handoff_validated = False

        try:
            for route, route_requests in grouped.items():
                with self._open_session(route) as session:
                    runner = self._make_job_runner(session)
                    for request in route_requests:
                        unique_id = build_job_id()
                        label_prefix = bounded_safe_name(
                            request.label,
                            max_bytes=MAX_GENERATED_JOB_ID_BYTES - len(unique_id.encode("utf-8")) - 1,
                        )
                        job_id = f"{label_prefix}-{unique_id}"
                        remote_workdir = f"{self.remote_base_dir}/{job_id}"
                        serialized_request = self._serialize_request(
                            request,
                            include_secrets=False,
                            remote_workdir=remote_workdir,
                        )
                        resume_serialized_request = self._serialize_request(
                            request,
                            include_secrets=True,
                            remote_workdir=remote_workdir,
                        )
                        adapter = request.adapter

                        def restore_adapter() -> None:
                            return None

                        if not start_preflight and not supports_explicit_keyword(runner.start_tool, "preflight"):
                            adapter, restore_adapter = _skip_adapter_preflight(adapter)
                        planned_entry: ExecutionHandle | None = None
                        planned_entry_holder: list[ExecutionHandle | None] = [None]

                        def persist_start_not_dispatched(
                            *,
                            planned_entry_holder_for_hook=planned_entry_holder,
                        ) -> None:
                            entry_for_hook = planned_entry_holder_for_hook[0]
                            if entry_for_hook is None:
                                raise RuntimeError(
                                    "planned handle is not owned by supervision recovery"
                                )
                            if supervisor is None:
                                rollback_ready_labels.add(entry_for_hook.label)
                                self._remember_never_dispatched_entry(batch_id, entry_for_hook)
                                return
                            if not supervisor._owns_planned_handle_recovery(entry_for_hook):
                                return
                            supervisor.mark_planned_start_never_dispatched(entry_for_hook)
                            rollback_ready_labels.add(entry_for_hook.label)
                            self._remember_never_dispatched_entry(batch_id, entry_for_hook)

                        def on_planned_handle(
                            handle: JobHandle,
                            acknowledge: Callable[[], None],
                            *,
                            request_for_hook: ExecutionRequest = request,
                            local_dir_name_for_hook: str = local_dir_names[request.label],
                            serialized_request_for_hook=serialized_request,
                            resume_serialized_request_for_hook=resume_serialized_request,
                            session_for_hook=session,
                            planned_entry_holder_for_hook=planned_entry_holder,
                        ) -> bool:
                            nonlocal planned_entry
                            entry = ExecutionHandle(
                                label=request_for_hook.label,
                                job_handle=handle,
                                local_dir_name=local_dir_name_for_hook,
                                serialized_request=serialized_request_for_hook,
                                resume_serialized_request=resume_serialized_request_for_hook,
                            )
                            if planned_entry is None:
                                entries.append(entry)
                            else:
                                entries[-1] = entry
                            request_map[request_for_hook.label] = request_for_hook
                            artifact_map[request_for_hook.label] = tuple(handle.artifact_manifest)
                            identity_map[request_for_hook.label] = (handle.job_id, handle.job_token)
                            planned_entry = entry
                            planned_entry_holder_for_hook[0] = entry
                            acknowledge()
                            if supervisor is not None:
                                try:
                                    return supervisor.record_started(
                                        entry=entry,
                                        request=request_for_hook,
                                        session=session_for_hook,
                                        start_confirmed=False,
                                    )
                                except Exception as exc:
                                    if supervisor._owns_planned_handle_recovery(entry):
                                        raise _PlannedHandleRecoveryOwnedError(
                                            exc,
                                            persist_never_dispatched=persist_start_not_dispatched,
                                        ) from exc
                                    raise
                            return False

                        planned_handle_handoff = _PlannedHandleHandoff(on_planned_handle)
                        optional_start_kwargs: dict[str, Any] = {
                            "preflight": start_preflight,
                            "on_planned_handle": planned_handle_handoff,
                            "on_start_not_dispatched": persist_start_not_dispatched,
                        }

                        def handoff_interrupted_start(
                            runner_for_handoff=runner,
                            request_for_handoff=request,
                            job_id_for_handoff=job_id,
                            remote_workdir_for_handoff=remote_workdir,
                            route_for_handoff=route,
                            serialized_request_for_handoff=serialized_request,
                            resume_serialized_request_for_handoff=resume_serialized_request,
                            planned_handle_handoff_for_handoff=planned_handle_handoff,
                        ) -> bool:
                            if planned_handle_handoff_for_handoff.acknowledged:
                                return False
                            recovery_handle = getattr(
                                runner_for_handoff,
                                "last_start_recovery_handle",
                                None,
                            )
                            completed_cleanup = getattr(
                                runner_for_handoff,
                                "_last_start_completed_cleanup",
                                None,
                            )
                            completed_cleanup_handle = (
                                completed_cleanup.matching_handle(
                                    spec=request_for_handoff.spec,
                                    job_id=job_id_for_handoff,
                                    remote_workdir=remote_workdir_for_handoff,
                                    route=route_for_handoff,
                                )
                                if isinstance(completed_cleanup, _CompletedInterruptedStartCleanup)
                                else None
                            )
                            pending_labels = tuple(
                                pending_request.label
                                for pending_request in requests_tuple
                                if pending_request.label not in confirmed_started_labels
                            )
                            if (
                                completed_cleanup_handle is not None
                            ):
                                # An unacknowledged callback may have published only
                                # part of its local entry before runner rollback.
                                entries[:] = [entry for entry in entries if entry.label != request_for_handoff.label]
                                request_map.pop(request_for_handoff.label, None)
                                artifact_map.pop(request_for_handoff.label, None)
                                identity_map.pop(request_for_handoff.label, None)
                                rollback_ready_labels.add(request_for_handoff.label)
                                if supervisor is not None:
                                    anchor = ExecutionHandle(
                                        label=request_for_handoff.label,
                                        job_handle=completed_cleanup_handle,
                                        local_dir_name=local_dir_names[request_for_handoff.label],
                                        serialized_request=serialized_request_for_handoff,
                                    )
                                    self._remember_pending_start_retirement(
                                        batch_id,
                                        anchor,
                                        pending_labels,
                                        supervisor,
                                    )
                                return True
                            get_cleanup_context = getattr(
                                runner_for_handoff,
                                "_interrupted_start_context",
                                None,
                            )
                            if (
                                recovery_handle is None
                                or not callable(get_cleanup_context)
                            ):
                                return False
                            cleanup_context = get_cleanup_context(recovery_handle)
                            if not (
                                isinstance(cleanup_context, _InterruptedStartCleanup)
                                and cleanup_context.handle == recovery_handle
                                and cleanup_context.spec is request_for_handoff.spec
                                and recovery_handle.job_id == job_id_for_handoff
                                and recovery_handle.remote_workdir == remote_workdir_for_handoff
                                and recovery_handle.route == route_for_handoff
                            ):
                                return False
                            entry = ExecutionHandle(
                                label=request_for_handoff.label,
                                job_handle=recovery_handle,
                                local_dir_name=local_dir_names[request_for_handoff.label],
                                serialized_request=serialized_request_for_handoff,
                                resume_serialized_request=resume_serialized_request_for_handoff,
                            )
                            retained_index = next(
                                (
                                    index
                                    for index, retained_entry in enumerate(entries)
                                    if retained_entry.label == request_for_handoff.label
                                ),
                                None,
                            )
                            if retained_index is None:
                                entries.append(entry)
                            else:
                                entries[retained_index] = entry
                            request_map[request_for_handoff.label] = request_for_handoff
                            artifact_map[request_for_handoff.label] = tuple(
                                recovery_handle.artifact_manifest
                            )
                            identity_map[request_for_handoff.label] = (
                                recovery_handle.job_id,
                                recovery_handle.job_token,
                            )
                            rollback_ready_labels.add(request_for_handoff.label)
                            with self._request_registry_lock:
                                self._interrupted_start_registry.setdefault(batch_id, {})[
                                    request_for_handoff.label
                                ] = _RetainedInterruptedStart(
                                    entry=entry,
                                    cleanup=cleanup_context,
                                    pending_labels=pending_labels,
                                )
                            # JobRunner already spent the one automatic cleanup
                            # attempt. This handoff performs local bookkeeping only.
                            immediate_interrupted_cleanup_labels.add(request_for_handoff.label)
                            return True

                        pending_start_primary_exc = None
                        pending_start_handoff = handoff_interrupted_start

                        def start_current_tool(
                            runner_for_start=runner,
                            adapter_for_start=adapter,
                            request_for_start=request,
                            job_id_for_start=job_id,
                            optional_start_kwargs_for_start=optional_start_kwargs,
                        ) -> JobHandle:
                            # Keep this handler in a child frame so the outer handoff
                            # remains reachable if its first bookkeeping line is interrupted.
                            nonlocal pending_start_handoff, pending_start_primary_exc
                            nonlocal precallback_handoff_validated
                            try:
                                return call_with_optional_kwargs(
                                    runner_for_start.start_tool,
                                    adapter_for_start,
                                    request_for_start.spec,
                                    required_kwargs={"job_id": job_id_for_start},
                                    optional_kwargs=optional_start_kwargs_for_start,
                                )
                            except BaseException as exc:
                                pending_start_primary_exc = exc
                                try:
                                    precallback_handoff_validated = handoff_interrupted_start()
                                except BaseException:
                                    precallback_handoff_validated = handoff_interrupted_start()
                                pending_start_handoff = None
                                raise

                        try:
                            handle = start_current_tool()
                            pending_start_handoff = None
                            confirmed_started_labels.add(request.label)
                            self._forget_never_dispatched_labels(batch_id, (request.label,))
                        finally:
                            restore_adapter()
                        if planned_entry is None:
                            entry = ExecutionHandle(
                                label=request.label,
                                job_handle=handle,
                                local_dir_name=local_dir_names[request.label],
                                serialized_request=serialized_request,
                                resume_serialized_request=resume_serialized_request,
                            )
                            entries.append(entry)
                            request_map[request.label] = request
                            artifact_map[request.label] = tuple(handle.artifact_manifest)
                            identity_map[request.label] = (handle.job_id, handle.job_token)
                        elif planned_entry.job_handle != handle:
                            final_entry = ExecutionHandle(
                                label=request.label,
                                job_handle=handle,
                                local_dir_name=local_dir_names[request.label],
                                serialized_request=serialized_request,
                                resume_serialized_request=resume_serialized_request,
                            )
                            entries[-1] = final_entry
                            request_map[request.label] = request
                            artifact_map[request.label] = tuple(handle.artifact_manifest)
                            identity_map[request.label] = (handle.job_id, handle.job_token)
                            raise RuntimeError(
                                "runner returned a different handle than the supervised planned handle"
                            )
                        if supervisor is not None:
                            if planned_entry is None:
                                supervisor.record_started(entry=entry, request=request, session=session)
                            else:
                                supervisor.mark_start_confirmed(planned_entry, session=session)
        except Exception as exc:
            self._retain_start_recovery(
                batch_id, entries, request_map, artifact_map, identity_map, supervisor=supervisor,
            )
            if supervisor is None:
                confirmed_started_labels.update(
                    entry.label for entry in entries if entry.label not in rollback_ready_labels
                )
            completed_rollback_labels: set[str] = set()
            try:
                cleanup_failures = self._cleanup_started_entries(
                    tuple(entries),
                    batch_id=batch_id,
                    request_context=dict(request_map),
                    supervisor=supervisor,
                    confirmed_started_labels=confirmed_started_labels,
                    verified_never_dispatched_entries=self._never_dispatched_entries(
                        batch_id, tuple(entries)
                    ),
                    completed_labels=completed_rollback_labels,
                    interrupted_start_contexts=self._snapshot_interrupted_starts(batch_id),
                    deferred_interrupted_start_labels=immediate_interrupted_cleanup_labels,
                )
            except BaseException:
                cleanup_failures = {
                    entry.label: "rollback was interrupted"
                    for entry in entries
                    if entry.label not in completed_rollback_labels
                }
                self._complete_start_rollback(batch_id, entries, cleanup_failures)
                if supervisor is not None:
                    started_failed = set(cleanup_failures)
                    try:
                        supervisor.retire_labels(
                            tuple(
                                request.label
                                for request in requests_tuple
                                if request.label not in started_failed
                                and request.label not in self._pending_start_retirement_labels(batch_id)
                            )
                        )
                    except BaseException:
                        pass
                    try:
                        self._retire_pending_start_labels(batch_id)
                    except BaseException:
                        pass
                    try:
                        supervisor.stop_heartbeat()
                    except BaseException:
                        pass
                raise
            self._complete_start_rollback(batch_id, entries, cleanup_failures)
            if supervisor is not None:
                started_failed = set(cleanup_failures)
                supervisor.retire_labels(
                    tuple(
                        request.label
                        for request in requests_tuple
                        if request.label not in started_failed
                        and request.label not in self._pending_start_retirement_labels(batch_id)
                    )
                )
                cleanup_failures.update(self._retire_pending_start_labels(batch_id))
            if cleanup_failures:
                details = "\n".join(f"{label}: {message}" for label, message in cleanup_failures.items())
                if supervisor is not None:
                    supervisor.stop_heartbeat()
                raise RuntimeError(
                    "batch start failed and cleanup was incomplete:\n"
                    f"start error: {exc}\n"
                    f"cleanup errors:\n{details}"
                ) from exc
            if supervisor is not None:
                supervisor.stop_heartbeat()
            raise
        except BaseException as exc:
            primary_exc = exc
            if pending_start_handoff is not None:
                try:
                    precallback_handoff_validated = pending_start_handoff()
                except BaseException:
                    precallback_handoff_validated = pending_start_handoff()
                pending_start_handoff = None
                if (
                    precallback_handoff_validated
                    and isinstance(exc, (KeyboardInterrupt, SystemExit))
                    and isinstance(exc.__context__, (KeyboardInterrupt, SystemExit))
                ):
                    primary_exc = exc.__context__
            if (
                precallback_handoff_validated
                and isinstance(exc, (KeyboardInterrupt, SystemExit))
                and isinstance(pending_start_primary_exc, (KeyboardInterrupt, SystemExit))
            ):
                primary_exc = pending_start_primary_exc
            if not precallback_handoff_validated:
                self._retain_start_recovery(
                    batch_id, entries, request_map, artifact_map, identity_map, supervisor=supervisor,
                )
            else:
                try:
                    self._retain_start_recovery(
                        batch_id, entries, request_map, artifact_map, identity_map, supervisor=supervisor,
                    )
                except BaseException:
                    self._retain_start_recovery(
                        batch_id, entries, request_map, artifact_map, identity_map, supervisor=supervisor,
                    )
            if supervisor is None:
                confirmed_started_labels.update(
                    entry.label for entry in entries if entry.label not in rollback_ready_labels
                )
            if supervisor is not None and not rollback_ready_labels:
                if supervisor is not None:
                    try:
                        supervisor.stop_heartbeat()
                    except BaseException:
                        pass
                if primary_exc is not exc:
                    raise primary_exc from None
                raise
            completed_rollback_labels = set()
            try:
                cleanup_failures = self._cleanup_started_entries(
                    tuple(entries),
                    batch_id=batch_id,
                    request_context=dict(request_map),
                    supervisor=supervisor,
                    confirmed_started_labels=confirmed_started_labels,
                    verified_never_dispatched_entries=self._never_dispatched_entries(
                        batch_id, tuple(entries)
                    ),
                    completed_labels=completed_rollback_labels,
                    interrupted_start_contexts=self._snapshot_interrupted_starts(batch_id),
                    deferred_interrupted_start_labels=immediate_interrupted_cleanup_labels,
                )
            except BaseException:
                cleanup_failures = {
                    entry.label: "rollback was interrupted"
                    for entry in entries
                    if entry.label not in completed_rollback_labels
                }
            self._complete_start_rollback(batch_id, entries, cleanup_failures)
            if supervisor is not None:
                started_failed = set(cleanup_failures)
                try:
                    supervisor.retire_labels(
                        tuple(
                            request.label
                            for request in requests_tuple
                            if request.label not in started_failed
                            and request.label not in self._pending_start_retirement_labels(batch_id)
                        )
                    )
                except BaseException:
                    pass
                try:
                    self._retire_pending_start_labels(batch_id)
                except BaseException:
                    pass
            if supervisor is not None:
                try:
                    supervisor.stop_heartbeat()
                except BaseException:
                    pass
            if primary_exc is not exc:
                raise primary_exc from None
            raise

        try:
            batch_handle = BatchHandle(entries=tuple(entries), batch_id=batch_id)
            self._remember_batch_requests(
                batch_handle.batch_id,
                request_map,
                artifact_map,
                identity_map,
                prune=supervisor is None,
            )
            if supervisor is not None:
                self.last_supervision_status = supervisor.start_status()
                self._remember_batch_supervision(batch_handle.batch_id, supervisor)
            return batch_handle
        except BaseException:
            # The remote jobs are started even if local publication is interrupted.
            self._retain_start_recovery(
                batch_id, entries, request_map, artifact_map, identity_map, supervisor=supervisor,
            )
            raise

    def _retain_start_recovery(
        self,
        batch_id: str,
        entries: list[ExecutionHandle],
        request_map: dict[str, ExecutionRequest],
        artifact_map: dict[str, tuple[ArtifactSpec, ...]],
        identity_map: dict[str, tuple[str, str]],
        *,
        supervisor,
    ) -> None:
        if not entries:
            return
        self.last_start_recovery_handle = BatchHandle(entries=tuple(entries), batch_id=batch_id)
        with self._request_registry_lock:
            self._start_recovery_batch_ids.add(batch_id)
            self._remember_batch_requests(
                batch_id, dict(request_map), dict(artifact_map), dict(identity_map), prune=False,
            )
            if supervisor is not None:
                # Rollback owns heartbeat shutdown. Do not call the normal
                # pruning path while that transaction is still in progress.
                self._supervision_registry[batch_id] = supervisor

    def _complete_start_rollback(
        self,
        batch_id: str,
        entries: list[ExecutionHandle],
        cleanup_failures: dict[str, str],
    ) -> None:
        if not cleanup_failures and batch_id not in self._pending_start_retirement_registry:
            with self._request_registry_lock:
                self._supervision_registry.pop(batch_id, None)
        self._forget_batch_labels(
            batch_id, tuple(entry.label for entry in entries if entry.label not in cleanup_failures),
        )
        remaining = tuple(entry for entry in entries if entry.label in cleanup_failures)
        self.last_start_recovery_handle = BatchHandle(entries=remaining, batch_id=batch_id) if remaining else None
        self._sync_pending_start_recovery_handle(batch_id)

    def harvest(
        self,
        batch_handle: BatchHandle,
        *,
        local_base_dir: Path,
    ) -> dict[str, tuple[Path, ...]]:
        """Incrementally download completed rotated slices and remove them from the sensor.

        Intended to be called repeatedly while captures run (e.g. once per rotation interval). Only
        adapters exposing ``harvest_rotated_slices`` (the least-privilege rotating tcpdump path) are
        harvested; the slice tcpdump is still writing is left in place. Best-effort: a per-entry or
        per-route failure is recorded in :attr:`last_harvest_failures` and never aborts the rest of
        the batch. Returns the local slice paths downloaded this call, keyed by label.

        Call from a single poller; ``harvest`` is not safe to run concurrently with itself, or with
        ``stop``/``collect``, on the same ``BatchRunner`` (``last_harvest_failures`` is last-writer
        wins and the harvest opens its own sessions). Consumers should stop their harvest poller
        before stopping the batch.
        """

        if not batch_handle.entries:
            self.last_harvest_failures = {}
            return {}

        downloaded: dict[str, tuple[Path, ...]] = {}
        failures: dict[str, str] = {}
        context_snapshot = self._snapshot_batch_context(batch_handle.batch_id)
        request_context = context_snapshot.request_context
        identity_context = context_snapshot.identity_context
        local_base_dir = Path(local_base_dir)
        supervisor = context_snapshot.supervisor
        harvest_context: dict[str, tuple[Any, Any, Any]] = {}
        harvest_entries: list[ExecutionHandle] = []
        for entry in batch_handle.entries:
            try:
                context = self._resolve_harvest_context(
                    batch_handle,
                    entry,
                    request_context=request_context,
                )
                if context is None:
                    continue
                adapter, spec, harvest_slices = context
                harvest_preflight = getattr(adapter, "validate_harvest_rotated_slices", None)
                if callable(harvest_preflight):
                    call_with_optional_kwargs(
                        harvest_preflight,
                        spec,
                        optional_kwargs={"keep_open_slice": True},
                    )
                can_harvest = getattr(adapter, "can_harvest_rotated_slices", None)
                if callable(can_harvest) and not can_harvest(spec):
                    continue
                has_retained_context = request_context is not None and entry.label in request_context
                requires_trusted_harvest = getattr(adapter, "requires_trusted_harvest_context", None)
                if callable(requires_trusted_harvest):
                    requires_live_context = bool(requires_trusted_harvest(spec))
                else:
                    requires_live_context = True
                if requires_live_context and not has_retained_context:
                    raise ResumeContextError("requires live start context for incremental harvest")
                if not has_retained_context:
                    self._validate_harvest_artifact_manifest(entry, adapter, spec)
                harvest_context[entry.label] = (adapter, spec, harvest_slices)
                harvest_entries.append(entry)
            except Exception as exc:  # noqa: BLE001 - best-effort per-entry harvest diagnostics.
                failures[entry.label] = str(exc)
        harvest_handle = BatchHandle(entries=tuple(harvest_entries), batch_id=batch_handle.batch_id)
        self._add_missing_failures(failures, self._local_handle_validation_failures(harvest_handle))
        self._add_missing_failures(
            failures,
            self._retained_context_failures(harvest_handle, request_context, identity_context),
        )
        active_handle = self._without_failed_entries(harvest_handle, failures)
        for route, entries in self._group_handles(active_handle, entry_order="as_started"):
            try:
                with self._open_session(route) as session:
                    runner = self._make_job_runner(session)
                    for entry in entries:
                        harvest_local_dir = local_base_dir / entry.local_dir_name
                        harvest_state_dir_validated = False
                        try:
                            adapter, spec, harvest_slices = harvest_context[entry.label]
                            # Verify the remote job identity before downloading+removing slices,
                            # mirroring stop/collect/cleanup, so a reused job_id/workdir can never
                            # make harvest delete files it did not create.
                            self._validate_job_handle_for_runner(
                                runner,
                                entry,
                                identity_action="use",
                            )
                            has_retained_context = request_context is not None and entry.label in request_context
                            if not has_retained_context:
                                self._validate_restored_capture_remote_payload(
                                    session,
                                    entry,
                                    adapter,
                                    spec,
                                    action="harvest",
                                )
                            reported_failures: list[str] = []
                            self._validate_batch_harvest_state_dir(
                                batch_handle.batch_id,
                                entry.label,
                                harvest_local_dir,
                            )
                            harvest_state_dir_validated = True
                            harvest_kwargs: dict[str, Any] = {
                                "artifact_limits": self.artifact_limits,
                                "timeout": self.transfer_idle_timeout,
                                "failure_recorder": reported_failures.append,
                            }
                            if not self._transfer_limits_omitted:
                                harvest_kwargs["transfer_limits"] = self.transfer_limits
                            recorded_harvest_paths: set[Path] = set()
                            if supervisor is not None:
                                def record_harvested_slice(
                                    _remote_path: str,
                                    local_path: Path | str,
                                    *,
                                    _entry=entry,
                                    _supervisor=supervisor,
                                    _recorded_harvest_paths=recorded_harvest_paths,
                                ) -> None:
                                    _supervisor.record_artifact_sources(
                                        _entry,
                                        downloaded_artifacts={"harvest": (Path(local_path),)},
                                        source_key="harvest_artifact_sources",
                                    )
                                    _recorded_harvest_paths.add(Path(local_path).resolve())

                                harvest_kwargs["post_download_recorder"] = record_harvested_slice
                            slices = call_with_optional_kwargs(
                                harvest_slices,
                                session,
                                spec,
                                entry.job_handle,
                                harvest_local_dir,
                                optional_kwargs=harvest_kwargs,
                            )
                            if slices:
                                slice_paths = tuple(slices)
                                downloaded[entry.label] = slice_paths
                                if supervisor is not None:
                                    unrecorded = tuple(
                                        path
                                        for path in slice_paths
                                        if Path(path).resolve() not in recorded_harvest_paths
                                    )
                                    if unrecorded:
                                        supervisor.record_artifact_sources(
                                            entry,
                                            downloaded_artifacts={"harvest": unrecorded},
                                            source_key="harvest_artifact_sources",
                                        )
                            if reported_failures:
                                failures[entry.label] = "; ".join(reported_failures)
                            if slices or self._harvest_state_dir_has_state(harvest_local_dir):
                                self._remember_batch_harvest_state_dir(
                                    batch_handle.batch_id,
                                    entry.label,
                                    harvest_local_dir,
                                )
                        except Exception as exc:
                            if harvest_state_dir_validated and self._harvest_state_dir_has_state(harvest_local_dir):
                                self._remember_batch_harvest_state_dir(
                                    batch_handle.batch_id,
                                    entry.label,
                                    harvest_local_dir,
                                )
                            failures[entry.label] = str(exc)
            except Exception as exc:
                for entry in entries:
                    failures.setdefault(entry.label, str(exc))
        self.last_harvest_failures = failures
        return downloaded

    def forget(self, batch_id: str) -> bool:
        """Forget retained request context for a completed batch."""

        with self._request_registry_lock:
            self._start_recovery_batch_ids.discard(batch_id)
            self._never_dispatched_entry_registry.pop(batch_id, None)
            self._interrupted_start_registry.pop(batch_id, None)
            pending_retirement_removed = (
                self._pending_start_retirement_registry.pop(batch_id, None) is not None
            )
            if self.last_start_recovery_handle is not None and self.last_start_recovery_handle.batch_id == batch_id:
                self.last_start_recovery_handle = None
            request_removed = self._request_registry.pop(batch_id, None) is not None
            artifact_removed = self._artifact_registry.pop(batch_id, None) is not None
            identity_removed = self._identity_registry.pop(batch_id, None) is not None
            cleanup_removed = self._artifact_cleanup_registry.pop(batch_id, None) is not None
            retry_removed = self._cleanup_retry_registry.pop(batch_id, None) is not None
            harvest_removed = self._harvest_state_registry.pop(batch_id, None) is not None
            supervisor = self._supervision_registry.pop(batch_id, None)
            if supervisor is not None:
                supervisor.stop_heartbeat()
            supervision_removed = supervisor is not None
            return (
                request_removed
                or artifact_removed
                or identity_removed
                or cleanup_removed
                or retry_removed
                or harvest_removed
                or supervision_removed
                or pending_retirement_removed
            )

    def preflight(self, requests: tuple[ExecutionRequest, ...] | list[ExecutionRequest]) -> dict[str, str]:
        requests_tuple = tuple(requests)
        failures: dict[str, str] = {}

        for route, route_requests in self._group_requests(requests_tuple).items():
            try:
                with self._open_session(route) as session:
                    for request in route_requests:
                        try:
                            request.adapter.preflight(session, request.spec)
                        except Exception as exc:
                            failures[request.label] = str(exc)
            except Exception as exc:
                for request in route_requests:
                    failures[request.label] = str(exc)

        return failures


    def observe(
        self,
        batch_handle: BatchHandle,
        *,
        timeout: float | None = DEFAULT_OPERATION_TIMEOUT,
        max_parallel_routes: int = 4,
    ) -> BatchObservation:
        """Observe every detached job in *batch_handle* as one bounded snapshot.

        Handles are validated before any route is opened. Routes are observed in
        parallel, while jobs sharing the exact same :class:`RouteSpec` reuse one
        session. Runtime failures are represented per job and never include raw
        exception text; malformed or redacted handles fail before network I/O.
        """

        timeout = self._validate_observation_options(
            timeout=timeout,
            max_parallel_routes=max_parallel_routes,
        )
        self._validate_observation_handle(batch_handle)

        return self._observe_validated(
            batch_handle,
            timeout=timeout,
            max_parallel_routes=max_parallel_routes,
        )

    def observer(
        self,
        batch_handle: BatchHandle,
        *,
        max_parallel_routes: int = 4,
    ) -> BatchObserver:
        """Create a reusable, explicitly closeable observer for *batch_handle*."""

        return BatchObserver(
            self,
            batch_handle,
            max_parallel_routes=max_parallel_routes,
        )

    def _observe_validated(
        self,
        batch_handle: BatchHandle,
        *,
        timeout: float | None,
        max_parallel_routes: int,
        route_observer: Callable[..., dict[str, JobObservation]] | None = None,
    ) -> BatchObservation:
        route_observer = self._observe_route if route_observer is None else route_observer

        started_at = datetime.now(timezone.utc)
        started_monotonic = time.monotonic()
        deadline = None if timeout is None else started_monotonic + timeout
        grouped = self._group_handles(batch_handle, entry_order="as_started")
        if not grouped:
            return BatchObservation(
                batch_id=batch_handle.batch_id,
                started_at=started_at,
                completed_at=self._observation_completed_at(started_at),
                jobs={},
            )

        if self._observation_deadline_expired(deadline):
            completed_at = self._observation_completed_at(started_at)
            latency = max(0.0, time.monotonic() - started_monotonic)
            return BatchObservation(
                batch_id=batch_handle.batch_id,
                started_at=started_at,
                completed_at=completed_at,
                jobs={
                    entry.label: self._failed_observation(
                        entry,
                        outcome=ObservationOutcome.TIMEOUT,
                        latency_seconds=latency,
                    )
                    for entry in batch_handle.entries
                },
            )

        scheduler = _ObservationTaskScheduler(
            grouped,
            started_at=started_at,
            deadline=deadline,
        )
        stop_workers = Event()
        collector = _ObservationResultCollector(
            expected_results=scheduler.route_count,
            deadline=deadline,
        )
        workers: list[Thread] = []
        observations: dict[str, JobObservation] = {}
        completed_tasks: dict[_ObservationRouteTask, dict[str, JobObservation]] = {}
        try:
            self._start_observation_workers(
                scheduler,
                collector,
                workers=workers,
                stop_workers=stop_workers,
                max_parallel_routes=max_parallel_routes,
                route_observer=route_observer,
            )
            completed_tasks = collector.wait_and_close() if workers else collector.close()
        finally:
            completed_tasks = collector.close()
            stop_workers.set()
            active_tasks = scheduler.close()
            cancellations: list[tuple[_ObservationRouteTask, Any]] = []
            for task in active_tasks:
                if task in completed_tasks:
                    # publish() accepted this result; only the worker's scheduler
                    # bookkeeping is still pending, so the route must stay healthy.
                    continue
                completed_tasks.setdefault(task, task.snapshot_observations())
                connector = task.cancel()
                if connector is not None:
                    cancellations.append((task, connector))
            try:
                self._dispatch_observation_cancellations(
                    tuple(cancellations),
                    max_parallel_routes=max_parallel_routes,
                )
            finally:
                self._reap_observation_workers(tuple(workers), deadline=deadline)

        for route_observations in completed_tasks.values():
            observations.update(route_observations)

        completed_at = self._observation_completed_at(
            started_at,
            observations.values(),
        )
        ordered_jobs = {
            entry.label: observations.get(entry.label)
            or self._failed_observation(
                entry,
                outcome=(
                    ObservationOutcome.TIMEOUT
                    if self._observation_deadline_expired(deadline)
                    else ObservationOutcome.REMOTE_ERROR
                ),
                latency_seconds=max(0.0, time.monotonic() - started_monotonic),
            )
            for entry in batch_handle.entries
        }
        return BatchObservation(
            batch_id=batch_handle.batch_id,
            started_at=started_at,
            completed_at=completed_at,
            jobs=ordered_jobs,
        )

    def stop(self, batch_handle: BatchHandle, *, entry_order: EntryOrder = "as_started") -> dict[str, str]:
        if not batch_handle.entries:
            self._validate_entry_order(entry_order)
            return {}

        failures: dict[str, str] = {}
        context_snapshot = self._snapshot_batch_context(batch_handle.batch_id)
        request_context = context_snapshot.request_context
        identity_context = context_snapshot.identity_context
        failures.update(self._local_handle_validation_failures(batch_handle))
        self._add_missing_failures(
            failures,
            self._retained_context_failures(batch_handle, request_context, identity_context),
        )
        stop_context_failures = self._stop_context_failures(batch_handle, request_context=request_context)
        self._add_missing_failures(failures, stop_context_failures)
        active_handle = self._without_failed_entries(batch_handle, failures)
        for route, entries in self._group_handles(active_handle, entry_order=entry_order):
            try:
                with self._open_session(route) as session:
                    runner = self._make_job_runner(session)
                    for entry in entries:
                        try:
                            self._stop_entry(
                                runner,
                                batch_handle=batch_handle,
                                entry=entry,
                                request_context=request_context,
                            )
                        except Exception as exc:
                            failures[entry.label] = str(exc)
            except Exception as exc:
                for entry in entries:
                    failures[entry.label] = str(exc)
        return failures

    def wait(
        self,
        batch_handle: BatchHandle,
        *,
        timeout: float = 30.0,
        poll_interval: float = 0.25,
        entry_order: EntryOrder = "as_started",
    ) -> dict[str, str]:
        if not batch_handle.entries:
            self._validate_entry_order(entry_order)
            return {}

        failures: dict[str, str] = {}
        context_snapshot = self._snapshot_batch_context(batch_handle.batch_id)
        request_context = context_snapshot.request_context
        identity_context = context_snapshot.identity_context
        failures.update(self._local_handle_validation_failures(batch_handle))
        self._add_missing_failures(
            failures,
            self._retained_context_failures(batch_handle, request_context, identity_context),
        )
        active_handle = self._without_failed_entries(batch_handle, failures)
        for route, entries in self._group_handles(active_handle, entry_order=entry_order):
            try:
                with self._open_session(route) as session:
                    runner = self._make_job_runner(session)
                    for entry in entries:
                        try:
                            status = runner.wait(
                                entry.job_handle,
                                timeout=timeout,
                                poll_interval=poll_interval,
                            )
                            if status.state.value != "exited" or status.exit_code is None:
                                raise RuntimeError(f"job {entry.job_handle.job_id} did not exit before timeout")
                        except Exception as exc:
                            failures[entry.label] = str(exc)
            except Exception as exc:
                for entry in entries:
                    failures[entry.label] = str(exc)
        return failures

    def collect(
        self,
        batch_handle: BatchHandle,
        *,
        local_base_dir: Path,
        cleanup_on_success: bool = True,
        forget_on_complete: bool = True,
        harvest_state_base_dir: Path | None = None,
    ) -> BatchResult:
        if not batch_handle.entries:
            return BatchResult(results={}, failures={})

        results: dict[str, Any] = {}
        failures: dict[str, str] = {}
        context_snapshot = self._snapshot_batch_context(batch_handle.batch_id)
        request_context = context_snapshot.request_context
        artifact_context = context_snapshot.artifact_context
        identity_context = context_snapshot.identity_context
        harvest_state_context = self._harvest_state_context_for_collect(
            batch_handle,
            harvest_state_base_dir=harvest_state_base_dir,
            harvest_state_context=context_snapshot.harvest_state_context,
        )
        supervisor = context_snapshot.supervisor
        failures.update(self._local_handle_validation_failures(batch_handle))
        self._add_missing_failures(
            failures,
            self._retained_context_failures(
                batch_handle,
                request_context,
                identity_context,
                artifact_context=artifact_context,
            ),
        )
        active_handle = self._without_failed_entries(batch_handle, failures)

        for route, entries in self._group_handles(active_handle, entry_order="as_started"):
            try:
                with self._open_session(route) as session:
                    runner = self._make_job_runner(session)
                    for entry in entries:
                        try:
                            self._verify_supervised_terminal_group_for_collection(
                                supervisor,
                                entry,
                                session=session,
                                record_cleanup_failure=False,
                            )
                            result = self._collect_entry(
                                runner,
                                batch_handle=batch_handle,
                                entry=entry,
                                local_base_dir=local_base_dir,
                                cleanup_on_success=False,
                                request_context=request_context,
                                artifact_context=artifact_context,
                                harvest_state_context=harvest_state_context,
                            )
                            results[entry.label] = result
                        except Exception as exc:
                            failures[entry.label] = str(exc)
            except Exception as exc:
                for entry in entries:
                    failures[entry.label] = str(exc)

        cleaned_all_entries = False
        successful_labels: tuple[str, ...] = ()
        successful_labels = self._successful_result_labels(results)
        if successful_labels:
            artifact_source_failures = self._record_supervised_artifact_sources(
                active_handle,
                results=results,
                result_labels=successful_labels,
                supervisor=supervisor,
            )
            failures.update(artifact_source_failures)
            for label in artifact_source_failures:
                results.pop(label, None)
            successful_labels = tuple(label for label in successful_labels if label not in artifact_source_failures)

        if cleanup_on_success and not failures:
            cleaned_all_entries = len(successful_labels) == len(active_handle.entries)
            cleanup_failures = self._cleanup_collected_entries(
                active_handle,
                result_labels=successful_labels,
                entry_order="as_started",
                request_context=request_context,
                artifact_context=artifact_context,
                supervisor=supervisor,
            )
            failures.update(cleanup_failures)
            for label in cleanup_failures:
                results.pop(label, None)

        if forget_on_complete and not failures and cleanup_on_success and cleaned_all_entries:
            self._forget_completed_batch(batch_handle.batch_id)
        else:
            self._drop_unreferenced_supervision_contexts()
        return BatchResult(results=dict(results), failures=failures)

    def cleanup(
        self,
        batch_handle: BatchHandle,
        *,
        entry_order: EntryOrder = "as_started",
        cleanup_artifacts: bool = True,
        finalize: bool = False,
    ) -> dict[str, str]:
        del finalize
        if not batch_handle.entries:
            self._validate_entry_order(entry_order)
            return {}

        self._validate_entry_order(entry_order)
        failures: dict[str, str] = {}
        batch_id = batch_handle.batch_id
        with self._request_registry_lock:
            completed = dict(self._cleanup_retry_registry.get(batch_id, {}))
        if completed:
            # Only an exact retry can acknowledge a workdir that we already removed.
            failures.update(self._local_handle_validation_failures(batch_handle))
            for entry in batch_handle.entries:
                if entry.label in completed and entry.label not in failures:
                    expected = (self._redacted_retirement_anchor(entry).job_handle, cleanup_artifacts)
                    if completed[entry.label] != expected:
                        failures[entry.label] = "cleanup retry requires the original job and cleanup policy"
        remaining = tuple(entry for entry in batch_handle.entries if entry.label not in completed)
        if remaining:
            failures.update(self._cleanup_pending_entries(
                replace(batch_handle, entries=remaining), entry_order=entry_order, cleanup_artifacts=cleanup_artifacts,
            ))
        if completed and not failures:
            # A second interruption must leave all prior confirmations available.
            with self._request_registry_lock:
                pending = self._cleanup_retry_registry.get(batch_id)
                if pending:
                    for entry in batch_handle.entries:
                        if entry.label in completed and pending.get(entry.label) == completed[entry.label]:
                            del pending[entry.label]
                    if not pending:
                        self._cleanup_retry_registry.pop(batch_id)
        return failures

    def _cleanup_pending_entries(
        self, batch_handle: BatchHandle, *, entry_order: EntryOrder, cleanup_artifacts: bool,
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        pending_retirement = self._snapshot_pending_start_retirement(batch_handle.batch_id)
        retirement_anchor_label: str | None = None
        if pending_retirement is not None:
            retirement_anchor_label = pending_retirement.anchor.label
            supplied_anchor = next(
                (entry for entry in batch_handle.entries if entry.label == retirement_anchor_label),
                None,
            )
            if supplied_anchor is None or not self._matches_pending_start_retirement_anchor(
                supplied_anchor,
                pending_retirement.anchor,
            ):
                failures[retirement_anchor_label] = (
                    "pending start retirement requires the unchanged original batch entry"
                )
            else:
                failures.update(self._retire_pending_start_labels(batch_handle.batch_id))

        cleanup_handle = (
            BatchHandle(
                entries=tuple(
                    entry
                    for entry in batch_handle.entries
                    if entry.label != retirement_anchor_label
                ),
                batch_id=batch_handle.batch_id,
            )
            if retirement_anchor_label is not None
            else batch_handle
        )
        if not cleanup_handle.entries:
            self._drop_unreferenced_supervision_contexts()
            return failures

        context_snapshot = self._snapshot_batch_context(batch_handle.batch_id)
        request_context = context_snapshot.request_context
        artifact_context = context_snapshot.artifact_context
        identity_context = context_snapshot.identity_context
        supervisor = context_snapshot.supervisor
        retained_entry_labels: set[str] = set()
        if request_context is not None:
            retained_entry_labels.update(request_context)
        if artifact_context is not None:
            retained_entry_labels.update(artifact_context)
        if identity_context is not None:
            retained_entry_labels.update(identity_context)
        retained_handle = (
            BatchHandle(
                entries=tuple(entry for entry in cleanup_handle.entries if entry.label in retained_entry_labels),
                batch_id=batch_handle.batch_id,
            )
            if retained_entry_labels
            else cleanup_handle
        )
        failures.update(self._local_handle_validation_failures(retained_handle))
        interrupted_starts = self._snapshot_interrupted_starts(batch_handle.batch_id)
        for entry in retained_handle.entries:
            retained_start = interrupted_starts.get(entry.label)
            if retained_start is not None and retained_start.entry != entry:
                failures[entry.label] = "interrupted start cleanup requires the unchanged original batch entry"
        self._add_missing_failures(
            failures,
            self._retained_context_failures(
                retained_handle,
                request_context,
                identity_context,
                artifact_context=artifact_context,
            ),
        )
        active_handle = self._without_failed_entries(retained_handle, failures)
        retained_labels = tuple(
            entry.label
            for entry in active_handle.entries
            if (request_context is not None and entry.label in request_context)
            or (artifact_context is not None and entry.label in artifact_context)
            or (request_context is None and artifact_context is None)
        )
        cleanup_failures = self._cleanup_collected_entries(
            active_handle,
            result_labels=retained_labels,
            entry_order=entry_order,
            request_context=request_context,
            artifact_context=artifact_context,
            supervisor=supervisor,
            cleanup_artifacts=cleanup_artifacts,
        )
        failures.update(cleanup_failures)
        self._drop_unreferenced_supervision_contexts()
        return failures

    def _cleanup_planned_start_failures(
        self,
        batch_handle: BatchHandle,
        *,
        entry_order: EntryOrder = "as_started",
        verified_never_dispatched_entries: tuple[ExecutionHandle, ...] = (),
    ) -> dict[str, str]:
        context_snapshot = self._snapshot_batch_context(batch_handle.batch_id)
        request_context = context_snapshot.request_context
        identity_context = context_snapshot.identity_context
        failures = self._local_handle_validation_failures(batch_handle)
        self._add_missing_failures(
            failures,
            self._retained_context_failures(batch_handle, request_context, identity_context),
        )
        active_handle = self._without_failed_entries(batch_handle, failures)
        cleanup_failures = self._cleanup_started_entries(
            tuple(active_handle.entries),
            batch_id=batch_handle.batch_id,
            request_context=request_context,
            confirmed_started_labels=set(),
            verified_never_dispatched_entries=verified_never_dispatched_entries,
        )
        failures.update(cleanup_failures)
        cleaned_labels = tuple(entry.label for entry in active_handle.entries if entry.label not in cleanup_failures)
        self._forget_batch_labels(batch_handle.batch_id, cleaned_labels)
        self._drop_unreferenced_supervision_contexts()
        return failures

    def stop_and_collect(
        self,
        batch_handle: BatchHandle,
        *,
        local_base_dir: Path,
        timeout: float = 30.0,
        poll_interval: float = 0.25,
        cleanup_on_success: bool = True,
        forget_on_complete: bool = True,
        entry_order: EntryOrder = "as_started",
        harvest_state_base_dir: Path | None = None,
    ) -> BatchResult:
        if not batch_handle.entries:
            self._validate_entry_order(entry_order)
            return BatchResult(results={}, failures={})

        results: dict[str, Any] = {}
        failures: dict[str, str] = {}
        context_snapshot = self._snapshot_batch_context(batch_handle.batch_id)
        request_context = context_snapshot.request_context
        artifact_context = context_snapshot.artifact_context
        identity_context = context_snapshot.identity_context
        harvest_state_context = self._harvest_state_context_for_collect(
            batch_handle,
            harvest_state_base_dir=harvest_state_base_dir,
            harvest_state_context=context_snapshot.harvest_state_context,
        )
        supervisor = context_snapshot.supervisor
        failures.update(self._local_handle_validation_failures(batch_handle))
        self._add_missing_failures(
            failures,
            self._retained_context_failures(
                batch_handle,
                request_context,
                identity_context,
                artifact_context=artifact_context,
            ),
        )
        active_handle = self._without_failed_entries(batch_handle, failures)
        self._add_missing_failures(
            failures,
            self._stop_and_collect_context_failures(
                active_handle,
                request_context=request_context,
                artifact_context=artifact_context,
            ),
        )
        active_handle = self._without_failed_entries(batch_handle, failures)
        self._add_missing_failures(
            failures,
            self._stop_and_collect_preflight_failures(
                active_handle,
                local_base_dir=local_base_dir,
                request_context=request_context,
                artifact_context=artifact_context,
                harvest_state_context=harvest_state_context,
                entry_order=entry_order,
            ),
        )
        active_handle = self._without_failed_entries(batch_handle, failures)

        for route, entries in self._group_handles(active_handle, entry_order=entry_order):
            try:
                with self._open_session(route) as session:
                    runner = self._make_job_runner(session)
                    for entry in entries:
                        try:
                            self._stop_entry(
                                runner,
                                batch_handle=batch_handle,
                                entry=entry,
                                request_context=request_context,
                            )
                        except Exception as exc:
                            failures[entry.label] = str(exc)
            except Exception as exc:
                for entry in entries:
                    failures[entry.label] = str(exc)

        wait_handle = self._without_failed_entries(active_handle, failures)
        for route, entries in self._group_handles(wait_handle, entry_order=entry_order):
            try:
                with self._open_session(route) as session:
                    runner = self._make_job_runner(session)
                    for entry in entries:
                        if entry.label in failures:
                            continue
                        try:
                            terminal_group_deadline = (
                                None
                                if timeout is None
                                else time.monotonic() + max(timeout, 0.0)
                            )
                            status = call_with_optional_kwargs(
                                runner.wait,
                                entry.job_handle,
                                required_kwargs={"timeout": timeout, "poll_interval": poll_interval},
                                optional_kwargs={"retry_unknown": True},
                            )
                            self._require_exited_with_code(status, entry.job_handle.job_id, action="stop")
                            self._verify_supervised_terminal_group_for_collection(
                                supervisor,
                                entry,
                                session=session,
                                record_cleanup_failure=True,
                                retry_pending=True,
                                deadline=terminal_group_deadline,
                                poll_interval=poll_interval,
                            )
                            result = self._collect_entry(
                                runner,
                                batch_handle=batch_handle,
                                entry=entry,
                                local_base_dir=local_base_dir,
                                cleanup_on_success=False,
                                request_context=request_context,
                                artifact_context=artifact_context,
                                harvest_state_context=harvest_state_context,
                            )
                            results[entry.label] = result
                        except Exception as exc:
                            failures[entry.label] = str(exc)
            except Exception as exc:
                for entry in entries:
                    if entry.label not in failures:
                        failures[entry.label] = str(exc)

        cleaned_all_entries = False
        successful_labels: tuple[str, ...] = ()
        successful_labels = self._successful_result_labels(results)
        if successful_labels:
            artifact_source_failures = self._record_supervised_artifact_sources(
                active_handle,
                results=results,
                result_labels=successful_labels,
                supervisor=supervisor,
            )
            failures.update(artifact_source_failures)
            for label in artifact_source_failures:
                results.pop(label, None)
            successful_labels = tuple(label for label in successful_labels if label not in artifact_source_failures)

        if cleanup_on_success and not failures:
            cleaned_all_entries = len(successful_labels) == len(active_handle.entries)
            cleanup_failures = self._cleanup_collected_entries(
                active_handle,
                result_labels=successful_labels,
                entry_order=entry_order,
                request_context=request_context,
                artifact_context=artifact_context,
                supervisor=supervisor,
            )
            failures.update(cleanup_failures)
            for label in cleanup_failures:
                results.pop(label, None)

        if forget_on_complete and not failures and cleanup_on_success and cleaned_all_entries:
            self._forget_completed_batch(batch_handle.batch_id)
        else:
            self._drop_unreferenced_supervision_contexts()
        return BatchResult(results=dict(results), failures=failures)

    @staticmethod
    def _verify_supervised_terminal_group_for_collection(
        supervisor,
        entry: ExecutionHandle,
        *,
        session,
        record_cleanup_failure: bool,
        retry_pending: bool = False,
        deadline: float | None = None,
        poll_interval: float = 0.25,
    ) -> None:
        """Fail closed before a supervised final artifact download."""

        if supervisor is None:
            return
        verify_terminal_group = getattr(
            supervisor,
            "verify_terminal_group_for_cleanup",
            None,
        )
        if not callable(verify_terminal_group):
            raise RuntimeError("supervision cannot verify the terminal process group")
        while True:
            try:
                verify_terminal_group(entry, session=session)
                return
            except Exception as exc:
                from wirestride.supervision import RemoteWatchdog

                if retry_pending and RemoteWatchdog.terminal_group_confirmation_is_pending(exc):
                    remaining = None if deadline is None else deadline - time.monotonic()
                    if remaining is None or remaining > 0:
                        sleep_for = max(poll_interval, 0.05)
                        if remaining is not None:
                            sleep_for = min(sleep_for, remaining)
                        time.sleep(sleep_for)
                        continue
                if record_cleanup_failure:
                    mark_cleanup_failed = getattr(supervisor, "mark_cleanup_failed", None)
                    if callable(mark_cleanup_failed):
                        mark_cleanup_failed(entry, error=str(exc))
                raise

    @contextmanager
    def _open_session(self, route: RouteSpec):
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
        body_error: BaseException | None = None
        entered = False
        connected = self.connector_cls(route).connect()
        try:
            session_context = call_with_optional_kwargs(
                self.session_cls,
                connected,
                optional_kwargs=optional_kwargs,
            )
            with session_context as session:
                entered = True
                try:
                    yield session
                except BaseException as exc:
                    body_error = exc
                    raise
        except BaseException as exit_error:
            if not entered:
                # The session did not acquire ownership, so __exit__ cannot close the route.
                with suppress(BaseException):
                    connected.close()
            if body_error is not None and exit_error is not body_error:
                # Preserve the body failure if exit or its truth conversion fails.
                raise body_error from None
            raise

    @contextmanager
    def _open_observation_session(
        self,
        route: RouteSpec,
        *,
        deadline: float | None,
        route_task: _ObservationRouteTask,
    ):
        remaining = self._observation_remaining(deadline)
        if remaining is not None and remaining <= 0.0:
            raise TimeoutError("observation deadline expired")

        connector = self.connector_cls(route)
        route_task.register_connector(connector)
        connected = None
        session_completed = False
        try:
            timeout_cap_set = False
            if remaining is not None:
                set_timeout_cap = getattr(connector, "_set_timeout_cap", None)
                if callable(set_timeout_cap):
                    set_timeout_cap(remaining)
                    timeout_cap_set = True
            if timeout_cap_set:
                enable_bounded_resolution = getattr(
                    connector,
                    "_enable_bounded_first_hop_resolution",
                    None,
                )
                if callable(enable_bounded_resolution):
                    enable_bounded_resolution()

            connected = connector.connect()
            remaining = self._observation_remaining(deadline)
            if remaining is not None and remaining <= 0.0:
                route_task.cancel_connector(connector)
                raise TimeoutError("observation deadline expired")

            default_timeout = self.operation_timeout if remaining is None else remaining
            optional_kwargs: dict[str, Any] = {
                "default_timeout": default_timeout,
                "transfer_idle_timeout": default_timeout,
                "max_output_bytes": self.max_output_bytes,
                "max_transcript_bytes": self.max_transcript_bytes,
            }
            if not self._artifact_limits_omitted:
                optional_kwargs["artifact_limits"] = self.artifact_limits
            if not self._transfer_limits_omitted:
                optional_kwargs["transfer_limits"] = self.transfer_limits
            session_context = call_with_optional_kwargs(
                self.session_cls,
                connected,
                optional_kwargs=optional_kwargs,
            )
            session_body_completed = False
            with session_context as session:
                yield session
                session_body_completed = True
            session_completed = session_body_completed
        finally:
            if not session_completed:
                route_task.cancel_connector(connector)
            if connected is not None:
                close_connected = getattr(connected, "close", None)
                if callable(close_connected):
                    try:
                        close_connected()
                    except BaseException:
                        route_task.cancel_connector(connector)
                        with suppress(BaseException):
                            close_connected()
            route_task.clear_connector(connector)

    def _make_job_runner(self, session):
        optional_kwargs: dict[str, Any] = {
            "operation_timeout": self.operation_timeout,
            "transfer_idle_timeout": self.transfer_idle_timeout,
        }
        if not self._artifact_limits_omitted:
            optional_kwargs["artifact_limits"] = self.artifact_limits
        if not self._transfer_limits_omitted:
            optional_kwargs["transfer_limits"] = self.transfer_limits
        return call_with_optional_kwargs(
            self.job_runner_cls,
            session,
            required_kwargs={"remote_base_dir": self.remote_base_dir},
            optional_kwargs=optional_kwargs,
        )

    @staticmethod
    def _validate_observation_options(
        *,
        timeout: float | None,
        max_parallel_routes: int,
    ) -> float | None:
        if type(max_parallel_routes) is not int or max_parallel_routes < 1:
            raise ValueError("max_parallel_routes must be an integer greater than or equal to 1")
        if timeout is None:
            return None
        try:
            is_finite = type(timeout) in (int, float) and math.isfinite(timeout)
        except OverflowError:
            is_finite = False
        if not is_finite or timeout < 0:
            raise ValueError("timeout must be a finite non-negative number or None")
        return float(timeout)

    def _validate_observation_handle(self, batch_handle: BatchHandle) -> None:
        if not isinstance(batch_handle, BatchHandle):
            raise ResumeContextError("observe requires a BatchHandle")
        if not isinstance(batch_handle.batch_id, str) or not batch_handle.batch_id:
            raise RouteValidationError("batch handle batch_id must not be empty")

        seen_labels: set[str] = set()
        for entry in batch_handle.entries:
            if not isinstance(entry, ExecutionHandle):
                raise ResumeContextError("batch handle entries must be ExecutionHandle instances")
            if not isinstance(entry.label, str) or not entry.label:
                raise RouteValidationError("batch entry label must not be empty")
            if entry.label in seen_labels:
                raise RouteValidationError(f"duplicate batch entry label: {entry.label}")
            seen_labels.add(entry.label)

        for entry in batch_handle.entries:
            if not isinstance(entry.job_handle, JobHandle):
                raise ResumeContextError(f"batch entry {entry.label!r} requires a JobHandle")
            if not isinstance(entry.job_handle.route, RouteSpec):
                raise ResumeContextError(
                    f"batch entry {entry.label!r} job handle requires a RouteSpec"
                )
            if not isinstance(entry.job_handle.tool, str) or not entry.job_handle.tool:
                raise ResumeContextError(
                    f"batch entry {entry.label!r} job handle tool must not be empty"
                )
            validate_job_handle_for_runner(
                entry.job_handle,
                remote_base_dir=self.remote_base_dir,
            )
            if not isinstance(entry.job_handle.job_token, str) or not entry.job_handle.job_token:
                raise ResumeContextError(
                    f"refusing to use redacted handle for job {entry.job_handle.job_id}: identity token is required"
                )

    def _observe_route(
        self,
        route: RouteSpec,
        entries: tuple[ExecutionHandle, ...],
        *,
        deadline: float | None,
        route_task: _ObservationRouteTask,
        session_provider: Callable[..., Any] | None = None,
    ) -> dict[str, JobObservation]:
        route_started = time.monotonic()
        observations: dict[str, JobObservation] = {}
        session_provider = (
            self._open_observation_session
            if session_provider is None
            else session_provider
        )
        try:
            with session_provider(
                route,
                deadline=deadline,
                route_task=route_task,
            ) as session:
                runner = self._make_job_runner(session)
                for index, entry in enumerate(entries):
                    entry_started = time.monotonic()
                    remaining = self._observation_remaining(deadline)
                    if remaining is not None and remaining <= 0.0:
                        self._add_route_observation_failures(
                            observations,
                            entries[index:],
                            outcome=ObservationOutcome.TIMEOUT,
                            started_monotonic=route_started,
                        )
                        route_task.record_observations(observations)
                        break
                    try:
                        status = call_with_optional_kwargs(
                            runner.status,
                            entry.job_handle,
                            optional_kwargs={"timeout": remaining},
                        )
                        if not isinstance(status, JobStatus) or status.job_id != entry.job_handle.job_id:
                            raise RuntimeError("remote status did not match the requested job")
                        if self._observation_deadline_expired(deadline):
                            raise TimeoutError("observation deadline expired")
                        observed_at = self._observation_wall_time(route_task.started_at)
                        observations[entry.label] = JobObservation(
                            label=entry.label,
                            job_id=entry.job_handle.job_id,
                            tool=entry.job_handle.tool,
                            status=status,
                            outcome=ObservationOutcome.OBSERVED,
                            observed_at=observed_at,
                            latency_seconds=max(0.0, time.monotonic() - entry_started),
                        )
                        route_task.record_observations(observations)
                    except Exception as exc:  # noqa: BLE001 - represented as a sanitized observation.
                        outcome = self._observation_failure_outcome(exc, deadline=deadline)
                        observations[entry.label] = self._failed_observation(
                            entry,
                            outcome=outcome,
                            latency_seconds=max(0.0, time.monotonic() - entry_started),
                        )
                        if outcome in (
                            ObservationOutcome.TIMEOUT,
                            ObservationOutcome.CONNECTION_FAILED,
                        ):
                            self._add_route_observation_failures(
                                observations,
                                entries[index + 1 :],
                                outcome=outcome,
                                started_monotonic=route_started,
                            )
                        route_task.record_observations(observations)
                        if outcome in (
                            ObservationOutcome.TIMEOUT,
                            ObservationOutcome.CONNECTION_FAILED,
                        ):
                            break
        except Exception as exc:  # noqa: BLE001 - represented as sanitized per-job failures.
            outcome = self._observation_failure_outcome(exc, deadline=deadline)
            missing_entries = tuple(entry for entry in entries if entry.label not in observations)
            self._add_route_observation_failures(
                observations,
                missing_entries,
                outcome=outcome,
                started_monotonic=route_started,
            )
            route_task.record_observations(observations)
        return observations

    def _start_observation_workers(
        self,
        scheduler: _ObservationTaskScheduler,
        collector: _ObservationResultCollector,
        *,
        workers: list[Thread],
        stop_workers: Event,
        max_parallel_routes: int,
        route_observer: Callable[..., dict[str, JobObservation]],
    ) -> None:
        with self._observation_worker_lock:
            self._observation_workers = {
                worker for worker in self._observation_workers if worker.is_alive()
            }
            self._observation_cancel_threads = {
                cancel_thread
                for cancel_thread in self._observation_cancel_threads
                if cancel_thread.is_alive()
            }
            available_slots = max(
                0,
                max_parallel_routes
                - len(self._observation_workers)
                - len(self._observation_cancel_threads),
            )
            worker_count = min(available_slots, scheduler.route_count)
            for _index in range(worker_count):
                worker = Thread(
                    target=self._observation_worker,
                    args=(scheduler, collector),
                    kwargs={
                        "stop_workers": stop_workers,
                        "route_observer": route_observer,
                    },
                    name="wirestride-observe-worker",
                    daemon=True,
                )
                self._observation_workers.add(worker)
                workers.append(worker)
                try:
                    worker.start()
                except Exception:
                    if not worker.is_alive():
                        self._observation_workers.discard(worker)
                        workers.pop()
                    break
                except BaseException:
                    if not worker.is_alive():
                        self._observation_workers.discard(worker)
                        workers.pop()
                    raise

    def _observation_worker(
        self,
        scheduler: _ObservationTaskScheduler,
        collector: _ObservationResultCollector,
        *,
        stop_workers: Event,
        route_observer: Callable[..., dict[str, JobObservation]],
    ) -> None:
        try:
            while not stop_workers.is_set():
                task = scheduler.claim()
                if task is None:
                    return
                accepted = False
                try:
                    try:
                        observations = route_observer(
                            task.route,
                            task.entries,
                            deadline=task.deadline,
                            route_task=task,
                        )
                    except BaseException:  # Worker failures become sanitized observations.
                        outcome = (
                            ObservationOutcome.TIMEOUT
                            if self._observation_deadline_expired(task.deadline)
                            else ObservationOutcome.REMOTE_ERROR
                        )
                        route_started = time.monotonic()
                        observations = task.snapshot_observations()
                        self._add_route_observation_failures(
                            observations,
                            task.entries,
                            outcome=outcome,
                            started_monotonic=route_started,
                        )
                        task.record_observations(observations)
                    accepted = collector.publish(task, observations)
                    if not accepted:
                        return
                finally:
                    if accepted:
                        scheduler.complete(task)
        finally:
            with self._observation_worker_lock:
                self._observation_workers.discard(current_thread())

    def _reap_observation_workers(
        self,
        workers: tuple[Thread, ...],
        *,
        deadline: float | None,
    ) -> None:
        reap_budget = _OBSERVATION_WORKER_REAP_TIMEOUT
        if deadline is not None:
            reap_budget = min(
                reap_budget,
                max(0.0, deadline - time.monotonic()),
            )
        reap_deadline = time.monotonic() + reap_budget
        for worker in workers:
            remaining = max(0.0, reap_deadline - time.monotonic())
            if remaining <= 0.0:
                break
            worker.join(timeout=remaining)
        with self._observation_worker_lock:
            self._observation_workers = {
                worker for worker in self._observation_workers if worker.is_alive()
            }

    def _dispatch_observation_cancellations(
        self,
        cancellations: tuple[tuple[_ObservationRouteTask, Any], ...],
        *,
        max_parallel_routes: int,
    ) -> None:
        with self._observation_worker_lock:
            self._observation_cancel_threads = {
                cancel_thread
                for cancel_thread in self._observation_cancel_threads
                if cancel_thread.is_alive()
            }
            available_slots = max(
                0,
                max_parallel_routes - len(self._observation_cancel_threads),
            )
            for route_task, connector in cancellations[:available_slots]:
                cancel_thread = Thread(
                    target=self._cancel_observation_connector,
                    args=(route_task, connector),
                    name="wirestride-observe-connector-cancel",
                    daemon=True,
                )
                self._observation_cancel_threads.add(cancel_thread)
                try:
                    cancel_thread.start()
                except Exception:
                    if not cancel_thread.is_alive():
                        self._observation_cancel_threads.discard(cancel_thread)
                except BaseException:
                    self._observation_cancel_threads.discard(cancel_thread)
                    raise

    def _cancel_observation_connector(
        self,
        route_task: _ObservationRouteTask,
        connector: Any,
    ) -> None:
        try:
            route_task.cancel_connector(connector)
        finally:
            with self._observation_worker_lock:
                self._observation_cancel_threads.discard(current_thread())

    @staticmethod
    def _observation_remaining(deadline: float | None) -> float | None:
        if deadline is None:
            return None
        return max(0.0, deadline - time.monotonic())

    @staticmethod
    def _observation_wall_time(lower_bound: datetime) -> datetime:
        """Read wall time without moving an observation timeline backwards."""

        return max(lower_bound, datetime.now(timezone.utc))

    @classmethod
    def _observation_completed_at(
        cls,
        started_at: datetime,
        observations: Iterable[JobObservation] = (),
    ) -> datetime:
        """Bound every successful observation inside the batch time interval."""

        completed_at = cls._observation_wall_time(started_at)
        latest_observed_at = max(
            (
                observation.observed_at
                for observation in observations
                if observation.observed_at is not None
            ),
            default=completed_at,
        )
        return max(completed_at, latest_observed_at)

    @classmethod
    def _observation_deadline_expired(cls, deadline: float | None) -> bool:
        if deadline is None:
            return False
        remaining = cls._observation_remaining(deadline)
        assert remaining is not None
        return remaining <= 0.0

    @classmethod
    def _observation_failure_outcome(
        cls,
        exc: Exception,
        *,
        deadline: float | None,
    ) -> ObservationOutcome:
        if isinstance(exc, TimeoutError):
            return ObservationOutcome.TIMEOUT
        if cls._observation_deadline_expired(deadline):
            return ObservationOutcome.TIMEOUT
        if isinstance(
            exc,
            (ConnectionHopError, OSError, EOFError, paramiko.SSHException),
        ):
            return ObservationOutcome.CONNECTION_FAILED
        return ObservationOutcome.REMOTE_ERROR

    @staticmethod
    def _failed_observation(
        entry: ExecutionHandle,
        *,
        outcome: ObservationOutcome,
        latency_seconds: float,
    ) -> JobObservation:
        return JobObservation(
            label=entry.label,
            job_id=entry.job_handle.job_id,
            tool=entry.job_handle.tool,
            status=None,
            outcome=outcome,
            observed_at=None,
            latency_seconds=max(0.0, latency_seconds),
            error_code=outcome.value,
            message=_OBSERVATION_MESSAGES[outcome],
        )

    @classmethod
    def _add_route_observation_failures(
        cls,
        observations: dict[str, JobObservation],
        entries: tuple[ExecutionHandle, ...],
        *,
        outcome: ObservationOutcome,
        started_monotonic: float,
    ) -> None:
        latency = max(0.0, time.monotonic() - started_monotonic)
        for entry in entries:
            observations.setdefault(
                entry.label,
                cls._failed_observation(
                    entry,
                    outcome=outcome,
                    latency_seconds=latency,
                ),
            )

    def _validate_job_handle_for_runner(
        self,
        runner,
        entry: ExecutionHandle,
        *,
        identity_action: Literal["cleanup", "use"] = "cleanup",
    ) -> None:
        validate_job_handle_for_runner(
            entry.job_handle,
            remote_base_dir=getattr(runner, "remote_base_dir", self.remote_base_dir),
        )
        if not entry.job_handle.job_token:
            raise ResumeContextError(
                f"refusing to use redacted handle for job {entry.job_handle.job_id}: identity token is required"
            )
        verify_method = getattr(runner, "verify_cleanup_identity", None)
        if not callable(verify_method):
            raise ResumeContextError(
                f"refusing to use job handle {entry.job_handle.job_id}: runner cannot verify remote identity"
            )
        try:
            verify_method(entry.job_handle)
        except JobIdentityError as exc:
            message = str(exc)
            cleanup_prefix = f"refusing to cleanup job {entry.job_handle.job_id}:"
            if identity_action == "use":
                detail = message.removeprefix(cleanup_prefix).strip() if message.startswith(cleanup_prefix) else message
                if "cleanup" in detail.casefold():
                    detail = "remote process identity could not be verified"
                raise JobIdentityError(
                    f"refusing to use job handle {entry.job_handle.job_id}: {detail}"
                ) from exc
            raise

    def _group_requests(self, requests: tuple[ExecutionRequest, ...]) -> dict[RouteSpec, list[ExecutionRequest]]:
        seen: set[str] = set()
        grouped: dict[RouteSpec, list[ExecutionRequest]] = {}
        for request in requests:
            if request.label in seen:
                raise RouteValidationError(f"duplicate execution request label: {request.label}")
            seen.add(request.label)
            grouped.setdefault(request.route, []).append(request)
        return grouped

    def _group_handles(
        self,
        batch_handle: BatchHandle,
        *,
        entry_order: EntryOrder,
    ) -> tuple[tuple[RouteSpec, tuple[ExecutionHandle, ...]], ...]:
        self._validate_entry_order(entry_order)
        if entry_order == "reverse":
            return self._group_handles_by_contiguous_order(tuple(reversed(batch_handle.entries)))

        grouped: dict[RouteSpec, list[ExecutionHandle]] = {}
        for entry in batch_handle.entries:
            grouped.setdefault(entry.job_handle.route, []).append(entry)
        return tuple((route, tuple(entries)) for route, entries in grouped.items())

    @staticmethod
    def _validate_entry_order(entry_order: EntryOrder) -> None:
        if entry_order not in ("as_started", "reverse"):
            raise RouteValidationError(f"unsupported batch entry_order: {entry_order}")

    def _group_handles_by_contiguous_order(
        self,
        entries: tuple[ExecutionHandle, ...],
    ) -> tuple[tuple[RouteSpec, tuple[ExecutionHandle, ...]], ...]:
        grouped: list[tuple[RouteSpec, list[ExecutionHandle]]] = []
        for entry in entries:
            route = entry.job_handle.route
            if grouped and grouped[-1][0] == route:
                grouped[-1][1].append(entry)
            else:
                grouped.append((route, [entry]))
        return tuple((route, tuple(route_entries)) for route, route_entries in grouped)

    def _lookup_request(self, batch_handle: BatchHandle, label: str) -> ExecutionRequest | None:
        with self._request_registry_lock:
            request_map = self._request_registry.get(batch_handle.batch_id)
            if request_map is None:
                return None
            try:
                self._request_registry.move_to_end(batch_handle.batch_id)
            except KeyError:
                return None
            return request_map.get(label)

    def _snapshot_batch_requests(self, batch_id: str) -> dict[str, ExecutionRequest] | None:
        return self._snapshot_batch_context(batch_id).request_context

    def _snapshot_batch_artifacts(self, batch_id: str) -> dict[str, tuple[ArtifactSpec, ...]] | None:
        return self._snapshot_batch_context(batch_id).artifact_context

    def _snapshot_cleaned_artifact_labels(self, batch_id: str) -> set[str]:
        with self._request_registry_lock:
            labels = self._artifact_cleanup_registry.get(batch_id)
            if labels is None:
                return set()
            try:
                self._artifact_cleanup_registry.move_to_end(batch_id)
            except KeyError:
                return set()
            return set(labels)

    def _mark_batch_artifacts_cleaned(self, batch_id: str, label: str) -> None:
        with self._request_registry_lock:
            labels = self._artifact_cleanup_registry.setdefault(batch_id, set())
            labels.add(label)
            self._artifact_cleanup_registry.move_to_end(batch_id)

    def _snapshot_batch_identities(self, batch_id: str) -> dict[str, tuple[str, str]] | None:
        return self._snapshot_batch_context(batch_id).identity_context

    def _snapshot_batch_harvest_state_dirs(self, batch_id: str) -> dict[str, Path] | None:
        return self._snapshot_batch_context(batch_id).harvest_state_context

    def _snapshot_batch_context(self, batch_id: str) -> _BatchContextSnapshot:
        with self._request_registry_lock:
            request_map = self._request_registry.get(batch_id)
            artifact_map = self._artifact_registry.get(batch_id)
            identity_map = self._identity_registry.get(batch_id)
            harvest_map = self._harvest_state_registry.get(batch_id)
            supervisor = self._supervision_registry.get(batch_id)
            request_context = dict(request_map) if request_map is not None else None
            artifact_context = dict(artifact_map) if artifact_map is not None else None
            identity_context = dict(identity_map) if identity_map is not None else None
            harvest_state_context = dict(harvest_map) if harvest_map is not None else None
            if request_map is not None:
                try:
                    self._request_registry.move_to_end(batch_id)
                except KeyError:
                    request_context = None
            if artifact_map is not None:
                try:
                    self._artifact_registry.move_to_end(batch_id)
                except KeyError:
                    artifact_context = None
            if identity_map is not None:
                try:
                    self._identity_registry.move_to_end(batch_id)
                except KeyError:
                    identity_context = None
            if harvest_map is not None:
                try:
                    self._harvest_state_registry.move_to_end(batch_id)
                except KeyError:
                    harvest_state_context = None
            if supervisor is not None:
                try:
                    self._supervision_registry.move_to_end(batch_id)
                except KeyError:
                    supervisor = None
            return _BatchContextSnapshot(
                request_context=request_context,
                artifact_context=artifact_context,
                identity_context=identity_context,
                harvest_state_context=harvest_state_context,
                supervisor=supervisor,
            )

    def _harvest_state_context_for_collect(
        self,
        batch_handle: BatchHandle,
        *,
        harvest_state_base_dir: Path | None,
        harvest_state_context: dict[str, Path] | None | _UnsetHarvestStateContext = _HARVEST_STATE_CONTEXT_UNSET,
    ) -> dict[str, Path] | None:
        if isinstance(harvest_state_context, _UnsetHarvestStateContext):
            context = dict(self._snapshot_batch_harvest_state_dirs(batch_handle.batch_id) or {})
        else:
            context = dict(harvest_state_context or {})
        if harvest_state_base_dir is None:
            return context or None

        base_dir = Path(harvest_state_base_dir)
        for entry in batch_handle.entries:
            if entry.label in context:
                continue
            local_dir = self._normalize_batch_harvest_state_dir(base_dir / entry.local_dir_name)
            if self._harvest_state_dir_has_state(local_dir):
                context[entry.label] = local_dir
        return context or None

    @staticmethod
    def _normalize_batch_harvest_state_dir(local_dir: Path) -> Path:
        return Path(local_dir).expanduser().resolve(strict=False)

    @staticmethod
    def _harvest_state_dir_has_state(local_dir: Path) -> bool:
        # The per-entry harvest state is written by TcpdumpAdapter, so anchor the directory
        # name on its constant rather than a duplicated literal that could silently drift.
        state_dir = Path(local_dir) / TcpdumpAdapter._HARVEST_STATE_DIR
        try:
            return any(path.is_file() for path in state_dir.iterdir())
        except OSError:
            return False

    def _remember_batch_harvest_state_dir(self, batch_id: str, label: str, local_dir: Path) -> None:
        normalized_dir = self._normalize_batch_harvest_state_dir(local_dir)
        with self._request_registry_lock:
            harvest_map = self._harvest_state_registry.setdefault(batch_id, {})
            harvest_map[label] = normalized_dir
            self._harvest_state_registry.move_to_end(batch_id)
            self._prune_retained_batch_contexts()

    def _validate_batch_harvest_state_dir(self, batch_id: str, label: str, local_dir: Path) -> None:
        with self._request_registry_lock:
            harvest_map = self._harvest_state_registry.get(batch_id)
            if harvest_map is None:
                return
            existing = harvest_map.get(label)
        if existing is None:
            return
        local_dir = self._normalize_batch_harvest_state_dir(local_dir)
        if existing != local_dir:
            raise ResumeContextError(
                f"batch entry {label!r} harvest directory changed from {existing} to {local_dir}; "
                "use the same local_base_dir for repeated harvest polls"
            )

    def _remember_batch_requests(
        self,
        batch_id: str,
        request_map: dict[str, ExecutionRequest],
        artifact_map: dict[str, tuple[ArtifactSpec, ...]],
        identity_map: dict[str, tuple[str, str]],
        *,
        prune: bool = True,
    ) -> None:
        with self._request_registry_lock:
            self._request_registry[batch_id] = request_map
            self._artifact_registry[batch_id] = artifact_map
            self._identity_registry[batch_id] = identity_map
            self._artifact_cleanup_registry.setdefault(batch_id, set())
            self._request_registry.move_to_end(batch_id)
            self._artifact_registry.move_to_end(batch_id)
            self._identity_registry.move_to_end(batch_id)
            self._artifact_cleanup_registry.move_to_end(batch_id)
            if prune:
                self._prune_retained_batch_contexts()

    def _remember_batch_supervision(self, batch_id: str, supervisor) -> None:
        with self._request_registry_lock:
            self._supervision_registry[batch_id] = supervisor
            self._supervision_registry.move_to_end(batch_id)
            self._prune_retained_batch_contexts()

    def _snapshot_batch_supervision(self, batch_id: str):
        return self._snapshot_batch_context(batch_id).supervisor

    def _forget_completed_batch(self, batch_id: str) -> None:
        # A caller may collect a subset. Only retire the whole batch after the
        # per-label cleanup has released every sibling's context and recovery.
        with self._request_registry_lock:
            if (
                batch_id in self._core_retained_batch_ids()
                or self._artifact_cleanup_registry.get(batch_id)
                or self._cleanup_retry_registry.get(batch_id)
                or batch_id in self._start_recovery_batch_ids
                or self._has_active_supervision_context(batch_id)
            ):
                return
            self.forget(batch_id)

    def _forget_batch_labels(self, batch_id: str, labels: tuple[str, ...]) -> None:
        if not labels:
            return
        with self._request_registry_lock:
            interrupted_starts = self._interrupted_start_registry.get(batch_id, {})
            guarded = any(label in interrupted_starts for label in labels)
            supervisor = self._supervision_registry.get(batch_id) if guarded else None
        if not guarded:
            self._forget_batch_labels_once(batch_id, labels)
            return
        try:
            self._forget_batch_labels_once(
                batch_id,
                labels,
                complete_release=True,
                stop_heartbeat=False,
            )
        except BaseException:
            self._forget_batch_labels_once(
                batch_id,
                labels,
                complete_release=True,
                stop_heartbeat=False,
            )
            self._stop_released_batch_supervisor(batch_id, supervisor)
            raise
        self._stop_released_batch_supervisor(batch_id, supervisor)

    def _forget_batch_labels_once(
        self,
        batch_id: str,
        labels: tuple[str, ...],
        *,
        complete_release: bool = False,
        stop_heartbeat: bool = True,
    ) -> None:
        with self._request_registry_lock:
            interrupted_starts = self._interrupted_start_registry.get(batch_id)
            if interrupted_starts is not None:
                for label in labels:
                    interrupted_starts.pop(label, None)
                if not interrupted_starts:
                    self._interrupted_start_registry.pop(batch_id, None)
            never_dispatched = self._never_dispatched_entry_registry.get(batch_id)
            if never_dispatched is not None:
                for label in labels:
                    never_dispatched.pop(label, None)
                if not never_dispatched:
                    self._never_dispatched_entry_registry.pop(batch_id, None)
            recovery = self.last_start_recovery_handle
            if recovery is not None and recovery.batch_id == batch_id:
                pending_retirement = self._pending_start_retirement_registry.get(batch_id)
                pending_anchor_label = (
                    pending_retirement.anchor.label
                    if pending_retirement is not None
                    else None
                )
                remaining = tuple(
                    entry
                    for entry in recovery.entries
                    if entry.label not in labels or entry.label == pending_anchor_label
                )
                self.last_start_recovery_handle = (
                    BatchHandle(entries=remaining, batch_id=batch_id) if remaining else None
                )
            request_map = self._request_registry.get(batch_id)
            artifact_map = self._artifact_registry.get(batch_id)
            identity_map = self._identity_registry.get(batch_id)
            cleanup_map = self._artifact_cleanup_registry.get(batch_id)
            harvest_map = self._harvest_state_registry.get(batch_id)
            if (
                request_map is None
                and artifact_map is None
                and identity_map is None
                and cleanup_map is None
                and harvest_map is None
            ):
                if not complete_release:
                    return
            if request_map is not None:
                for label in labels:
                    request_map.pop(label, None)
            if artifact_map is not None:
                for label in labels:
                    artifact_map.pop(label, None)
            if identity_map is not None:
                for label in labels:
                    identity_map.pop(label, None)
            if cleanup_map is not None:
                for label in labels:
                    cleanup_map.discard(label)
            if harvest_map is not None:
                for label in labels:
                    harvest_map.pop(label, None)
            if request_map:
                self._request_registry.move_to_end(batch_id)
            else:
                self._request_registry.pop(batch_id, None)
            if artifact_map:
                self._artifact_registry.move_to_end(batch_id)
            else:
                self._artifact_registry.pop(batch_id, None)
            if identity_map:
                self._identity_registry.move_to_end(batch_id)
            else:
                self._identity_registry.pop(batch_id, None)
            if cleanup_map:
                self._artifact_cleanup_registry.move_to_end(batch_id)
            else:
                self._artifact_cleanup_registry.pop(batch_id, None)
            if harvest_map:
                self._harvest_state_registry.move_to_end(batch_id)
            else:
                self._harvest_state_registry.pop(batch_id, None)
            if (
                not self._request_registry.get(batch_id)
                and not self._artifact_registry.get(batch_id)
                and not self._identity_registry.get(batch_id)
                and not self._artifact_cleanup_registry.get(batch_id)
                and not self._harvest_state_registry.get(batch_id)
            ):
                if batch_id not in self._pending_start_retirement_registry:
                    self._start_recovery_batch_ids.discard(batch_id)
                    supervisor = self._supervision_registry.pop(batch_id, None)
                    if supervisor is not None and stop_heartbeat:
                        supervisor.stop_heartbeat()

    def _stop_released_batch_supervisor(self, batch_id: str, supervisor) -> None:
        if supervisor is None:
            return
        with self._request_registry_lock:
            released = self._supervision_registry.get(batch_id) is not supervisor
        if released:
            supervisor.stop_heartbeat()

    def _remember_never_dispatched_entry(self, batch_id: str, entry: ExecutionHandle) -> None:
        with self._request_registry_lock:
            self._never_dispatched_entry_registry.setdefault(batch_id, {})[entry.label] = entry

    def _snapshot_interrupted_starts(
        self, batch_id: str,
    ) -> dict[str, _RetainedInterruptedStart]:
        with self._request_registry_lock:
            return dict(self._interrupted_start_registry.get(batch_id, {}))

    @staticmethod
    def _redacted_retirement_anchor(entry: ExecutionHandle) -> ExecutionHandle:
        return ExecutionHandle(
            label=entry.label,
            job_handle=replace(
                entry.job_handle,
                route=RouteSpec.from_dict(entry.job_handle.route.to_dict()),
            ),
            local_dir_name=entry.local_dir_name,
            serialized_request=entry.serialized_request,
        )

    @classmethod
    def _matches_pending_start_retirement_anchor(
        cls,
        entry: ExecutionHandle,
        anchor: ExecutionHandle,
    ) -> bool:
        return cls._redacted_retirement_anchor(entry) == anchor

    def _remember_pending_start_retirement(
        self,
        batch_id: str,
        anchor: ExecutionHandle,
        labels: tuple[str, ...],
        supervisor,
    ) -> None:
        if not labels:
            return
        redacted_anchor = self._redacted_retirement_anchor(anchor)
        with self._request_registry_lock:
            self._pending_start_retirement_registry[batch_id] = _PendingStartRetirement(
                anchor=redacted_anchor,
                labels=labels,
            )
            self._supervision_registry[batch_id] = supervisor
            self._start_recovery_batch_ids.add(batch_id)
        self._sync_pending_start_recovery_handle(batch_id)

    def _snapshot_pending_start_retirement(
        self,
        batch_id: str,
    ) -> _PendingStartRetirement | None:
        with self._request_registry_lock:
            return self._pending_start_retirement_registry.get(batch_id)

    def _pending_start_retirement_labels(self, batch_id: str) -> tuple[str, ...]:
        pending = self._snapshot_pending_start_retirement(batch_id)
        return pending.labels if pending is not None else ()

    def _sync_pending_start_recovery_handle(self, batch_id: str) -> None:
        with self._request_registry_lock:
            pending = self._pending_start_retirement_registry.get(batch_id)
            recovery = self.last_start_recovery_handle
            if recovery is not None and recovery.batch_id != batch_id:
                return
            if recovery is None:
                entries: tuple[ExecutionHandle, ...] = ()
            else:
                entries = tuple(
                    entry
                    for entry in recovery.entries
                    if pending is None or entry.label != pending.anchor.label
                )
            if pending is not None:
                entries = (*entries, pending.anchor)
            self.last_start_recovery_handle = (
                BatchHandle(entries=entries, batch_id=batch_id) if entries else None
            )

    def _retire_pending_start_labels(self, batch_id: str) -> dict[str, str]:
        pending = self._snapshot_pending_start_retirement(batch_id)
        if pending is None:
            return {}
        # The pending record proves that remote cleanup already completed.  Release
        # any interrupted-start capability left by an interrupted local handoff
        # while that record still keeps the recovery anchor actionable.
        self._forget_batch_labels(batch_id, (pending.anchor.label,))
        with self._request_registry_lock:
            supervisor = self._supervision_registry.get(batch_id)
        if supervisor is None:
            failures = {
                label: "pending start retirement coordinator is unavailable"
                for label in pending.labels
            }
        else:
            retire_pending = getattr(supervisor, "_retire_pending_start_labels", None)
            if not callable(retire_pending):
                failures = {
                    label: "pending start retirement is unsupported by the coordinator"
                    for label in pending.labels
                }
            else:
                try:
                    failures = dict(retire_pending(pending.labels))
                except Exception as exc:
                    failures = {label: str(exc) for label in pending.labels}
        with self._request_registry_lock:
            current = self._pending_start_retirement_registry.get(batch_id)
            if current != pending:
                return failures
            remaining = tuple(label for label in pending.labels if label in failures)
            if remaining:
                self._pending_start_retirement_registry[batch_id] = _PendingStartRetirement(
                    anchor=pending.anchor,
                    labels=remaining,
                )
            else:
                self._pending_start_retirement_registry.pop(batch_id, None)
                recovery = self.last_start_recovery_handle
                if recovery is not None and recovery.batch_id == batch_id:
                    retained_entries = tuple(
                        entry
                        for entry in recovery.entries
                        if entry.label != pending.anchor.label
                    )
                    self.last_start_recovery_handle = (
                        BatchHandle(entries=retained_entries, batch_id=batch_id)
                        if retained_entries
                        else None
                    )
                if not self._request_registry.get(batch_id):
                    self._start_recovery_batch_ids.discard(batch_id)
        self._sync_pending_start_recovery_handle(batch_id)
        if not remaining:
            self._drop_unreferenced_supervision_contexts()
        return failures

    def _cleanup_interrupted_start_entry(
        self,
        runner: JobRunner,
        entry: ExecutionHandle,
        contexts: dict[str, _RetainedInterruptedStart],
        *,
        batch_id: str,
        supervisor=None,
        cleanup_artifacts: bool = True,
    ) -> bool:
        retained = contexts.get(entry.label)
        if retained is None:
            return False
        original = retained.entry
        context = retained.cleanup
        if original != entry or context.handle != entry.job_handle:
            raise ResumeContextError("interrupted start cleanup requires the unchanged original batch entry")
        runner._adopt_interrupted_start_context(context)
        call_with_optional_kwargs(
            runner.cleanup,
            entry.job_handle,
            optional_kwargs={"cleanup_artifacts": cleanup_artifacts},
        )
        if supervisor is not None:
            # This is still a pending journal label, never a published job.
            self._remember_pending_start_retirement(
                batch_id,
                original,
                retained.pending_labels,
                supervisor,
            )
            self._forget_batch_labels(batch_id, (entry.label,))
            retirement_failures = self._retire_pending_start_labels(batch_id)
            if retirement_failures:
                raise _PendingStartRetirementError(retirement_failures)
        return True

    def _never_dispatched_entries(
        self,
        batch_id: str,
        entries: tuple[ExecutionHandle, ...],
    ) -> tuple[ExecutionHandle, ...]:
        return tuple(
            original
            for entry in entries
            if (original := self._never_dispatched_entry(batch_id, entry)) is not None
        )

    def _never_dispatched_entry(
        self,
        batch_id: str,
        entry: ExecutionHandle,
    ) -> ExecutionHandle | None:
        """Return callback proof only for the unchanged original entry."""

        with self._request_registry_lock:
            original = self._never_dispatched_entry_registry.get(batch_id, {}).get(entry.label)
            return original if original == entry else None

    def _forget_never_dispatched_labels(self, batch_id: str, labels: tuple[str, ...]) -> None:
        with self._request_registry_lock:
            never_dispatched = self._never_dispatched_entry_registry.get(batch_id)
            if never_dispatched is None:
                return
            for label in labels:
                never_dispatched.pop(label, None)
            if not never_dispatched:
                self._never_dispatched_entry_registry.pop(batch_id, None)

    def _drop_unreferenced_supervision_contexts(self) -> None:
        with self._request_registry_lock:
            active_batch_ids = self._core_retained_batch_ids()
            active_batch_ids.update(self._pending_start_retirement_registry)
            for batch_id in tuple(self._supervision_registry):
                if batch_id not in active_batch_ids:
                    supervisor = self._supervision_registry.get(batch_id)
                    if supervisor is not None and not self._supervision_context_has_uncollected_jobs(supervisor):
                        supervisor = self._supervision_registry.pop(batch_id, None)
                        if supervisor is not None:
                            supervisor.stop_heartbeat()
                        cleanup_labels = self._artifact_cleanup_registry.get(batch_id)
                        if not cleanup_labels:
                            self._artifact_cleanup_registry.pop(batch_id, None)

    def _prune_retained_batch_contexts(self) -> None:
        with self._request_registry_lock:
            while len(self._request_registry) > self.max_retained_batches:
                removed_batch_id = self._pop_prunable_batch_id(self._request_registry)
                if removed_batch_id is None:
                    break
                self._drop_retained_batch_context(removed_batch_id)
            while len(self._artifact_registry) > self.max_retained_batches:
                removed_batch_id = self._pop_prunable_batch_id(self._artifact_registry)
                if removed_batch_id is None:
                    break
                self._drop_retained_batch_context(removed_batch_id)
            while len(self._identity_registry) > self.max_retained_batches:
                removed_batch_id = self._pop_prunable_batch_id(self._identity_registry)
                if removed_batch_id is None:
                    break
                self._drop_retained_batch_context(removed_batch_id)
            while len(self._harvest_state_registry) > self.max_retained_batches:
                removed_batch_id = self._pop_prunable_batch_id(self._harvest_state_registry)
                if removed_batch_id is None:
                    break
                self._drop_retained_batch_context(removed_batch_id)
            self._drop_empty_unreferenced_cleanup_markers()
            self._drop_unreferenced_supervision_contexts()

    def _core_retained_batch_ids(self) -> set[str]:
        active_batch_ids = set(self._request_registry)
        active_batch_ids.update(self._artifact_registry)
        active_batch_ids.update(self._identity_registry)
        active_batch_ids.update(self._harvest_state_registry)
        return active_batch_ids

    def _drop_retained_batch_context(self, batch_id: str) -> None:
        if batch_id in self._start_recovery_batch_ids or self._has_active_supervision_context(batch_id):
            return
        self._request_registry.pop(batch_id, None)
        self._artifact_registry.pop(batch_id, None)
        self._identity_registry.pop(batch_id, None)
        self._harvest_state_registry.pop(batch_id, None)
        self._interrupted_start_registry.pop(batch_id, None)
        cleanup_labels = self._artifact_cleanup_registry.get(batch_id)
        if not cleanup_labels:
            self._artifact_cleanup_registry.pop(batch_id, None)

    def _drop_empty_unreferenced_cleanup_markers(self) -> None:
        active_batch_ids = self._core_retained_batch_ids()
        active_batch_ids.update(self._supervision_registry)
        for batch_id, labels in tuple(self._artifact_cleanup_registry.items()):
            if not labels and batch_id not in active_batch_ids:
                self._artifact_cleanup_registry.pop(batch_id, None)

    def _pop_prunable_batch_id(self, registry: OrderedDict[str, Any]) -> str | None:
        for batch_id in tuple(registry):
            if batch_id not in self._start_recovery_batch_ids and not self._has_active_supervision_context(batch_id):
                registry.pop(batch_id, None)
                return batch_id
        return None

    def _has_active_supervision_context(self, batch_id: str) -> bool:
        supervisor = self._supervision_registry.get(batch_id)
        return supervisor is not None and self._supervision_context_has_uncollected_jobs(supervisor)

    @staticmethod
    def _supervision_context_has_uncollected_jobs(supervisor) -> bool:
        try:
            records = supervisor.journal.list_jobs()
        except Exception:
            return True
        return any(
            record.batch_id == supervisor.batch_id and getattr(record.state, "value", str(record.state)) != "collected"
            for record in records
        )

    def _build_local_dir_names(self, requests: tuple[ExecutionRequest, ...]) -> dict[str, str]:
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
    def _require_exited_with_code(status, job_id: str, *, action: str) -> None:
        if status.state.value != "exited" or status.exit_code is None:
            raise RuntimeError(f"job {job_id} did not {action} with an exit code")

    @staticmethod
    def _successful_result_labels(results: dict[str, Any]) -> tuple[str, ...]:
        return tuple(label for label, result in results.items() if getattr(result, "exit_code", None) == 0)

    @staticmethod
    def _add_missing_failures(target: dict[str, str], source: dict[str, str]) -> None:
        for label, message in source.items():
            target.setdefault(label, message)

    def _local_handle_validation_failures(self, batch_handle: BatchHandle) -> dict[str, str]:
        failures: dict[str, str] = {}
        seen_labels: set[str] = set()
        for entry in batch_handle.entries:
            if entry.label in seen_labels:
                failures[entry.label] = f"duplicate batch entry label: {entry.label}"
                continue
            seen_labels.add(entry.label)
            try:
                validate_job_handle_for_runner(entry.job_handle, remote_base_dir=self.remote_base_dir)
                if not entry.job_handle.job_token:
                    raise ResumeContextError(
                        f"refusing to use redacted handle for job {entry.job_handle.job_id}: "
                        "identity token is required"
                    )
            except Exception as exc:
                failures[entry.label] = str(exc)
        return failures

    def _entry_status(self, batch_handle: BatchHandle, label: str) -> JobStatus:
        try:
            entry = next(entry for entry in batch_handle.entries if entry.label == label)
        except StopIteration as exc:
            raise ResumeContextError(f"batch entry {label!r} is not present in the handle") from exc
        partial_handle = BatchHandle(entries=(entry,), batch_id=batch_handle.batch_id)
        failures = self._local_handle_validation_failures(partial_handle)
        if failures:
            raise ResumeContextError(failures[entry.label])
        for route, entries in self._group_handles(partial_handle, entry_order="as_started"):
            with self._open_session(route) as session:
                runner = self._make_job_runner(session)
                return runner.status(entries[0].job_handle)
        raise ResumeContextError(f"batch entry {label!r} is not present in the handle")

    def _retained_context_failures(
        self,
        batch_handle: BatchHandle,
        request_context: dict[str, ExecutionRequest] | None,
        identity_context: dict[str, tuple[str, str]] | None,
        *,
        artifact_context: dict[str, tuple[ArtifactSpec, ...]] | None = None,
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        if request_context is None and artifact_context is None and identity_context is None:
            return failures
        for entry in batch_handle.entries:
            request = request_context.get(entry.label) if request_context is not None else None
            artifact_manifest = artifact_context.get(entry.label) if artifact_context is not None else None
            expected_identity = identity_context.get(entry.label) if identity_context is not None else None
            has_trusted_context = request is not None or artifact_manifest is not None
            if not has_trusted_context and expected_identity is None:
                failures[entry.label] = (
                    f"batch entry {entry.label!r} has no retained start context for this batch"
                )
                continue
            if has_trusted_context and expected_identity is None:
                failures[entry.label] = (
                    f"batch entry {entry.label!r} retained context is missing identity context"
                )
                continue
            if expected_identity is not None and not has_trusted_context:
                failures[entry.label] = (
                    f"batch entry {entry.label!r} has retained identity context without request or artifact context"
                )
                continue
            if request is not None and entry.job_handle.route != request.route:
                failures[entry.label] = f"batch entry {entry.label!r} route does not match retained request route"
                continue
            if not entry.job_handle.job_token:
                failures[entry.label] = (
                    f"batch entry {entry.label!r} identity token is required for retained start context"
                )
                continue
            current_identity = (entry.job_handle.job_id, entry.job_handle.job_token)
            if current_identity != expected_identity:
                failures[entry.label] = (
                    f"batch entry {entry.label!r} job identity does not match retained start context"
                )
        return failures

    def _stop_and_collect_context_failures(
        self,
        batch_handle: BatchHandle,
        *,
        request_context: dict[str, ExecutionRequest] | None,
        artifact_context: dict[str, tuple[ArtifactSpec, ...]] | None,
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        for entry in batch_handle.entries:
            has_retained_context = request_context is not None and entry.label in request_context
            has_artifact_context = artifact_context is not None and entry.label in artifact_context
            try:
                adapter, spec = self._resolve_request_context(
                    batch_handle,
                    entry,
                    request_context=request_context,
                )
                if not has_retained_context:
                    stop_failure = self._missing_live_stop_context_reason(entry, adapter, spec)
                    if stop_failure is not None:
                        failures[entry.label] = stop_failure
                        continue
                if not (has_retained_context or has_artifact_context):
                    collect_failure = self._missing_live_collect_context_reason(entry, adapter, spec)
                    if collect_failure is not None:
                        failures[entry.label] = collect_failure
            except Exception as exc:
                failures[entry.label] = str(exc)
        return failures

    def _stop_context_failures(
        self,
        batch_handle: BatchHandle,
        *,
        request_context: dict[str, ExecutionRequest] | None,
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        for entry in batch_handle.entries:
            if request_context is not None and entry.label in request_context:
                continue
            try:
                adapter, spec = self._resolve_request_context(
                    batch_handle,
                    entry,
                    request_context=request_context,
                )
                failure = self._missing_live_stop_context_reason(entry, adapter, spec)
                if failure is not None:
                    failures[entry.label] = failure
            except Exception as exc:
                failures[entry.label] = str(exc)
        return failures

    def _stop_and_collect_preflight_failures(
        self,
        batch_handle: BatchHandle,
        *,
        local_base_dir: Path,
        request_context: dict[str, ExecutionRequest] | None,
        artifact_context: dict[str, tuple[ArtifactSpec, ...]] | None,
        harvest_state_context: dict[str, Path] | None,
        entry_order: EntryOrder,
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        if not callable(getattr(self.job_runner_cls, "_preflight_collect_context", None)):
            return failures
        for route, entries in self._group_handles(batch_handle, entry_order=entry_order):
            try:
                with self._open_session(route) as session:
                    runner = self._make_job_runner(session)
                    preflight_collect_context = runner._preflight_collect_context
                    for entry in entries:
                        try:
                            adapter, spec = self._resolve_request_context(
                                batch_handle,
                                entry,
                                request_context=request_context,
                            )
                            has_retained_context = request_context is not None and entry.label in request_context
                            has_artifact_context = artifact_context is not None and entry.label in artifact_context
                            if has_retained_context or has_artifact_context:
                                self._seed_runner_trusted_context(
                                    runner,
                                    entry=entry,
                                    adapter=adapter,
                                    spec=spec,
                                    artifact_context=artifact_context,
                                )
                            call_with_optional_kwargs(
                                preflight_collect_context,
                                entry.job_handle,
                                required_kwargs={
                                    "adapter": adapter,
                                    "spec": spec,
                                    "trust_caller_context": has_retained_context or has_artifact_context,
                                    "local_dir": Path(local_base_dir) / entry.local_dir_name,
                                },
                                optional_kwargs={
                                    "harvest_state_dir": (
                                        harvest_state_context.get(entry.label)
                                        if harvest_state_context is not None
                                        else None
                                    ),
                                },
                            )
                        except Exception as exc:
                            failures[entry.label] = str(exc)
            except Exception as exc:
                for entry in entries:
                    failures[entry.label] = str(exc)
        return failures

    @staticmethod
    def _missing_live_collect_context_reason(entry: ExecutionHandle, adapter, spec) -> str | None:
        if JobRunner._needs_privileged_collect_context(spec):
            return "requires live start context for privileged artifact collection"
        if adapter.requires_trusted_stage_context(spec):
            return "requires live start context for artifact staging"
        if adapter.requires_trusted_final_collect_context(spec):
            return "requires live start context for final artifact filtering"
        if adapter.requires_trusted_cleanup_context(spec):
            return "requires live start context for external artifact staging or cleanup"
        spec_manifest = BatchRunner._recompute_artifact_manifest(
            adapter,
            spec,
            entry.job_handle.remote_workdir,
        )
        spec_manifest_issue = BatchRunner._external_or_lifecycle_manifest_reason(entry, spec_manifest)
        if spec_manifest_issue is not None:
            return spec_manifest_issue
        artifact_manifest = tuple(entry.job_handle.artifact_manifest)
        if artifact_manifest != tuple(spec_manifest):
            return "artifact manifest does not match serialized request"
        return BatchRunner._external_or_lifecycle_manifest_reason(entry, artifact_manifest)

    @staticmethod
    def _missing_live_stop_context_reason(entry: ExecutionHandle, adapter, spec) -> str | None:
        stop_context_issue = JobRunner._serialized_restored_stop_context_failure(entry.job_handle)
        if stop_context_issue is not None:
            return stop_context_issue
        if JobRunner._needs_privileged_stop_context(spec):
            return "requires live start context for privileged stop"
        try:
            JobRunner._reject_detached_command_only_privileged_stop(
                entry.job_handle,
                spec,
                has_trusted_context=False,
                has_verified_restored_payload=True,
            )
        except (ResumeContextError, RouteValidationError) as exc:
            return str(exc)
        tcpdump_stop_issue = BatchRunner._tcpdump_stop_fingerprint_context_reason(entry, adapter, spec)
        if tcpdump_stop_issue is not None:
            return tcpdump_stop_issue
        spec_manifest = BatchRunner._recompute_artifact_manifest(
            adapter,
            spec,
            entry.job_handle.remote_workdir,
        )
        spec_manifest_issue = BatchRunner._external_or_lifecycle_manifest_reason(entry, spec_manifest)
        if spec_manifest_issue is not None:
            return spec_manifest_issue
        return BatchRunner._external_or_lifecycle_manifest_reason(entry, tuple(entry.job_handle.artifact_manifest))

    @staticmethod
    def _tcpdump_stop_fingerprint_context_reason(entry: ExecutionHandle, adapter, spec) -> str | None:
        if not isinstance(adapter, TcpdumpAdapter) or not isinstance(spec, TcpdumpSpec):
            return None
        serialized_request = entry.resume_serialized_request or entry.serialized_request
        if serialized_request is None:
            return None
        expected = serialized_request.get("harvest_fingerprint")
        actual = BatchRunner._harvest_fingerprint(adapter, spec, entry.job_handle.remote_workdir)
        if actual is None:
            return None
        if expected is None and not JobRunner._forced_stop_requires_restored_drop_user_payload(spec):
            return None
        if expected == actual:
            return None
        return "requires live start context to verify tcpdump privilege-drop stop semantics"

    @staticmethod
    def _external_or_lifecycle_manifest_reason(
        entry: ExecutionHandle,
        artifact_manifest: tuple[ArtifactSpec, ...],
    ) -> str | None:
        if JobRunner._artifact_manifest_references_reserved_lifecycle_paths(entry.job_handle, artifact_manifest):
            return "requires live start context for runner lifecycle paths"
        if JobRunner._artifact_manifest_references_external_paths(entry.job_handle, artifact_manifest):
            return "requires live start context for external artifact collection"
        return None

    @staticmethod
    def _without_failed_entries(batch_handle: BatchHandle, failures: dict[str, str]) -> BatchHandle:
        if not failures:
            return batch_handle
        failed_labels = set(failures)
        return BatchHandle(
            entries=tuple(entry for entry in batch_handle.entries if entry.label not in failed_labels),
            batch_id=batch_handle.batch_id,
        )

    def _remember_completed_cleanups(self, batch_id: str, completed: dict[str, tuple[JobHandle, bool]]) -> None:
        if not completed:
            return
        with self._request_registry_lock:
            self._cleanup_retry_registry.setdefault(batch_id, {}).update(completed)
            self._cleanup_retry_registry.move_to_end(batch_id)
            while len(self._cleanup_retry_registry) > self.max_retained_batches:
                self._cleanup_retry_registry.popitem(last=False)

    def _cleanup_collected_entries(
        self,
        batch_handle: BatchHandle,
        *,
        result_labels: tuple[str, ...],
        entry_order: EntryOrder,
        request_context: dict[str, ExecutionRequest] | None = None,
        artifact_context: dict[str, tuple[ArtifactSpec, ...]] | None = None,
        supervisor=None,
        cleanup_artifacts: bool = True,
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        labels = set(result_labels)
        if not labels:
            return failures
        interrupted_starts = self._snapshot_interrupted_starts(batch_handle.batch_id)
        completed: dict[str, tuple[JobHandle, bool]] = {}

        def release(entry: ExecutionHandle) -> None:
            # Retire each confirmed label before proceeding to the next job.
            completed[entry.label] = (self._redacted_retirement_anchor(entry).job_handle, cleanup_artifacts)
            self._forget_batch_labels(batch_handle.batch_id, (entry.label,))

        for route, entries in self._group_handles(batch_handle, entry_order=entry_order):
            selected_entries = tuple(entry for entry in entries if entry.label in labels)
            if not selected_entries:
                continue
            try:
                with self._open_session(route) as session:
                    runner = self._make_job_runner(session)
                    cleaned_artifact_labels = self._snapshot_cleaned_artifact_labels(batch_handle.batch_id)
                    for entry in selected_entries:
                        try:
                            if self._cleanup_interrupted_start_entry(
                                runner, entry, interrupted_starts,
                                batch_id=batch_handle.batch_id,
                                supervisor=supervisor, cleanup_artifacts=cleanup_artifacts,
                            ):
                                release(entry)
                                continue
                            adapter, spec = self._resolve_request_context(
                                batch_handle,
                                entry,
                                request_context=request_context,
                            )
                            has_retained_context = request_context is not None and entry.label in request_context
                            has_artifact_context = artifact_context is not None and entry.label in artifact_context
                            if adapter.requires_trusted_cleanup_context(spec) and not (
                                has_retained_context or has_artifact_context
                            ):
                                raise ResumeContextError(
                                    "requires live start context for external artifact cleanup"
                                )
                            if not (has_retained_context or has_artifact_context):
                                handle_manifest_issue = self._external_or_lifecycle_manifest_reason(
                                    entry,
                                    tuple(entry.job_handle.artifact_manifest),
                                )
                                if handle_manifest_issue is not None:
                                    raise ResumeContextError(handle_manifest_issue)
                            if artifact_context is not None and entry.label in artifact_context:
                                artifact_manifest = artifact_context[entry.label]
                            else:
                                artifact_manifest = self._recompute_artifact_manifest(
                                    adapter,
                                    spec,
                                    entry.job_handle.remote_workdir,
                                )
                            if not (
                                has_retained_context or has_artifact_context
                            ) and JobRunner._artifact_manifest_references_reserved_lifecycle_paths(
                                entry.job_handle,
                                artifact_manifest,
                            ):
                                raise ResumeContextError(
                                    "requires live start context for runner lifecycle cleanup"
                                )
                            if not (
                                has_retained_context or has_artifact_context
                            ) and JobRunner._artifact_manifest_references_external_paths(
                                entry.job_handle,
                                artifact_manifest,
                            ):
                                raise ResumeContextError(
                                    "requires live start context for external artifact cleanup"
                                )
                            remote_workdir_lost_after_reboot = False
                            never_dispatched_entry = self._never_dispatched_entry(
                                batch_handle.batch_id, entry
                            )
                            if supervisor is not None:
                                verify_terminal_group = getattr(
                                    supervisor,
                                    "verify_terminal_group_for_cleanup",
                                    None,
                                )
                                has_fenced_never_dispatched_start = getattr(
                                    supervisor,
                                    "_has_fenced_never_dispatched_start",
                                    None,
                                )
                                if callable(verify_terminal_group):
                                    remote_workdir_lost_after_reboot = bool(
                                        verify_terminal_group(entry, session=session)
                                    )
                                if (
                                    callable(verify_terminal_group)
                                    and callable(has_fenced_never_dispatched_start)
                                    and has_fenced_never_dispatched_start(entry)
                                ):
                                    # The fenced journal snapshot is the authority
                                    # after a controller interruption, even when the
                                    # local callback cache was never written.
                                    never_dispatched_entry = never_dispatched_entry or entry
                                else:
                                    never_dispatched_entry = None
                            if never_dispatched_entry is not None:
                                self._cleanup_planned_start_entry(
                                    runner,
                                    entry=never_dispatched_entry,
                                    adapter=adapter,
                                    spec=spec,
                                    session=session,
                                    supervisor=supervisor,
                                    verified_never_dispatched=True,
                                    cleanup_artifacts=cleanup_artifacts,
                                )
                                release(entry)
                                continue
                            if remote_workdir_lost_after_reboot:
                                if cleanup_artifacts and JobRunner._artifact_manifest_references_external_paths(
                                    entry.job_handle,
                                    artifact_manifest,
                                ):
                                    raise ResumeContextError(
                                        "cannot safely clean external artifacts after the reboot-lost "
                                        "runner workdir"
                                    )
                                if supervisor is not None and not supervisor.mark_collected(
                                    entry,
                                    session=session,
                                ):
                                    raise RuntimeError("remote watchdog unregister failed")
                                release(entry)
                                continue
                            self._validate_job_handle_for_runner(runner, entry)
                            verify_terminal_status = getattr(runner, "verify_cleanup_terminal_status", None)
                            if callable(verify_terminal_status):
                                verify_terminal_status(entry.job_handle)
                            else:
                                status = runner.status(entry.job_handle)
                                if status.state == JobState.RUNNING:
                                    raise RuntimeError(f"job {entry.job_handle.job_id} is still running")
                                if status.state != JobState.EXITED:
                                    raise RuntimeError(
                                        f"job {entry.job_handle.job_id} terminal state could not be "
                                        "verified for cleanup"
                                    )
                            if cleanup_artifacts and entry.label not in cleaned_artifact_labels:
                                adapter.cleanup_artifacts(
                                    session,
                                    spec,
                                    entry.job_handle,
                                    artifact_manifest,
                                )
                                self._mark_batch_artifacts_cleaned(batch_handle.batch_id, entry.label)
                                cleaned_artifact_labels.add(entry.label)
                            self._seed_runner_trusted_context(
                                runner,
                                entry=entry,
                                adapter=adapter,
                                spec=spec,
                                artifact_context={entry.label: artifact_manifest},
                            )
                            if cleanup_artifacts:
                                self._mark_runner_trusted_artifacts_cleaned(runner, entry)
                            if supervisor is not None and not supervisor.mark_collected(entry, session=session):
                                raise RuntimeError("remote watchdog unregister failed")
                            call_with_optional_kwargs(
                                runner.cleanup,
                                entry.job_handle,
                                optional_kwargs={"cleanup_artifacts": False},
                            )
                            release(entry)
                        except Exception as exc:
                            if isinstance(exc, _PendingStartRetirementError):
                                failures.update(exc.failures)
                            else:
                                failures[entry.label] = str(exc)
                            if (
                                supervisor is not None
                                and entry.label not in interrupted_starts
                                and not isinstance(exc, _PendingStartRetirementError)
                            ):
                                supervisor.mark_cleanup_failed(entry, error=str(exc))
            except BaseException as exc:
                if not isinstance(exc, Exception):
                    self._remember_completed_cleanups(batch_handle.batch_id, completed)
                    raise
                for entry in selected_entries:
                    failures[entry.label] = str(exc)
        if failures:
            self._remember_completed_cleanups(batch_handle.batch_id, completed)
        return failures

    def _collect_entry(
        self,
        runner: JobRunner,
        *,
        batch_handle: BatchHandle,
        entry: ExecutionHandle,
        local_base_dir: Path,
        cleanup_on_success: bool,
        request_context: dict[str, ExecutionRequest] | None,
        artifact_context: dict[str, tuple[ArtifactSpec, ...]] | None,
        harvest_state_context: dict[str, Path] | None,
    ):
        adapter, spec = self._resolve_request_context(batch_handle, entry, request_context=request_context)
        has_retained_context = request_context is not None and entry.label in request_context
        has_artifact_context = artifact_context is not None and entry.label in artifact_context
        trust_caller_context = has_retained_context or has_artifact_context
        if not trust_caller_context:
            missing_context_reason = self._missing_live_collect_context_reason(entry, adapter, spec)
            if missing_context_reason is not None:
                raise ResumeContextError(missing_context_reason)
        if has_retained_context:
            self._seed_runner_trusted_context(
                runner,
                entry=entry,
                adapter=adapter,
                spec=spec,
                artifact_context=artifact_context,
            )
        elif has_artifact_context:
            self._seed_runner_trusted_context(
                runner,
                entry=entry,
                adapter=adapter,
                spec=spec,
                artifact_context=artifact_context,
            )
        return call_with_optional_kwargs(
            runner.collect,
            entry.job_handle,
            required_kwargs={
                "local_dir": local_base_dir / entry.local_dir_name,
                "adapter": adapter,
                "spec": spec,
                "cleanup_on_success": cleanup_on_success,
            },
            optional_kwargs={
                "trust_caller_context": trust_caller_context,
                "harvest_state_dir": (
                    harvest_state_context.get(entry.label)
                    if harvest_state_context is not None
                    else None
                ),
            },
        )

    def _record_supervised_artifact_sources(
        self,
        batch_handle: BatchHandle,
        *,
        results: dict[str, Any],
        result_labels: tuple[str, ...],
        supervisor=None,
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        if supervisor is None:
            return failures
        labels = set(result_labels)
        for entry in batch_handle.entries:
            if entry.label not in labels:
                continue
            result = results.get(entry.label)
            downloaded_artifacts = getattr(result, "downloaded_artifacts", None)
            if not downloaded_artifacts:
                continue
            try:
                supervisor.record_artifact_sources(
                    entry,
                    downloaded_artifacts=downloaded_artifacts,
                )
            except Exception as exc:
                failures[entry.label] = str(exc)
                supervisor.mark_cleanup_failed(entry, error=str(exc))
        return failures

    @staticmethod
    def _seed_runner_trusted_context(
        runner: JobRunner,
        *,
        entry: ExecutionHandle,
        adapter,
        spec,
        artifact_context: dict[str, tuple[ArtifactSpec, ...]] | None,
    ) -> None:
        if artifact_context is not None and entry.label in artifact_context:
            artifact_manifest = artifact_context[entry.label]
        else:
            artifact_manifest = BatchRunner._recompute_artifact_manifest(
                adapter,
                spec,
                entry.job_handle.remote_workdir,
            )
        try:
            command = adapter.build_command(spec, entry.job_handle.remote_workdir)
        except Exception:  # noqa: BLE001 - trusted collect/cleanup can proceed without stop privilege hints.
            command = None
        remember = getattr(runner, "_remember_trusted_job", None)
        if callable(remember):
            call_with_optional_kwargs(
                remember,
                entry.job_handle,
                required_kwargs={
                    "adapter": adapter,
                    "spec": spec,
                    "artifact_manifest": artifact_manifest,
                },
                optional_kwargs={"command": command},
            )

    @staticmethod
    def _mark_runner_trusted_artifacts_cleaned(runner: JobRunner, entry: ExecutionHandle) -> None:
        mark_cleaned = getattr(runner, "_mark_trusted_artifacts_cleaned", None)
        if callable(mark_cleaned):
            mark_cleaned(entry.job_handle)

    @staticmethod
    def _recompute_artifact_manifest(adapter, spec, remote_workdir: str) -> tuple[ArtifactSpec, ...]:
        if type(adapter).artifact_manifest is not ToolAdapter.artifact_manifest:
            return tuple(adapter.artifact_manifest(spec, remote_workdir))
        command = adapter.build_command(spec, remote_workdir)
        if isinstance(command, CommandSpec) and command.expected_artifacts:
            return tuple(command.expected_artifacts)
        return ()

    @staticmethod
    def _validate_harvest_artifact_manifest(entry: ExecutionHandle, adapter, spec) -> None:
        artifact_manifest = BatchRunner._recompute_artifact_manifest(
            adapter,
            spec,
            entry.job_handle.remote_workdir,
        )
        if tuple(entry.job_handle.artifact_manifest) != tuple(artifact_manifest):
            raise ResumeContextError(
                f"batch entry {entry.label!r} harvest artifact manifest does not match the handle"
            )

    @staticmethod
    def _harvest_fingerprint(adapter, spec, remote_workdir: str) -> dict[str, object] | None:
        if not isinstance(adapter, TcpdumpAdapter) or not isinstance(spec, TcpdumpSpec):
            return None
        strategy = spec.strategy.to_dict() if spec.strategy is not None else None
        return {
            "tool": adapter.tool_name,
            "artifact_manifest": [
                artifact.to_dict() for artifact in adapter.artifact_manifest(spec, remote_workdir)
            ],
            "rotation_file_size_mb": spec.rotation_file_size_mb,
            "rotation_file_duration_seconds": spec.rotation_file_duration_seconds,
            "rotation_file_count": spec.rotation_file_count,
            "allow_unbounded_capture": spec.allow_unbounded_capture,
            "sudo": spec.sudo,
            "su_user_present": spec.su_user is not None,
            "privilege_drop_user": spec.privilege_drop_user,
            "strategy": strategy,
        }

    @staticmethod
    def _validate_harvest_fingerprint(
        entry: ExecutionHandle,
        adapter,
        spec,
        serialized_request: dict[str, object],
    ) -> None:
        expected = serialized_request.get("harvest_fingerprint")
        actual = BatchRunner._harvest_fingerprint(adapter, spec, entry.job_handle.remote_workdir)
        if actual is None:
            return
        if expected != actual:
            raise ResumeContextError(
                f"batch entry {entry.label!r} harvest fingerprint does not match the handle"
            )

    def _stop_entry(
        self,
        runner: JobRunner,
        *,
        batch_handle: BatchHandle,
        entry: ExecutionHandle,
        request_context: dict[str, ExecutionRequest] | None,
    ) -> None:
        adapter = None
        spec = None
        serialized_request = entry.resume_serialized_request or entry.serialized_request
        has_serialized_context = serialized_request is not None
        has_retained_context = request_context is not None and entry.label in request_context
        if has_serialized_context or has_retained_context:
            adapter, spec = self._resolve_request_context(batch_handle, entry, request_context=request_context)
            if has_retained_context:
                self._seed_runner_trusted_context(
                    runner,
                    entry=entry,
                    adapter=adapter,
                    spec=spec,
                    artifact_context=None,
                )
        call_with_optional_kwargs(
            runner.stop,
            entry.job_handle,
            required_kwargs={"spec": spec},
            optional_kwargs={"adapter": adapter},
        )

    def _validate_restored_capture_remote_payload(
        self,
        session,
        entry: ExecutionHandle,
        adapter,
        spec,
        *,
        action: str,
    ) -> None:
        def read_payload_text(payload_path: str, max_bytes: int) -> str:
            if not supports_explicit_keyword(session.read_text, "max_bytes"):
                raise ResourceLimitError(f"remote file {payload_path} requires explicit max_bytes support")
            return call_with_optional_kwargs(
                session.read_text,
                payload_path,
                required_kwargs={"max_bytes": max_bytes},
                optional_kwargs={
                    "timeout": self.transfer_idle_timeout,
                },
            )

        JobRunner._verify_restored_capture_payload_matches_remote(
            entry.job_handle,
            spec,
            adapter=adapter,
            action=action,
            read_payload_text=read_payload_text,
            context=f"batch entry {entry.label!r}",
        )

    def _resolve_harvest_context(
        self,
        batch_handle: BatchHandle,
        entry: ExecutionHandle,
        *,
        request_context: dict[str, ExecutionRequest] | None = None,
    ):
        request = (
            request_context.get(entry.label)
            if request_context is not None
            else self._lookup_request(batch_handle, entry.label)
        )
        if request is not None:
            self._validate_retained_request_route(entry, request)
            harvest_slices = getattr(request.adapter, "harvest_rotated_slices", None)
            if not callable(harvest_slices):
                return None
            return request.adapter, request.spec, harvest_slices

        serialized_request = entry.resume_serialized_request or entry.serialized_request
        if serialized_request is None:
            raise ResumeContextError(
                f"batch entry {entry.label!r} has no serialized adapter context; "
                "register the adapter before starting or collect with the original BatchRunner"
            )

        adapter_key = serialized_request.get("adapter")
        if not isinstance(adapter_key, str) or adapter_key not in _ADAPTER_RESUME_BY_KEY:
            raise ResumeContextError(f"batch entry {entry.label!r} references unknown adapter key: {adapter_key!r}")

        registration = _ADAPTER_RESUME_BY_KEY[adapter_key]
        adapter = registration.adapter_factory()
        if adapter.tool_name != entry.job_handle.tool:
            raise ResumeContextError(
                f"batch entry {entry.label!r} was started with tool {entry.job_handle.tool!r}; "
                f"serialized adapter context uses {adapter.tool_name!r}"
            )
        harvest_slices = getattr(adapter, "harvest_rotated_slices", None)
        if not callable(harvest_slices):
            return None
        spec_data = serialized_request.get("spec")
        if not isinstance(spec_data, dict):
            raise ResumeContextError(f"batch entry {entry.label!r} has malformed serialized spec context")
        try:
            spec = registration.spec_from_dict(spec_data)
        except Exception as exc:
            raise ResumeContextError(f"batch entry {entry.label!r} could not restore spec: {exc}") from exc
        can_harvest = getattr(adapter, "can_harvest_rotated_slices", None)
        if callable(can_harvest) and not can_harvest(spec):
            return None
        self._validate_harvest_fingerprint(entry, adapter, spec, serialized_request)
        return adapter, spec, harvest_slices

    def _resolve_request_context(
        self,
        batch_handle: BatchHandle,
        entry: ExecutionHandle,
        *,
        request_context: dict[str, ExecutionRequest] | None = None,
    ):
        request = (
            request_context.get(entry.label)
            if request_context is not None
            else self._lookup_request(batch_handle, entry.label)
        )
        if request is not None:
            self._validate_retained_request_route(entry, request)
            return request.adapter, request.spec
        serialized_request = entry.resume_serialized_request or entry.serialized_request
        if serialized_request is None:
            raise ResumeContextError(
                f"batch entry {entry.label!r} has no serialized adapter context; "
                "register the adapter before starting or collect with the original BatchRunner"
            )

        adapter_key = serialized_request.get("adapter")
        if not isinstance(adapter_key, str) or adapter_key not in _ADAPTER_RESUME_BY_KEY:
            raise ResumeContextError(f"batch entry {entry.label!r} references unknown adapter key: {adapter_key!r}")

        registration = _ADAPTER_RESUME_BY_KEY[adapter_key]
        spec_data = serialized_request.get("spec")
        if not isinstance(spec_data, dict):
            raise ResumeContextError(f"batch entry {entry.label!r} has malformed serialized spec context")
        try:
            spec = registration.spec_from_dict(spec_data)
        except Exception as exc:
            raise ResumeContextError(f"batch entry {entry.label!r} could not restore spec: {exc}") from exc
        adapter = registration.adapter_factory()
        if adapter.tool_name != entry.job_handle.tool:
            raise ResumeContextError(
                f"batch entry {entry.label!r} was started with tool {entry.job_handle.tool!r}; "
                f"serialized adapter context uses {adapter.tool_name!r}"
            )
        return adapter, spec

    @staticmethod
    def _validate_retained_request_route(entry: ExecutionHandle, request: ExecutionRequest) -> None:
        if entry.job_handle.route != request.route:
            raise ResumeContextError(
                f"batch entry {entry.label!r} route does not match retained request route"
            )

    def _serialize_request(
        self,
        request: ExecutionRequest,
        *,
        include_secrets: bool,
        remote_workdir: str | None = None,
    ) -> dict[str, object] | None:
        adapter_cls = type(request.adapter)
        registration = _ADAPTER_RESUME_BY_TYPE.get(adapter_cls)
        if registration is None:
            return None

        if type(request.spec) is not registration.spec_cls:
            raise RouteValidationError(
                f"registered adapter {adapter_cls.__name__} expects spec {registration.spec_cls.__name__}, "
                f"got {type(request.spec).__name__}"
            )

        data: dict[str, object] = {
            "adapter": registration.adapter_key,
            "spec": self._call_spec_to_dict(
                registration.spec_to_dict,
                request.spec,
                include_secrets=include_secrets,
            ),
        }
        harvest_fingerprint = self._harvest_fingerprint(
            request.adapter,
            request.spec,
            remote_workdir or f"{self.remote_base_dir}/{safe_name(request.label)}",
        )
        if harvest_fingerprint is not None:
            data["harvest_fingerprint"] = harvest_fingerprint
        return data

    @staticmethod
    def _call_spec_to_dict(serializer: SpecSerializer, spec: Any, *, include_secrets: bool) -> dict[str, Any]:
        if supports_keyword(serializer, "include_secrets"):
            return serializer(spec, include_secrets=include_secrets)
        return serializer(spec, include_secrets)

    def _cleanup_started_entries(
        self,
        entries: tuple[ExecutionHandle, ...],
        *,
        batch_id: str | None = None,
        request_context: dict[str, ExecutionRequest] | None = None,
        supervisor=None,
        confirmed_started_labels: set[str] | None = None,
        verified_never_dispatched_entries: tuple[ExecutionHandle, ...] = (),
        completed_labels: set[str] | None = None,
        interrupted_start_contexts: dict[str, _RetainedInterruptedStart] | None = None,
        deferred_interrupted_start_labels: set[str] | None = None,
    ) -> dict[str, str]:
        failures: dict[str, str] = {}
        if not entries:
            return failures
        confirmed_started_labels = confirmed_started_labels or set()
        deferred_interrupted_start_labels = deferred_interrupted_start_labels or set()
        if completed_labels is None:
            completed_labels = set()

        entries_to_cleanup = tuple(
            entry for entry in entries if entry.label not in deferred_interrupted_start_labels
        )
        for entry in entries:
            if entry.label in deferred_interrupted_start_labels:
                failures[entry.label] = "interrupted start cleanup is retained for explicit retry"
        partial_batch = (
            BatchHandle(entries=entries_to_cleanup, batch_id=batch_id)
            if batch_id is not None
            else BatchHandle(entries=entries_to_cleanup)
        )
        for route, route_entries in self._group_handles(partial_batch, entry_order="reverse"):
            try:
                with self._open_session(route) as session:
                    runner = self._make_job_runner(session)
                    for entry in route_entries:
                        try:
                            if self._cleanup_interrupted_start_entry(
                                runner, entry, interrupted_start_contexts or {},
                                batch_id=partial_batch.batch_id,
                                supervisor=supervisor,
                            ):
                                completed_labels.add(entry.label)
                                continue
                            if entry.label not in confirmed_started_labels:
                                verified_never_dispatched = entry in verified_never_dispatched_entries
                                if supervisor is not None:
                                    # Supervised recovery is durable-only: a stale local
                                    # callback record must not override its journal fence.
                                    verified_never_dispatched = False
                                    verify_terminal_group = getattr(
                                        supervisor,
                                        "verify_terminal_group_for_cleanup",
                                        None,
                                    )
                                    if callable(verify_terminal_group):
                                        verify_terminal_group(entry, session=session)
                                        has_fenced_never_dispatched_start = getattr(
                                            supervisor,
                                            "_has_fenced_never_dispatched_start",
                                            None,
                                        )
                                        if callable(has_fenced_never_dispatched_start):
                                            verified_never_dispatched = bool(
                                                has_fenced_never_dispatched_start(entry)
                                            )
                                try:
                                    adapter, spec = self._resolve_request_context(
                                        partial_batch,
                                        entry,
                                        request_context=request_context,
                                    )
                                except ResumeContextError:
                                    adapter = spec = None
                                self._cleanup_planned_start_entry(
                                    runner,
                                    entry=entry,
                                    adapter=adapter,
                                    spec=spec,
                                    session=session,
                                    supervisor=supervisor,
                                    verified_never_dispatched=verified_never_dispatched,
                                )
                                completed_labels.add(entry.label)
                                continue
                            self._stop_entry(
                                runner,
                                batch_handle=partial_batch,
                                entry=entry,
                                request_context=request_context,
                            )
                            status = call_with_optional_kwargs(
                                runner.wait,
                                entry.job_handle,
                                required_kwargs={"timeout": 10.0, "poll_interval": 0.25},
                                optional_kwargs={"retry_unknown": True},
                            )
                            self._require_exited_with_code(status, entry.job_handle.job_id, action="stop")
                            if supervisor is not None:
                                verify_terminal_group = getattr(
                                    supervisor,
                                    "verify_terminal_group_for_cleanup",
                                    None,
                                )
                                if callable(verify_terminal_group):
                                    verify_terminal_group(entry, session=session)
                            self._validate_job_handle_for_runner(runner, entry)
                            adapter, spec = self._resolve_request_context(
                                partial_batch,
                                entry,
                                request_context=request_context,
                            )
                            artifact_manifest = tuple(entry.job_handle.artifact_manifest)
                            adapter.cleanup_artifacts(
                                session,
                                spec,
                                entry.job_handle,
                                artifact_manifest,
                            )
                            self._seed_runner_trusted_context(
                                runner,
                                entry=entry,
                                adapter=adapter,
                                spec=spec,
                                artifact_context={entry.label: artifact_manifest},
                            )
                            self._mark_runner_trusted_artifacts_cleaned(runner, entry)
                            if supervisor is not None and not supervisor.mark_collected(entry, session=session):
                                raise RuntimeError("remote watchdog unregister failed")
                            call_with_optional_kwargs(
                                runner.cleanup,
                                entry.job_handle,
                                optional_kwargs={"cleanup_artifacts": False},
                            )
                            completed_labels.add(entry.label)
                        except Exception as exc:
                            if isinstance(exc, _PendingStartRetirementError):
                                failures.update(exc.failures)
                            else:
                                failures[entry.label] = str(exc)
                            if supervisor is not None and not isinstance(exc, _PendingStartRetirementError):
                                supervisor.mark_cleanup_failed(entry, error=str(exc))
            except Exception as exc:
                route_label = " -> ".join(f"{hop.user}@{hop.host}" for hop in route.hops)
                for entry in route_entries:
                    if entry.label in completed_labels:
                        continue
                    failures.setdefault(entry.label, f"rollback session failed for {route_label}: {exc}")
                    if supervisor is not None:
                        supervisor.mark_cleanup_failed(entry, error=failures[entry.label])

        return failures

    @staticmethod
    def _cleanup_planned_start_entry(
        runner: JobRunner,
        *,
        entry: ExecutionHandle,
        adapter,
        spec,
        session,
        supervisor=None,
        verified_never_dispatched: bool = False,
        cleanup_artifacts: bool = True,
    ) -> None:
        """Clean a callback-proven planned entry without requiring remote identity."""

        cleanup_errors: list[Exception] = []
        verify_planned = getattr(runner, "verify_planned_start_failure_cleanup", None)
        if callable(verify_planned):
            verify_planned(entry.job_handle)
        if cleanup_artifacts and adapter is not None:
            try:
                adapter.cleanup_start_failure_artifacts(
                    session,
                    spec,
                    entry.job_handle,
                    tuple(entry.job_handle.artifact_manifest),
                )
            except Exception as exc:
                cleanup_errors.append(exc)
        cleanup_planned = getattr(runner, "cleanup_planned_start_failure", None)
        cleanup_never_dispatched = getattr(
            runner,
            "_cleanup_verified_never_dispatched_start_failure",
            None,
        )
        try:
            if verified_never_dispatched and callable(cleanup_never_dispatched):
                cleanup_never_dispatched(entry.job_handle)
            elif cleanup_planned is not None:
                cleanup_planned(entry.job_handle)
            else:
                call_with_optional_kwargs(
                    runner.cleanup,
                    entry.job_handle,
                    optional_kwargs={"cleanup_artifacts": False},
                )
        except Exception as exc:
            cleanup_errors.append(exc)
        if cleanup_errors:
            if len(cleanup_errors) == 1:
                raise cleanup_errors[0]
            details = "\n".join(str(cleanup_error) for cleanup_error in cleanup_errors)
            raise RuntimeError(
                "planned-start rollback cleanup was incomplete:\n"
                f"cleanup errors:\n{details}"
            )
        if supervisor is not None and not supervisor.mark_collected(entry, session=session):
            raise RuntimeError("remote watchdog unregister failed")


class _ObservationConnectorCancellation:
    """Cancel one observation connector at most once and wait for its completion."""

    def __init__(self, connector: Any) -> None:
        self.connector = connector
        self._state = Condition(Lock())
        self._cancelling = False
        self._cancelled = False

    def cancel(self) -> None:
        with self._state:
            if self._cancelled:
                return
            if self._cancelling:
                self._wait_until_cancelled()
                return
            self._cancelling = True

        try:
            with suppress(BaseException):
                cancel = getattr(
                    self.connector,
                    "_cancel",
                    getattr(self.connector, "cancel", None),
                )
                if callable(cancel):
                    cancel()
        finally:
            with self._state:
                self._cancelling = False
                self._cancelled = True
                self._state.notify_all()

    def _wait_until_cancelled(self) -> None:
        while self._cancelling and not self._cancelled:
            self._state.wait()


class _RetainedObservationSession:
    """One reusable observation session with idempotent best-effort cleanup."""

    def __init__(
        self,
        *,
        cancellation: _ObservationConnectorCancellation,
        connected: Any,
        session_context: Any,
        session: Any,
    ) -> None:
        self.cancellation = cancellation
        self.connected = connected
        self.session_context = session_context
        self.session = session
        self._close_state = Condition(Lock())
        self._closing = False
        self._closed = False

    def close(self) -> None:
        with self._close_state:
            if self._closed:
                return
            if self._closing:
                self._wait_until_closed()
                return
            self._closing = True

        cleanup_failed = False
        close_connected = None
        try:
            try:
                exit_context = getattr(self.session_context, "__exit__", None)
                if callable(exit_context):
                    exit_context(None, None, None)
            except BaseException:
                cleanup_failed = True

            try:
                close_connected = getattr(self.connected, "close", None)
                if callable(close_connected):
                    close_connected()
            except BaseException:
                cleanup_failed = True

            if cleanup_failed:
                self.cancellation.cancel()
                if callable(close_connected):
                    with suppress(BaseException):
                        close_connected()
        finally:
            with self._close_state:
                self._closing = False
                self._closed = True
                self._close_state.notify_all()

    def _wait_until_closed(self) -> None:
        while self._closing and not self._closed:
            self._close_state.wait()


@dataclass(frozen=True)
class _ObservationSessionCacheSlot:
    generation: int
    retained: _RetainedObservationSession


class _BatchObserverSessionLease:
    """Cancellable ownership token for one route in one observer poll."""

    def __init__(
        self,
        observer: BatchObserver,
        route: RouteSpec,
        *,
        generation: int,
        route_task: _ObservationRouteTask,
    ) -> None:
        self.observer = observer
        self.route = route
        self.generation = generation
        self.route_task = route_task
        self._cancellation: _ObservationConnectorCancellation | None = None
        self._retained: _RetainedObservationSession | None = None
        self._invalidated = False
        self._cleanup_state = Condition(Lock())
        self._cleaning = False
        self._cleaned = False

    @contextmanager
    def open(
        self,
        route: RouteSpec,
        *,
        deadline: float | None,
        route_task: _ObservationRouteTask,
    ):
        if route != self.route or route_task is not self.route_task:
            raise RuntimeError("observation session lease does not match its route task")
        # Keep the lease registered until the scheduler accepts the route result.
        # A deadline race can then invalidate it before asynchronous cleanup.
        route_task.register_connector(self)
        try:
            yield self.observer._acquire_session(self, deadline=deadline)
        finally:
            if self._has_unhealthy_observation():
                self._cancel()

    def _has_unhealthy_observation(self) -> bool:
        return any(
            observation.outcome
            in (ObservationOutcome.TIMEOUT, ObservationOutcome.CONNECTION_FAILED)
            for observation in self.route_task.snapshot_observations().values()
        )

    def _invalidate_observation_lease(self) -> None:
        self.observer._detach_lease(self)

    def _cancel(self) -> None:
        self._invalidate_observation_lease()
        with self._cleanup_state:
            if self._cleaned:
                return
            if self._cleaning:
                self._wait_until_cleaned()
                return
            self._cleaning = True
        try:
            cancellation, retained = self.observer._lease_resources(self)
            if cancellation is not None:
                cancellation.cancel()
            if retained is not None:
                retained.close()
        finally:
            with self._cleanup_state:
                self._cleaning = False
                self._cleaned = True
                self._cleanup_state.notify_all()
            self.observer._release_lease(self)

    def _wait_until_cleaned(self) -> None:
        while self._cleaning and not self._cleaned:
            self._cleanup_state.wait()


class BatchObserver:
    """Reuse route sessions while taking bounded snapshots of one batch handle."""

    def __init__(
        self,
        runner: BatchRunner,
        batch_handle: BatchHandle,
        *,
        max_parallel_routes: int = 4,
    ) -> None:
        if not isinstance(runner, BatchRunner):
            raise TypeError("runner must be a BatchRunner")
        runner._validate_observation_options(
            timeout=None,
            max_parallel_routes=max_parallel_routes,
        )
        if not isinstance(batch_handle, BatchHandle):
            raise ResumeContextError("observe requires a BatchHandle")
        bound_batch_handle = BatchHandle(
            entries=tuple(batch_handle.entries),
            batch_id=batch_handle.batch_id,
        )
        runner._validate_observation_handle(bound_batch_handle)

        self._runner = runner
        self._batch_handle = bound_batch_handle
        self._max_parallel_routes = max_parallel_routes
        self._state = Condition(RLock())
        self._sessions: dict[RouteSpec, _ObservationSessionCacheSlot] = {}
        self._leases: set[_BatchObserverSessionLease] = set()
        self._generation = 0
        self._active_generation: int | None = None
        self._poll_active = False
        self._closing = False
        self._closed = False

    @property
    def runner(self) -> BatchRunner:
        return self._runner

    @property
    def batch_handle(self) -> BatchHandle:
        return self._batch_handle

    @property
    def max_parallel_routes(self) -> int:
        return self._max_parallel_routes

    def observe(
        self,
        *,
        timeout: float | None = DEFAULT_OPERATION_TIMEOUT,
    ) -> BatchObservation:
        """Take one snapshot, reusing healthy route sessions from earlier polls."""

        generation = self._begin_poll()
        try:
            timeout = self.runner._validate_observation_options(
                timeout=timeout,
                max_parallel_routes=self.max_parallel_routes,
            )

            def observe_route(
                route: RouteSpec,
                entries: tuple[ExecutionHandle, ...],
                *,
                deadline: float | None,
                route_task: _ObservationRouteTask,
            ) -> dict[str, JobObservation]:
                return self._observe_route(
                    route,
                    entries,
                    generation=generation,
                    deadline=deadline,
                    route_task=route_task,
                )

            return self.runner._observe_validated(
                self.batch_handle,
                timeout=timeout,
                max_parallel_routes=self.max_parallel_routes,
                route_observer=observe_route,
            )
        finally:
            self._finish_poll(generation)

    def close(self) -> None:
        """Close all retained sessions; repeated calls are harmless."""

        with self._state:
            if self._closed:
                return
            if self._closing:
                self._wait_until_closed()
                return
            if self._poll_active:
                raise RuntimeError("cannot close BatchObserver while observe() is running")
            self._closing = True
            retained = tuple(slot.retained for slot in self._sessions.values())
            self._sessions.clear()
            leases = tuple(self._leases)

        try:
            for lease in leases:
                lease._cancel()
            for session in retained:
                session.close()
        finally:
            with self._state:
                self._closed = True
                self._state.notify_all()

    def _wait_until_closed(self) -> None:
        while not self._closed:
            self._state.wait()

    def __enter__(self) -> BatchObserver:
        with self._state:
            if self._closing or self._closed:
                raise RuntimeError("BatchObserver is closed")
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _begin_poll(self) -> int:
        with self._state:
            if self._closing or self._closed:
                raise RuntimeError("BatchObserver is closed")
            if self._poll_active:
                raise RuntimeError("BatchObserver.observe() is already running")
            self._generation += 1
            generation = self._generation
            self._active_generation = generation
            self._poll_active = True
            return generation

    def _finish_poll(self, generation: int) -> None:
        with self._state:
            self._leases = {
                lease
                for lease in self._leases
                if lease.generation != generation or lease._invalidated
            }
            if self._active_generation == generation:
                self._active_generation = None
            self._poll_active = False
            self._state.notify_all()

    def _observe_route(
        self,
        route: RouteSpec,
        entries: tuple[ExecutionHandle, ...],
        *,
        generation: int,
        deadline: float | None,
        route_task: _ObservationRouteTask,
    ) -> dict[str, JobObservation]:
        lease = _BatchObserverSessionLease(
            self,
            route,
            generation=generation,
            route_task=route_task,
        )
        self._register_lease(lease)
        try:
            observations = self.runner._observe_route(
                route,
                entries,
                deadline=deadline,
                route_task=route_task,
                session_provider=lease.open,
            )
            if any(
                observation.outcome
                in (ObservationOutcome.TIMEOUT, ObservationOutcome.CONNECTION_FAILED)
                for observation in observations.values()
            ):
                lease._cancel()
            return observations
        except BaseException:
            lease._cancel()
            raise

    def _register_lease(self, lease: _BatchObserverSessionLease) -> None:
        with self._state:
            self._leases.add(lease)
            if (
                self._closed
                or self._active_generation != lease.generation
            ):
                lease._invalidated = True

    def _release_lease(self, lease: _BatchObserverSessionLease) -> None:
        with self._state:
            self._leases.discard(lease)

    def _detach_lease(self, lease: _BatchObserverSessionLease) -> None:
        with self._state:
            lease._invalidated = True
            retained = lease._retained
            slot = self._sessions.get(lease.route)
            if (
                retained is not None
                and slot is not None
                and slot.retained is retained
                and slot.generation == lease.generation
            ):
                self._sessions.pop(lease.route, None)

    def _lease_resources(
        self,
        lease: _BatchObserverSessionLease,
    ) -> tuple[_ObservationConnectorCancellation | None, _RetainedObservationSession | None]:
        with self._state:
            return lease._cancellation, lease._retained

    def _acquire_session(
        self,
        lease: _BatchObserverSessionLease,
        *,
        deadline: float | None,
    ) -> Any:
        remaining = self.runner._observation_remaining(deadline)
        if remaining is not None and remaining <= 0.0:
            lease._invalidate_observation_lease()
            raise TimeoutError("observation deadline expired")

        with self._state:
            self._require_active_lease(lease)
            slot = self._sessions.get(lease.route)
            if slot is not None:
                self._sessions[lease.route] = _ObservationSessionCacheSlot(
                    generation=lease.generation,
                    retained=slot.retained,
                )
                lease._retained = slot.retained
                lease._cancellation = slot.retained.cancellation
                return slot.retained.session

        connector = self.runner.connector_cls(lease.route)
        cancellation = _ObservationConnectorCancellation(connector)
        connected = None
        session_context = None
        retained_session: _RetainedObservationSession | None = None
        session_entered = False
        try:
            with self._state:
                self._require_active_lease(lease)
                lease._cancellation = cancellation

            timeout_cap_set = False
            if remaining is not None:
                set_timeout_cap = getattr(connector, "_set_timeout_cap", None)
                if callable(set_timeout_cap):
                    set_timeout_cap(remaining)
                    timeout_cap_set = True
            if timeout_cap_set:
                enable_bounded_resolution = getattr(
                    connector,
                    "_enable_bounded_first_hop_resolution",
                    None,
                )
                if callable(enable_bounded_resolution):
                    enable_bounded_resolution()

            connected = connector.connect()
            remaining = self.runner._observation_remaining(deadline)
            if remaining is not None and remaining <= 0.0:
                lease._invalidate_observation_lease()
                raise TimeoutError("observation deadline expired")

            optional_kwargs: dict[str, Any] = {
                "default_timeout": self.runner.operation_timeout,
                "transfer_idle_timeout": self.runner.transfer_idle_timeout,
                "max_output_bytes": self.runner.max_output_bytes,
                "max_transcript_bytes": self.runner.max_transcript_bytes,
            }
            if not self.runner._artifact_limits_omitted:
                optional_kwargs["artifact_limits"] = self.runner.artifact_limits
            if not self.runner._transfer_limits_omitted:
                optional_kwargs["transfer_limits"] = self.runner.transfer_limits
            session_context = call_with_optional_kwargs(
                self.runner.session_cls,
                connected,
                optional_kwargs=optional_kwargs,
            )
            enter_context = getattr(session_context, "__enter__", None)
            if not callable(enter_context):
                raise TypeError("observation session must be a context manager")
            session = enter_context()
            session_entered = True
            retained_session = _RetainedObservationSession(
                cancellation=cancellation,
                connected=connected,
                session_context=session_context,
                session=session,
            )

            remaining = self.runner._observation_remaining(deadline)
            if remaining is not None and remaining <= 0.0:
                lease._invalidate_observation_lease()
                raise TimeoutError("observation deadline expired")

            with self._state:
                self._require_active_lease(lease)
                slot = self._sessions.get(lease.route)
                if slot is None:
                    lease._retained = retained_session
                    self._sessions[lease.route] = _ObservationSessionCacheSlot(
                        generation=lease.generation,
                        retained=retained_session,
                    )
                    return retained_session.session

                self._sessions[lease.route] = _ObservationSessionCacheSlot(
                    generation=lease.generation,
                    retained=slot.retained,
                )
                lease._retained = slot.retained
                lease._cancellation = slot.retained.cancellation
                reused_session = slot.retained.session

            retained_session.close()
            retained_session = None
            return reused_session
        except BaseException:
            if retained_session is not None:
                retained_session.close()
            else:
                if session_entered and session_context is not None:
                    exit_context = getattr(session_context, "__exit__", None)
                    if callable(exit_context):
                        with suppress(BaseException):
                            exit_context(None, None, None)
                if connected is not None:
                    close_connected = getattr(connected, "close", None)
                    if callable(close_connected):
                        with suppress(BaseException):
                            close_connected()
            cancellation.cancel()
            raise

    def _require_active_lease(self, lease: _BatchObserverSessionLease) -> None:
        if lease._invalidated:
            raise TimeoutError("observation session lease was cancelled")
        if self._closed:
            raise RuntimeError("BatchObserver is closed")
        if self._active_generation != lease.generation:
            raise TimeoutError("observation session lease is stale")
