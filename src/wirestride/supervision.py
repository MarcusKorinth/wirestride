"""Crash supervision primitives for detached Linux jobs."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import sqlite3
import stat
import sys
import tempfile
import time
import uuid
from collections.abc import Iterable, Iterator, Mapping
from contextlib import contextmanager, suppress
from dataclasses import dataclass, fields, is_dataclass, replace
from decimal import Decimal
from enum import Enum
from importlib.resources import files
from pathlib import Path
from threading import Event, Lock, Thread, current_thread
from typing import Any, Literal, cast, overload

from wirestride._artifact_limits import (
    check_artifact_count,
    check_artifact_total_size,
    local_artifact_inventory,
)
from wirestride.errors import (
    RemoteCommandError,
    RemoteStateError,
    ResourceLimitError,
    ResumeContextError,
    RouteValidationError,
    UnsupportedSupervisionError,
)
from wirestride.models import (
    _MAX_REMOTE_WATCHDOG_SCAN_INTERVAL,
    _MAX_SUPERVISION_REMOTE_LEASE,
    _MIN_REMOTE_WATCHDOG_SCAN_INTERVAL,
    _MIN_SUPERVISION_HEARTBEAT_INTERVAL,
    _MIN_SUPERVISION_REMOTE_LEASE,
    ArtifactLimits,
    BatchHandle,
    ExecutionHandle,
    ExecutionLifecycle,
    ExecutionRequest,
    ExecutionStrategy,
    HandleSnapshot,
    JobHandle,
    JobState,
    PrivilegeStrategy,
    RecoveryTarget,
    RouteSpec,
    SupervisionPolicy,
    SupervisionStartStatus,
    TcpdumpSpec,
    TransferLimits,
)
from wirestride.utils import (
    call_with_optional_kwargs,
    shell_join,
    supports_keyword,
    validate_remote_base_dir,
    validate_remote_leaf_name,
)


class SupervisionState(str, Enum):
    """Persisted lifecycle state for one supervised batch entry."""

    PENDING_START = "pending_start"
    RUNNING = "running"
    OWNER_SUSPECT = "owner_suspect"
    OWNER_LOST = "owner_lost"
    STOPPING = "stopping"
    REMOTE_STOPPED = "remote_stopped"
    COLLECTING = "collecting"
    COLLECTED = "collected"
    CLEANUP_FAILED = "cleanup_failed"
    RECOVERY_FAILED = "recovery_failed"


@dataclass(frozen=True)
class GuardianJobRecord:
    """Decoded journal row for one supervised job."""

    batch_id: str
    label: str
    state: SupervisionState
    owner_pid: int
    owner_start_time: float
    last_heartbeat: float
    request_payload: dict[str, Any]
    recovery_target: RecoveryTarget
    snapshot: HandleSnapshot | None
    remote_registry: dict[str, Any]
    error: str | None = None


@dataclass(frozen=True)
class _GuardianLeaseRecord:
    """Journal fields required to keep an existing remote watchdog lease alive."""

    batch_id: str
    label: str
    state: SupervisionState
    owner_pid: int
    owner_start_time: float
    last_heartbeat: float
    request_payload: dict[str, Any]
    route: RouteSpec
    remote_registry: dict[str, Any]


def _guardian_lease_values_match(left: Any, right: Any) -> bool:
    """Compare decoded lease values using the journal's JSON type semantics."""

    if type(left) is not type(right):
        return False
    if type(left) is float:
        if math.isnan(left):
            return math.isnan(right)
        if left == 0.0:
            return math.copysign(1.0, left) == math.copysign(1.0, right)
        return left == right
    if type(left) is dict:
        if any(type(key) is not str for key in left) or any(
            type(key) is not str for key in right
        ):
            return False
        return left.keys() == right.keys() and all(
            _guardian_lease_values_match(value, right[key]) for key, value in left.items()
        )
    if type(left) in (list, tuple):
        return len(left) == len(right) and all(
            _guardian_lease_values_match(left_item, right_item)
            for left_item, right_item in zip(left, right, strict=True)
        )
    if is_dataclass(left):
        return all(
            _guardian_lease_values_match(getattr(left, field.name), getattr(right, field.name))
            for field in fields(left)
        )
    if isinstance(left, Path):
        return str(left) == str(right)
    return left == right


def _guardian_lease_records_match(
    left: _GuardianLeaseRecord,
    right: _GuardianLeaseRecord,
) -> bool:
    """Return whether two decoded lease rows can safely share a dispatch candidate."""

    return _guardian_lease_values_match(left, right)


class _GuardianJournalCorruptionError(RuntimeError):
    """One or more active journal rows could not be decoded safely."""


class _UnsupportedGuardianLeaseProtocolError(UnsupportedSupervisionError):
    """A journal row uses lease semantics from a newer guardian."""


class _RemoteWatchdogStoppedError(RemoteStateError):
    """The matching remote registration has a terminal retirement marker."""


class _RemoteWatchdogRegistrationConflictError(RemoteStateError):
    """Another active generation currently owns the remote job id."""


class _RemoteWatchdogPlannedLeaseExpiredError(RemoteStateError):
    """The exact planned generation no longer has a live remote lease."""


class _RemoteWatchdogActiveLeaseExpiredError(RemoteStateError):
    """The exact active generation no longer has a live remote lease."""


class _RemoteWatchdogPlannedLeaseAcknowledgementError(RemoteStateError):
    """A possible planned-lease expiry acknowledgement was malformed."""


class _RemoteWatchdogPlannedRefusalAcknowledgementError(RemoteStateError):
    """A possible planned-publication refusal acknowledgement was malformed."""


class _ControlledDrainRequiredError(RemoteStateError):
    """A legacy watchdog generation must remain under its frozen worker."""


class _RemoteWatchdogGenerationCapacityError(RemoteStateError):
    """The monotonic per-root Protocol 5 generation budget is exhausted."""


class _RemoteWatchdogGenerationAdmissionAcknowledgementError(RemoteStateError):
    """Generation admission may have committed without an exact acknowledgement."""


class _ControllerLeaseClockError(RuntimeError):
    """The verified controller lease clock is unavailable or changed."""


@dataclass(frozen=True)
class _ControllerLeaseDeadline:
    """One absolute deadline bound to a fenced controller clock domain."""

    clock_id: str
    value: float

    def __post_init__(self) -> None:
        if (
            type(self.clock_id) is not str
            or not self.clock_id
            or type(self.value) not in (int, float)
            or not math.isfinite(float(self.value))
            or float(self.value) < 0.0
        ):
            raise _ControllerLeaseClockError(
                "controller lease deadline must use a valid clock and value"
            )

    def remaining_at(self, snapshot: tuple[str, float]) -> float:
        clock_id, now = snapshot
        if (
            type(clock_id) is not str
            or not clock_id
            or clock_id != self.clock_id
            or type(now) not in (int, float)
            or not math.isfinite(float(now))
            or float(now) < 0.0
        ):
            raise _ControllerLeaseClockError(
                "controller lease deadline clock is unavailable or changed"
            )
        return max(0.0, self.value - float(now))


@dataclass(frozen=True)
class _ArtifactMovePlanEntry:
    source: Path
    destination_name: str
    size: int
    sha256: str


_ARTIFACT_LIMITS_REGISTRY_KEY = "artifact_limits"
_DIRECT_TARGET_ARTIFACT_EVIDENCE_KEY = "artifact_direct_target_evidence"
_DUPLICATE_ARTIFACT_SOURCE_EVIDENCE_KEY = "artifact_duplicate_source_evidence"
_TRANSFER_LIMITS_REGISTRY_KEY = "transfer_limits"
_TERMINAL_GROUP_VERIFIED_KEY = "terminal_group_verified"
_HOST_BOOT_ID_REGISTRY_KEY = "host_boot_id"
_HOST_REBOOT_VERIFIED_KEY = "host_reboot_verified"
_REMOTE_WORKDIR_LOST_AFTER_REBOOT_KEY = "remote_workdir_lost_after_reboot"
_RUNNER_START_NEVER_DISPATCHED_KEY = "runner_start_never_dispatched"
_CANONICAL_HOST_BOOT_ID_SHELL_PATTERN = "-".join(
    "[0-9a-f]" * length for length in (8, 4, 4, 4, 12)
)
_TERMINAL_GROUP_PENDING_ERROR = "WATCHDOG_TERMINAL_GROUP_PENDING"
_MAX_GUARDIAN_LEASE_WORKERS = 8
_MAX_GUARDIAN_LEASE_WORKERS_PER_ROUTE = max(1, _MAX_GUARDIAN_LEASE_WORKERS - 1)
_MAX_FRESH_CURRENT_LEASE_DISPATCHES_BEFORE_RETRY = 1
_MIN_GUARDIAN_LEASE_INTERVAL = 0.05
_DEFAULT_GUARDIAN_LEASE_POLL_INTERVAL = 1.0 / 3.0
_MAX_GUARDIAN_LEASE_RENEWAL_TIMEOUT = 30.0
_GUARDIAN_RECOVERY_SESSION_TIMEOUT = 30.0
_WATCHDOG_LEASE_PROTOCOL_VERSION = 2
_CONTROLLER_LEASE_DEADLINE_KEY = "controller_lease_deadline_monotonic"
_LEGACY_CONTROLLER_LEASE_DEADLINE_KEY = "controller_lease_deadline"
_CONTROLLER_LEASE_CLOCK_ID_KEY = "controller_lease_clock_id"
_SENSOR_LEASE_UNTIL_KEY = "sensor_lease_until"
_LEASE_RETRY_VOLATILE_REGISTRY_KEYS = frozenset(
    (
        "remote_publish_confirmed",
        "lease_until",
        _SENSOR_LEASE_UNTIL_KEY,
        _CONTROLLER_LEASE_CLOCK_ID_KEY,
        _CONTROLLER_LEASE_DEADLINE_KEY,
        _LEGACY_CONTROLLER_LEASE_DEADLINE_KEY,
    )
)
_PROCESS_LEASE_CLOCK_ID = uuid.uuid4().hex
# Linux bounds a configured namespaced clock to KTIME_SEC_MAX / 2; include its
# final normalized nanosecond so negative offsets have the matching lower bound.
_LINUX_TIMENS_CLOCK_MAX_NANOSECONDS = (
    ((((1 << 63) - 1) // 1_000_000_000) // 2 + 1) * 1_000_000_000 - 1
)
_LINUX_TIME_NAMESPACES_MINIMUM_RELEASE = (5, 6)
_LINUX_OSRELEASE_MAX_LENGTH = 256
_LINUX_OSRELEASE_PATTERN = re.compile(
    r"(?P<major>0|[1-9][0-9]{0,9})\."
    r"(?P<minor>0|[1-9][0-9]{0,9})"
    r"(?:[.-][0-9A-Za-z][0-9A-Za-z._+~-]*|\+[0-9A-Za-z._+~-]*)?\n"
)
_CONTROLLED_DRAIN_REQUIRED_MESSAGE = "remote watchdog controlled drain required"
_MIN_PLANNED_START_GRACE_SECONDS = 30
# The first-version pre-publication row had none of these fields; its published row did.
_LEGACY_WATCHDOG_PUBLICATION_FIELDS = frozenset(
    (
        "registration_id",
        "pid_path",
        "child_pid_path",
        "identity_path",
        "payload_path",
        "stop_signal",
        "stop_command",
        "lease_until",
        "lease_duration",
        "requires_sudo_stop",
        "artifacts",
        "remote_publish_attempted",
        "remote_publish_refused",
        _LEGACY_CONTROLLER_LEASE_DEADLINE_KEY,
        _CONTROLLER_LEASE_DEADLINE_KEY,
    )
)
_LeaseRouteHopKey = tuple[str, int, str, str | None]
_LeaseRouteKey = tuple[_LeaseRouteHopKey, ...]


@dataclass(frozen=True)
class _LeaseAttempt:
    registry_fingerprint: bytes
    retry_generation_fingerprint: bytes
    route_fingerprint: bytes
    sequence: int


@dataclass(frozen=True)
class _LeaseDispatchCandidate:
    record_identity: int
    route_key: _LeaseRouteKey
    registry_fingerprint: bytes
    retry_generation_fingerprint: bytes
    route_fingerprint: bytes


def _require_supported_watchdog_lease_protocol(registry: dict[str, Any]) -> None:
    lease_protocol_version = registry.get("lease_protocol_version")
    if (
        type(lease_protocol_version) is int
        and lease_protocol_version > _WATCHDOG_LEASE_PROTOCOL_VERSION
    ):
        raise _UnsupportedGuardianLeaseProtocolError(
            f"watchdog lease protocol version {lease_protocol_version} is newer and unsupported; "
            "a newer WireStride guardian is required"
        )


def _validated_remote_lease_duration(value: Any) -> float:
    if type(value) is bool:
        raise RouteValidationError("supervision remote_lease must be positive and finite")
    try:
        parsed_duration = float(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise RouteValidationError("supervision remote_lease must be positive and finite") from exc
    if not math.isfinite(parsed_duration) or parsed_duration <= 0.0:
        raise RouteValidationError("supervision remote_lease must be positive and finite")
    if parsed_duration > _MAX_SUPERVISION_REMOTE_LEASE:
        raise RouteValidationError(
            "supervision remote_lease must be at most "
            f"{int(_MAX_SUPERVISION_REMOTE_LEASE)} seconds"
        )
    return parsed_duration


def _remote_lease_seconds(lease_duration: Any) -> int:
    """Round a validated lease duration up to whole sensor seconds."""

    return math.ceil(_validated_remote_lease_duration(lease_duration))


def _linux_boottime_namespace_offset_identity(contents: str) -> str | None:
    if (
        not contents.endswith("\n")
        or "\r" in contents
        or any(
            character not in "\t\n" and not 32 <= ord(character) <= 126
            for character in contents
        )
    ):
        return None
    lines = contents[:-1].split("\n")
    if len(lines) != 2:
        return None
    offsets: dict[str, tuple[int, int]] = {}
    for line in lines:
        fields = line.split()
        if len(fields) != 3:
            return None
        clock_name, seconds_text, nanoseconds_text = fields
        if clock_name not in ("monotonic", "boottime") or clock_name in offsets:
            return None
        seconds_digits = seconds_text[1:] if seconds_text.startswith("-") else seconds_text
        if (
            not seconds_digits
            or len(seconds_digits) > 10
            or not nanoseconds_text
            or len(nanoseconds_text) > 9
            or any(character < "0" or character > "9" for character in seconds_digits)
            or any(character < "0" or character > "9" for character in nanoseconds_text)
        ):
            return None
        seconds = int(seconds_text)
        nanoseconds = int(nanoseconds_text)
        if (
            str(seconds) != seconds_text
            or str(nanoseconds) != nanoseconds_text
            or nanoseconds >= 1_000_000_000
            or abs(seconds * 1_000_000_000 + nanoseconds)
            > _LINUX_TIMENS_CLOCK_MAX_NANOSECONDS
        ):
            return None
        offsets[clock_name] = (seconds, nanoseconds)
    if offsets.keys() != {"monotonic", "boottime"}:
        return None
    boottime_seconds, boottime_nanoseconds = offsets["boottime"]
    return f"boottime:{boottime_seconds}:{boottime_nanoseconds}"


def _linux_pre_time_namespace_release_identity() -> str | None:
    try:
        contents = Path("/proc/sys/kernel/osrelease").read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return None
    match = (
        _LINUX_OSRELEASE_PATTERN.fullmatch(contents)
        if len(contents) <= _LINUX_OSRELEASE_MAX_LENGTH
        else None
    )
    if match is None:
        return None
    major = int(match.group("major"))
    minor = int(match.group("minor"))
    if (major, minor) >= _LINUX_TIME_NAMESPACES_MINIMUM_RELEASE:
        return None
    return f"kernel-without-time-namespaces:linux-release:{major}.{minor}"


def _linux_time_namespace_identity() -> str | None:
    try:
        namespace = os.stat("/proc/self/ns/time")
    except FileNotFoundError:
        try:
            namespace_dir = os.stat("/proc/self/ns")
        except OSError:
            return None
        try:
            os.stat("/proc/self/ns/time_for_children")
        except FileNotFoundError:
            try:
                os.stat("/proc/self/timens_offsets")
            except FileNotFoundError:
                if stat.S_ISDIR(namespace_dir.st_mode):
                    return _linux_pre_time_namespace_release_identity()
                return None
            except OSError:
                return None
            return None
        except OSError:
            return None
        return None
    except OSError:
        return None
    try:
        children_namespace = os.stat("/proc/self/ns/time_for_children")
    except OSError:
        return None
    if (namespace.st_dev, namespace.st_ino) != (
        children_namespace.st_dev,
        children_namespace.st_ino,
    ):
        return None
    try:
        offsets = Path("/proc/self/timens_offsets").read_text(encoding="ascii")
    except (OSError, UnicodeError):
        return None
    boottime_offset = _linux_boottime_namespace_offset_identity(offsets)
    if boottime_offset is None:
        return None
    return f"{namespace.st_dev}:{namespace.st_ino}:{boottime_offset}"


def _linux_controller_lease_clock_snapshot() -> tuple[str, float] | None:
    clock_boottime = getattr(time, "CLOCK_BOOTTIME", None)
    if not is_linux_platform() or clock_boottime is None:
        return None
    try:
        boot_id_before = Path("/proc/sys/kernel/random/boot_id").read_text(
            encoding="ascii"
        ).strip()
        namespace_before = _linux_time_namespace_identity()
        value = float(cast(Any, time).clock_gettime(clock_boottime))
        namespace_after = _linux_time_namespace_identity()
        boot_id_after = Path("/proc/sys/kernel/random/boot_id").read_text(
            encoding="ascii"
        ).strip()
    except (AttributeError, OSError, UnicodeError, ValueError):
        return None
    if (
        not math.isfinite(value)
        or value < 0.0
        or not boot_id_before
        or boot_id_before != boot_id_after
        or any(ord(character) <= 32 or ord(character) == 127 for character in boot_id_before)
        or namespace_before is None
        or namespace_before != namespace_after
    ):
        return None
    return (f"linux-boottime-v1:{boot_id_before}:{namespace_before}", value)


def _controller_lease_clock_snapshot() -> tuple[str, float]:
    linux_snapshot = _linux_controller_lease_clock_snapshot()
    if linux_snapshot is not None:
        return linux_snapshot
    return (f"process-monotonic-v1:{_PROCESS_LEASE_CLOCK_ID}", time.monotonic())


def _verified_controller_lease_clock_snapshot() -> tuple[str, float] | None:
    """Return one fail-closed snapshot of the shareable controller lease clock."""

    return _linux_controller_lease_clock_snapshot()


def _strict_controller_lease_clock_snapshot() -> tuple[str, float]:
    linux_snapshot = _verified_controller_lease_clock_snapshot()
    if linux_snapshot is None:
        raise _ControllerLeaseClockError(
            "verified Linux controller lease clock is unavailable"
        )
    return linux_snapshot


def _controller_lease_boottime() -> float:
    return _controller_lease_clock_snapshot()[1]


def controller_lease_clock_available() -> bool:
    return _verified_controller_lease_clock_snapshot() is not None


def _controller_lease_clock_id() -> str:
    return _controller_lease_clock_snapshot()[0]


def _controller_lease_deadline(lease_duration: Any) -> float:
    """Return a local monotonic deadline in the current fenced clock domain."""

    return _controller_lease_boottime() + _validated_remote_lease_duration(lease_duration)


def _controller_due_deadline() -> float:
    """Return the current value in the controller's fenced lease clock domain."""

    return _controller_lease_boottime()


def _valid_controller_lease_deadline(value: Any) -> float | None:
    if type(value) not in (int, float):
        return None
    try:
        deadline = float(cast(int | float, value))
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(deadline) or deadline < 0.0:
        return None
    return deadline


def _confirmed_remote_lease_metadata(
    registry: dict[str, Any],
    *,
    controller_clock_id: str | None = None,
) -> tuple[int, float] | None:
    if (
        type(registry.get("lease_protocol_version")) is not int
        or registry.get("lease_protocol_version") != _WATCHDOG_LEASE_PROTOCOL_VERSION
        or registry.get("remote_publish_confirmed") is not True
    ):
        return None
    sensor_lease_until = registry.get(_SENSOR_LEASE_UNTIL_KEY)
    clock_id = registry.get(_CONTROLLER_LEASE_CLOCK_ID_KEY)
    deadline = _valid_controller_lease_deadline(
        registry.get(_CONTROLLER_LEASE_DEADLINE_KEY)
    )
    if (
        type(sensor_lease_until) is not int
        or sensor_lease_until <= 0
        or type(clock_id) is not str
        or not clock_id
        or deadline is None
        or (controller_clock_id is not None and clock_id != controller_clock_id)
    ):
        return None
    return sensor_lease_until, deadline


def _serialize_transfer_limits(transfer_limits: TransferLimits | None) -> dict[str, int | None] | None:
    if transfer_limits is None:
        return None
    return {"max_bytes_per_second": transfer_limits.max_bytes_per_second}


def _serialize_artifact_limits(artifact_limits: ArtifactLimits | None) -> dict[str, int | None] | None:
    if artifact_limits is None:
        return None
    return {
        "max_files": artifact_limits.max_files,
        "max_file_bytes": artifact_limits.max_file_bytes,
        "max_total_bytes": artifact_limits.max_total_bytes,
    }


def _artifact_limits_from_registry(registry: dict[str, Any]) -> ArtifactLimits | None:
    if _ARTIFACT_LIMITS_REGISTRY_KEY not in registry:
        return None
    payload = registry[_ARTIFACT_LIMITS_REGISTRY_KEY]
    if not isinstance(payload, dict):
        raise RouteValidationError("supervision artifact_limits registry entry must be an object")
    expected_keys = {"max_files", "max_file_bytes", "max_total_bytes"}
    missing_keys = sorted(expected_keys - set(payload))
    if missing_keys:
        raise RouteValidationError(
            "supervision artifact_limits registry entry is missing fields: "
            + ", ".join(missing_keys)
        )
    extra_keys = sorted(set(payload) - expected_keys)
    if extra_keys:
        raise RouteValidationError(
            "supervision artifact_limits registry entry has unsupported fields: "
            + ", ".join(extra_keys)
        )
    for field_name in sorted(expected_keys):
        value = payload[field_name]
        if value is not None and (type(value) is not int or value < 0):
            raise RouteValidationError(
                f"supervision artifact_limits registry field {field_name} "
                "must be a non-negative integer or null"
            )
    return ArtifactLimits(
        max_files=payload["max_files"],
        max_file_bytes=payload["max_file_bytes"],
        max_total_bytes=payload["max_total_bytes"],
    )


def _transfer_limits_from_registry(registry: dict[str, Any]) -> TransferLimits | None:
    if _TRANSFER_LIMITS_REGISTRY_KEY not in registry:
        return None
    payload = registry[_TRANSFER_LIMITS_REGISTRY_KEY]
    if not isinstance(payload, dict):
        raise RouteValidationError("supervision transfer_limits registry entry must be an object")
    missing_keys = {"max_bytes_per_second"} - set(payload)
    if missing_keys:
        raise RouteValidationError("supervision transfer_limits registry entry must include max_bytes_per_second")
    extra_keys = sorted(set(payload) - {"max_bytes_per_second"})
    if extra_keys:
        raise RouteValidationError(
            "supervision transfer_limits registry entry has unsupported fields: "
            + ", ".join(extra_keys)
        )
    return TransferLimits(max_bytes_per_second=payload.get("max_bytes_per_second"))


def is_linux_platform() -> bool:
    return sys.platform.startswith("linux")


def default_state_dir() -> Path:
    xdg_state_home = os.environ.get("XDG_STATE_HOME")
    if xdg_state_home:
        return Path(xdg_state_home) / "wirestride" / "guardian"
    return Path.home() / ".local" / "state" / "wirestride" / "guardian"


def current_process_start_time() -> float:
    """Return a kernel-derived start time, or zero for an unknown Linux identity.

    Wall-clock time is retained only for unsupported, non-Linux controllers.
    Linux ownership must never confuse a lookup failure with a new start time.
    """

    stat_path = Path("/proc/self/stat")
    if stat_path.exists():
        try:
            os_module = cast(Any, os)
            sysconf = os_module.sysconf
            sysconf_names = os_module.sysconf_names
            ticks_per_second = sysconf(sysconf_names["SC_CLK_TCK"])
            start_ticks = int(parse_proc_stat_fields(stat_path.read_text(encoding="utf-8"))[19])
            boot_time = 0.0
            for line in Path("/proc/stat").read_text(encoding="utf-8").splitlines():
                if line.startswith("btime "):
                    boot_time = float(line.split()[1])
                    break
            if boot_time:
                return boot_time + (start_ticks / float(ticks_per_second))
        except Exception:
            pass
    if os.name == "posix" and is_linux_platform():
        return 0.0
    return time.time()


def _require_current_process_start_time() -> float:
    start_time = current_process_start_time()
    if not math.isfinite(start_time) or start_time <= 0.0:
        raise UnsupportedSupervisionError(
            "Linux process start identity is unavailable; refusing unverified supervision ownership"
        )
    return start_time


def parse_proc_stat_fields(stat_text: str) -> list[str]:
    """Return /proc/<pid>/stat fields after pid and comm."""

    close = stat_text.rfind(")")
    if close < 0:
        raise ValueError("malformed proc stat line")
    tail = stat_text[close + 2 :].split()
    if len(tail) < 20:
        raise ValueError("proc stat line is missing start_time")
    return tail


def ensure_supervision_supported(
    policy: SupervisionPolicy | None,
    *,
    strategy: ExecutionStrategy | dict[str, Any] | None = None,
) -> None:
    if policy is None or not policy.enabled:
        return
    if not is_linux_platform():
        raise UnsupportedSupervisionError("crash supervision is supported only on Linux in v1")
    if strategy is not None and not isinstance(strategy, ExecutionStrategy):
        strategy = ExecutionStrategy.from_dict(strategy)
    if strategy is not None and strategy.lifecycle is ExecutionLifecycle.ATTACHED_PTY:
        raise UnsupportedSupervisionError("crash supervision does not support ATTACHED_PTY jobs")


def ensure_supervised_spec_supported(policy: SupervisionPolicy | None, spec) -> None:
    strategy = getattr(spec, "strategy", None)
    ensure_supervision_supported(policy, strategy=strategy)
    if policy is None or not policy.enabled:
        return
    if strategy is not None and not isinstance(strategy, ExecutionStrategy):
        strategy = ExecutionStrategy.from_dict(strategy)
    least_privilege_drop = _uses_least_privilege_drop(strategy, spec)
    if (
        strategy is not None
        and strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY
        and not least_privilege_drop
    ):
        raise UnsupportedSupervisionError(
            "crash supervision for SUDO_COMMAND_ONLY tcpdump requires privilege_drop_user "
            "(tcpdump -Z) so the capture can be stopped and collected without sudo"
        )
    if getattr(spec, "sudo_password", None) is not None:
        raise UnsupportedSupervisionError("crash supervision supports only passwordless sudo cleanup")
    if getattr(spec, "su_user", None) is not None:
        raise UnsupportedSupervisionError("crash supervision does not store su credentials")
    if (
        bool(getattr(spec, "sudo", False))
        and not least_privilege_drop
        and (strategy is None or strategy.privilege is not PrivilegeStrategy.SUDO_LIFECYCLE)
    ):
        raise UnsupportedSupervisionError(
            "crash supervision for sudo jobs requires explicit SUDO_LIFECYCLE passwordless sudo "
            "or command-scoped sudo with privilege_drop_user"
        )


def _coerce_policy(policy: SupervisionPolicy | None) -> SupervisionPolicy:
    return policy if policy is not None else SupervisionPolicy()


def _uses_least_privilege_drop(strategy: ExecutionStrategy | None, spec) -> bool:
    """Command-scoped sudo capture that drops privileges (tcpdump -Z) to the SSH user.

    On this path the detached capture and its rotated slices are owned by the SSH user, so the
    runner/guardian/watchdog stop and collect it with **no sudo**, making it supervisable without
    the generic passwordless root that ``SUDO_LIFECYCLE`` demands.

    Require ``TcpdumpSpec.uses_privilege_drop`` instead of duck-typing the field name; only tcpdump's
    ``-Z`` path proves the detached process and artifacts have dropped to the SSH user.
    """

    return (
        isinstance(spec, TcpdumpSpec)
        and strategy is not None
        and strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY
        and spec.uses_privilege_drop
    )


def _json_dumps(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def _json_loads(value: str | None, default: Any) -> Any:
    if not value:
        return default
    return json.loads(value)


def _decode_guardian_journal_text(value: bytes) -> str | bytes:
    """Keep malformed SQLite TEXT row-local so healthy journal rows remain readable."""

    try:
        return value.decode("utf-8")
    except UnicodeDecodeError:
        return value


def _required_guardian_text(row: sqlite3.Row, field_name: str, description: str) -> str:
    value = row[field_name]
    if type(value) is not str:
        raise ValueError(f"guardian {description} must be a string")
    return value


def _optional_guardian_text(
    row: sqlite3.Row,
    field_name: str,
    description: str,
) -> str | None:
    value = row[field_name]
    if value is not None and type(value) is not str:
        raise ValueError(f"guardian {description} must be a string or null")
    return value


def _remote_registries_match(left: dict[str, Any], right: dict[str, Any]) -> bool:
    return _json_dumps(left) == _json_dumps(right)


def _snapshot_sha256(snapshot: HandleSnapshot) -> str:
    payload = _json_dumps(snapshot.to_resume_dict(include_secrets=True))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _never_dispatched_marker(registry: dict[str, Any]) -> tuple[str, str] | None:
    if _RUNNER_START_NEVER_DISPATCHED_KEY not in registry:
        return None
    marker = registry[_RUNNER_START_NEVER_DISPATCHED_KEY]
    if not isinstance(marker, dict):
        raise ValueError("guardian never-dispatched marker must be an object")
    if set(marker) != {"registration_id", "snapshot_sha256"}:
        raise ValueError(
            "guardian never-dispatched marker must contain registration_id and snapshot_sha256"
        )
    registration_id = marker["registration_id"]
    snapshot_digest = marker["snapshot_sha256"]
    if (
        type(registration_id) is not str
        or len(registration_id) != 32
        or any(character not in "0123456789abcdef" for character in registration_id)
    ):
        raise ValueError(
            "guardian never-dispatched registration_id must be 32 lowercase hexadecimal characters"
        )
    if (
        type(snapshot_digest) is not str
        or len(snapshot_digest) != 64
        or any(character not in "0123456789abcdef" for character in snapshot_digest)
    ):
        raise ValueError(
            "guardian never-dispatched snapshot_sha256 must be 64 lowercase hexadecimal characters"
        )
    return registration_id, snapshot_digest


def _remote_watchdog_is_enabled(
    state: SupervisionState,
    registry: dict[str, Any],
) -> bool:
    if registry.get("remote_watchdog_enabled") is True:
        return True
    if "remote_watchdog_enabled" in registry:
        return False
    if state not in (SupervisionState.RUNNING, SupervisionState.OWNER_SUSPECT):
        return False
    if "remote_unregister_required" in registry:
        return registry.get("remote_unregister_required") is True
    return any(field_name in registry for field_name in _LEGACY_WATCHDOG_PUBLICATION_FIELDS)


def _remote_watchdog_requires_terminal_group_proof(
    state: SupervisionState,
    registry: dict[str, Any],
) -> bool:
    """Preserve published watchdog state until its runner group is proven gone."""

    if registry.get("remote_unregister_required", True) is not True:
        return False
    if _remote_watchdog_is_enabled(state, registry):
        return True
    if "remote_watchdog_enabled" in registry:
        return False
    # A v1 publication has no explicit enablement flag.  Recovery moves the
    # row out of RUNNING before cleanup, so retain its publication semantics
    # while an unregister is still required.
    return any(field_name in registry for field_name in _LEGACY_WATCHDOG_PUBLICATION_FIELDS)


def _terminal_group_verification_identity(
    record: GuardianJobRecord,
    entry: ExecutionHandle,
) -> tuple[str, str, str, str]:
    """Bind terminal group proof to the persisted handle and registry identity."""

    handle = entry.job_handle
    identity_path = handle.identity_path or f"{handle.remote_workdir}/job.identity"
    identity_token_digest = hashlib.sha256(handle.job_token.encode("utf-8")).hexdigest()
    expected_fields = {
        "job_id": handle.job_id,
        "remote_workdir": handle.remote_workdir,
        "pid_path": handle.pid_path,
    }
    optional_expected_fields = {
        "identity_path": identity_path,
        "exit_path": handle.exit_path,
        "identity_token_digest": identity_token_digest,
    }
    if entry.label != record.label:
        raise ResumeContextError("remote watchdog cleanup label does not match persisted handle")
    registry = record.remote_registry
    for field_name, expected_value in expected_fields.items():
        if registry.get(field_name) != expected_value:
            raise ResumeContextError(
                f"remote watchdog cleanup {field_name} does not match persisted handle"
            )
    for field_name, expected_value in optional_expected_fields.items():
        if registry.get(field_name) not in (None, "") and registry[field_name] != expected_value:
            raise ResumeContextError(
                f"remote watchdog cleanup {field_name} does not match persisted handle"
            )
    return handle.pid_path, identity_path, handle.exit_path, identity_token_digest


def _never_dispatched_registration_state(
    record: GuardianJobRecord,
    entry: ExecutionHandle,
) -> Literal["active", "fenced"] | None:
    marker = _never_dispatched_marker(record.remote_registry)
    if marker is None:
        return None
    registration_id, snapshot_digest = marker
    if record.snapshot is None:
        raise ResumeContextError("never-dispatched cleanup requires the persisted handle snapshot")
    if _snapshot_sha256(record.snapshot) != snapshot_digest:
        raise ResumeContextError("never-dispatched marker does not match the persisted handle snapshot")
    if _snapshot_sha256(HandleSnapshot.from_execution_handle(entry)) != snapshot_digest:
        raise ResumeContextError("never-dispatched cleanup handle does not match the persisted snapshot")
    registry = record.remote_registry
    if registry.get("registration_id") != registration_id:
        raise ResumeContextError("never-dispatched marker does not match the watchdog registration")
    if not RemoteWatchdog._has_supported_generation_stop_bundle(registry):
        raise ResumeContextError("never-dispatched cleanup requires a supported watchdog bundle")
    if registry.get("remote_publish_attempted") is not True:
        raise ResumeContextError("never-dispatched cleanup requires an ambiguous remote publication")
    if registry.get("start_confirmed") is not False:
        raise ResumeContextError("never-dispatched cleanup requires an unconfirmed planned start")
    RemoteWatchdog.validate_registry(registry)
    _terminal_group_verification_identity(record, entry)
    handle = entry.job_handle
    expected_identity_fields = {
        "identity_path": handle.identity_path or f"{handle.remote_workdir}/job.identity",
        "exit_path": handle.exit_path,
        "identity_token_digest": hashlib.sha256(handle.job_token.encode("utf-8")).hexdigest(),
    }
    for field_name, expected_value in expected_identity_fields.items():
        if registry.get(field_name) != expected_value:
            raise ResumeContextError(
                f"never-dispatched watchdog {field_name} does not match the persisted handle"
            )
    enabled = registry.get("remote_watchdog_enabled")
    unregister_required = registry.get("remote_unregister_required")
    if enabled is True and unregister_required is True:
        return "active"
    if enabled is False and unregister_required is False:
        return "fenced"
    raise ResumeContextError("never-dispatched watchdog registration has inconsistent fence state")


def _canonical_host_boot_id(value: Any) -> str | None:
    """Return a canonical lowercase UUID boot-id, else None."""

    if not isinstance(value, str):
        return None
    try:
        parsed = uuid.UUID(value)
    except (ValueError, AttributeError):
        return None
    return value if str(parsed) == value else None


def _registry_host_boot_id(registry: dict[str, Any]) -> str | None:
    """Return a canonical persisted remote host boot-id if one was captured."""

    return _canonical_host_boot_id(registry.get(_HOST_BOOT_ID_REGISTRY_KEY))


def _remote_path_is_absent(session, remote_path: str) -> bool:
    """Return true only for an unambiguously absent remote directory entry."""

    result = session.exec(
        "set -eu; "
        f"remote_path={shell_join([remote_path])}; "
        'if [ ! -e "$remote_path" ] && [ ! -L "$remote_path" ]; then '
        "printf 'REMOTE_PATH_ABSENT\\n'; fi",
        check=True,
    )
    stdout = getattr(result, "stdout", None)
    return isinstance(stdout, str) and stdout.splitlines() == ["REMOTE_PATH_ABSENT"]


def _call_serializer(serializer, spec, *, include_secrets: bool) -> dict[str, Any]:
    if supports_keyword(serializer, "include_secrets"):
        return serializer(spec, include_secrets=include_secrets)
    return serializer(spec, include_secrets)


def _ensure_supervised_route_supported(route: RouteSpec) -> None:
    if any(hop.auth.allow_agent for hop in route.hops):
        raise UnsupportedSupervisionError(
            "crash supervision does not support SSH agent authentication because "
            "agent identity queries cannot be bounded or cancelled"
        )


def serialize_execution_request(request: ExecutionRequest, *, include_secrets: bool = True) -> dict[str, Any]:
    """Serialize an execution request for local-only guardian recovery."""

    from wirestride.batch import _ADAPTER_RESUME_BY_TYPE

    _ensure_supervised_route_supported(request.route)
    registration = _ADAPTER_RESUME_BY_TYPE.get(type(request.adapter))
    if registration is None:
        raise UnsupportedSupervisionError(
            f"adapter {type(request.adapter).__name__} cannot be supervised because it is not resumable"
        )
    if type(request.spec) is not registration.spec_cls:
        raise RouteValidationError(
            f"registered adapter {type(request.adapter).__name__} expects spec "
            f"{registration.spec_cls.__name__}, got {type(request.spec).__name__}"
        )
    return {
        "label": request.label,
        "route": request.route.to_dict(include_secrets=include_secrets),
        "adapter": registration.adapter_key,
        "spec": _call_serializer(
            registration.spec_to_dict,
            request.spec,
            include_secrets=include_secrets,
        ),
    }


def deserialize_execution_request(payload: dict[str, Any]) -> ExecutionRequest:
    """Restore a request from a local guardian payload."""

    from wirestride.batch import _ADAPTER_RESUME_BY_KEY

    adapter_key = payload.get("adapter")
    if not isinstance(adapter_key, str) or adapter_key not in _ADAPTER_RESUME_BY_KEY:
        raise ResumeContextError(f"supervised request references unknown adapter key: {adapter_key!r}")
    registration = _ADAPTER_RESUME_BY_KEY[adapter_key]
    spec_payload = payload.get("spec")
    if not isinstance(spec_payload, dict):
        raise ResumeContextError("supervised request has malformed spec payload")
    route = RouteSpec.from_dict(payload["route"])
    _ensure_supervised_route_supported(route)
    return ExecutionRequest(
        label=str(payload["label"]),
        route=route,
        adapter=registration.adapter_factory(),
        spec=registration.spec_from_dict(spec_payload),
    )


def _sqlite_busy_or_locked(error: sqlite3.OperationalError) -> bool:
    error_code = getattr(error, "sqlite_errorcode", None)
    sqlite_module = cast(Any, sqlite3)
    if type(error_code) is int and (error_code & 0xFF) in (
        sqlite_module.SQLITE_BUSY,
        sqlite_module.SQLITE_LOCKED,
    ):
        return True
    message = str(error).casefold()
    return "database is locked" in message or "database table is locked" in message


class GuardianJournal:
    """SQLite-backed local journal for supervised jobs."""

    def __init__(self, state_dir: str | os.PathLike[str] | None = None) -> None:
        self.state_dir = Path(state_dir) if state_dir is not None else default_state_dir()
        self._reject_existing_symlink_components(self.state_dir, "guardian state directory")
        # Validate existing paths before chmod, SQLite, or any caller can trust
        # a persisted process identity. Root must never adopt another UID's state.
        self._validate_state_directory_path(create=False)
        self._validate_control_files()
        self._validate_state_directory_path(create=True)
        self._validate_control_files()
        os.chmod(self.state_dir, 0o700)
        self.db_path = self.state_dir / "guardian.sqlite3"
        self._reject_symlink(self.db_path, "guardian journal database")
        created = not self.db_path.exists()
        self._initialize()
        self._reject_symlink(self.db_path, "guardian journal database")
        if created:
            os.chmod(self.db_path, 0o600)
        else:
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

    def _validate_state_directory_path(self, *, create: bool) -> None:
        absolute_path = self.state_dir.absolute()
        candidates = (*reversed(absolute_path.parents), absolute_path)
        effective_uid = self._effective_uid()
        for candidate in candidates:
            try:
                status = candidate.lstat()
            except FileNotFoundError:
                if not create:
                    return
                # Do not use parents=True: intermediate directories must be
                # private from creation, including with a permissive umask.
                candidate.mkdir(mode=0o700, exist_ok=True)
                status = candidate.lstat()
            if stat.S_ISLNK(status.st_mode):
                raise PermissionError(f"refusing to use symlinked guardian state directory: {candidate}")
            if not stat.S_ISDIR(status.st_mode):
                raise PermissionError(f"guardian state directory component is not a directory: {candidate}")
            if effective_uid is None:
                continue
            is_state_dir = candidate == absolute_path
            trusted_owners = (effective_uid,) if is_state_dir else (effective_uid, 0)
            if status.st_uid not in trusted_owners:
                raise PermissionError(f"guardian state directory has an untrusted owner: {candidate}")
            # A trusted sticky parent (for example /tmp) cannot let another UID
            # replace our child. A foreign-owned parent can, even if it is sticky.
            if status.st_mode & 0o022 and (is_state_dir or not status.st_mode & stat.S_ISVTX):
                raise PermissionError(f"guardian state directory is writable by another user: {candidate}")

    @staticmethod
    def _effective_uid() -> int | None:
        get_effective_uid = getattr(os, "geteuid", None)
        return int(get_effective_uid()) if get_effective_uid is not None else None

    def _validate_control_files(self) -> None:
        effective_uid = self._effective_uid()
        for filename in (
            "guardian.sqlite3",
            "guardian.sqlite3-journal",
            "guardian.sqlite3-wal",
            "guardian.sqlite3-shm",
            "guardian.identity.json",
            "guardian.pid",
            "guardian.lock",
            "guardian.recovery.lock",
            "guardian.last-error.json",
        ):
            path = self.state_dir / filename
            description = "guardian journal database" if filename == "guardian.sqlite3" else "guardian state file"
            self._reject_symlink(path, description)
            try:
                status = path.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(status.st_mode):
                raise PermissionError(f"{description} is not a regular file: {path}")
            if effective_uid is not None:
                if status.st_uid != effective_uid:
                    raise PermissionError(f"{description} has an untrusted owner: {path}")
                if status.st_mode & 0o022 or status.st_nlink != 1:
                    raise PermissionError(f"{description} is writable by another user or hard-linked: {path}")

    @staticmethod
    def _reject_symlink(path: Path, description: str) -> None:
        try:
            mode = path.lstat().st_mode
        except FileNotFoundError:
            return
        if stat.S_ISLNK(mode):
            raise PermissionError(f"refusing to use symlinked {description}: {path}")

    @classmethod
    def _reject_existing_symlink_components(cls, path: Path, description: str) -> None:
        current = path.anchor
        components = path.parts[1:] if path.anchor else path.parts
        candidate = Path(current) if current else Path()
        for component in components:
            candidate = candidate / component
            if candidate.exists() or candidate.is_symlink():
                cls._reject_symlink(candidate, description)
            else:
                break

    @contextmanager
    def _connect(
        self,
        *,
        _timeout: float | None = None,
    ) -> Iterator[sqlite3.Connection]:
        if _timeout is None:
            connection = sqlite3.connect(self.db_path)
        else:
            connection = sqlite3.connect(
                self.db_path,
                timeout=max(0.0, float(_timeout)),
            )
        try:
            connection.text_factory = _decode_guardian_journal_text
            connection.row_factory = sqlite3.Row
            with connection:
                yield connection
        finally:
            connection.close()

    def _initialize(self) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                create table if not exists jobs (
                    batch_id text not null,
                    label text not null,
                    state text not null,
                    owner_pid integer not null,
                    owner_start_time real not null,
                    last_heartbeat real not null,
                    request_payload text not null,
                    recovery_target_payload text not null,
                    snapshot_payload text,
                    remote_registry_payload text,
                    error text,
                    updated_at real not null,
                    primary key (batch_id, label)
                )
                """
            )
            connection.execute(
                """
                create index if not exists idx_jobs_state_updated_at_batch_id_label
                on jobs (state, updated_at, batch_id, label)
                """
            )

    def record_pending(
        self,
        *,
        batch_id: str,
        label: str,
        request: ExecutionRequest,
        recovery_target: RecoveryTarget,
        owner_pid: int,
        owner_start_time: float,
    ) -> None:
        now = time.time()
        payload = serialize_execution_request(request, include_secrets=True)
        with self._connect() as connection:
            connection.execute(
                """
                insert or replace into jobs (
                    batch_id, label, state, owner_pid, owner_start_time, last_heartbeat,
                    request_payload, recovery_target_payload, snapshot_payload,
                    remote_registry_payload, error, updated_at
                ) values (?, ?, ?, ?, ?, ?, ?, ?, null, null, null, ?)
                """,
                (
                    batch_id,
                    label,
                    SupervisionState.PENDING_START.value,
                    int(owner_pid),
                    float(owner_start_time),
                    now,
                    _json_dumps(payload),
                    _json_dumps(recovery_target.to_dict()),
                    now,
                ),
            )

    def record_running(
        self,
        *,
        batch_id: str,
        entry: ExecutionHandle,
        remote_registry: dict[str, Any] | None = None,
    ) -> None:
        self.transition(
            batch_id,
            entry.label,
            SupervisionState.RUNNING,
            snapshot=HandleSnapshot.from_execution_handle(entry),
            remote_registry=remote_registry or {},
        )

    def heartbeat(self, batch_id: str) -> None:
        now = time.time()
        with self._connect() as connection:
            connection.execute(
                """
                update jobs
                set last_heartbeat = ?, updated_at = ?
                where batch_id = ?
                  and state in (?, ?, ?)
                """,
                (
                    now,
                    now,
                    batch_id,
                    SupervisionState.PENDING_START.value,
                    SupervisionState.RUNNING.value,
                    SupervisionState.OWNER_SUSPECT.value,
                ),
            )

    def delete_jobs(self, batch_id: str, labels: tuple[str, ...] | list[str]) -> None:
        labels_tuple = tuple(labels)
        if not labels_tuple:
            return
        placeholders = ",".join("?" for _ in labels_tuple)
        with self._connect() as connection:
            connection.execute(
                f"delete from jobs where batch_id = ? and label in ({placeholders})",
                (batch_id, *labels_tuple),
            )

    def transition(
        self,
        batch_id: str,
        label: str,
        state: SupervisionState,
        *,
        snapshot: HandleSnapshot | None = None,
        remote_registry: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> None:
        updates = ["state = ?", "updated_at = ?"]
        params: list[Any] = [state.value, time.time()]
        if snapshot is not None:
            updates.append("snapshot_payload = ?")
            params.append(_json_dumps(snapshot.to_resume_dict(include_secrets=True)))
        if remote_registry is not None:
            updates.append("remote_registry_payload = ?")
            params.append(_json_dumps(remote_registry))
        if error is not None:
            updates.append("error = ?")
            params.append(error)
        params.extend([batch_id, label])
        with self._connect() as connection:
            cursor = connection.execute(
                f"update jobs set {', '.join(updates)} where batch_id = ? and label = ?",
                tuple(params),
            )
            if cursor.rowcount == 0:
                raise KeyError(f"supervised job not found: {batch_id}/{label}")

    def transition_if_current(
        self,
        batch_id: str,
        label: str,
        *,
        expected_state: SupervisionState,
        expected_remote_registry: dict[str, Any],
        expected_snapshot: HandleSnapshot | None = None,
        expected_snapshot_absent: bool = False,
        expected_last_heartbeat: float | None = None,
        state: SupervisionState,
        remote_registry: dict[str, Any] | None = None,
        error: str | None = None,
        _timeout: float | None = None,
    ) -> bool:
        updates = ["state = ?", "updated_at = ?"]
        params: list[Any] = [state.value, time.time()]
        if remote_registry is not None:
            updates.append("remote_registry_payload = ?")
            params.append(_json_dumps(remote_registry))
        if error is not None:
            updates.append("error = ?")
            params.append(error)
        expected_remote_registry_payload = _json_dumps(expected_remote_registry)
        params.extend(
            [
                batch_id,
                label,
                expected_state.value,
                expected_remote_registry_payload,
                expected_remote_registry_payload,
            ]
        )
        heartbeat_clause = ""
        if expected_last_heartbeat is not None:
            heartbeat_clause = " and last_heartbeat = ?"
            params.append(float(expected_last_heartbeat))
        snapshot_clause = ""
        if expected_snapshot_absent:
            snapshot_clause = " and snapshot_payload is null"
        elif expected_snapshot is not None:
            snapshot_clause = " and snapshot_payload = ?"
            params.append(_json_dumps(expected_snapshot.to_resume_dict(include_secrets=True)))
        with self._connect(_timeout=_timeout) as connection:
            cursor = connection.execute(
                f"""
                update jobs set {', '.join(updates)}
                where batch_id = ?
                  and label = ?
                  and state = ?
                  and (
                    remote_registry_payload = ?
                    or (remote_registry_payload is null and ? = '{{}}')
                  )
                  {heartbeat_clause}
                  {snapshot_clause}
                """,
                tuple(params),
            )
        return cursor.rowcount == 1

    def get_job(self, batch_id: str, label: str) -> GuardianJobRecord:
        with self._connect() as connection:
            row = connection.execute(
                "select * from jobs where batch_id = ? and label = ?",
                (batch_id, label),
            ).fetchone()
        if row is None:
            raise KeyError(f"supervised job not found: {batch_id}/{label}")
        return self._decode_row(row)

    def _get_lease_job(
        self,
        batch_id: str,
        label: str,
        *,
        _timeout: float | None = None,
    ) -> _GuardianLeaseRecord:
        with self._connect(_timeout=_timeout) as connection:
            row = connection.execute(
                "select * from jobs where batch_id = ? and label = ?",
                (batch_id, label),
            ).fetchone()
        if row is None:
            raise KeyError(f"supervised job not found: {batch_id}/{label}")
        return self._decode_lease_row(row)

    def list_jobs(
        self,
        *,
        states: tuple[SupervisionState, ...] | None = None,
        batch_id: str | None = None,
    ) -> tuple[GuardianJobRecord, ...]:
        return tuple(
            self._decode_row(row) for row in self._list_job_rows(states=states, batch_id=batch_id)
        )

    def _list_recovery_jobs(
        self,
        *,
        states: tuple[SupervisionState, ...],
    ) -> tuple[tuple[GuardianJobRecord, ...], int, int, tuple[_GuardianLeaseRecord, ...]]:
        records: list[GuardianJobRecord] = []
        corrupt_row_count = 0
        unsupported_lease_protocol_count = 0
        corrupt_lease_records: list[_GuardianLeaseRecord] = []
        for row in self._list_noncollected_job_rows():
            try:
                record = self._decode_row(row)
            except _UnsupportedGuardianLeaseProtocolError:
                unsupported_lease_protocol_count += 1
                continue
            except Exception:  # noqa: BLE001 - process healthy rows before reporting aggregate corruption
                corrupt_row_count += 1
                try:
                    corrupt_lease_records.append(self._decode_lease_row(row))
                except Exception:  # noqa: BLE001 - the aggregate count already retains this corruption
                    pass
                continue
            if record.state in states:
                records.append(record)
            else:
                corrupt_row_count += 1
        return (
            tuple(records),
            corrupt_row_count,
            unsupported_lease_protocol_count,
            tuple(corrupt_lease_records),
        )

    def _list_decodable_lease_jobs(
        self,
        *,
        states: tuple[SupervisionState, ...],
        _timeout: float | None = None,
    ) -> tuple[_GuardianLeaseRecord, ...]:
        """Decode only lease fields so recovery-only corruption cannot stop upkeep."""

        records: list[_GuardianLeaseRecord] = []
        for row in self._list_lease_rows(states=states, _timeout=_timeout):
            try:
                records.append(self._decode_lease_row(row))
            except Exception:  # noqa: BLE001 - one corrupt row must not starve healthy leases
                continue
        return tuple(records)

    def _list_lease_rows(
        self,
        *,
        states: tuple[SupervisionState, ...],
        _timeout: float | None = None,
    ) -> list[sqlite3.Row]:
        """Read the fields needed for lease upkeep without imposing a database order."""

        placeholders = ",".join("?" for _ in states)
        with self._connect(_timeout=_timeout) as connection:
            return connection.execute(
                f"""
                select batch_id, label, state, owner_pid, owner_start_time, last_heartbeat,
                       request_payload, remote_registry_payload
                from jobs
                where state in ({placeholders})
                """,
                tuple(state.value for state in states),
            ).fetchall()

    def _list_job_rows(
        self,
        *,
        states: tuple[SupervisionState, ...] | None,
        batch_id: str | None,
    ) -> list[sqlite3.Row]:
        with self._connect() as connection:
            conditions: list[str] = []
            params: list[str] = []
            if states is not None:
                placeholders = ",".join("?" for _ in states)
                conditions.append(f"state in ({placeholders})")
                params.extend(state.value for state in states)
            if batch_id is not None:
                conditions.append("batch_id = ?")
                params.append(batch_id)
            where_clause = f" where {' and '.join(conditions)}" if conditions else ""
            rows = connection.execute(
                f"select * from jobs{where_clause} order by updated_at, batch_id, label",
                tuple(params),
            ).fetchall()
        return rows

    def _list_noncollected_job_rows(self) -> list[sqlite3.Row]:
        with self._connect() as connection:
            return connection.execute(
                """
                select * from jobs
                where state is null or state != ?
                order by updated_at, batch_id, label
                """,
                (SupervisionState.COLLECTED.value,),
            ).fetchall()

    @staticmethod
    def _decode_lease_row(row: sqlite3.Row) -> _GuardianLeaseRecord:
        batch_id = _required_guardian_text(row, "batch_id", "batch id")
        label = _required_guardian_text(row, "label", "label")
        if not batch_id:
            raise ValueError("guardian batch id must be a non-empty string")
        if not label:
            raise ValueError("guardian label must be a non-empty string")
        state_value = _required_guardian_text(row, "state", "state")
        try:
            state = SupervisionState(state_value)
        except ValueError as exc:
            raise ValueError("guardian state is invalid") from exc
        owner_pid = row["owner_pid"]
        if type(owner_pid) is not int:
            raise ValueError("guardian owner pid must be an integer")
        owner_start_time_value = row["owner_start_time"]
        if type(owner_start_time_value) not in (int, float):
            raise ValueError("guardian owner start time must be numeric")
        try:
            owner_start_time = float(owner_start_time_value)
        except OverflowError as exc:
            raise ValueError("guardian owner start time must be safely numeric") from exc
        if not math.isfinite(owner_start_time) or owner_start_time < 0.0:
            raise ValueError("guardian owner start time must be nonnegative and finite")
        last_heartbeat_value = row["last_heartbeat"]
        if type(last_heartbeat_value) not in (int, float):
            raise ValueError("guardian last heartbeat must be numeric")
        try:
            last_heartbeat = float(last_heartbeat_value)
        except OverflowError as exc:
            raise ValueError("guardian last heartbeat must be safely numeric") from exc
        if not math.isfinite(last_heartbeat):
            raise ValueError("guardian last heartbeat must be finite")
        request_payload_text = _required_guardian_text(
            row,
            "request_payload",
            "request payload",
        )
        request_payload = _json_loads(request_payload_text, {})
        if not isinstance(request_payload, dict):
            raise ValueError("guardian request payload must be an object")
        route_payload = request_payload.get("route")
        if not isinstance(route_payload, dict):
            raise ValueError("guardian request route payload must be an object")
        try:
            route = RouteSpec.from_dict(route_payload)
            _ensure_supervised_route_supported(route)
        except Exception as exc:
            raise ValueError("guardian request route payload is invalid") from exc
        remote_registry_payload = _optional_guardian_text(
            row,
            "remote_registry_payload",
            "remote registry payload",
        )
        remote_registry = _json_loads(remote_registry_payload, {})
        if not isinstance(remote_registry, dict):
            raise ValueError("guardian remote registry payload must be an object")
        _require_supported_watchdog_lease_protocol(remote_registry)
        try:
            RemoteWatchdog._require_supported_registry_row_protocol(remote_registry)
        except ValueError as exc:
            raise ValueError("guardian remote watchdog registry is invalid") from exc
        _never_dispatched_marker(remote_registry)
        for field_name in (
            "remote_watchdog_enabled",
            "remote_unregister_required",
            "remote_generation_admitted",
        ):
            if field_name in remote_registry and type(remote_registry[field_name]) is not bool:
                raise ValueError(f"guardian remote registry {field_name} must be a boolean")
        if remote_registry.get("remote_watchdog_enabled") is False and remote_registry.get(
            "remote_unregister_required", True
        ) is True:
            raise ValueError(
                "guardian remote registry cannot require unregister while its watchdog is disabled"
            )
        for field_name in ("lease_duration", "remote_scan_interval"):
            if field_name not in remote_registry:
                continue
            raw_value = remote_registry[field_name]
            if type(raw_value) is bool:
                raise ValueError(f"guardian remote registry {field_name} must be numeric")
            try:
                parsed_value = float(raw_value)
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError(
                    f"guardian remote registry {field_name} must be safely numeric"
                ) from exc
            if field_name == "lease_duration" and (
                not math.isfinite(parsed_value) or parsed_value <= 0.0
            ):
                raise ValueError("guardian remote registry lease_duration must be positive and finite")
            if field_name == "remote_scan_interval" and (
                parsed_value == -math.inf
                or (math.isfinite(parsed_value) and parsed_value <= 0.0)
            ):
                raise ValueError(
                    "guardian remote registry remote_scan_interval must be positive or migratable"
                )
        if _remote_watchdog_is_enabled(state, remote_registry):
            try:
                RemoteWatchdog.validate_registry(remote_registry)
            except Exception as exc:
                raise ValueError("guardian remote watchdog registry is invalid") from exc
            if state in (SupervisionState.RUNNING, SupervisionState.OWNER_SUSPECT) and remote_registry.get(
                "status"
            ) != "running":
                raise ValueError("guardian active remote watchdog status must be running")
            if (
                state in (SupervisionState.RUNNING, SupervisionState.OWNER_SUSPECT)
                and remote_registry.get("remote_unregister_required", True) is not True
            ):
                raise ValueError("guardian active remote watchdog must require unregister")
        return _GuardianLeaseRecord(
            batch_id=batch_id,
            label=label,
            state=state,
            owner_pid=owner_pid,
            owner_start_time=owner_start_time,
            last_heartbeat=last_heartbeat,
            request_payload=request_payload,
            route=route,
            remote_registry=remote_registry,
        )

    @staticmethod
    def _decode_row(row: sqlite3.Row) -> GuardianJobRecord:
        lease_record = GuardianJournal._decode_lease_row(row)
        for field_name in (
            "start_confirmed",
            "artifacts_moved",
            "cleanup_completed",
            _TERMINAL_GROUP_VERIFIED_KEY,
        ):
            if (
                field_name in lease_record.remote_registry
                and type(lease_record.remote_registry[field_name]) is not bool
            ):
                raise ValueError(f"guardian remote registry {field_name} must be a boolean")
        snapshot_payload_text = _optional_guardian_text(
            row,
            "snapshot_payload",
            "snapshot payload",
        )
        recovery_target_payload = _required_guardian_text(
            row,
            "recovery_target_payload",
            "recovery target payload",
        )
        error = _optional_guardian_text(row, "error", "error")
        snapshot_payload = _json_loads(snapshot_payload_text, None)
        return GuardianJobRecord(
            batch_id=lease_record.batch_id,
            label=lease_record.label,
            state=lease_record.state,
            owner_pid=lease_record.owner_pid,
            owner_start_time=lease_record.owner_start_time,
            last_heartbeat=lease_record.last_heartbeat,
            request_payload=lease_record.request_payload,
            recovery_target=RecoveryTarget.from_dict(_json_loads(recovery_target_payload, {})),
            snapshot=HandleSnapshot.from_dict(snapshot_payload) if snapshot_payload is not None else None,
            remote_registry=lease_record.remote_registry,
            error=error,
        )


def _render_remote_watchdog_script(
    *,
    protocol_version: int,
    temp_ttl_seconds: int,
    temp_cleanup_interval_seconds: int,
    known_predecessor_digests: tuple[str, ...],
) -> str:
    raw = (
        files("wirestride")
        .joinpath("_assets")
        .joinpath("remote_watchdog.sh")
        .read_bytes()
        .decode("utf-8")
    )
    return (
        raw.replace(
            "__WIRESTRIDE_WATCHDOG_PROTOCOL_VERSION__",
            str(protocol_version),
        )
        .replace(
            "__WIRESTRIDE_REGISTRY_TEMP_TTL_SECONDS__",
            str(temp_ttl_seconds),
        )
        .replace(
            "__WIRESTRIDE_REGISTRY_TEMP_CLEANUP_INTERVAL_SECONDS__",
            str(temp_cleanup_interval_seconds),
        )
        .replace(
            "__WIRESTRIDE_WATCHDOG_KNOWN_PREDECESSOR_DIGESTS__",
            # An empty ledger must still render a syntactically valid `case`
            # pattern. A bare join would emit `) return 0 ;;` and break parsing
            # of the whole script; substitute a sentinel that can never equal a
            # validated 64-lowercase-hex digest instead.
            "|".join(known_predecessor_digests) or "__wirestride_no_known_predecessor__",
        )
    )


class RemoteWatchdog:
    """Remote watchdog registry helpers.

    The remote side receives only stop metadata and artifact references. Route
    credentials and sudo/su passwords deliberately stay in the local journal.
    """

    RETIRED_MARKER_TTL_SECONDS = 600
    RETIRED_CLEANUP_INTERVAL_SECONDS = 60
    REGISTRY_TEMP_TTL_SECONDS = 600
    REGISTRY_TEMP_CLEANUP_INTERVAL_SECONDS = 60
    WATCHDOG_PROTOCOL_VERSION_V1 = 5
    WATCHDOG_PROTOCOL_VERSION = WATCHDOG_PROTOCOL_VERSION_V1
    STOP_COMMAND_PROTOCOL_V1 = "identity-bound-v1"
    ACTIVE_ROW_PROTOCOL_V1 = "claim-before-stop-v1"
    STOP_BUNDLE_PROTOCOL_V1 = "generation-bound-wrapper-v1"
    GENERATION_ADMISSION_PROTOCOL_V1 = "per-root-monotonic-cap-v1"
    GENERATION_ADMISSION_LIMIT_V1 = 4096
    STOP_COMMAND_PROTOCOL = STOP_COMMAND_PROTOCOL_V1
    ACTIVE_ROW_PROTOCOL = ACTIVE_ROW_PROTOCOL_V1
    STOP_BUNDLE_PROTOCOL = STOP_BUNDLE_PROTOCOL_V1
    GENERATION_ADMISSION_PROTOCOL = GENERATION_ADMISSION_PROTOCOL_V1
    GENERATION_ADMISSION_LIMIT = GENERATION_ADMISSION_LIMIT_V1
    SUPPORTED_STOP_BUNDLE_PROTOCOLS = (STOP_BUNDLE_PROTOCOL_V1,)
    SUPPORTED_GENERATION_ADMISSION_PROTOCOLS = (GENERATION_ADMISSION_PROTOCOL_V1,)
    ACTIVE_ROW_STATUS_V1 = "running"
    STOP_LOADER_MAX_BYTES_V1 = 16_384
    STOP_WRAPPER_MAX_BYTES_V1 = 131_072
    ACTIVE_ROW_STATUS = ACTIVE_ROW_STATUS_V1
    STOP_LOADER_MAX_BYTES = STOP_LOADER_MAX_BYTES_V1
    STOP_WRAPPER_MAX_BYTES = STOP_WRAPPER_MAX_BYTES_V1
    REMOTE_COMMAND_MAX_BYTES = 65_536
    WATCHDOG_KNOWN_PREDECESSOR_DIGESTS = (
        "dcf02085561238518cf01a506abf8a1b590f7ca8852adbb31bd0807ae8d57026",
    )
    _PROTOCOL5_EXCLUSIVE_REGISTRY_FIELDS = frozenset(
        (
            "generation_admission_protocol",
            "remote_generation_admitted",
            "stop_bundle_protocol",
            "stop_wrapper",
            "stop_loader",
            "registry_template",
            "stop_bundle_fingerprint",
            "lease_protocol_version",
            _SENSOR_LEASE_UNTIL_KEY,
            _CONTROLLER_LEASE_CLOCK_ID_KEY,
            _CONTROLLER_LEASE_DEADLINE_KEY,
            "remote_publish_confirmed",
        )
    )

    WATCHDOG_SCRIPT = _render_remote_watchdog_script(
        protocol_version=WATCHDOG_PROTOCOL_VERSION,
        temp_ttl_seconds=REGISTRY_TEMP_TTL_SECONDS,
        temp_cleanup_interval_seconds=REGISTRY_TEMP_CLEANUP_INTERVAL_SECONDS,
        known_predecessor_digests=WATCHDOG_KNOWN_PREDECESSOR_DIGESTS,
    )

    @classmethod
    def watchdog_dir(cls, remote_base_dir: str) -> str:
        return f"{validate_remote_base_dir(remote_base_dir)}/.wirestride-watchdog"

    @staticmethod
    def _path_guard_shell(*, remote_base_dir: str, root: str) -> str:
        jobs = f"{root}/jobs"
        retired = f"{root}/retired"
        return (
            f"base={shell_join([remote_base_dir])}; root={shell_join([root])}; "
            f"jobs={shell_join([jobs])}; retired={shell_join([retired])}; uid=$(id -u); "
            "validate_ancestor() { candidate=$1; test ! -L \"$candidate\"; "
            "test -d \"$candidate\"; candidate_owner=$(stat -c %u -- \"$candidate\"); "
            "candidate_mode=$(stat -c %a -- \"$candidate\"); "
            "candidate_permissions=$((0$candidate_mode)); "
            "if [ \"$candidate_owner\" = 0 ]; then "
            "if [ $((candidate_permissions & 0022)) -ne 0 ]; then "
            "test $((candidate_permissions & 01000)) -ne 0; fi; "
            "elif [ \"$candidate_owner\" = \"$uid\" ]; then "
            "test $((candidate_permissions & 0022)) -eq 0; "
            "else return 1; fi; }; "
            "validate_chain() { current=$base; while :; do "
            "if [ -e \"$current\" ] || [ -L \"$current\" ]; then "
            "validate_ancestor \"$current\"; fi; "
            "test \"$current\" != / || break; parent=${current%/*}; "
            "test -n \"$parent\" || parent=/; current=$parent; done; }; "
            "create_base_chain() { current=; remaining=${base#/}; "
            "while [ -n \"$remaining\" ]; do case \"$remaining\" in "
            "*/*) component=${remaining%%/*}; remaining=${remaining#*/} ;; "
            "*) component=$remaining; remaining= ;; esac; "
            "test -n \"$component\"; current=$current/$component; "
            "if [ -e \"$current\" ] || [ -L \"$current\" ]; then "
            "validate_ancestor \"$current\"; else mkdir -- \"$current\"; "
            "validate_ancestor \"$current\"; fi; done; test \"$current\" = \"$base\"; }; "
            "validate_secure_dir() { secure_dir=$1; test ! -L \"$secure_dir\"; "
            "test -d \"$secure_dir\"; test \"$(stat -c %u -- \"$secure_dir\")\" = \"$uid\"; "
            "test \"$(stat -c %a -- \"$secure_dir\")\" = 700; }; "
        )

    @staticmethod
    def _registration_id(registry: dict[str, Any]) -> str:
        if "registration_id" not in registry:
            return validate_remote_leaf_name(registry["job_id"], field_name="watchdog job_id")
        value = registry["registration_id"]
        if not isinstance(value, str):
            raise ValueError("watchdog registration_id must be a string")
        if len(value) != 32 or any(character not in "0123456789abcdef" for character in value):
            raise ValueError("watchdog registration_id must be 32 lowercase hexadecimal characters")
        return value

    @classmethod
    def _retired_marker_name_v1(cls, *, job_id: str, registration_id: str) -> str:
        marker_key = cls._generation_key_v1(job_id=job_id, registration_id=registration_id)
        return f"{marker_key}.retired"

    @classmethod
    def _retired_marker_name(cls, *, job_id: str, registration_id: str) -> str:
        return cls._retired_marker_name_v1(
            job_id=job_id,
            registration_id=registration_id,
        )

    @staticmethod
    def _job_key_v1(job_id: str) -> str:
        return hashlib.sha256(job_id.encode("utf-8")).hexdigest()

    @staticmethod
    def _generation_key_v1(*, job_id: str, registration_id: str) -> str:
        return hashlib.sha256(f"{job_id}\n{registration_id}".encode()).hexdigest()

    @classmethod
    def _job_key(cls, job_id: str) -> str:
        return cls._job_key_v1(job_id)

    @classmethod
    def _generation_key(cls, *, job_id: str, registration_id: str) -> str:
        return cls._generation_key_v1(job_id=job_id, registration_id=registration_id)

    @classmethod
    def _registry_paths_v5_assets_v1(
        cls,
        registry: dict[str, Any],
        *,
        current_row: bool,
    ) -> dict[str, str]:
        """Resolve the frozen v1 hashed asset namespace for one generation."""

        root = cls.watchdog_dir(registry["remote_base_dir"])
        jobs_dir = f"{root}/jobs"
        retired_dir = f"{root}/retired"
        job_id = validate_remote_leaf_name(registry["job_id"], field_name="watchdog job_id")
        registration_id = cls._registration_id(registry)
        job_key = cls._job_key_v1(job_id)
        generation_key = cls._generation_key_v1(
            job_id=job_id,
            registration_id=registration_id,
        )
        legacy_generation_key = cls._generation_key_v1(
            job_id=job_id,
            registration_id=job_id,
        )
        generation_base = f"{jobs_dir}/\\v5-{job_key}-{generation_key}"
        job_file = f"{generation_base}.job" if current_row else f"{jobs_dir}/{job_id}.job"
        return {
            "root": root,
            "jobs_dir": jobs_dir,
            "retired_dir": retired_dir,
            "job_id": job_id,
            "registration_id": registration_id,
            "job_key": job_key,
            "generation_key": generation_key,
            "generation_base": generation_base,
            "job_file": job_file,
            "retired_file": f"{retired_dir}/{generation_key}.retired",
            "legacy_retired_file": f"{retired_dir}/{job_id}.retired",
            "legacy_generation_file": f"{retired_dir}/{legacy_generation_key}.retired",
            "job_lock_dir": f"{job_file}.lock",
            "job_reclaim_dir": f"{job_file}.lock.reclaim",
            "operation_lock_file": f"{jobs_dir}/\\v5-{job_key}.operation.lock",
            "stop_intent_file": f"{generation_base}.intent",
            "strict_intent_file": f"{generation_base}.strict-unregister",
            "strict_intent_temp_file": f"{generation_base}.strict-unregister.tmp-v1",
            "terminal_fence_file": f"{generation_base}.terminal",
            "stop_wrapper_file": f"{generation_base}.stop",
            "claim_temp_file": f"{generation_base}.claim.tmp",
        }

    @classmethod
    def _generation_admission_paths_v1(cls, registry: dict[str, Any]) -> dict[str, str]:
        """Resolve the separate frozen v1 monotonic-admission namespace."""

        root = cls.watchdog_dir(registry["remote_base_dir"])
        job_id = validate_remote_leaf_name(registry["job_id"], field_name="watchdog job_id")
        if "registration_id" not in registry:
            raise ValueError("watchdog generation admission requires an explicit registration id")
        registration_id = cls._registration_id(registry)
        job_key = cls._job_key_v1(job_id)
        generation_key = cls._generation_key_v1(
            job_id=job_id,
            registration_id=registration_id,
        )
        reservations_dir = f"{root}/generation-reservations-v1"
        return {
            "root": root,
            "job_id": job_id,
            "registration_id": registration_id,
            "job_key": job_key,
            "generation_key": generation_key,
            "admission_lock_file": f"{root}/generation-admission-v1.lock",
            "admission_temp_file": f"{root}/generation-admission-v1.tmp",
            "admission_seal_file": f"{root}/generation-admission-v1.sealed",
            "admission_seal_temp_file": f"{root}/generation-admission-v1.sealed.tmp",
            "reservations_dir": reservations_dir,
            "reservation_file": (
                f"{reservations_dir}/\\v5-{job_key}-{generation_key}.reservation"
            ),
        }

    @classmethod
    def _generation_admission_limit_v1(cls, value: int | None = None) -> int:
        limit = cls.GENERATION_ADMISSION_LIMIT_V1 if value is None else value
        if type(limit) is not int or limit <= 0 or limit > cls.GENERATION_ADMISSION_LIMIT_V1:
            raise ValueError("watchdog generation admission limit is invalid")
        return limit

    @classmethod
    def _generation_reservation_contents_v1(
        cls,
        registry: dict[str, Any],
        *,
        limit: int | None = None,
    ) -> str:
        paths = cls._generation_admission_paths_v1(registry)
        generation_limit = cls._generation_admission_limit_v1(limit)
        return (
            f"GENERATION_ADMISSION_PROTOCOL={cls.GENERATION_ADMISSION_PROTOCOL_V1}\n"
            f"GENERATION_ADMISSION_LIMIT={generation_limit}\n"
            f"JOB_KEY={paths['job_key']}\n"
            f"GENERATION_KEY={paths['generation_key']}\n"
            f"REGISTRATION_ID={paths['registration_id']}\n"
        )

    @classmethod
    def _generation_admission_seal_contents_v1(
        cls,
        *,
        limit: int | None = None,
    ) -> str:
        generation_limit = cls._generation_admission_limit_v1(limit)
        return (
            f"GENERATION_ADMISSION_PROTOCOL={cls.GENERATION_ADMISSION_PROTOCOL_V1}\n"
            f"GENERATION_ADMISSION_LIMIT={generation_limit}\n"
            "STATE=SEALED\n"
        )

    @classmethod
    def _require_generation_admission_identity(
        cls,
        registry: dict[str, Any],
        *,
        require_admitted: bool,
    ) -> None:
        protocol = registry.get("generation_admission_protocol")
        if protocol not in cls.SUPPORTED_GENERATION_ADMISSION_PROTOCOLS:
            raise ValueError("watchdog generation admission protocol is missing or unsupported")
        if protocol != cls.GENERATION_ADMISSION_PROTOCOL_V1:
            raise ValueError("watchdog generation admission protocol is unsupported")
        if "remote_generation_admitted" in registry:
            if registry["remote_generation_admitted"] is not True:
                raise ValueError("watchdog generation admission acknowledgement is invalid")
        elif require_admitted:
            raise ValueError("watchdog generation has not been remotely admitted")
        cls._generation_admission_paths_v1(registry)

    @classmethod
    def _generation_reservation_shell_helpers(
        cls,
        registry: dict[str, Any],
        *,
        require_admitted: bool = True,
    ) -> str:
        """Render the exact, read-only reservation proof used by P5 mutators."""

        cls._require_generation_admission_identity(
            registry,
            require_admitted=require_admitted,
        )
        paths = cls._generation_admission_paths_v1(registry)
        reservation = cls._generation_reservation_contents_v1(registry)
        reservation_bytes = reservation.encode("utf-8")
        reservation_digest = hashlib.sha256(reservation_bytes).hexdigest()
        return (
            f"generation_admission_root={shell_join([paths['root']])}; "
            f"generation_reservations_dir={shell_join([paths['reservations_dir']])}; "
            f"generation_reservation_file={shell_join([paths['reservation_file']])}; "
            f"expected_generation_reservation_size={len(reservation_bytes)}; "
            "expected_generation_reservation_digest="
            f"{shell_join([reservation_digest])}; "
            "generation_reservation_is_exact() { "
            '[ -d "$generation_admission_root" ] && '
            '[ ! -L "$generation_admission_root" ] && '
            '[ "$(stat -c %u -- "$generation_admission_root" '
            '2>/dev/null || true)" = "$registry_uid" ] && '
            '[ "$(stat -c %a -- "$generation_admission_root" '
            '2>/dev/null || true)" = 700 ] || return 1; '
            '[ -d "$generation_reservations_dir" ] && '
            '[ ! -L "$generation_reservations_dir" ] && '
            '[ "$(stat -c %u -- "$generation_reservations_dir" '
            '2>/dev/null || true)" = "$registry_uid" ] && '
            '[ "$(stat -c %a -- "$generation_reservations_dir" '
            '2>/dev/null || true)" = 700 ] || return 1; '
            '[ -f "$generation_reservation_file" ] && '
            '[ ! -L "$generation_reservation_file" ] && '
            '[ "$(stat -c %u -- "$generation_reservation_file" '
            '2>/dev/null || true)" = "$registry_uid" ] && '
            '[ "$(stat -c %a -- "$generation_reservation_file" '
            '2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$generation_reservation_file" '
            '2>/dev/null || true)" = 1 ] && '
            '[ "$(stat -c %s -- "$generation_reservation_file" '
            '2>/dev/null || true)" = "$expected_generation_reservation_size" ] '
            "|| return 1; "
            "observed_generation_reservation_digest=$(sha256sum <"
            '"$generation_reservation_file" | awk \'NR == 1 { print $1 }\') '
            "|| return 1; "
            '[ "$observed_generation_reservation_digest" = '
            '"$expected_generation_reservation_digest" ]; '
            "}; "
        )

    @classmethod
    def _render_generation_admission_command_v1(
        cls,
        registry: dict[str, Any],
        *,
        limit: int | None = None,
    ) -> str:
        """Render one monotonic, non-reusing reservation transaction."""

        cls._require_generation_admission_identity(registry, require_admitted=False)
        generation_limit = cls._generation_admission_limit_v1(limit)
        remote_base_dir = validate_remote_base_dir(registry["remote_base_dir"])
        paths = cls._generation_admission_paths_v1(registry)
        reservation = cls._generation_reservation_contents_v1(
            registry,
            limit=generation_limit,
        )
        seal = cls._generation_admission_seal_contents_v1(limit=generation_limit)
        reservation_bytes = reservation.encode("utf-8")
        seal_bytes = seal.encode("utf-8")
        reservation_digest = hashlib.sha256(reservation_bytes).hexdigest()
        seal_digest = hashlib.sha256(seal_bytes).hexdigest()
        path_guard = cls._path_guard_shell(
            remote_base_dir=remote_base_dir,
            root=paths["root"],
        )
        command = (
            "set -eu; umask 077; "
            + path_guard
            + f"admission_protocol={shell_join([cls.GENERATION_ADMISSION_PROTOCOL_V1])}; "
            f"admission_limit={generation_limit}; "
            f"registration_id={shell_join([paths['registration_id']])}; "
            f"job_key={shell_join([paths['job_key']])}; "
            f"generation_key={shell_join([paths['generation_key']])}; "
            f"admission_lock_file={shell_join([paths['admission_lock_file']])}; "
            f"admission_temp_file={shell_join([paths['admission_temp_file']])}; "
            f"admission_seal_file={shell_join([paths['admission_seal_file']])}; "
            f"admission_seal_temp_file={shell_join([paths['admission_seal_temp_file']])}; "
            f"generation_reservations_dir={shell_join([paths['reservations_dir']])}; "
            f"generation_reservation_file={shell_join([paths['reservation_file']])}; "
            f"expected_reservation_size={len(reservation_bytes)}; "
            f"expected_reservation_digest={shell_join([reservation_digest])}; "
            f"expected_seal_size={len(seal_bytes)}; "
            f"expected_seal_digest={shell_join([seal_digest])}; "
            "validate_chain; validate_secure_dir \"$root\"; "
            "registry_uid=$(id -u); "
            "case \"$registry_uid\" in ''|*[!0-9]*) exit 74 ;; esac; "
            "admission_regular_file_is_private() { "
            "admission_private_file=$1; "
            '[ -f "$admission_private_file" ] && '
            '[ ! -L "$admission_private_file" ] && '
            '[ "$(stat -c %u -- "$admission_private_file" '
            '2>/dev/null || true)" = "$registry_uid" ] && '
            '[ "$(stat -c %a -- "$admission_private_file" '
            '2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$admission_private_file" '
            '2>/dev/null || true)" = 1 ]; '
            "}; "
            "admission_lock_file_is_safe() { "
            'admission_regular_file_is_private "$admission_lock_file" && '
            '[ "$(stat -c %s -- "$admission_lock_file" '
            '2>/dev/null || true)" = 0 ]; '
            "}; "
            "admission_lock_fd_is_current() { "
            'admission_lock_fd_path=/proc/$$/fd/5; '
            '[ -f "$admission_lock_fd_path" ] && '
            '[ "$(stat -L -c "%d:%i" -- "$admission_lock_fd_path" '
            '2>/dev/null || true)" = "$admission_lock_identity" ] && '
            '[ "$(stat -L -c %u -- "$admission_lock_fd_path" '
            '2>/dev/null || true)" = "$registry_uid" ] && '
            '[ "$(stat -L -c %a -- "$admission_lock_fd_path" '
            '2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -L -c %h -- "$admission_lock_fd_path" '
            '2>/dev/null || true)" = 1 ] && '
            '[ "$(stat -L -c %s -- "$admission_lock_fd_path" '
            '2>/dev/null || true)" = 0 ] && '
            '[ "$(stat -c "%d:%i" -- "$admission_lock_file" '
            '2>/dev/null || true)" = "$admission_lock_identity" ]; '
            "}; "
            "generation_reservations_dir_is_safe() { "
            '[ -d "$generation_reservations_dir" ] && '
            '[ ! -L "$generation_reservations_dir" ] && '
            '[ "$(stat -c %u -- "$generation_reservations_dir" '
            '2>/dev/null || true)" = "$registry_uid" ] && '
            '[ "$(stat -c %a -- "$generation_reservations_dir" '
            '2>/dev/null || true)" = 700 ]; '
            "}; "
            "reservation_file_is_canonical() { "
            "reservation_candidate=$1; "
            'admission_regular_file_is_private "$reservation_candidate" || return 1; '
            '[ "$(stat -c %s -- "$reservation_candidate" '
            '2>/dev/null || true)" = "$expected_reservation_size" ] || return 1; '
            'reservation_protocol=$(sed -n \'1s/^GENERATION_ADMISSION_PROTOCOL=//p\' '
            '"$reservation_candidate") || return 1; '
            'reservation_limit=$(sed -n \'2s/^GENERATION_ADMISSION_LIMIT=//p\' '
            '"$reservation_candidate") || return 1; '
            'reservation_job_key=$(sed -n \'3s/^JOB_KEY=//p\' '
            '"$reservation_candidate") || return 1; '
            'reservation_generation_key=$(sed -n \'4s/^GENERATION_KEY=//p\' '
            '"$reservation_candidate") || return 1; '
            'reservation_registration_id=$(sed -n \'5s/^REGISTRATION_ID=//p\' '
            '"$reservation_candidate") || return 1; '
            '[ "$(sed -n \'$=\' "$reservation_candidate")" = 5 ] || return 1; '
            '[ "$reservation_protocol" = "$admission_protocol" ] || return 1; '
            '[ "$reservation_limit" = "$admission_limit" ] || return 1; '
            '[ "${#reservation_job_key}" -eq 64 ] && '
            '[ "${#reservation_generation_key}" -eq 64 ] && '
            '[ "${#reservation_registration_id}" -eq 32 ] || return 1; '
            'case "$reservation_job_key$reservation_generation_key'
            '$reservation_registration_id" in *[!0-9a-f]*) return 1 ;; esac; '
            'reservation_expected_path="$generation_reservations_dir/\\v5-'
            '$reservation_job_key-$reservation_generation_key.reservation"; '
            '[ "$reservation_candidate" = "$reservation_expected_path" ] || return 1; '
            "reservation_expected_digest=$(printf "
            "'GENERATION_ADMISSION_PROTOCOL=%s\\nGENERATION_ADMISSION_LIMIT=%s\\n"
            "JOB_KEY=%s\\nGENERATION_KEY=%s\\nREGISTRATION_ID=%s\\n' "
            '"$reservation_protocol" "$reservation_limit" "$reservation_job_key" '
            '"$reservation_generation_key" "$reservation_registration_id" | '
            "sha256sum | awk 'NR == 1 { print $1 }') || return 1; "
            "reservation_observed_digest=$(sha256sum <\"$reservation_candidate\" | "
            "awk 'NR == 1 { print $1 }') || return 1; "
            '[ "$reservation_observed_digest" = "$reservation_expected_digest" ]; '
            "}; "
            "reservation_file_is_exact() { "
            'reservation_file_is_canonical "$generation_reservation_file" || return 1; '
            '[ "$reservation_observed_digest" = "$expected_reservation_digest" ]; '
            "}; "
            "seal_file_is_exact() { "
            'admission_regular_file_is_private "$admission_seal_file" && '
            '[ "$(stat -c %s -- "$admission_seal_file" '
            '2>/dev/null || true)" = "$expected_seal_size" ] || return 1; '
            "observed_seal_digest=$(sha256sum <\"$admission_seal_file\" | "
            "awk 'NR == 1 { print $1 }') || return 1; "
            '[ "$observed_seal_digest" = "$expected_seal_digest" ]; '
            "}; "
            "admission_temp_file_is_safe() { "
            "admission_temp_candidate=$1; "
            'admission_regular_file_is_private "$admission_temp_candidate"; '
            "}; "
            "admission_temp_fd_is_current() { "
            "admission_temp_fd_path=$1; admission_temp_path=$2; "
            '[ -f "$admission_temp_fd_path" ] && '
            '[ "$(stat -L -c "%d:%i" -- "$admission_temp_fd_path" '
            '2>/dev/null || true)" = "$admission_temp_identity" ] && '
            '[ "$(stat -L -c %u -- "$admission_temp_fd_path" '
            '2>/dev/null || true)" = "$registry_uid" ] && '
            '[ "$(stat -L -c %a -- "$admission_temp_fd_path" '
            '2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -L -c %h -- "$admission_temp_fd_path" '
            '2>/dev/null || true)" = 1 ] && '
            '[ "$(stat -c "%d:%i" -- "$admission_temp_path" '
            '2>/dev/null || true)" = "$admission_temp_identity" ]; '
            "}; "
            "prepare_admission_temp() { "
            "prepared_temp=$1; "
            'if [ -e "$prepared_temp" ] || [ -L "$prepared_temp" ]; then '
            'admission_temp_file_is_safe "$prepared_temp" || return 1; '
            'rm -- "$prepared_temp" || return 1; fi; '
            'set -C; if : >"$prepared_temp" 2>/dev/null; then :; '
            "else set +C; return 1; fi; set +C; "
            'chmod 0600 -- "$prepared_temp" || return 1; '
            'admission_temp_file_is_safe "$prepared_temp" || return 1; '
            'admission_temp_identity=$(stat -c "%d:%i" -- "$prepared_temp") || return 1; '
            'exec 6<>"$prepared_temp" || return 1; '
            'admission_temp_fd_path=/proc/$$/fd/6; '
            'admission_temp_fd_is_current "$admission_temp_fd_path" '
            '"$prepared_temp" || return 1; '
            '[ "$(stat -L -c %s -- "$admission_temp_fd_path" '
            '2>/dev/null || true)" = 0 ]; '
            "}; "
            "publish_reservation() { "
            'prepare_admission_temp "$admission_temp_file" || return 1; '
            "printf 'GENERATION_ADMISSION_PROTOCOL=%s\\nGENERATION_ADMISSION_LIMIT=%s\\n"
            "JOB_KEY=%s\\nGENERATION_KEY=%s\\nREGISTRATION_ID=%s\\n' "
            '"$admission_protocol" "$admission_limit" "$job_key" '
            '"$generation_key" "$registration_id" >&6 || return 1; '
            'admission_temp_fd_is_current "$admission_temp_fd_path" '
            '"$admission_temp_file" || return 1; '
            '[ "$(stat -L -c %s -- "$admission_temp_fd_path" '
            '2>/dev/null || true)" = "$expected_reservation_size" ] || return 1; '
            "admission_temp_digest=$(sha256sum <\"$admission_temp_fd_path\" | "
            "awk 'NR == 1 { print $1 }') || return 1; "
            '[ "$admission_temp_digest" = "$expected_reservation_digest" ] || return 1; '
            'admission_temp_fd_is_current "$admission_temp_fd_path" '
            '"$admission_temp_file" || return 1; '
            'mv -n -T -- "$admission_temp_file" "$generation_reservation_file" '
            '2>/dev/null || true; '
            'if [ -e "$admission_temp_file" ] || [ -L "$admission_temp_file" ]; then '
            'admission_temp_file_is_safe "$admission_temp_file" || return 1; '
            'rm -- "$admission_temp_file" || return 1; '
            "else "
            '[ "$(stat -c "%d:%i" -- "$generation_reservation_file" '
            '2>/dev/null || true)" = "$admission_temp_identity" ] || return 1; fi; '
            'exec 6>&-; reservation_file_is_exact; '
            "}; "
            "publish_seal() { "
            'if [ -e "$admission_seal_file" ] || [ -L "$admission_seal_file" ]; then '
            'seal_file_is_exact; return; fi; '
            'prepare_admission_temp "$admission_seal_temp_file" || return 1; '
            "printf 'GENERATION_ADMISSION_PROTOCOL=%s\\nGENERATION_ADMISSION_LIMIT=%s\\n"
            "STATE=SEALED\\n' \"$admission_protocol\" \"$admission_limit\" >&6 "
            "|| return 1; "
            'admission_temp_fd_is_current "$admission_temp_fd_path" '
            '"$admission_seal_temp_file" || return 1; '
            '[ "$(stat -L -c %s -- "$admission_temp_fd_path" '
            '2>/dev/null || true)" = "$expected_seal_size" ] || return 1; '
            "admission_temp_digest=$(sha256sum <\"$admission_temp_fd_path\" | "
            "awk 'NR == 1 { print $1 }') || return 1; "
            '[ "$admission_temp_digest" = "$expected_seal_digest" ] || return 1; '
            'admission_temp_fd_is_current "$admission_temp_fd_path" '
            '"$admission_seal_temp_file" || return 1; '
            'mv -n -T -- "$admission_seal_temp_file" "$admission_seal_file" '
            '2>/dev/null || true; '
            'if [ -e "$admission_seal_temp_file" ] || '
            '[ -L "$admission_seal_temp_file" ]; then '
            'admission_temp_file_is_safe "$admission_seal_temp_file" || return 1; '
            'rm -- "$admission_seal_temp_file" || return 1; '
            "else "
            '[ "$(stat -c "%d:%i" -- "$admission_seal_file" '
            '2>/dev/null || true)" = "$admission_temp_identity" ] || return 1; fi; '
            'exec 6>&-; seal_file_is_exact; '
            "}; "
            '[ ! -L "$admission_lock_file" ] || exit 74; '
            'if [ ! -e "$admission_lock_file" ]; then '
            'set -C; if : >"$admission_lock_file" 2>/dev/null; then :; '
            "else set +C; :; fi; set +C; "
            "fi; "
            'admission_lock_file_is_safe || exit 74; '
            'admission_lock_identity=$(stat -c "%d:%i" -- "$admission_lock_file") '
            '|| exit 74; '
            'exec 5<>"$admission_lock_file" || exit 74; '
            'admission_lock_fd_is_current || { exec 5>&-; exit 74; }; '
            'if ! flock -n -x 5; then exec 5>&-; exit 75; fi; '
            'admission_lock_fd_is_current || exit 74; '
            "trap 'exec 6>&- 2>/dev/null || true; exec 5>&- 2>/dev/null || true' EXIT; "
            'if [ -e "$generation_reservations_dir" ] || '
            '[ -L "$generation_reservations_dir" ]; then '
            'generation_reservations_dir_is_safe || exit 74; '
            "else mkdir -- \"$generation_reservations_dir\" || exit 74; "
            'chmod 0700 -- "$generation_reservations_dir" || exit 74; '
            'generation_reservations_dir_is_safe || exit 74; fi; '
            'if [ -e "$admission_seal_file" ] || [ -L "$admission_seal_file" ]; then '
            'seal_file_is_exact || exit 74; seal_present=1; else seal_present=0; fi; '
            "reservation_count=0; own_reservation_count=0; "
            'for reservation_candidate in "$generation_reservations_dir"/* '
            '"$generation_reservations_dir"/.[!.]* '
            '"$generation_reservations_dir"/..?*; do '
            '[ -e "$reservation_candidate" ] || [ -L "$reservation_candidate" ] '
            '|| continue; '
            'reservation_count=$((reservation_count + 1)); '
            '[ "$reservation_count" -le "$admission_limit" ] || exit 74; '
            'if [ "$reservation_candidate" = "$generation_reservation_file" ]; then '
            'reservation_file_is_exact || exit 74; '
            'own_reservation_count=$((own_reservation_count + 1)); fi; done; '
            '[ "$own_reservation_count" -le 1 ] || exit 74; '
            'if [ "$own_reservation_count" -eq 1 ]; then '
            'if [ "$reservation_count" -eq "$admission_limit" ] && '
            '[ "$seal_present" -eq 0 ]; then publish_seal || exit 74; fi; '
            'printf "GENERATION_ADMITTED=%s\\n" "$registration_id"; exit 0; fi; '
            'if [ "$seal_present" -eq 1 ]; then '
            "printf 'GENERATION_CAPACITY_EXHAUSTED\\n'; exit 0; fi; "
            'if [ "$reservation_count" -eq "$admission_limit" ]; then '
            'publish_seal || exit 74; '
            "printf 'GENERATION_CAPACITY_EXHAUSTED\\n'; exit 0; fi; "
            'publish_reservation || exit 74; '
            'reservation_count=$((reservation_count + 1)); '
            'if [ "$reservation_count" -eq "$admission_limit" ]; then '
            'publish_seal || exit 74; fi; '
            'printf "GENERATION_ADMITTED=%s\\n" "$registration_id"'
        )
        return cls._validate_remote_command(command, context="watchdog generation admission")

    @classmethod
    def _admit_generation(
        cls,
        session,
        registry: dict[str, Any],
        *,
        _limit: int | None = None,
        _validate_only: bool = False,
    ) -> None:
        """Reserve one permanent P5 generation slot before any remote exposure."""

        command = cls._render_generation_admission_command_v1(registry, limit=_limit)
        if _validate_only:
            return
        try:
            result = session.exec(command, check=True)
        except Exception as exc:
            raise _RemoteWatchdogGenerationAdmissionAcknowledgementError(
                "remote watchdog generation admission acknowledgement is ambiguous"
            ) from exc
        stdout = getattr(result, "stdout", None)
        expected = f"GENERATION_ADMITTED={cls._registration_id(registry)}\n"
        if stdout == expected:
            registry["remote_generation_admitted"] = True
            return
        if stdout == "GENERATION_CAPACITY_EXHAUSTED\n":
            raise _RemoteWatchdogGenerationCapacityError(
                "remote watchdog generation admission capacity is exhausted"
            )
        raise _RemoteWatchdogGenerationAdmissionAcknowledgementError(
            "remote watchdog generation admission acknowledgement is missing or malformed"
        )

    @classmethod
    def _registry_paths(cls, registry: dict[str, Any]) -> dict[str, str]:
        cls._require_supported_registry_row_protocol(registry)
        if "row_protocol" not in registry:
            return cls._registry_paths_v5_assets_v1(registry, current_row=False)
        bundle_protocol = registry.get("stop_bundle_protocol")
        if bundle_protocol not in cls.SUPPORTED_STOP_BUNDLE_PROTOCOLS:
            raise ValueError("watchdog stop bundle protocol is missing or unsupported")
        if bundle_protocol == cls.STOP_BUNDLE_PROTOCOL_V1:
            return cls._registry_paths_v5_assets_v1(registry, current_row=True)
        raise ValueError("watchdog stop bundle protocol is unsupported")

    @classmethod
    def _require_protocol4_predecessor_registry(cls, registry: dict[str, Any]) -> None:
        """Reject markerless rows that cannot be Protocol 4 predecessors."""

        if "row_protocol" in registry:
            raise ValueError("watchdog Protocol 4 predecessor must not declare row_protocol")
        exclusive_fields = sorted(
            cls._PROTOCOL5_EXCLUSIVE_REGISTRY_FIELDS.intersection(registry)
        )
        if exclusive_fields:
            raise ValueError(
                "markerless watchdog registry contains Protocol 5-only fields: "
                + ", ".join(exclusive_fields)
            )

    @classmethod
    def _require_supported_registry_row_protocol(cls, registry: dict[str, Any]) -> None:
        if "row_protocol" not in registry:
            cls._require_protocol4_predecessor_registry(registry)
        elif registry["row_protocol"] != cls.ACTIVE_ROW_PROTOCOL_V1:
            raise ValueError("watchdog row_protocol is unsupported")

    @classmethod
    def _require_current_mutation_row_protocol(
        cls,
        registry: dict[str, Any],
        *,
        require_admitted: bool = True,
    ) -> None:
        _require_supported_watchdog_lease_protocol(registry)
        cls._require_supported_registry_row_protocol(registry)
        if "row_protocol" not in registry:
            raise _ControlledDrainRequiredError(
                "legacy remote watchdog registration requires a controlled drain"
            )
        cls._require_generation_admission_identity(
            registry,
            require_admitted=require_admitted,
        )

    @classmethod
    def validate_registry(cls, registry: dict[str, Any]) -> None:
        """Validate the fields required to republish one active lease."""

        _require_supported_watchdog_lease_protocol(registry)
        cls._require_supported_registry_row_protocol(registry)
        if "row_protocol" in registry:
            cls._require_generation_admission_identity(registry, require_admitted=True)
        validate_remote_leaf_name(registry["job_id"], field_name="watchdog job_id")
        cls._registration_id(registry)
        cls.watchdog_dir(registry["remote_base_dir"])
        for field_name in ("remote_workdir", "stop_command"):
            value = registry[field_name]
            if type(value) is not str or not value:
                raise ValueError(f"watchdog {field_name} must be a non-empty string")
        lease_duration = registry["lease_duration"]
        if type(lease_duration) is bool:
            raise ValueError("watchdog lease_duration must be positive and finite")
        try:
            parsed_lease_duration = float(lease_duration)
        except (TypeError, ValueError, OverflowError) as exc:
            raise ValueError("watchdog lease_duration must be positive and finite") from exc
        if not math.isfinite(parsed_lease_duration) or parsed_lease_duration <= 0.0:
            raise ValueError("watchdog lease_duration must be positive and finite")
        if "row_protocol" in registry:
            cls._render_registry_template(registry)
        elif "lease_until" in registry:
            cls.render_registry_file(registry)
        elif registry.get("remote_publish_attempted") is True:
            cls._render_registry_template(registry)
        else:
            raise ValueError("watchdog remote publication metadata is missing")

    @classmethod
    def build_registry(
        cls,
        handle: JobHandle,
        *,
        spec,
        remote_base_dir: str,
        remote_lease: float,
    ) -> dict[str, Any]:
        strategy = getattr(spec, "strategy", None)
        if strategy is not None and not isinstance(strategy, ExecutionStrategy):
            strategy = ExecutionStrategy.from_dict(strategy)
        if strategy is not None and strategy.lifecycle is ExecutionLifecycle.ATTACHED_PTY:
            raise UnsupportedSupervisionError("remote watchdog cannot supervise ATTACHED_PTY jobs")
        least_privilege_drop = _uses_least_privilege_drop(strategy, spec)
        if least_privilege_drop and getattr(spec, "privilege_drop_user", None) != handle.route.target.user:
            raise UnsupportedSupervisionError(
                f"tcpdump privilege_drop_user {getattr(spec, 'privilege_drop_user', None)!r} must equal "
                f"the SSH connection user {handle.route.target.user!r} for remote watchdog recovery"
            )
        if (
            strategy is not None
            and strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY
            and not least_privilege_drop
        ):
            raise UnsupportedSupervisionError(
                "remote watchdog cannot supervise SUDO_COMMAND_ONLY jobs without privilege_drop_user"
            )
        if getattr(spec, "sudo_password", None) is not None:
            raise UnsupportedSupervisionError("remote watchdog cleanup supports only passwordless sudo")
        if getattr(spec, "su_user", None) is not None:
            raise UnsupportedSupervisionError("remote watchdog cleanup does not store su credentials")
        if (
            bool(getattr(spec, "sudo", False))
            and not least_privilege_drop
            and (strategy is None or strategy.privilege is not PrivilegeStrategy.SUDO_LIFECYCLE)
        ):
            raise UnsupportedSupervisionError(
                "remote watchdog sudo cleanup requires explicit SUDO_LIFECYCLE passwordless sudo "
                "or command-scoped sudo with privilege_drop_user"
            )

        requires_sudo_stop = (
            strategy is not None
            and strategy.privilege is PrivilegeStrategy.SUDO_LIFECYCLE
            and bool(getattr(spec, "sudo", False))
        )
        stop_command = cls._build_stop_command(
            handle,
            chosen_signal=handle.stop_signal,
            requires_sudo_stop=requires_sudo_stop,
        )

        lease_duration = _validated_remote_lease_duration(remote_lease)
        registry = {
            "job_id": handle.job_id,
            "registration_id": uuid.uuid4().hex,
            "remote_base_dir": validate_remote_base_dir(remote_base_dir),
            "remote_workdir": handle.remote_workdir,
            "pid_path": handle.pid_path,
            "child_pid_path": handle.child_pid_path,
            "identity_path": handle.identity_path,
            "exit_path": handle.exit_path,
            "identity_token_digest": hashlib.sha256(handle.job_token.encode("utf-8")).hexdigest(),
            "payload_path": handle.payload_path,
            "stop_signal": handle.stop_signal.value,
            "stop_command": stop_command,
            "stop_command_protocol": cls.STOP_COMMAND_PROTOCOL_V1,
            "row_protocol": cls.ACTIVE_ROW_PROTOCOL_V1,
            "stop_bundle_protocol": cls.STOP_BUNDLE_PROTOCOL_V1,
            "generation_admission_protocol": cls.GENERATION_ADMISSION_PROTOCOL_V1,
            "lease_protocol_version": _WATCHDOG_LEASE_PROTOCOL_VERSION,
            "lease_duration": lease_duration,
            "status": "running",
            "requires_sudo_stop": requires_sudo_stop,
            "artifacts": [artifact.to_dict() for artifact in handle.artifact_manifest],
        }
        cls._bind_generation_stop_bundle(registry)
        return registry

    @classmethod
    def ensure_running(
        cls,
        session,
        *,
        remote_base_dir: str,
        scan_interval: float,
        _require_known_predecessor: bool = False,
    ) -> None:
        try:
            parsed_scan_interval = float(scan_interval)
        except (TypeError, ValueError, OverflowError) as exc:
            raise RouteValidationError("remote watchdog scan_interval must be finite") from exc
        if not math.isfinite(parsed_scan_interval):
            raise RouteValidationError("remote watchdog scan_interval must be finite")
        if parsed_scan_interval < _MIN_REMOTE_WATCHDOG_SCAN_INTERVAL:
            raise RouteValidationError(
                "remote watchdog scan_interval must be at least "
                f"{_MIN_REMOTE_WATCHDOG_SCAN_INTERVAL:g} seconds"
            )
        if parsed_scan_interval > _MAX_REMOTE_WATCHDOG_SCAN_INTERVAL:
            raise RouteValidationError(
                "remote watchdog scan_interval must be at most "
                f"{int(_MAX_REMOTE_WATCHDOG_SCAN_INTERVAL)} seconds"
            )
        rendered_scan_interval = format(Decimal(str(parsed_scan_interval)), "f")
        remote_base_dir = validate_remote_base_dir(remote_base_dir)
        root = cls.watchdog_dir(remote_base_dir)
        # Remote lease expiry must be able to confirm that the runner's complete
        # process group is gone. The runner's nohup fallback deliberately does
        # not promise that identity, so do not publish watchdog state without
        # first proving that this host can create it.
        session.exec(
            "command -v setsid >/dev/null 2>&1 || "
            "{ printf '%s\\n' 'remote watchdog requires setsid' >&2; exit 69; }",
            check=True,
        )
        script_digest = hashlib.sha256(cls.WATCHDOG_SCRIPT.encode("utf-8")).hexdigest()
        script_path = f"{root}/watchdog-{script_digest}.sh"
        temp_script_path = f"{root}/watchdog.sh.tmp-{uuid.uuid4().hex}"
        path_guard = cls._path_guard_shell(remote_base_dir=remote_base_dir, root=root)
        setup_command = (
            "set -eu; umask 077; "
            + path_guard
            + "validate_chain; "
            "base_preexisting=0; "
            "if [ -e \"$base\" ] || [ -L \"$base\" ]; then "
            "test ! -L \"$base\"; test -d \"$base\"; "
            "test \"$(stat -c %u -- \"$base\")\" = \"$uid\"; base_preexisting=1; fi; "
            "create_base_chain; test ! -L \"$base\"; test -d \"$base\"; "
            "test \"$(stat -c %u -- \"$base\")\" = \"$uid\"; "
            "base_mode=$(stat -c %a -- \"$base\"); base_permissions=$((0$base_mode)); "
            "test $((base_permissions & 0022)) -eq 0; validate_chain; "
            "if [ \"$base_preexisting\" -eq 0 ]; then "
            "test \"$(stat -c %a -- \"$base\")\" = 700; fi; "
            "for secure_dir in \"$root\" \"$jobs\" \"$retired\"; do "
            "if [ -e \"$secure_dir\" ] || [ -L \"$secure_dir\" ]; then "
            "test ! -L \"$secure_dir\"; test -d \"$secure_dir\"; "
            "test \"$(stat -c %u -- \"$secure_dir\")\" = \"$uid\"; fi; "
            "mkdir -p -- \"$secure_dir\"; chmod 0700 -- \"$secure_dir\"; "
            "validate_secure_dir \"$secure_dir\"; done; "
            "stat -c %Y -- \"$root\" >/dev/null; "
            "now=$(date +%s); "
            "for stale_script in \"$root\"/watchdog.sh.tmp-*; do "
            '[ -f "$stale_script" ] || continue; '
            'stale_time=$(stat -c %Y -- "$stale_script" 2>/dev/null) || continue; '
            '[ $((now - stale_time)) -gt 600 ] || continue; '
            'rm -f -- "$stale_script"; '
            "done"
        )
        session.exec(setup_command, check=True)
        try:
            session.upload_text(temp_script_path, cls.WATCHDOG_SCRIPT, mode=0o700)
            start_prefix = (
                "WIRESTRIDE_WATCHDOG_REQUIRE_KNOWN_PREDECESSOR=1 "
                if _require_known_predecessor
                else ""
            )
            start_command = (
                "set -eu; umask 077; "
                f"temp_script={shell_join([temp_script_path])}; "
                "trap 'rm -f -- \"$temp_script\"' EXIT; "
                "trap 'exit 75' HUP INT TERM; "
                + path_guard
                + "validate_chain; validate_secure_dir \"$root\"; "
                "validate_secure_dir \"$jobs\"; validate_secure_dir \"$retired\"; "
                f"script_path={shell_join([script_path])}; "
                f"script_digest={shell_join([script_digest])}; "
                'test -f "$temp_script"; '
                'test ! -L "$temp_script"; '
                'test "$(stat -c %u -- "$temp_script")" = "$uid"; '
                'chmod 0700 -- "$temp_script"; '
                'test "$(stat -c %a -- "$temp_script")" = 700; '
                "temp_digest=$(sha256sum <\"$temp_script\" | awk 'NR == 1 { print $1 }'); "
                'test "$temp_digest" = "$script_digest"; '
                'if [ ! -e "$script_path" ] && [ ! -L "$script_path" ]; then '
                'mv -n -T -- "$temp_script" "$script_path"; fi; '
                'if [ -e "$temp_script" ] || [ -L "$temp_script" ]; then '
                'test -f "$script_path"; test ! -L "$script_path"; '
                'test "$(stat -c %u -- "$script_path")" = "$uid"; '
                'test "$(stat -c %a -- "$script_path")" = 700; '
                "published_digest=$(sha256sum <\"$script_path\" | "
                "awk 'NR == 1 { print $1 }'); "
                'test "$published_digest" = "$script_digest"; '
                'rm -f -- "$temp_script"; fi; '
                'test -f "$script_path"; test ! -L "$script_path"; '
                'test "$(stat -c %u -- "$script_path")" = "$uid"; '
                'test "$(stat -c %a -- "$script_path")" = 700; '
                "published_digest=$(sha256sum <\"$script_path\" | "
                "awk 'NR == 1 { print $1 }'); "
                'test "$published_digest" = "$script_digest"; '
                + start_prefix
                + shell_join(
                    [
                        "sh",
                        script_path,
                        "start",
                        root,
                        rendered_scan_interval,
                        f"{root}/watchdog.sh",
                    ]
                )
            )
            try:
                result = session.exec(start_command, check=True)
            except Exception as exc:
                stderr = getattr(exc, "stderr", None)
                controlled_drain = (
                    isinstance(stderr, str)
                    and stderr.splitlines() == [_CONTROLLED_DRAIN_REQUIRED_MESSAGE]
                ) or str(exc).strip() == _CONTROLLED_DRAIN_REQUIRED_MESSAGE
                if controlled_drain:
                    raise _ControlledDrainRequiredError(
                        _CONTROLLED_DRAIN_REQUIRED_MESSAGE
                    ) from exc
                raise
            if _require_known_predecessor:
                output = getattr(result, "stdout", None)
                if not isinstance(output, str) or output.splitlines() != [
                    "WATCHDOG_KNOWN_PREDECESSOR_RETAINED"
                ]:
                    raise RemoteStateError(
                        "known predecessor watchdog verification acknowledgement is missing"
                    )
        except BaseException:
            try:
                session.exec(f"rm -f -- {shell_join([temp_script_path])}")
            except Exception:
                pass
            raise

    @staticmethod
    @overload
    def verify_dedicated_process_group(
        session,
        *,
        pid_path: str,
        identity_path: str,
        exit_path: str,
        identity_token_digest: str,
        terminal_only: Literal[False] = False,
        expected_host_boot_id: str | None = None,
    ) -> str | None: ...

    @staticmethod
    @overload
    def verify_dedicated_process_group(
        session,
        *,
        pid_path: str,
        identity_path: str,
        exit_path: str,
        identity_token_digest: str,
        terminal_only: Literal[True],
        expected_host_boot_id: str | None = None,
    ) -> bool: ...

    @staticmethod
    def verify_dedicated_process_group(
        session,
        *,
        pid_path: str,
        identity_path: str,
        exit_path: str,
        identity_token_digest: str,
        terminal_only: bool = False,
        expected_host_boot_id: str | None = None,
    ) -> str | bool | None:
        """Require a live isolated group or a token-bound terminal outcome.

        On the live-confirmation path returns the remote host boot-id observed
        while the group is alive, so callers can persist it. During a
        ``terminal_only`` cleanup proof a non-empty ``expected_host_boot_id`` is
        accepted as an independent terminal signal: a changed boot-id means the
        host rebooted, so the original process group provably no longer exists
        even if its exit marker was never published. This only recovers a host
        *reboot*; a same-boot kill of the group with no exit marker still fails
        closed. Like the rest of remote supervision, it assumes the job's route
        pins to a single stable host -- the boot-id is a host attribute, not
        bound to the job token, so it is unsafe for load-balanced/failover routes
        where a cleanup session could reach a different live host.
        """

        if (
            len(identity_token_digest) != 64
            or any(character not in "0123456789abcdef" for character in identity_token_digest)
        ):
            raise ValueError("watchdog identity token digest must be 64 lowercase hexadecimal characters")

        boot_id_probe = expected_host_boot_id or ""
        if boot_id_probe and _canonical_host_boot_id(boot_id_probe) is None:
            raise ValueError("watchdog host boot id must be a canonical lowercase UUID")

        result = session.exec(
            "set -eu; "
            f"pid_path={shell_join([pid_path])}; "
            f"identity_path={shell_join([identity_path])}; "
            f"exit_path={shell_join([exit_path])}; "
            f"expected_identity_digest={shell_join([identity_token_digest])}; "
            f"terminal_only={'1' if terminal_only else '0'}; "
            f"expected_host_boot_id={shell_join([boot_id_probe])}; "
            "boot_id_path=/proc/sys/kernel/random/boot_id; "
            "proc_root=/proc; "
            'terminal_outcome_is_valid() { '
            '[ -f "$identity_path" ] && [ ! -L "$identity_path" ] || return 1; '
            '[ -f "$exit_path" ] && [ ! -L "$exit_path" ] || return 1; '
            'identity_token=$(cat -- "$identity_path" 2>/dev/null) || return 1; '
            'identity_digest=$(printf \'%s\' "$identity_token" | sha256sum | awk \'{print $1}\') '
            '|| return 1; '
            '[ "$identity_digest" = "$expected_identity_digest" ] || return 1; '
            'identity_owner=$(stat -c \'%u:%g\' "$identity_path" 2>/dev/null) || return 1; '
            'exit_owner=$(stat -c \'%u:%g\' "$exit_path" 2>/dev/null) || return 1; '
            '[ "$identity_owner" = "$exit_owner" ] || return 1; '
            '[ "$(stat -c %a "$exit_path" 2>/dev/null)" = 600 ] || return 1; '
            'exit_status=$(cat -- "$exit_path" 2>/dev/null) || return 1; '
            'case "$exit_status" in ""|*[!0-9]*) return 1 ;; esac; '
            '[ "$exit_status" -le 255 ] || return 1; return 0; }; '
            'read_host_boot_id() { '
            '[ -r "$boot_id_path" ] || return 1; '
            'host_boot_id=$(cat -- "$boot_id_path" 2>/dev/null) || return 1; '
            f'case "$host_boot_id" in '
            f'{_CANONICAL_HOST_BOOT_ID_SHELL_PATTERN}) ;; *) return 1 ;; esac; '
            'printf \'%s\' "$host_boot_id"; }; '
            # Cleanup-only reboot escape: on a single-host route a changed boot-id
            # proves the recorded group cannot still exist (kernel PIDs reset on
            # reboot), so retire without an exit marker. A same-boot kill leaves
            # the boot-id unchanged and still fails closed below.
            'if [ "$terminal_only" = 1 ] && [ -n "$expected_host_boot_id" ]; then '
            'if current_host_boot_id=$(read_host_boot_id); then '
            '[ "$current_host_boot_id" = "$expected_host_boot_id" ] '
            "|| { printf 'HOST_REBOOTED\\n'; exit 0; }; "
            'fi; fi; '
            'group_path="${pid_path}.pgrp"; start_path="${pid_path}.start"; '
            '[ -f "$pid_path" ] && [ ! -L "$pid_path" ] || exit 69; '
            '[ -f "$group_path" ] && [ ! -L "$group_path" ] || exit 69; '
            '[ -f "$start_path" ] && [ ! -L "$start_path" ] || exit 69; '
            'pid=$(cat -- "$pid_path" 2>/dev/null) || exit 69; '
            'group_pid=$(cat -- "$group_path" 2>/dev/null) || exit 69; '
            'process_start=$(cat -- "$start_path" 2>/dev/null) || exit 69; '
            'case "$pid" in ""|*[!0-9]*|0*) exit 69 ;; esac; '
            'case "$group_pid" in ""|*[!0-9]*|0*) exit 69 ;; esac; '
            'case "$process_start" in ""|*[!0-9]*) exit 69 ;; esac; '
            '[ "$group_pid" = "$pid" ] || exit 69; '
            'process_group_is_absent() { '
            'if group_probe_error=$(LC_ALL=C kill -0 "-$group_pid" 2>&1); then '
            'return 1; fi; '
            'case "$group_probe_error" in *"No such process"*) return 0 ;; *) return 1 ;; esac; }; '
            'terminal_group_is_gone() { '
            'terminal_outcome_is_valid && process_group_is_absent; }; '
            'finish_terminal_confirmation() { '
            'if [ "$terminal_only" = 0 ]; then read_host_boot_id || true; fi; '
            'exit 0; }; '
            'terminal_group_is_gone && finish_terminal_confirmation; '
            f'if [ "$terminal_only" = 1 ] && terminal_outcome_is_valid; then '
            f"printf '%s\\n' {_TERMINAL_GROUP_PENDING_ERROR!r} >&2; exit 69; fi; "
            '[ "$terminal_only" = 0 ] || exit 69; '
            'process_stat=$(cat "$proc_root/$pid/stat" 2>/dev/null) '
            '|| { terminal_group_is_gone && finish_terminal_confirmation; exit 69; }; '
            'process_tail=${process_stat##*) }; '
            '[ "$process_tail" != "$process_stat" ] '
            '|| { terminal_group_is_gone && finish_terminal_confirmation; exit 69; }; '
            'set -- $process_tail; '
            'case "${1:-}" in Z|X|x) '
            'terminal_group_is_gone && finish_terminal_confirmation; exit 69 ;; esac; '
            'case "${3:-}" in ""|*[!0-9]*|0*) exit 69 ;; esac; '
            'case "${20:-}" in ""|*[!0-9]*) exit 69 ;; esac; '
            '[ "$3" = "$pid" ] && [ "${20}" = "$process_start" ] '
            '|| { terminal_group_is_gone && finish_terminal_confirmation; exit 69; }; '
            'read_host_boot_id || true',
            check=True,
        )
        if terminal_only:
            stdout = getattr(result, "stdout", None)
            return isinstance(stdout, str) and stdout.splitlines() == ["HOST_REBOOTED"]
        observed_boot_id = (getattr(result, "stdout", "") or "").strip()
        return _canonical_host_boot_id(observed_boot_id)

    @staticmethod
    def terminal_group_confirmation_is_pending(error: BaseException) -> bool:
        """Return true only for a valid exit whose process group is still visible."""

        return (
            isinstance(error, RemoteCommandError)
            and error.exit_code == 69
            and error.stderr.splitlines() == [_TERMINAL_GROUP_PENDING_ERROR]
        )

    @staticmethod
    def host_rebooted_since(session, expected_host_boot_id: str) -> bool:
        """Return true only when the current canonical boot-id changed."""

        if _canonical_host_boot_id(expected_host_boot_id) is None:
            raise ValueError("watchdog host boot id must be a canonical lowercase UUID")
        result = session.exec(
            "set -eu; "
            f"expected_host_boot_id={shell_join([expected_host_boot_id])}; "
            "boot_id_path=/proc/sys/kernel/random/boot_id; "
            '[ -r "$boot_id_path" ] || exit 0; '
            'current_host_boot_id=$(cat -- "$boot_id_path" 2>/dev/null) || exit 0; '
            f'case "$current_host_boot_id" in '
            f'{_CANONICAL_HOST_BOOT_ID_SHELL_PATTERN}) ;; *) exit 0 ;; esac; '
            '[ "$current_host_boot_id" = "$expected_host_boot_id" ] '
            "|| printf 'HOST_REBOOTED\\n'",
            check=True,
        )
        stdout = getattr(result, "stdout", None)
        return isinstance(stdout, str) and stdout.splitlines() == ["HOST_REBOOTED"]

    @classmethod
    def _job_lock_shell_helpers(cls) -> str:
        return (
            "read_job_lock_process_start_time() { "
            "process_pid=$1; "
            '[ -r "/proc/$process_pid/stat" ] || return 1; '
            'process_stat=$(cat "/proc/$process_pid/stat" 2>/dev/null) || return 1; '
            "process_stat_tail=${process_stat##*) }; "
            '[ "$process_stat_tail" != "$process_stat" ] || return 1; '
            "set -- $process_stat_tail; "
            '[ "$#" -ge 20 ] || return 1; '
            "shift 19; "
            "case \"$1\" in ''|*[!0-9]*) return 1 ;; esac; "
            "printf '%s\\n' \"$1\"; "
            "}; "
            "read_job_lock_boot_id() { "
            '[ -r /proc/sys/kernel/random/boot_id ] || return 1; '
            'current_boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null) || return 1; '
            "case \"$current_boot_id\" in ''|*[!0-9a-f-]*) return 1 ;; esac; "
            "printf '%s\\n' \"$current_boot_id\"; "
            "}; "
            "job_lock_process_has_dead_state() { "
            "job_lock_state_pid=$1; "
            '[ -r "/proc/$job_lock_state_pid/stat" ] || return 1; '
            'job_lock_process_stat=$(cat "/proc/$job_lock_state_pid/stat" 2>/dev/null) || '
            "return 1; "
            "job_lock_process_tail=${job_lock_process_stat##*) }; "
            '[ "$job_lock_process_tail" != "$job_lock_process_stat" ] || return 1; '
            "set -- $job_lock_process_tail; "
            "case \"${1:-}\" in Z|X|x) return 0 ;; esac; return 1; "
            "}; "
            "quote_job_lock_owner_value() { "
            "job_lock_owner_value=$1; "
            "case \"$job_lock_owner_value\" in "
            "*[!A-Za-z0-9_@%+=:,./-]*) "
            "printf \"'\"; "
            "printf '%s' \"$job_lock_owner_value\" | sed \"s/'/'\\\"'\\\"'/g\"; "
            "printf \"'\" ;; "
            "*) printf '%s' \"$job_lock_owner_value\" ;; esac; "
            "}; "
            "job_lock_owner_command_matches() { "
            "job_lock_owner_pid=$1; job_lock_owner_expected_job_file=$2; "
            "job_lock_owner_command_state=unknown; "
            "if ! kill -0 \"$job_lock_owner_pid\" 2>/dev/null; then "
            "job_lock_owner_command_state=mismatched; return 1; fi; "
            '[ -r "/proc/$job_lock_owner_pid/cmdline" ] || return 1; '
            "job_lock_owner_argv=$(tr '\\000' '\\n' "
            '<"/proc/$job_lock_owner_pid/cmdline" 2>/dev/null) || return 1; '
            '[ -n "$job_lock_owner_argv" ] || return 1; '
            "job_lock_owner_arg_count=$(printf '%s\\n' \"$job_lock_owner_argv\" | "
            "wc -l | tr -d ' '); "
            "job_lock_owner_command_state=mismatched; "
            "job_lock_owner_shell=$(printf '%s\\n' \"$job_lock_owner_argv\" | sed -n '1p'); "
            "case \"$job_lock_owner_shell\" in "
            "sh|*/sh|dash|*/dash|bash|*/bash|ash|*/ash|ksh|*/ksh) ;; "
            "*) return 1 ;; esac; "
            'if [ "$job_lock_owner_arg_count" = 5 ]; then '
            "job_lock_owner_script=$(printf '%s\\n' \"$job_lock_owner_argv\" | sed -n '2p'); "
            'case "$job_lock_owner_script" in '
            '"$root/watchdog.sh"|"$root"/watchdog-*.sh|"$root"/watchdog.sh.*) ;; '
            "*) return 1 ;; esac; "
            "[ \"$(printf '%s\\n' \"$job_lock_owner_argv\" | sed -n '3p')\" = run ] || "
            "return 1; "
            "[ \"$(printf '%s\\n' \"$job_lock_owner_argv\" | sed -n '4p')\" = \"$root\" ] "
            "|| return 1; job_lock_owner_command_state=matched; return 0; fi; "
            '[ "$job_lock_owner_arg_count" = 3 ] || return 1; '
            "[ \"$(printf '%s\\n' \"$job_lock_owner_argv\" | sed -n '2p')\" = -c ] || "
            "return 1; "
            "job_lock_owner_payload=$(printf '%s\\n' \"$job_lock_owner_argv\" | sed -n '3p'); "
            'job_lock_owner_quoted_root=$(quote_job_lock_owner_value "$root") || return 1; '
            "job_lock_owner_quoted_job_file=$(quote_job_lock_owner_value "
            '"$job_lock_owner_expected_job_file") || return 1; '
            'case "$job_lock_owner_payload" in '
            '"set -eu; root=$job_lock_owner_quoted_root; "*) ;; *) return 1 ;; esac; '
            'case "$job_lock_owner_payload" in '
            '*"; job_file=$job_lock_owner_quoted_job_file; "*) ;; *) return 1 ;; esac; '
            'case "$job_lock_owner_payload" in '
            '*"; job_lock_owner_role=helper; "*) ;; '
            '*"read_job_lock_process_start_time() {"*"acquire_job_lock; "*) ;; '
            "*) return 1 ;; esac; job_lock_owner_command_state=matched; return 0; "
            "}; "
            "observe_stale_job_lock_path() { "
            "observed_job_lock_path=$1; "
            '[ -d "$observed_job_lock_path" ] && '
            '[ ! -L "$observed_job_lock_path" ] || return 1; '
            "observed_job_lock_identity=$(stat -c '%d:%i' "
            '"$observed_job_lock_path" 2>/dev/null) || return 1; '
            'observed_job_lock_pid=$(cat "$observed_job_lock_path/pid" 2>/dev/null || true); '
            'observed_job_lock_start_time=$(cat '
            '"$observed_job_lock_path/start-time" 2>/dev/null || true); '
            'observed_job_lock_boot_id=$(cat '
            '"$observed_job_lock_path/boot-id" 2>/dev/null || true); '
            "case \"$observed_job_lock_pid\" in ''|*[!0-9]*|0*) "
            "now=$(date +%s); observed_job_lock_time=$(stat -c %Y "
            '"$observed_job_lock_path" 2>/dev/null) || return 1; '
            "[ $((now - observed_job_lock_time)) -gt 60 ] || return 1; ;; *) "
            "case \"$observed_job_lock_start_time\" in ''|*[!0-9]*) "
            'if kill -0 "$observed_job_lock_pid" 2>/dev/null; then '
            'if ! job_lock_process_has_dead_state "$observed_job_lock_pid"; then '
            '[ -r "/proc/$observed_job_lock_pid/cmdline" ] || return 1; '
            "observed_job_lock_cmdline=$(tr '\\000' ' ' "
            '<"/proc/$observed_job_lock_pid/cmdline" 2>/dev/null || true); '
            'printf \'%s\' "$observed_job_lock_cmdline" | grep -F -- "$root" '
            ">/dev/null 2>&1 && return 1; fi; fi ;; *) "
            'if job_lock_process_has_dead_state "$observed_job_lock_pid"; then '
            "observed_boot_identity_matches=0; else observed_boot_identity_matches=1; "
            "observed_job_lock_requires_command_identity=0; "
            "case \"$observed_job_lock_boot_id\" in "
            "'' ) observed_job_lock_requires_command_identity=1 ;; "
            "*[!0-9a-f-]*) kill -0 \"$observed_job_lock_pid\" 2>/dev/null && return 1; "
            "observed_boot_identity_matches=0 ;; *) "
            "if observed_actual_boot_id=$(read_job_lock_boot_id 2>/dev/null); then "
            '[ "$observed_actual_boot_id" = "$observed_job_lock_boot_id" ] || '
            "observed_boot_identity_matches=0; "
            'elif kill -0 "$observed_job_lock_pid" 2>/dev/null; then return 1; '
            "else observed_boot_identity_matches=0; fi ;; esac; fi; "
            'if [ "$observed_boot_identity_matches" -eq 1 ]; then '
            "if observed_actual_start_time=$(read_job_lock_process_start_time "
            '"$observed_job_lock_pid" 2>/dev/null); then '
            'if [ "$observed_actual_start_time" = "$observed_job_lock_start_time" ]; then '
            'if [ "$observed_job_lock_requires_command_identity" -eq 0 ]; then return 1; fi; '
            "job_lock_owner_command_state=unknown; "
            'if job_lock_owner_command_matches "$observed_job_lock_pid" "$job_file"; then '
            "confirmed_job_lock_start_time=$(read_job_lock_process_start_time "
            '"$observed_job_lock_pid" 2>/dev/null) || return 1; '
            '[ "$confirmed_job_lock_start_time" = "$observed_job_lock_start_time" ] '
            "&& return 1; fi; "
            '[ "$job_lock_owner_command_state" = mismatched ] || return 1; fi; '
            'elif kill -0 "$observed_job_lock_pid" 2>/dev/null; then return 1; fi; fi; '
            ";; esac ;; esac; return 0; "
            "}; "
            "observed_job_lock_path_is_unchanged() { "
            "unchanged_job_lock_path=$1; "
            "unchanged_job_lock_identity=$(stat -c '%d:%i' "
            '"$unchanged_job_lock_path" 2>/dev/null) || return 1; '
            'unchanged_job_lock_pid=$(cat "$unchanged_job_lock_path/pid" 2>/dev/null || true); '
            'unchanged_job_lock_start_time=$(cat '
            '"$unchanged_job_lock_path/start-time" 2>/dev/null || true); '
            'unchanged_job_lock_boot_id=$(cat '
            '"$unchanged_job_lock_path/boot-id" 2>/dev/null || true); '
            '[ "$unchanged_job_lock_identity" = "$observed_job_lock_identity" ] && '
            '[ "$unchanged_job_lock_pid" = "$observed_job_lock_pid" ] && '
            '[ "$unchanged_job_lock_start_time" = "$observed_job_lock_start_time" ] && '
            '[ "$unchanged_job_lock_boot_id" = "$observed_job_lock_boot_id" ]; '
            "}; "
            "remove_observed_job_lock_path() { "
            "remove_job_lock_path=$1; "
            'observed_job_lock_path_is_unchanged "$remove_job_lock_path" || return 1; '
            'rm -f -- "$remove_job_lock_path/pid" "$remove_job_lock_path/start-time" '
            '"$remove_job_lock_path/boot-id" 2>/dev/null || return 1; '
            'rmdir "$remove_job_lock_path" 2>/dev/null; '
            "}; "
            "set_job_lock_recovery_prefix() { "
            'job_lock_recovery_key=$(printf \'%s\' "$job_lock_dir" | '
            "sha256sum | awk '{print $1}') || return 1; "
            '[ "${#job_lock_recovery_key}" -eq 64 ] || return 1; '
            "case \"$job_lock_recovery_key\" in *[!0-9a-f]*) return 1 ;; esac; "
            'job_lock_recovery_prefix="${job_lock_dir%/*}/'
            '.wirestride-lock-recovery.$job_lock_recovery_key"; '
            "}; "
            "job_lock_recovery_candidate_owner_is_abandoned() { "
            "recovery_candidate_path=$1; "
            'recovery_candidate_suffix=${recovery_candidate_path#'
            '"$job_lock_recovery_prefix".}; '
            '[ "$recovery_candidate_suffix" != "$recovery_candidate_path" ] || return 1; '
            "recovery_candidate_boot_id=${recovery_candidate_suffix%%.*}; "
            "recovery_candidate_remainder=${recovery_candidate_suffix#*.}; "
            '[ "$recovery_candidate_remainder" != "$recovery_candidate_suffix" ] || '
            "return 1; "
            "recovery_candidate_pid=${recovery_candidate_remainder%%.*}; "
            "recovery_candidate_next=${recovery_candidate_remainder#*.}; "
            '[ "$recovery_candidate_next" != "$recovery_candidate_remainder" ] || return 1; '
            "recovery_candidate_start_time=${recovery_candidate_next%%.*}; "
            "recovery_candidate_sequence=${recovery_candidate_next#*.}; "
            '[ "$recovery_candidate_sequence" != "$recovery_candidate_next" ] || return 1; '
            'case "$recovery_candidate_sequence" in *.*) return 1 ;; esac; '
            'case "$recovery_candidate_boot_id" in '
            "''|*[!0-9a-f-]*) return 1 ;; esac; "
            'case "$recovery_candidate_pid" in '
            "''|*[!0-9]*|0*) return 1 ;; esac; "
            'case "$recovery_candidate_start_time" in '
            "''|*[!0-9]*) return 1 ;; esac; "
            'case "$recovery_candidate_sequence" in '
            "''|*[!0-9]*|0*) return 1 ;; esac; "
            "if recovery_candidate_current_boot_id=$(read_job_lock_boot_id 2>/dev/null); then "
            '[ "$recovery_candidate_current_boot_id" = "$recovery_candidate_boot_id" ] || '
            "return 0; "
            'elif kill -0 "$recovery_candidate_pid" 2>/dev/null; then return 1; '
            "else return 0; fi; "
            'job_lock_process_has_dead_state "$recovery_candidate_pid" && return 0; '
            "if recovery_candidate_actual_start_time=$(read_job_lock_process_start_time "
            '"$recovery_candidate_pid" 2>/dev/null); then '
            '[ "$recovery_candidate_actual_start_time" = "$recovery_candidate_start_time" ] '
            "&& return 1; return 0; "
            'elif kill -0 "$recovery_candidate_pid" 2>/dev/null; then return 1; fi; '
            "return 0; "
            "}; "
            "recover_abandoned_job_lock_candidates() { "
            "set_job_lock_recovery_prefix || return 1; "
            'for abandoned_job_lock_candidate in "$job_lock_recovery_prefix".*; do '
            '[ -e "$abandoned_job_lock_candidate" ] || '
            '[ -L "$abandoned_job_lock_candidate" ] || continue; '
            'job_lock_recovery_candidate_owner_is_abandoned '
            '"$abandoned_job_lock_candidate" || return 1; '
            'rmdir "$abandoned_job_lock_candidate" 2>/dev/null && continue; '
            'if observe_stale_job_lock_path "$abandoned_job_lock_candidate"; then '
            'remove_observed_job_lock_path "$abandoned_job_lock_candidate" || return 1; '
            "else return 1; fi; done; return 0; "
            "}; "
            "quarantine_stale_reclaimed_job_lock() { "
            'observe_stale_job_lock_path "$job_reclaim_dir" || return 1; '
            "set_job_lock_recovery_prefix || return 1; "
            'repair_start_time=$(read_job_lock_process_start_time "$$") || return 1; '
            'repair_boot_id=$(read_job_lock_boot_id) || return 1; '
            'repair_sequence=${repair_sequence:-0}; repair_sequence=$((repair_sequence + 1)); '
            'repair_candidate="$job_lock_recovery_prefix.$repair_boot_id.$$.'
            '$repair_start_time.$repair_sequence"; '
            '[ ! -e "$repair_candidate" ] && [ ! -L "$repair_candidate" ] || return 1; '
            'observed_job_lock_path_is_unchanged "$job_reclaim_dir" || return 1; '
            'mv -n -T -- "$job_reclaim_dir" "$repair_candidate" 2>/dev/null || return 1; '
            'if ! remove_observed_job_lock_path "$repair_candidate"; then '
            'if [ ! -e "$job_reclaim_dir" ] && [ ! -L "$job_reclaim_dir" ]; then '
            'mv -n -T -- "$repair_candidate" "$job_reclaim_dir" 2>/dev/null || true; fi; '
            "return 1; fi; return 0; "
            "}; "
            "restore_reclaimed_job_lock() { "
            "restore_attempt=0; "
            'while [ -e "$job_reclaim_dir" ] || [ -L "$job_reclaim_dir" ]; do '
            'if [ ! -e "$job_lock_dir" ] && [ ! -L "$job_lock_dir" ]; then '
            'mv -n -T -- "$job_reclaim_dir" "$job_lock_dir" 2>/dev/null || true; '
            'if [ ! -e "$job_reclaim_dir" ] && [ ! -L "$job_reclaim_dir" ]; then return 0; fi; '
            "fi; "
            '[ "$restore_attempt" -lt 50 ] || return 1; '
            "sleep 0.1; restore_attempt=$((restore_attempt + 1)); "
            "done; return 0; "
            "}; "
            "recover_reclaimed_job_lock() { "
            "recover_abandoned_job_lock_candidates || return 1; "
            '[ -e "$job_reclaim_dir" ] || [ -L "$job_reclaim_dir" ] || return 0; '
            'rmdir "$job_reclaim_dir" 2>/dev/null && return 0; '
            'if [ ! -e "$job_lock_dir" ] && [ ! -L "$job_lock_dir" ]; then '
            "restore_reclaimed_job_lock; else quarantine_stale_reclaimed_job_lock; fi; "
            "}; "
            "remove_stale_job_lock() { "
            'observe_stale_job_lock_path "$job_lock_dir" || return 1; '
            'observed_lock_identity=$observed_job_lock_identity; '
            'lock_pid=$observed_job_lock_pid; '
            'lock_start_time=$observed_job_lock_start_time; '
            'lock_boot_id=$observed_job_lock_boot_id; '
            '[ ! -e "$job_reclaim_dir" ] && [ ! -L "$job_reclaim_dir" ] || return 1; '
            "current_lock_identity=$(stat -c '%d:%i' \"$job_lock_dir\" 2>/dev/null) || return 1; "
            'current_pid=$(cat "$job_lock_dir/pid" 2>/dev/null || true); '
            'current_lock_start_time=$(cat "$job_lock_dir/start-time" 2>/dev/null || true); '
            'current_lock_boot_id=$(cat "$job_lock_dir/boot-id" 2>/dev/null || true); '
            '[ "$current_lock_identity" = "$observed_lock_identity" ] || return 1; '
            '[ "$current_pid" = "$lock_pid" ] || return 1; '
            '[ "$current_lock_start_time" = "$lock_start_time" ] || return 1; '
            '[ "$current_lock_boot_id" = "$lock_boot_id" ] || return 1; '
            'mv -n -T -- "$job_lock_dir" "$job_reclaim_dir" 2>/dev/null || return 1; '
            "moved_lock_identity=$(stat -c '%d:%i' \"$job_reclaim_dir\" 2>/dev/null) || "
            "{ restore_reclaimed_job_lock || true; return 1; }; "
            'moved_pid=$(cat "$job_reclaim_dir/pid" 2>/dev/null || true); '
            'moved_lock_start_time=$(cat "$job_reclaim_dir/start-time" 2>/dev/null || true); '
            'moved_lock_boot_id=$(cat "$job_reclaim_dir/boot-id" 2>/dev/null || true); '
            'if [ "$moved_lock_identity" != "$observed_lock_identity" ] || '
            '[ "$moved_pid" != "$lock_pid" ] || '
            '[ "$moved_lock_start_time" != "$lock_start_time" ] || '
            '[ "$moved_lock_boot_id" != "$lock_boot_id" ]; then '
            "restore_reclaimed_job_lock || true; return 1; fi; "
            'if ! rm -f -- "$job_reclaim_dir/pid" "$job_reclaim_dir/start-time" '
            '"$job_reclaim_dir/boot-id" 2>/dev/null || '
            '! rmdir "$job_reclaim_dir" 2>/dev/null; then '
            "restore_reclaimed_job_lock || true; return 1; fi; "
            "return 0; "
            "}; "
            "discard_unpublished_job_lock() { "
            "discard_lock_dir=$1; "
            "discard_attempt=0; while [ \"$discard_attempt\" -le 50 ]; do "
            "current_lock_identity=$(stat -c '%d:%i' \"$discard_lock_dir\" 2>/dev/null) || "
            "return 0; "
            '[ "$current_lock_identity" = "$acquired_lock_identity" ] || return 1; '
            'rm -f -- "$discard_lock_dir/pid" "$discard_lock_dir/start-time" '
            '"$discard_lock_dir/boot-id" 2>/dev/null || true; '
            'rmdir "$discard_lock_dir" 2>/dev/null && return 0; '
            "current_lock_identity=$(stat -c '%d:%i' \"$discard_lock_dir\" 2>/dev/null) || "
            "return 0; "
            '[ "$current_lock_identity" = "$acquired_lock_identity" ] || return 1; '
            '[ "$discard_attempt" -lt 50 ] || return 1; '
            "sleep 0.1; discard_attempt=$((discard_attempt + 1)); done; return 1; "
            "}; "
            "owned_job_lock_at() { "
            "owned_lock_path=$1; "
            "owned_lock_identity=$(stat -c '%d:%i' \"$owned_lock_path\" 2>/dev/null) || return 1; "
            '[ "$owned_lock_identity" = "$acquired_lock_identity" ] || return 1; '
            'owned_lock_pid=$(cat "$owned_lock_path/pid" 2>/dev/null || true); '
            'owned_lock_start_time=$(cat "$owned_lock_path/start-time" 2>/dev/null || true); '
            'owned_lock_boot_id=$(cat "$owned_lock_path/boot-id" 2>/dev/null || true); '
            '[ "$owned_lock_pid" = "$$" ] && '
            '[ "$owned_lock_start_time" = "$acquired_lock_start_time" ] && '
            '[ "$owned_lock_boot_id" = "$acquired_lock_boot_id" ]; '
            "}; "
            "release_job_lock() { "
            "release_attempt=0; "
            'while [ "$release_attempt" -le 50 ]; do '
            'if owned_job_lock_at "$job_lock_dir"; then '
            'if rm -- "$job_lock_dir/pid" "$job_lock_dir/start-time" '
            '"$job_lock_dir/boot-id" 2>/dev/null && '
            'rmdir "$job_lock_dir" 2>/dev/null; then return 0; fi; '
            'elif owned_job_lock_at "$job_reclaim_dir"; then '
            'if [ ! -e "$job_lock_dir" ] && [ ! -L "$job_lock_dir" ]; then '
            'mv -n -T -- "$job_reclaim_dir" "$job_lock_dir" 2>/dev/null || true; fi; '
            'elif owned_job_lock_at "$job_lock_dir" || owned_job_lock_at "$job_reclaim_dir"; then '
            "continue; else return 0; fi; "
            '[ "$release_attempt" -lt 50 ] || break; '
            "sleep 0.1; release_attempt=$((release_attempt + 1)); "
            "done; return 1; "
            "}; "
            "try_acquire_job_lock() { "
            "recover_abandoned_job_lock_candidates || return 1; "
            'if [ -e "$job_reclaim_dir" ] || [ -L "$job_reclaim_dir" ]; then '
            "recover_reclaimed_job_lock || return 1; fi; "
            'acquired_lock_start_time=$(read_job_lock_process_start_time "$$") || return 1; '
            'acquired_lock_boot_id=$(read_job_lock_boot_id) || return 1; '
            "set_job_lock_recovery_prefix || return 1; "
            'job_lock_publish_sequence=${job_lock_publish_sequence:-0}; '
            "job_lock_publish_sequence=$((job_lock_publish_sequence + 1)); "
            'job_lock_publish_dir="$job_lock_recovery_prefix.$acquired_lock_boot_id.'
            '$$.$acquired_lock_start_time.$job_lock_publish_sequence"; '
            '[ ! -e "$job_lock_publish_dir" ] && [ ! -L "$job_lock_publish_dir" ] || '
            "return 1; "
            'mkdir "$job_lock_publish_dir" 2>/dev/null || return 1; '
            "acquired_lock_identity=$(stat -c '%d:%i' \"$job_lock_publish_dir\" "
            '2>/dev/null) || { rmdir "$job_lock_publish_dir" 2>/dev/null || exit 70; '
            "return 1; }; "
            'if ! chmod 700 "$job_lock_publish_dir" || '
            '! printf \'%s\\n\' "$$" >"$job_lock_publish_dir/pid" || '
            '! printf \'%s\\n\' "$acquired_lock_start_time" '
            '>"$job_lock_publish_dir/start-time" || '
            '! printf \'%s\\n\' "$acquired_lock_boot_id" '
            '>"$job_lock_publish_dir/boot-id" || '
            '! chmod 600 "$job_lock_publish_dir/pid" "$job_lock_publish_dir/start-time" '
            '"$job_lock_publish_dir/boot-id"; then '
            'discard_unpublished_job_lock "$job_lock_publish_dir" || exit 70; return 1; fi; '
            'mv -n -T -- "$job_lock_publish_dir" "$job_lock_dir" 2>/dev/null || true; '
            'if [ -e "$job_lock_publish_dir" ] || [ -L "$job_lock_publish_dir" ]; then '
            'discard_unpublished_job_lock "$job_lock_publish_dir" || exit 70; return 1; fi; '
            'if [ -e "$job_reclaim_dir" ] || [ -L "$job_reclaim_dir" ]; then '
            "release_job_lock; return 1; fi; "
            "current_lock_identity=$(stat -c '%d:%i' \"$job_lock_dir\" 2>/dev/null) || "
            "{ release_job_lock; return 1; }; "
            'current_pid=$(cat "$job_lock_dir/pid" 2>/dev/null || true); '
            'current_lock_start_time=$(cat "$job_lock_dir/start-time" 2>/dev/null || true); '
            'current_lock_boot_id=$(cat "$job_lock_dir/boot-id" 2>/dev/null || true); '
            'if [ "$current_lock_identity" != "$acquired_lock_identity" ] || '
            '[ "$current_pid" != "$$" ] || '
            '[ "$current_lock_start_time" != "$acquired_lock_start_time" ] || '
            '[ "$current_lock_boot_id" != "$acquired_lock_boot_id" ]; then '
            "release_job_lock; return 1; fi; "
            "return 0; "
            "}; "
            "acquire_job_lock() { "
            "i=0; while ! try_acquire_job_lock; do "
            "if remove_stale_job_lock; then continue; fi; "
            'if [ "$i" -ge 50 ]; then exit 75; fi; '
            "sleep 0.1; i=$((i + 1)); "
            "done; "
            "}; "
        )

    @staticmethod
    def _operation_flock_shell_helpers() -> str:
        """Hold one stable per-job inode across every inherited mutation child."""

        return (
            "operation_lock_file_is_safe() { "
            '[ -f "$operation_lock_file" ] && [ ! -L "$operation_lock_file" ] && '
            '[ "$(stat -c %u -- "$operation_lock_file" 2>/dev/null || true)" = '
            '"$registry_uid" ] && '
            '[ "$(stat -c %a -- "$operation_lock_file" 2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$operation_lock_file" 2>/dev/null || true)" = 1 ] && '
            '[ "$(stat -c %s -- "$operation_lock_file" 2>/dev/null || true)" = 0 ]; '
            "}; "
            "provision_operation_lock_file() { "
            "command -v flock >/dev/null 2>&1 || return 1; "
            'if [ ! -e "$operation_lock_file" ] && [ ! -L "$operation_lock_file" ]; then '
            "set -C; "
            'if : >"$operation_lock_file" 2>/dev/null; then :; '
            "else set +C; return 1; fi; "
            "set +C; "
            "fi; "
            "operation_lock_file_is_safe; "
            "}; "
            "operation_lock_fd_is_current() { "
            'operation_lock_fd_path="/proc/$$/fd/9"; '
            '[ -e "$operation_lock_fd_path" ] || return 1; '
            'operation_lock_path_identity=$(stat -c "%d:%i" -- '
            '"$operation_lock_file" 2>/dev/null) || return 1; '
            'operation_lock_fd_identity=$(stat -L -c "%d:%i" -- '
            '"$operation_lock_fd_path" 2>/dev/null) || return 1; '
            '[ "$operation_lock_fd_identity" = "$operation_lock_path_identity" ] || return 1; '
            '[ -f "$operation_lock_fd_path" ] || return 1; '
            '[ "$(stat -L -c %u -- "$operation_lock_fd_path" 2>/dev/null || true)" = '
            '"$registry_uid" ] || return 1; '
            '[ "$(stat -L -c %a -- "$operation_lock_fd_path" 2>/dev/null || true)" = 600 ] '
            '|| return 1; '
            '[ "$(stat -L -c %h -- "$operation_lock_fd_path" 2>/dev/null || true)" = 1 ] '
            "|| return 1; "
            '[ "$(stat -L -c %s -- "$operation_lock_fd_path" 2>/dev/null || true)" = 0 ] '
            "|| return 1; "
            "operation_lock_file_is_safe; "
            "}; "
            "acquire_operation_flock() { "
            "command -v flock >/dev/null 2>&1 || return 1; "
            "operation_lock_file_is_safe || return 1; "
            'exec 9<>"$operation_lock_file" || return 1; '
            'if ! flock -n -x 9; then exec 9>&-; return 1; fi; '
            "operation_lock_acquired=1; "
            'if ! operation_lock_fd_is_current; then '
            "exec 9>&-; operation_lock_acquired=0; return 1; fi; "
            "}; "
            "release_operation_flock() { "
            'if [ "${operation_lock_acquired:-0}" -eq 1 ]; then '
            "operation_lock_fd_is_current || return 1; "
            "exec 9>&-; operation_lock_acquired=0; "
            "fi; "
            "}; "
        )

    @staticmethod
    def _stop_wrapper_shell_helpers() -> str:
        """Validate and remove the immutable generation-bound stop wrapper."""

        return (
            "stop_wrapper_path_is_safe() { "
            '[ -f "$stop_wrapper_file" ] && [ ! -L "$stop_wrapper_file" ] || return 1; '
            '[ "$(stat -c %u -- "$stop_wrapper_file" 2>/dev/null || true)" = '
            '"$registry_uid" ] || return 1; '
            '[ "$(stat -c %a -- "$stop_wrapper_file" 2>/dev/null || true)" = 600 ] '
            '|| return 1; '
            '[ "$(stat -c %h -- "$stop_wrapper_file" 2>/dev/null || true)" = 1 ] '
            '|| return 1; '
            'stop_wrapper_size=$(stat -c %s -- "$stop_wrapper_file" 2>/dev/null) '
            '|| return 1; '
            'case "$stop_wrapper_size" in \'\'|0*|*[!0-9]*) return 1 ;; esac; '
            '[ "$stop_wrapper_size" -gt 0 ] 2>/dev/null || return 1; '
            '[ "$stop_wrapper_size" -le "$stop_wrapper_max_bytes" ] 2>/dev/null; '
            "}; "
            "stop_wrapper_fd_is_current() { "
            'stop_wrapper_fd_path="/proc/$$/fd/8"; '
            '[ -e "$stop_wrapper_fd_path" ] || return 1; '
            'stop_wrapper_path_identity=$(stat -c "%d:%i" -- '
            '"$stop_wrapper_file" 2>/dev/null) || return 1; '
            'stop_wrapper_fd_identity=$(stat -L -c "%d:%i" -- '
            '"$stop_wrapper_fd_path" 2>/dev/null) || return 1; '
            '[ "$stop_wrapper_fd_identity" = "$stop_wrapper_path_identity" ] || return 1; '
            '[ -f "$stop_wrapper_fd_path" ] || return 1; '
            '[ "$(stat -L -c %u -- "$stop_wrapper_fd_path" 2>/dev/null || true)" = '
            '"$registry_uid" ] || return 1; '
            '[ "$(stat -L -c %a -- "$stop_wrapper_fd_path" 2>/dev/null || true)" = 600 ] '
            '|| return 1; '
            '[ "$(stat -L -c %h -- "$stop_wrapper_fd_path" 2>/dev/null || true)" = 1 ] '
            '|| return 1; '
            '[ "$(stat -L -c %s -- "$stop_wrapper_fd_path" 2>/dev/null || true)" = '
            '"$stop_wrapper_size" ] || return 1; '
            'stop_wrapper_fd_digest=$(sha256sum <"$stop_wrapper_fd_path" | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            '[ "$stop_wrapper_fd_digest" = "$expected_stop_wrapper_digest" ] || return 1; '
            '[ "$(stat -c "%d:%i" -- "$stop_wrapper_file" 2>/dev/null || true)" = '
            '"$stop_wrapper_path_identity" ] || return 1; '
            'stop_wrapper_path_digest=$(sha256sum <"$stop_wrapper_file" | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            '[ "$stop_wrapper_path_digest" = "$expected_stop_wrapper_digest" ]; '
            "}; "
            "open_exact_stop_wrapper() { "
            "stop_wrapper_path_is_safe || return 1; "
            'exec 8<"$stop_wrapper_file" || return 1; '
            "stop_wrapper_fd_open=1; "
            'if ! stop_wrapper_fd_is_current; then exec 8<&-; '
            'stop_wrapper_fd_open=0; return 1; fi; '
            "}; "
            "close_stop_wrapper_fd() { "
            'if [ "${stop_wrapper_fd_open:-0}" -eq 1 ]; then '
            'exec 8<&-; stop_wrapper_fd_open=0; fi; '
            "}; "
            "stop_wrapper_file_is_exact() { "
            "open_exact_stop_wrapper || return 1; "
            "close_stop_wrapper_fd; "
            "}; "
            "remove_exact_stop_wrapper() { "
            'if [ ! -e "$stop_wrapper_file" ] && [ ! -L "$stop_wrapper_file" ]; then '
            "return 0; fi; "
            "open_exact_stop_wrapper || return 1; "
            'rm -- "$stop_wrapper_file" || return 1; '
            '[ ! -e "$stop_wrapper_file" ] && [ ! -L "$stop_wrapper_file" ] || return 1; '
            "close_stop_wrapper_fd; "
            "}; "
            "remove_executing_stop_wrapper() { "
            "stop_wrapper_path_is_safe || return 1; "
            "stop_wrapper_fd_is_current || return 1; "
            'rm -- "$stop_wrapper_file" || return 1; '
            '[ ! -e "$stop_wrapper_file" ] && [ ! -L "$stop_wrapper_file" ]; '
            "}; "
        )

    @staticmethod
    def _stop_intent_shell_helpers() -> str:
        """Validate durable generation stop intents and terminal tombstones."""

        return (
            "stop_intent_file_is_safe() { "
            "stop_intent_candidate=$1; "
            '[ -f "$stop_intent_candidate" ] && [ ! -L "$stop_intent_candidate" ] && '
            '[ "$(stat -c %u -- "$stop_intent_candidate" 2>/dev/null || true)" = '
            '"$registry_uid" ] && '
            '[ "$(stat -c %a -- "$stop_intent_candidate" 2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$stop_intent_candidate" 2>/dev/null || true)" = 1 ] && '
            '[ "$(stat -c %s -- "$stop_intent_candidate" 2>/dev/null || true)" = 0 ]; '
            "}; "
            "generation_record_file_is_safe() { "
            "generation_record_candidate=$1; "
            '[ -f "$generation_record_candidate" ] && '
            '[ ! -L "$generation_record_candidate" ] && '
            '[ "$(stat -c %u -- "$generation_record_candidate" 2>/dev/null || true)" = '
            '"$registry_uid" ] && '
            '[ "$(stat -c %a -- "$generation_record_candidate" 2>/dev/null || true)" = '
            '600 ] && '
            '[ "$(stat -c %h -- "$generation_record_candidate" 2>/dev/null || true)" = 1 ]; '
            "}; "
            "set_generation_record_paths() { "
            "generation_value=$1; "
            'record_generation_key=$(printf \'%s\\n%s\' "$job_id" "$generation_value" | '
            "sha256sum | awk 'NR == 1 { print $1 }') || return 1; "
            'case "$record_generation_key" in \'\'|*[!0-9a-f]*) return 1 ;; esac; '
            '[ "${#record_generation_key}" -eq 64 ] || return 1; '
            'record_generation_base="$jobs_dir/\\\\v5-$job_key-$record_generation_key"; '
            'retired_candidate="$retired_dir/$record_generation_key.retired"; '
            'terminal_fence_candidate="$record_generation_base.terminal"; '
            'generation_row_candidate="$record_generation_base.job"; '
            'generation_intent_candidate="$record_generation_base.intent"; '
            'generation_strict_intent_candidate='
            '"$record_generation_base.strict-unregister"; '
            'generation_wrapper_candidate="$record_generation_base.stop"; '
            "}; "
            "generation_record_is_exact() { "
            "generation_record_candidate=$1; generation_record_generation=$2; "
            'generation_record_file_is_safe "$generation_record_candidate" || return 1; '
            'generation_record_retired_at=$(sed -n \'4s/^RETIRED_AT=//p\' '
            '"$generation_record_candidate") || return 1; '
            'case "$generation_record_retired_at" in '
            '\'\'|0*|*[!0-9]*) return 1 ;; esac; '
            '[ "$generation_record_retired_at" -gt 0 ] 2>/dev/null || return 1; '
            'generation_record_expected_digest=$(printf '
            "'JOB_ID=%s\\nREGISTRATION_ID=%s\\nSTATUS=remote_stopped\\nRETIRED_AT=%s\\n' "
            '"$job_id" "$generation_record_generation" '
            '"$generation_record_retired_at" | sha256sum | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            'generation_record_actual_digest=$(sha256sum <'
            '"$generation_record_candidate" | awk \'NR == 1 { print $1 }\') || return 1; '
            '[ "$generation_record_actual_digest" = '
            '"$generation_record_expected_digest" ]; '
            "}; "
            "retired_marker_for_generation_is_exact() { "
            "retired_generation=$1; "
            'set_generation_record_paths "$retired_generation" || return 1; '
            'generation_record_is_exact "$retired_candidate" "$retired_generation"; '
            "}; "
            "terminal_fence_for_generation_is_exact() { "
            "terminal_generation=$1; "
            'set_generation_record_paths "$terminal_generation" || return 1; '
            'generation_record_is_exact "$terminal_fence_candidate" '
            '"$terminal_generation"; '
            "}; "
            "inspect_generation_terminal_records() { "
            "terminal_generation=$1; "
            'set_generation_record_paths "$terminal_generation" || return 1; '
            "retired_record_present=0; terminal_fence_present=0; "
            "retired_record_at=; terminal_fence_at=; terminal_record_at=; "
            'if [ -e "$retired_candidate" ] || [ -L "$retired_candidate" ]; then '
            'generation_record_is_exact "$retired_candidate" "$terminal_generation" '
            '|| return 1; '
            "retired_record_present=1; "
            'retired_record_at=$generation_record_retired_at; '
            "fi; "
            'if [ -e "$terminal_fence_candidate" ] || '
            '[ -L "$terminal_fence_candidate" ]; then '
            'generation_record_is_exact "$terminal_fence_candidate" '
            '"$terminal_generation" || return 1; '
            "terminal_fence_present=1; "
            'terminal_fence_at=$generation_record_retired_at; '
            "fi; "
            'if [ "$terminal_fence_present" -eq 1 ]; then '
            'terminal_record_at=$terminal_fence_at; '
            'elif [ "$retired_record_present" -eq 1 ]; then '
            'terminal_record_at=$retired_record_at; fi; '
            "}; "
            "transaction_temp_file_is_safe() { "
            "transaction_temp_candidate=$1; "
            '[ -f "$transaction_temp_candidate" ] && '
            '[ ! -L "$transaction_temp_candidate" ] && '
            '[ "$(stat -c %u -- "$transaction_temp_candidate" 2>/dev/null || true)" = '
            '"$registry_uid" ] && '
            '[ "$(stat -c %a -- "$transaction_temp_candidate" 2>/dev/null || true)" = '
            '600 ] && '
            '[ "$(stat -c %h -- "$transaction_temp_candidate" 2>/dev/null || true)" = 1 ]; '
            "}; "
            "publish_generation_record() { "
            "generation_record_destination=$1; generation_record_generation=$2; "
            "generation_record_publish_at=$3; "
            'if [ -e "$generation_record_destination" ] || '
            '[ -L "$generation_record_destination" ]; then '
            'generation_record_is_exact "$generation_record_destination" '
            '"$generation_record_generation" || return 1; '
            '[ "$generation_record_retired_at" = "$generation_record_publish_at" ]; '
            "return; fi; "
            'generation_record_temp="$generation_record_destination.tmp-v5"; '
            'if [ -e "$generation_record_temp" ] || [ -L "$generation_record_temp" ]; then '
            'transaction_temp_file_is_safe "$generation_record_temp" || return 1; '
            'rm -- "$generation_record_temp" || return 1; '
            "fi; "
            "set -C; "
            "if printf 'JOB_ID=%s\\nREGISTRATION_ID=%s\\nSTATUS=remote_stopped\\n"
            "RETIRED_AT=%s\\n' \"$job_id\" \"$generation_record_generation\" "
            '"$generation_record_publish_at" >"$generation_record_temp" 2>/dev/null; '
            "then :; else set +C; return 1; fi; "
            "set +C; "
            'chmod 0600 -- "$generation_record_temp" || return 1; '
            'generation_record_temp_identity=$(stat -c "%d:%i" -- '
            '"$generation_record_temp") || return 1; '
            'generation_record_temp_digest=$(sha256sum <"$generation_record_temp" | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            'mv -n -T -- "$generation_record_temp" '
            '"$generation_record_destination" 2>/dev/null || true; '
            'if [ -e "$generation_record_temp" ] || [ -L "$generation_record_temp" ]; then '
            'transaction_temp_file_is_safe "$generation_record_temp" || return 1; '
            'rm -- "$generation_record_temp" || return 1; '
            "else "
            '[ "$(stat -c "%d:%i" -- "$generation_record_destination" '
            '2>/dev/null || true)" = "$generation_record_temp_identity" ] || return 1; '
            "fi; "
            'generation_record_is_exact "$generation_record_destination" '
            '"$generation_record_generation" || return 1; '
            '[ "$generation_record_actual_digest" = '
            '"$generation_record_temp_digest" ] && '
            '[ "$generation_record_retired_at" = "$generation_record_publish_at" ]; '
            "}; "
            "repair_retired_generation_record() { "
            "retired_generation=$1; retired_publish_at=$2; "
            'if [ ! -e "$retired_candidate" ] && [ ! -L "$retired_candidate" ]; then '
            'publish_generation_record "$retired_candidate" "$retired_generation" '
            '"$retired_publish_at"; return; fi; '
            'generation_record_is_exact "$retired_candidate" "$retired_generation" '
            '|| return 1; '
            '[ "$generation_record_retired_at" != "$retired_publish_at" ] || return 0; '
            'retired_repair_identity=$(stat -c "%d:%i" -- "$retired_candidate") '
            '|| return 1; '
            'retired_repair_digest=$generation_record_actual_digest; '
            'generation_record_temp="$retired_candidate.tmp-v5"; '
            'if [ -e "$generation_record_temp" ] || [ -L "$generation_record_temp" ]; then '
            'transaction_temp_file_is_safe "$generation_record_temp" || return 1; '
            'rm -- "$generation_record_temp" || return 1; fi; '
            "set -C; if printf 'JOB_ID=%s\\nREGISTRATION_ID=%s\\n"
            "STATUS=remote_stopped\\nRETIRED_AT=%s\\n' \"$job_id\" "
            '"$retired_generation" "$retired_publish_at" '
            '>"$generation_record_temp" 2>/dev/null; then :; '
            'else set +C; return 1; fi; set +C; '
            'chmod 0600 -- "$generation_record_temp" || return 1; '
            'generation_record_temp_identity=$(stat -c "%d:%i" -- '
            '"$generation_record_temp") || return 1; '
            'generation_record_temp_digest=$(sha256sum <"$generation_record_temp" | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            '[ "$(stat -c "%d:%i" -- "$retired_candidate" 2>/dev/null || true)" = '
            '"$retired_repair_identity" ] || return 1; '
            'current_retired_digest=$(sha256sum <"$retired_candidate" | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            '[ "$current_retired_digest" = "$retired_repair_digest" ] || return 1; '
            'mv -f -T -- "$generation_record_temp" "$retired_candidate" || return 1; '
            '[ "$(stat -c "%d:%i" -- "$retired_candidate" 2>/dev/null || true)" = '
            '"$generation_record_temp_identity" ] || return 1; '
            'generation_record_is_exact "$retired_candidate" "$retired_generation" '
            '|| return 1; '
            '[ "$generation_record_actual_digest" = "$generation_record_temp_digest" ] && '
            '[ "$generation_record_retired_at" = "$retired_publish_at" ]; '
            "}; "
            "ensure_generation_terminal_records() { "
            "terminal_generation=$1; "
            'inspect_generation_terminal_records "$terminal_generation" || return 1; '
            'if [ -z "$terminal_record_at" ]; then '
            "terminal_record_at=$(date +%s) || return 1; "
            'case "$terminal_record_at" in \'\'|0*|*[!0-9]*) return 1 ;; esac; '
            '[ "$terminal_record_at" -gt 0 ] 2>/dev/null || return 1; '
            "fi; "
            'repair_retired_generation_record "$terminal_generation" '
            '"$terminal_record_at" || return 1; '
            'publish_generation_record "$terminal_fence_candidate" '
            '"$terminal_generation" "$terminal_record_at" || return 1; '
            'inspect_generation_terminal_records "$terminal_generation" || return 1; '
            '[ "$retired_record_present" -eq 1 ] && '
            '[ "$terminal_fence_present" -eq 1 ] && '
            '[ "$retired_record_at" = "$terminal_fence_at" ]; '
            "}; "
            "strict_intent_file_is_exact() { "
            "strict_intent_candidate=$1; strict_intent_generation=$2; "
            'generation_record_file_is_safe "$strict_intent_candidate" || return 1; '
            'strict_intent_expected_digest=$(printf \'STRICT_UNREGISTER=%s\\n\' '
            '"$strict_intent_generation" | sha256sum | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            'strict_intent_actual_digest=$(sha256sum <"$strict_intent_candidate" | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            '[ "$strict_intent_actual_digest" = "$strict_intent_expected_digest" ]; '
            "}; "
            "validate_strict_intent_set() { "
            "current_strict_intent_count=0; "
            'for observed_strict_intent in '
            '"$jobs_dir"/\\\\v5-"$job_key"-*.strict-unregister; do '
            '[ -e "$observed_strict_intent" ] || [ -L "$observed_strict_intent" ] '
            '|| continue; '
            'strict_intent_generation=$(sed -n '
            '\'s/^STRICT_UNREGISTER=//p\' "$observed_strict_intent") || return 1; '
            'case "$strict_intent_generation" in \'\'|*[!0-9a-f]*) return 1 ;; esac; '
            '[ "${#strict_intent_generation}" -eq 32 ] || return 1; '
            'set_generation_record_paths "$strict_intent_generation" || return 1; '
            '[ "$observed_strict_intent" = "$generation_strict_intent_candidate" ] '
            '|| return 1; '
            'strict_intent_file_is_exact "$observed_strict_intent" '
            '"$strict_intent_generation" || return 1; '
            'if [ "$observed_strict_intent" = "$strict_intent_file" ]; then '
            'current_strict_intent_count=$((current_strict_intent_count + 1)); '
            '[ "$current_strict_intent_count" -eq 1 ] || return 1; continue; fi; '
            'inspect_generation_terminal_records "$strict_intent_generation" || return 1; '
            '[ "$retired_record_present" -eq 0 ] && '
            '[ "$terminal_fence_present" -eq 0 ] || return 1; '
            'if [ ! -e "$generation_row_candidate" ] && '
            '[ ! -L "$generation_row_candidate" ]; then '
            'if [ -e "$generation_intent_candidate" ] || '
            '[ -L "$generation_intent_candidate" ]; then '
            'stop_intent_file_is_safe "$generation_intent_candidate" || return 1; fi; '
            'if [ -e "$generation_intent_candidate" ] || '
            '[ -L "$generation_intent_candidate" ]; then '
            'rm -- "$generation_intent_candidate" || return 1; '
            '[ ! -e "$generation_intent_candidate" ] && '
            '[ ! -L "$generation_intent_candidate" ] || return 1; fi; '
            'if [ -e "$generation_wrapper_candidate" ] || '
            '[ -L "$generation_wrapper_candidate" ]; then '
            '[ -f "$generation_wrapper_candidate" ] && '
            '[ ! -L "$generation_wrapper_candidate" ] && '
            '[ "$(stat -c %u -- "$generation_wrapper_candidate" '
            '2>/dev/null || true)" = "$registry_uid" ] && '
            '[ "$(stat -c %a -- "$generation_wrapper_candidate" '
            '2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$generation_wrapper_candidate" '
            '2>/dev/null || true)" = 1 ] || return 1; '
            'rm -- "$generation_wrapper_candidate" || return 1; '
            '[ ! -e "$generation_wrapper_candidate" ] && '
            '[ ! -L "$generation_wrapper_candidate" ] || return 1; fi; continue; fi; '
            'return 1; '
            'done; '
            "}; "
            "ensure_current_strict_intent() { "
            'validate_strict_intent_set || return 1; '
            '[ "$current_strict_intent_count" -eq 0 ] || return 0; '
            'if [ -e "$strict_intent_temp_file" ] || '
            '[ -L "$strict_intent_temp_file" ]; then '
            'transaction_temp_file_is_safe "$strict_intent_temp_file" || return 1; '
            'rm -- "$strict_intent_temp_file" || return 1; fi; '
            'set -C; if printf \'STRICT_UNREGISTER=%s\\n\' "$registration_id" '
            '>"$strict_intent_temp_file" 2>/dev/null; then :; '
            'else set +C; return 1; fi; set +C; '
            'chmod 0600 -- "$strict_intent_temp_file" || return 1; '
            'strict_intent_file_is_exact "$strict_intent_temp_file" '
            '"$registration_id" || return 1; '
            'strict_intent_temp_identity=$(stat -c "%d:%i" -- '
            '"$strict_intent_temp_file") || return 1; '
            'mv -n -T -- "$strict_intent_temp_file" "$strict_intent_file" '
            '2>/dev/null || true; '
            'if [ -e "$strict_intent_temp_file" ] || '
            '[ -L "$strict_intent_temp_file" ]; then '
            'transaction_temp_file_is_safe "$strict_intent_temp_file" || return 1; '
            'rm -- "$strict_intent_temp_file" || return 1; '
            'else [ "$(stat -c "%d:%i" -- "$strict_intent_file" '
            '2>/dev/null || true)" = "$strict_intent_temp_identity" ] || return 1; fi; '
            'validate_strict_intent_set || return 1; '
            '[ "$current_strict_intent_count" -eq 1 ]; '
            "}; "
            "any_strict_intent_exists() { "
            'for extant_strict_intent in '
            '"$jobs_dir"/\\\\v5-"$job_key"-*.strict-unregister; do '
            '[ -e "$extant_strict_intent" ] || [ -L "$extant_strict_intent" ] '
            '|| continue; return 0; done; return 1; '
            "}; "
            "any_active_strict_intent_exists() { "
            'validate_strict_intent_set || return 0; '
            '[ "$current_strict_intent_count" -eq 1 ]; '
            "}; "
            "cleanup_terminal_stop_intents() { "
            'for terminal_stop_intent in "$jobs_dir"/\\\\v5-"$job_key"-*.intent; do '
            '[ -e "$terminal_stop_intent" ] || [ -L "$terminal_stop_intent" ] || continue; '
            'stop_intent_file_is_safe "$terminal_stop_intent" || return 1; '
            'terminal_stop_base=${terminal_stop_intent%.intent}; '
            'terminal_stop_row="$terminal_stop_base.job"; '
            'terminal_stop_fence="$terminal_stop_base.terminal"; '
            'terminal_stop_wrapper="$terminal_stop_base.stop"; '
            'if [ ! -e "$terminal_stop_row" ] && [ ! -L "$terminal_stop_row" ] && '
            '{ [ -e "$terminal_stop_fence" ] || [ -L "$terminal_stop_fence" ]; }; then '
            'generation_record_file_is_safe "$terminal_stop_fence" || return 1; '
            'terminal_stop_generation=$(sed -n \'2s/^REGISTRATION_ID=//p\' '
            '"$terminal_stop_fence") || return 1; '
            'inspect_generation_terminal_records "$terminal_stop_generation" || return 1; '
            '[ "$terminal_fence_candidate" = "$terminal_stop_fence" ] || return 1; '
            '[ "$generation_intent_candidate" = "$terminal_stop_intent" ] || return 1; '
            '[ "$generation_row_candidate" = "$terminal_stop_row" ] || return 1; '
            '[ "$generation_wrapper_candidate" = "$terminal_stop_wrapper" ] || return 1; '
            'if [ "$terminal_fence_present" -eq 1 ]; then '
            'ensure_generation_terminal_records "$terminal_stop_generation" || return 1; '
            'if [ -e "$terminal_stop_wrapper" ] || [ -L "$terminal_stop_wrapper" ]; then '
            '[ -f "$terminal_stop_wrapper" ] && [ ! -L "$terminal_stop_wrapper" ] && '
            '[ "$(stat -c %u -- "$terminal_stop_wrapper" 2>/dev/null || true)" = '
            '"$registry_uid" ] && '
            '[ "$(stat -c %a -- "$terminal_stop_wrapper" 2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$terminal_stop_wrapper" 2>/dev/null || true)" = 1 ] '
            '|| return 1; '
            'rm -- "$terminal_stop_wrapper" || return 1; '
            '[ ! -e "$terminal_stop_wrapper" ] && [ ! -L "$terminal_stop_wrapper" ] '
            '|| return 1; fi; '
            'rm -- "$terminal_stop_intent" || return 1; '
            "fi; "
            "fi; "
            "done; "
            "}; "
            "any_stop_intent_exists() { "
            'for extant_stop_intent in "$jobs_dir"/\\\\v5-"$job_key"-*.intent; do '
            '[ -e "$extant_stop_intent" ] || [ -L "$extant_stop_intent" ] || continue; '
            "return 0; "
            "done; return 1; "
            "}; "
            "any_terminal_fence_exists() { "
            'for extant_terminal_fence in "$jobs_dir"/\\\\v5-"$job_key"-*.terminal; do '
            '[ -e "$extant_terminal_fence" ] || [ -L "$extant_terminal_fence" ] '
            "|| continue; return 0; "
            "done; return 1; "
            "}; "
        )

    @staticmethod
    def _cleanup_registry_temp_best_effort(session, temp_file: str) -> None:
        try:
            session.exec(f"rm -f -- {shell_join([temp_file])}")
        except Exception:  # noqa: BLE001 - cleanup must not replace the publication failure
            pass

    @classmethod
    def _validate_remote_command(cls, command: str, *, context: str) -> str:
        if type(command) is not str or not command:
            raise ValueError(f"{context} command must be a non-empty string")
        if len(command.encode("utf-8")) + 1 > cls.REMOTE_COMMAND_MAX_BYTES:
            raise ValueError(f"{context} command exceeds its conservative UTF-8 byte limit")
        return command

    @classmethod
    def register_job(
        cls,
        session,
        registry: dict[str, Any],
        *,
        _expected_controller_clock_id: str | None = None,
        _renewal_deadline: _ControllerLeaseDeadline | None = None,
    ) -> None:
        cls._publish_registry(
            session,
            registry,
            create_only=False,
            _expected_controller_clock_id=_expected_controller_clock_id,
            _renewal_deadline=_renewal_deadline,
        )

    @classmethod
    def _register_planned_job(
        cls,
        session,
        registry: dict[str, Any],
        *,
        _expected_controller_clock_id: str | None = None,
    ) -> None:
        """Create one generation-bound startup lease without replacing an existing row."""

        cls._publish_registry(
            session,
            registry,
            create_only=True,
            _expected_controller_clock_id=_expected_controller_clock_id,
        )

    @classmethod
    def _publish_registry(
        cls,
        session,
        registry: dict[str, Any],
        *,
        create_only: bool,
        _validate_only: bool = False,
        _expected_controller_clock_id: str | None = None,
        _renewal_deadline: _ControllerLeaseDeadline | None = None,
    ) -> None:
        cls._require_current_mutation_row_protocol(
            registry,
            require_admitted=not _validate_only,
        )
        lease_duration = _validated_remote_lease_duration(registry["lease_duration"])
        controller_clock_id, attempt_started = _strict_controller_lease_clock_snapshot()
        if (
            _expected_controller_clock_id is not None
            and controller_clock_id != _expected_controller_clock_id
        ):
            raise _ControllerLeaseClockError(
                "verified controller lease clock changed during guardian publication"
            )
        if not math.isfinite(attempt_started) or attempt_started < 0.0:
            raise RemoteStateError("controller lease clock must be nonnegative and finite")

        def require_bound_publication_clock() -> None:
            snapshot = _strict_controller_lease_clock_snapshot()
            current_clock_id, _ = snapshot
            if current_clock_id != controller_clock_id:
                raise _ControllerLeaseClockError(
                    "verified controller lease clock changed during watchdog publication"
                )
            if (
                _renewal_deadline is not None
                and _renewal_deadline.remaining_at(snapshot) <= 0.0
            ):
                raise _ControllerLeaseClockError(
                    "confirmed watchdog renewal deadline expired during publication"
                )

        if _renewal_deadline is not None:
            require_bound_publication_clock()

        publish_nonce = uuid.uuid4().hex
        lease_metadata_keys = (
            "lease_protocol_version",
            _CONTROLLER_LEASE_CLOCK_ID_KEY,
            _CONTROLLER_LEASE_DEADLINE_KEY,
            _LEGACY_CONTROLLER_LEASE_DEADLINE_KEY,
            _SENSOR_LEASE_UNTIL_KEY,
            "remote_publish_confirmed",
            "lease_until",
        )
        previous_lease_metadata = {
            key: registry[key] for key in lease_metadata_keys if key in registry
        }
        stop_wrapper_candidate_deferred = registry.get("remote_publish_confirmed") is True
        precommitted_remote_exposure = registry.get("remote_publish_attempted") is True
        mutation_exec_called = False
        remote_lease_seconds = _remote_lease_seconds(lease_duration)
        if create_only:
            planned_grace_seconds = max(
                remote_lease_seconds,
                _MIN_PLANNED_START_GRACE_SECONDS,
            )
            lease_seconds = planned_grace_seconds + 1
            attempt_controller_deadline = attempt_started + planned_grace_seconds
        else:
            lease_seconds = remote_lease_seconds + 1
            attempt_controller_deadline = attempt_started + lease_duration

        def restore_previous_lease_metadata() -> None:
            for key in lease_metadata_keys:
                registry.pop(key, None)
            registry.update(previous_lease_metadata)

        def mark_publish_attempt_unconfirmed() -> None:
            registry["lease_protocol_version"] = _WATCHDOG_LEASE_PROTOCOL_VERSION
            registry["lease_duration"] = lease_duration
            registry[_CONTROLLER_LEASE_CLOCK_ID_KEY] = controller_clock_id
            registry[_CONTROLLER_LEASE_DEADLINE_KEY] = attempt_started
            registry["remote_publish_confirmed"] = False
            registry.pop(_SENSOR_LEASE_UNTIL_KEY, None)
            registry.pop("lease_until", None)
            registry.pop(_LEGACY_CONTROLLER_LEASE_DEADLINE_KEY, None)

        paths = cls._registry_paths(registry)
        root = paths["root"]
        jobs_dir = paths["jobs_dir"]
        retired_dir = paths["retired_dir"]
        job_id = paths["job_id"]
        registration_id = paths["registration_id"]
        job_key = paths["job_key"]
        generation_key = paths["generation_key"]
        generation_base = paths["generation_base"]
        expected_active_status = cls._remote_active_status(registry)
        current_row = registry.get("row_protocol") == cls.ACTIVE_ROW_PROTOCOL_V1
        job_file = paths["job_file"]
        job_lock_dir = paths["job_lock_dir"]
        job_reclaim_dir = paths["job_reclaim_dir"]
        operation_lock_file = paths["operation_lock_file"]
        stop_intent_file = paths["stop_intent_file"]
        strict_intent_file = paths["strict_intent_file"]
        terminal_fence_file = paths["terminal_fence_file"]
        stop_wrapper_file = paths["stop_wrapper_file"]
        retired_file = paths["retired_file"]
        legacy_retired_file = paths["legacy_retired_file"]
        legacy_generation_file = paths["legacy_generation_file"]
        transaction_token = uuid.uuid4().hex
        temp_file = f"{generation_base}.row-{transaction_token}.tmp"
        stop_wrapper = cls._render_generation_bound_stop_wrapper(registry) if current_row else ""
        stop_wrapper_bytes = stop_wrapper.encode("utf-8")
        if current_row and (
            not stop_wrapper_bytes or len(stop_wrapper_bytes) > cls.STOP_WRAPPER_MAX_BYTES_V1
        ):
            raise ValueError("remote watchdog stop wrapper exceeds its UTF-8 byte limit")
        stop_wrapper_digest = hashlib.sha256(stop_wrapper_bytes).hexdigest() if current_row else ""
        stop_wrapper_upload_file = (
            f"{generation_base}.wrapper-upload-{transaction_token}.tmp"
            if current_row
            else f"{generation_base}.unused-wrapper-upload.tmp"
        )
        stop_wrapper_publish_temp = f"{generation_base}.wrapper.tmp"
        registry_template = cls._render_registry_template(registry)
        registry_template_digest = hashlib.sha256(registry_template.encode("utf-8")).hexdigest()
        path_guard = cls._path_guard_shell(
            remote_base_dir=validate_remote_base_dir(registry["remote_base_dir"]),
            root=root,
        )
        upload_preflight_command = (
            "set -eu; umask 077; "
            + path_guard
            + f"{cls._generation_reservation_shell_helpers(registry, require_admitted=not _validate_only)}"
            + f"stop_wrapper_upload_file={shell_join([stop_wrapper_upload_file])}; "
            + f"tmp_file={shell_join([temp_file])}; "
            + "registry_uid=$uid; validate_chain; validate_secure_dir \"$root\"; "
            + 'validate_secure_dir "$jobs"; validate_secure_dir "$retired"; '
            + 'generation_reservation_is_exact; '
            + '[ ! -e "$tmp_file" ] && [ ! -L "$tmp_file" ]; '
            + (
                '[ ! -e "$stop_wrapper_upload_file" ] && '
                '[ ! -L "$stop_wrapper_upload_file" ]'
                if current_row
                else ":"
            )
        )
        mutation_command = (
                "set -eu; umask 077; "
                f"tmp_file={shell_join([temp_file])}; "
                f"stop_wrapper_upload_file={shell_join([stop_wrapper_upload_file])}; "
                "trap 'rm -- \"$tmp_file\" 2>/dev/null || true; "
                "rm -- \"$stop_wrapper_upload_file\" 2>/dev/null || true' EXIT; "
                "trap 'exit 75' HUP INT TERM; "
                f"root={shell_join([root])}; "
                f"jobs_dir={shell_join([jobs_dir])}; "
                f"retired_dir={shell_join([retired_dir])}; "
                f"job_id={shell_join([job_id])}; "
                f"registration_id={shell_join([registration_id])}; "
                f"publish_nonce={shell_join([publish_nonce])}; "
                f"job_key={shell_join([job_key])}; "
                f"generation_key={shell_join([generation_key])}; "
                f"generation_base={shell_join([generation_base])}; "
                f"expected_active_status={shell_join([expected_active_status])}; "
                f"current_row_protocol={int(current_row)}; "
                f"job_file={shell_join([job_file])}; "
                f"job_lock_dir={shell_join([job_lock_dir])}; "
                f"job_reclaim_dir={shell_join([job_reclaim_dir])}; "
                f"operation_lock_file={shell_join([operation_lock_file])}; "
                f"stop_intent_file={shell_join([stop_intent_file])}; "
                f"strict_intent_file={shell_join([strict_intent_file])}; "
                f"terminal_fence_file={shell_join([terminal_fence_file])}; "
                f"stop_wrapper_file={shell_join([stop_wrapper_file])}; "
                f"stop_wrapper_publish_temp={shell_join([stop_wrapper_publish_temp])}; "
                f"expected_stop_wrapper_digest={shell_join([stop_wrapper_digest])}; "
                f"stop_wrapper_max_bytes={cls.STOP_WRAPPER_MAX_BYTES_V1}; "
                "job_lock_owner_role=helper; "
                f"retired_file={shell_join([retired_file])}; "
                f"legacy_retired_file={shell_join([legacy_retired_file])}; "
                f"legacy_generation_file={shell_join([legacy_generation_file])}; "
                f"expected_template_digest={shell_join([registry_template_digest])}; "
                f"transaction_token={shell_join([transaction_token])}; "
                f"lease_seconds={lease_seconds}; "
                f"create_only={int(create_only)}; "
                "ack_remote_stopped() { printf "
                "'WIRESTRIDE_LEASE_REFUSED_V1=%s:%s:remote_stopped\\n' "
                '"$publish_nonce" "$registration_id"; }; '
                "ack_registration_conflict() { printf "
                "'WIRESTRIDE_LEASE_REFUSED_V1=%s:%s:registration_conflict\\n' "
                '"$publish_nonce" "$registration_id"; }; '
                "ack_lease_expired() { printf "
                "'WIRESTRIDE_LEASE_EXPIRED_V1=%s:%s:%s\\n' "
                '"$publish_nonce" "$registration_id" "$1"; }; '
                "ack_lease_retained() { printf "
                "'WIRESTRIDE_LEASE_RETAINED_V1=%s:%s:%s\\n' "
                '"$publish_nonce" "$registration_id" "$1"; }; '
                "ack_lease_published() { printf "
                "'WIRESTRIDE_LEASE_PUBLISHED_V1=%s:%s:%s\\n' "
                '"$publish_nonce" "$registration_id" "$1"; }; '
                "ack_stop_wrapper_required() { printf "
                "'WIRESTRIDE_STOP_WRAPPER_REQUIRED_V1=%s:%s\\n' "
                '"$publish_nonce" "$registration_id"; }; '
                f"{cls._job_lock_shell_helpers()}"
                f"{cls._operation_flock_shell_helpers()}"
                f"{cls._stop_wrapper_shell_helpers()}"
                f"{cls._stop_intent_shell_helpers()}"
                f"{cls._generation_reservation_shell_helpers(registry, require_admitted=not _validate_only)}"
                "registry_uid=$(id -u); "
                "case \"$registry_uid\" in ''|*[!0-9]*) exit 74 ;; esac; "
                'generation_reservation_is_exact || exit 74; '
                'mkdir -p -- "$jobs_dir" "$retired_dir"; '
                'chmod 0700 -- "$jobs_dir" "$retired_dir"; '
                'chmod 0600 -- "$tmp_file"; '
                "stop_wrapper_candidate_is_exact() { "
                "stop_wrapper_candidate=$1; "
                '[ -f "$stop_wrapper_candidate" ] && [ ! -L "$stop_wrapper_candidate" ] '
                '|| return 1; '
                '[ "$(stat -c %u -- "$stop_wrapper_candidate" 2>/dev/null || true)" = '
                '"$registry_uid" ] || return 1; '
                '[ "$(stat -c %a -- "$stop_wrapper_candidate" 2>/dev/null || true)" = 600 ] '
                '|| return 1; '
                '[ "$(stat -c %h -- "$stop_wrapper_candidate" 2>/dev/null || true)" = 1 ] '
                '|| return 1; '
                'stop_wrapper_candidate_size=$(stat -c %s -- "$stop_wrapper_candidate" '
                '2>/dev/null) || return 1; '
                'case "$stop_wrapper_candidate_size" in \'\'|0*|*[!0-9]*) return 1 ;; esac; '
                '[ "$stop_wrapper_candidate_size" -gt 0 ] 2>/dev/null || return 1; '
                '[ "$stop_wrapper_candidate_size" -le "$stop_wrapper_max_bytes" ] '
                '2>/dev/null || return 1; '
                'stop_wrapper_candidate_digest=$(sha256sum <"$stop_wrapper_candidate" | '
                "awk 'NR == 1 { print $1 }') || return 1; "
                '[ "$stop_wrapper_candidate_digest" = "$expected_stop_wrapper_digest" ]; '
                "}; "
                "publish_stop_wrapper() { "
                '[ "$current_row_protocol" -eq 1 ] || return 0; '
                'if [ -e "$stop_wrapper_file" ] || [ -L "$stop_wrapper_file" ]; then '
                'stop_wrapper_file_is_exact || return 1; '
                "else "
                'if [ ! -e "$stop_wrapper_upload_file" ] && '
                '[ ! -L "$stop_wrapper_upload_file" ]; then '
                'ack_stop_wrapper_required; return 76; fi; '
                'stop_wrapper_candidate_is_exact "$stop_wrapper_upload_file" || return 1; '
                'if [ -e "$stop_wrapper_publish_temp" ] || '
                '[ -L "$stop_wrapper_publish_temp" ]; then '
                'stop_wrapper_candidate_is_exact "$stop_wrapper_publish_temp" || return 1; '
                "else "
                'mv -n -T -- "$stop_wrapper_upload_file" "$stop_wrapper_publish_temp" '
                '2>/dev/null || true; '
                'stop_wrapper_candidate_is_exact "$stop_wrapper_publish_temp" || return 1; '
                "fi; "
                'mv -n -T -- "$stop_wrapper_publish_temp" "$stop_wrapper_file" '
                '2>/dev/null || true; '
                'stop_wrapper_file_is_exact || return 1; '
                "fi; "
                'if [ -e "$stop_wrapper_publish_temp" ] || '
                '[ -L "$stop_wrapper_publish_temp" ]; then '
                'stop_wrapper_candidate_is_exact "$stop_wrapper_publish_temp" || return 1; '
                'rm -- "$stop_wrapper_publish_temp" || return 1; fi; '
                'if [ -e "$stop_wrapper_upload_file" ] || '
                '[ -L "$stop_wrapper_upload_file" ]; then '
                'stop_wrapper_candidate_is_exact "$stop_wrapper_upload_file" || return 1; '
                'rm -- "$stop_wrapper_upload_file" || return 1; fi; '
                "}; "
                "registry_row_is_safe() { "
                '[ -f "$job_file" ] && [ ! -L "$job_file" ] && '
                '[ "$(stat -c %h -- "$job_file" 2>/dev/null || true)" = 1 ] && '
                '[ "$(stat -c %u -- "$job_file" 2>/dev/null || true)" = "$registry_uid" ] && '
                '[ "$(stat -c %a -- "$job_file" 2>/dev/null || true)" = 600 ]; '
                "}; "
                "registry_template_path_is_exact() { "
                '[ -f "$tmp_file" ] && [ ! -L "$tmp_file" ] && '
                '[ "$(stat -c %u -- "$tmp_file" 2>/dev/null || true)" = '
                '"$registry_uid" ] && '
                '[ "$(stat -c %a -- "$tmp_file" 2>/dev/null || true)" = 600 ] && '
                '[ "$(stat -c %h -- "$tmp_file" 2>/dev/null || true)" = 1 ] '
                '|| return 1; '
                'registry_template_path_digest=$(sha256sum <"$tmp_file" | '
                "awk 'NR == 1 { print $1 }') || return 1; "
                '[ "$registry_template_path_digest" = "$expected_template_digest" ]; '
                "}; "
                "registry_template_fd_is_current() { "
                '[ "$(stat -L -c "%d:%i" -- "$registry_template_fd_path" '
                '2>/dev/null || true)" = "$registry_template_identity" ] && '
                '[ -f "$registry_template_fd_path" ] && '
                '[ "$(stat -L -c %u -- "$registry_template_fd_path" '
                '2>/dev/null || true)" = "$registry_uid" ] && '
                '[ "$(stat -L -c %a -- "$registry_template_fd_path" '
                '2>/dev/null || true)" = 600 ] && '
                '[ "$(stat -L -c %h -- "$registry_template_fd_path" '
                '2>/dev/null || true)" = 1 ] && '
                '[ "$(stat -c "%d:%i" -- "$tmp_file" 2>/dev/null || true)" = '
                '"$registry_template_identity" ]; '
                "}; "
                "current_row_is_exact_unclaimed() { "
                'current_lease_line=$(tail -n 1 "$job_file" 2>/dev/null || true); '
                'case "$current_lease_line" in LEASE_UNTIL=*) '
                'current_lease_until=${current_lease_line#LEASE_UNTIL=} ;; '
                "*) return 1 ;; esac; "
                'case "$current_lease_until" in \'\'|0*|*[!0-9]*) return 1 ;; esac; '
                '[ "$current_lease_until" -gt 0 ] 2>/dev/null || return 1; '
                'sed \'$d\' "$job_file" | cmp -s -- "$tmp_file" -; '
                "}; "
                'registry_template_path_is_exact || exit 74; '
                'registry_template_identity=$(stat -c "%d:%i" -- "$tmp_file") '
                '|| exit 74; '
                'exec 7<"$tmp_file" || exit 74; '
                'registry_template_fd_path="/proc/$$/fd/7"; '
                'registry_template_fd_is_current || exit 74; '
                'generation_reservation_is_exact || exit 74; '
                "operation_lock_acquired=0; "
                "acquired_lock_identity=; acquired_lock_start_time=; "
                "acquired_lock_boot_id=; "
                "trap 'rm -- \"$tmp_file\" 2>/dev/null || true; "
                "rm -- \"$stop_wrapper_upload_file\" 2>/dev/null || true; "
                "release_operation_flock; release_job_lock' EXIT; "
                "acquire_job_lock; "
                "if ! operation_lock_file_is_safe; then "
                '[ ! -e "$operation_lock_file" ] && [ ! -L "$operation_lock_file" ] '
                "|| exit 74; "
                "any_stop_intent_exists && exit 75; "
                "any_strict_intent_exists && exit 75; "
                "any_terminal_fence_exists && exit 75; "
                'if [ "$current_row_protocol" -eq 1 ]; then '
                'for extant_current_row in "$jobs_dir"/\\\\v5-"$job_key"-*.job; do '
                '[ -e "$extant_current_row" ] || [ -L "$extant_current_row" ] || continue; '
                '{ ack_registration_conflict; exit 0; }; done; '
                "else "
                'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
                '[ -f "$job_file" ] && [ ! -L "$job_file" ] || '
                '{ ack_registration_conflict; exit 0; }; '
                'existing_row_protocol_count=$(grep -c "^ROW_PROTOCOL=" "$job_file" '
                '2>/dev/null || true); '
                '[ "$existing_row_protocol_count" -eq 0 ] || exit 75; fi; fi; '
                "provision_operation_lock_file || exit 75; "
                "fi; "
                "acquire_operation_flock; "
                "generation_reservation_is_exact || exit 74; "
                "registry_template_path_is_exact || exit 74; "
                "registry_template_fd_is_current || exit 74; "
                "cleanup_terminal_stop_intents || exit 74; "
                "validate_strict_intent_set || exit 74; "
                'any_stop_intent_exists && '
                '{ ack_registration_conflict; exit 0; }; '
                '[ "$current_strict_intent_count" -eq 1 ] && '
                '{ ack_registration_conflict; exit 0; }; '
                'if [ -f "$legacy_retired_file" ]; then '
                'if [ -f "$legacy_generation_file" ]; then rm -f -- "$legacy_retired_file"; '
                'else mv -f -- "$legacy_retired_file" "$legacy_generation_file"; fi; '
                "fi; "
                'inspect_generation_terminal_records "$registration_id" || exit 74; '
                'if [ "$retired_record_present" -eq 1 ] || '
                '[ "$terminal_fence_present" -eq 1 ]; then '
                'ensure_generation_terminal_records "$registration_id" || exit 74; '
                'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
                'registry_row_is_safe || exit 74; '
                '[ "$(sed -n "s/^JOB_ID=//p" "$job_file")" = "$job_id" ] || exit 74; '
                'terminal_row_registration=$(sed -n "s/^REGISTRATION_ID=//p" '
                '"$job_file"); '
                'if [ "$terminal_row_registration" = "$registration_id" ]; then '
                'terminal_row_identity=$(stat -c "%d:%i" -- "$job_file") || exit 74; '
                'terminal_row_digest=$(sha256sum <"$job_file" | '
                "awk 'NR == 1 { print $1 }') || exit 74; "
                '[ "$(stat -c "%d:%i" -- "$job_file" 2>/dev/null || true)" = '
                '"$terminal_row_identity" ] || exit 74; '
                'current_terminal_row_digest=$(sha256sum <"$job_file" | '
                "awk 'NR == 1 { print $1 }') || exit 74; "
                '[ "$current_terminal_row_digest" = "$terminal_row_digest" ] || exit 74; '
                'rm -- "$job_file" || exit 74; '
                '[ ! -e "$job_file" ] && [ ! -L "$job_file" ] || exit 74; '
                "fi; fi; "
                'if [ "$current_row_protocol" -eq 1 ]; then '
                'remove_exact_stop_wrapper || exit 74; fi; '
                'ack_remote_stopped; exit 0; fi; '
                'if [ "$current_row_protocol" -eq 1 ]; then '
                'for extant_current_row in "$jobs_dir"/\\\\v5-"$job_key"-*.job; do '
                '[ -e "$extant_current_row" ] || [ -L "$extant_current_row" ] || continue; '
                '[ -f "$extant_current_row" ] && [ ! -L "$extant_current_row" ] '
                '|| exit 74; '
                '[ "$extant_current_row" = "$job_file" ] || '
                '{ ack_registration_conflict; exit 0; }; '
                "done; fi; "
                "stop_wrapper_publish_status=0; "
                "publish_stop_wrapper || stop_wrapper_publish_status=$?; "
                'if [ "$stop_wrapper_publish_status" -eq 76 ]; then exit 0; fi; '
                '[ "$stop_wrapper_publish_status" -eq 0 ] || exit 74; '
                'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
                'registry_row_is_safe || '
                '{ ack_registration_conflict; exit 0; }; '
                'current_registration_id=$(sed -n "s/^REGISTRATION_ID=//p" "$job_file" | tail -n 1); '
                '[ -n "$current_registration_id" ] || current_registration_id="$job_id"; '
                'current_status=$(sed -n "s/^STATUS=//p" "$job_file" | tail -n 1); '
                'if [ "$current_status" = remote_stopped ] && '
                '[ "$current_registration_id" = "$registration_id" ]; then '
                'terminal_row_identity=$(stat -c "%d:%i" -- "$job_file") || exit 74; '
                'terminal_row_digest=$(sha256sum <"$job_file" | '
                "awk 'NR == 1 { print $1 }') || exit 74; "
                'ensure_generation_terminal_records "$registration_id" || exit 74; '
                '[ "$(stat -c "%d:%i" -- "$job_file" 2>/dev/null || true)" = '
                '"$terminal_row_identity" ] || exit 74; '
                'current_terminal_row_digest=$(sha256sum <"$job_file" | '
                "awk 'NR == 1 { print $1 }') || exit 74; "
                '[ "$current_terminal_row_digest" = "$terminal_row_digest" ] || exit 74; '
                'rm -- "$job_file" || exit 74; '
                '[ ! -e "$job_file" ] && [ ! -L "$job_file" ] || exit 74; '
                'if [ "$current_row_protocol" -eq 1 ]; then '
                'remove_exact_stop_wrapper || exit 74; fi; '
                'ack_remote_stopped; exit 0; fi; '
                'if [ "$create_only" = 1 ]; then '
                '[ "$current_status" != "remote_stopped" ] || '
                '{ ack_remote_stopped; exit 0; }; '
                '[ "$current_status" = "$expected_active_status" ] || '
                '{ ack_registration_conflict; exit 0; }; '
                '[ "$current_registration_id" = "$registration_id" ] || '
                '{ ack_registration_conflict; exit 0; }; '
                'current_row_is_exact_unclaimed || '
                '{ ack_registration_conflict; exit 0; }; '
                "retention_now=$(date +%s); "
                'case "$retention_now" in \'\'|0*|*[!0-9]*) exit 74 ;; esac; '
                '[ "$retention_now" -gt 0 ] 2>/dev/null || exit 74; '
                '[ "$current_lease_until" -gt "$retention_now" ] 2>/dev/null || '
                '{ ack_lease_expired "$current_lease_until"; exit 0; }; '
                'ack_lease_retained "$current_lease_until"; exit 0; '
                'fi; '
                'if [ "$current_status" = "remote_stopped" ]; then '
                'ensure_generation_terminal_records "$current_registration_id" || exit 74; '
                'rm -- "$job_file"; '
                'elif [ "$current_status" != "$expected_active_status" ]; then '
                'ack_registration_conflict; exit 0; '
                'elif [ "$current_registration_id" != "$registration_id" ]; then '
                'ack_registration_conflict; exit 0; '
                "else "
                'current_row_is_exact_unclaimed || '
                '{ ack_registration_conflict; exit 0; }; '
                "publish_now=$(date +%s); "
                "case \"$publish_now\" in ''|*[!0-9]*) exit 74 ;; esac; "
                '[ "$publish_now" -gt 0 ] 2>/dev/null || exit 74; '
                '[ "$current_lease_until" -gt "$publish_now" ] 2>/dev/null || '
                '{ ack_lease_expired "$current_lease_until"; exit 0; }; '
                "fi; "
                "fi; "
                'if [ -z "${publish_now:-}" ]; then '
                "publish_now=$(date +%s); "
                "case \"$publish_now\" in ''|*[!0-9]*) exit 74 ;; esac; fi; "
                "lease_until=$((publish_now + lease_seconds)); "
                "case \"$lease_until\" in ''|*[!0-9]*) exit 74 ;; esac; "
                '[ "$lease_until" -gt "$publish_now" ] || exit 74; '
                "printf 'LEASE_UNTIL=%s\\n' \"$lease_until\" "
                '>>"$registry_template_fd_path" || exit 74; '
                "registry_template_fd_is_current || exit 74; "
                'mv -f -T -- "$tmp_file" "$job_file"; '
                '[ "$(stat -c "%d:%i" -- "$job_file" 2>/dev/null || true)" = '
                '"$registry_template_identity" ] || exit 74; '
                "registry_row_is_safe || exit 74; "
                'ack_lease_published "$lease_until"'
        )
        try:
            cls._validate_remote_command(
                upload_preflight_command,
                context="watchdog publication upload preflight",
            )
            cls._validate_remote_command(mutation_command, context="watchdog publication")
        except Exception:
            restore_previous_lease_metadata()
            raise
        if _validate_only:
            return
        mark_publish_attempt_unconfirmed()
        if not precommitted_remote_exposure:
            registry.pop("remote_publish_attempted", None)
        registry.pop("remote_publish_refused", None)
        try:
            require_bound_publication_clock()
            session.exec(upload_preflight_command, check=True)
        except _ControllerLeaseClockError:
            restore_previous_lease_metadata()
            cls._cleanup_registry_temp_best_effort(session, temp_file)
            if current_row:
                cls._cleanup_registry_temp_best_effort(session, stop_wrapper_upload_file)
            raise
        except Exception:
            restore_previous_lease_metadata()
            raise
        try:
            if current_row and not stop_wrapper_candidate_deferred:
                require_bound_publication_clock()
                session.upload_text(stop_wrapper_upload_file, stop_wrapper, mode=0o600)
            require_bound_publication_clock()
            session.upload_text(temp_file, registry_template, mode=0o600)
            registry["remote_publish_attempted"] = True
            require_bound_publication_clock()
            mutation_dispatch_marker = getattr(
                session,
                "_wirestride_mark_mutation_dispatch",
                None,
            )
            if callable(mutation_dispatch_marker):
                mutation_dispatch_marker()
            mutation_exec_called = True
            result = session.exec(mutation_command, check=True)
            if _renewal_deadline is not None:
                try:
                    require_bound_publication_clock()
                except _ControllerLeaseClockError as exc:
                    raise RemoteStateError(
                        "watchdog renewal deadline expired or its clock changed after "
                        "mutation dispatch"
                    ) from exc
        except Exception:
            if not mutation_exec_called:
                restore_previous_lease_metadata()
            cls._cleanup_registry_temp_best_effort(session, temp_file)
            if current_row:
                cls._cleanup_registry_temp_best_effort(session, stop_wrapper_upload_file)
            raise
        stdout = getattr(result, "stdout", None)
        output_lines = stdout.splitlines() if isinstance(stdout, str) else []
        exact_output_line = (
            stdout[:-1]
            if isinstance(stdout, str)
            and stdout.endswith("\n")
            and stdout.count("\n") == 1
            and "\r" not in stdout
            and stdout[:-1].isascii()
            else None
        )
        stop_wrapper_required_marker = (
            f"WIRESTRIDE_STOP_WRAPPER_REQUIRED_V1={publish_nonce}:{registration_id}"
        )
        if (
            stop_wrapper_candidate_deferred
            and current_row
            and exact_output_line == stop_wrapper_required_marker
        ):
            try:
                require_bound_publication_clock()
                session.exec(upload_preflight_command, check=True)
                require_bound_publication_clock()
                session.upload_text(stop_wrapper_upload_file, stop_wrapper, mode=0o600)
                require_bound_publication_clock()
                session.upload_text(temp_file, registry_template, mode=0o600)
                require_bound_publication_clock()
                mutation_dispatch_marker = getattr(
                    session,
                    "_wirestride_mark_mutation_dispatch",
                    None,
                )
                if callable(mutation_dispatch_marker):
                    mutation_dispatch_marker()
                result = session.exec(mutation_command, check=True)
                try:
                    require_bound_publication_clock()
                except _ControllerLeaseClockError as exc:
                    raise RemoteStateError(
                        "watchdog renewal deadline expired or its clock changed after "
                        "mutation dispatch"
                    ) from exc
            except Exception:
                cls._cleanup_registry_temp_best_effort(session, temp_file)
                cls._cleanup_registry_temp_best_effort(session, stop_wrapper_upload_file)
                raise
            stdout = getattr(result, "stdout", None)
            output_lines = stdout.splitlines() if isinstance(stdout, str) else []
            exact_output_line = (
                stdout[:-1]
                if isinstance(stdout, str)
                and stdout.endswith("\n")
                and stdout.count("\n") == 1
                and "\r" not in stdout
                and stdout[:-1].isascii()
                else None
            )
        remote_stopped_marker = (
            f"WIRESTRIDE_LEASE_REFUSED_V1={publish_nonce}:{registration_id}:remote_stopped"
        )
        registration_conflict_marker = (
            f"WIRESTRIDE_LEASE_REFUSED_V1={publish_nonce}:{registration_id}:registration_conflict"
        )
        published_prefix = (
            f"WIRESTRIDE_LEASE_PUBLISHED_V1={publish_nonce}:{registration_id}:"
        )
        retained_prefix = (
            f"WIRESTRIDE_LEASE_RETAINED_V1={publish_nonce}:{registration_id}:"
        )
        expired_prefix = (
            f"WIRESTRIDE_LEASE_EXPIRED_V1={publish_nonce}:{registration_id}:"
        )
        if exact_output_line == remote_stopped_marker:
            registry["remote_publish_attempted"] = False
            registry["remote_publish_refused"] = True
            restore_previous_lease_metadata()
            raise _RemoteWatchdogStoppedError(
                f"remote watchdog job {registry['job_id']} is already remote_stopped"
            )
        if exact_output_line == registration_conflict_marker:
            registry["remote_publish_attempted"] = False
            registry["remote_publish_refused"] = True
            restore_previous_lease_metadata()
            raise _RemoteWatchdogRegistrationConflictError(
                f"remote watchdog job {registry['job_id']} has another active registration"
            )
        if create_only and any(
            line.startswith("WIRESTRIDE_LEASE_REFUSED_V1=") for line in output_lines
        ):
            # A known refusal mixed with other output is not strong enough to
            # prove non-exposure. Keep the attempted generation recovery-owned,
            # but never let best-effort supervision dispatch through it.
            raise _RemoteWatchdogPlannedRefusalAcknowledgementError(
                "remote watchdog planned-publication refusal acknowledgement is malformed"
            )
        acknowledgement_prefix = published_prefix
        malformed_acknowledgement_error = (
            _RemoteWatchdogPlannedLeaseAcknowledgementError
            if create_only
            else RemoteStateError
        )
        expired = (
            exact_output_line is not None
            and exact_output_line.startswith(expired_prefix)
        )
        retained = (
            create_only
            and exact_output_line is not None
            and exact_output_line.startswith(retained_prefix)
        )
        if expired:
            acknowledgement_prefix = expired_prefix
        elif retained:
            acknowledgement_prefix = retained_prefix
        if exact_output_line is None or not exact_output_line.startswith(
            acknowledgement_prefix
        ):
            raise malformed_acknowledgement_error(
                "remote watchdog publication acknowledgement is missing or malformed"
            )
        acknowledgement = exact_output_line[len(acknowledgement_prefix) :]
        if (
            not acknowledgement
            or not acknowledgement.isascii()
            or not acknowledgement.isdecimal()
            or acknowledgement.startswith("0")
        ):
            raise malformed_acknowledgement_error(
                "remote watchdog publication acknowledgement is missing or malformed"
            )
        try:
            lease_until = int(acknowledgement)
        except (ValueError, OverflowError) as exc:
            raise malformed_acknowledgement_error(
                "remote watchdog publication acknowledgement is missing or malformed"
            ) from exc
        if lease_until <= 0 or str(lease_until) != acknowledgement:
            raise malformed_acknowledgement_error(
                "remote watchdog publication acknowledgement is missing or malformed"
            )
        post_acknowledgement_error = (
            _RemoteWatchdogPlannedLeaseAcknowledgementError
            if create_only
            else RemoteStateError
        )
        try:
            acknowledgement_snapshot = _strict_controller_lease_clock_snapshot()
            acknowledgement_clock_id, acknowledgement_now = acknowledgement_snapshot
            if acknowledgement_clock_id != controller_clock_id:
                raise _ControllerLeaseClockError(
                    "verified controller lease clock changed after watchdog publication"
                )
            renewal_deadline_expired = (
                _renewal_deadline is not None
                and _renewal_deadline.remaining_at(acknowledgement_snapshot) <= 0.0
            )
        except _ControllerLeaseClockError as exc:
            mark_publish_attempt_unconfirmed()
            raise post_acknowledgement_error(
                "remote watchdog publication acknowledgement lost its bound controller clock"
            ) from exc
        if renewal_deadline_expired:
            mark_publish_attempt_unconfirmed()
            raise post_acknowledgement_error(
                "remote watchdog publication acknowledgement outlived its confirmed renewal "
                "deadline"
            )
        if attempt_controller_deadline <= acknowledgement_now:
            mark_publish_attempt_unconfirmed()
            raise post_acknowledgement_error(
                "remote watchdog publication acknowledgement outlived its controller deadline"
            )
        registry.pop("lease_until", None)
        registry[_SENSOR_LEASE_UNTIL_KEY] = lease_until
        registry[_CONTROLLER_LEASE_DEADLINE_KEY] = (
            attempt_started if retained or expired else attempt_controller_deadline
        )
        registry["remote_publish_confirmed"] = create_only or not expired
        if expired:
            # The helper proved this exact generation under the job lock. Keep
            # it classified as remote exposure so rollback or guardian recovery
            # must unregister it before destructive cleanup.
            if create_only:
                raise _RemoteWatchdogPlannedLeaseExpiredError(
                    f"planned remote watchdog lease for job {registry['job_id']} has expired"
                )
            raise _RemoteWatchdogActiveLeaseExpiredError(
                f"active remote watchdog lease for job {registry['job_id']} has expired"
            )

    @classmethod
    def unregister_job(cls, session, registry: dict[str, Any]) -> None:
        cls._require_current_mutation_row_protocol(registry)
        paths = cls._registry_paths(registry)
        root = paths["root"]
        jobs_dir = paths["jobs_dir"]
        retired_dir = paths["retired_dir"]
        job_id = paths["job_id"]
        registration_id = paths["registration_id"]
        job_key = paths["job_key"]
        generation_key = paths["generation_key"]
        generation_base = paths["generation_base"]
        current_row = registry.get("row_protocol") == cls.ACTIVE_ROW_PROTOCOL_V1
        job_file = paths["job_file"]
        job_lock_dir = paths["job_lock_dir"]
        job_reclaim_dir = paths["job_reclaim_dir"]
        operation_lock_file = paths["operation_lock_file"]
        stop_intent_file = paths["stop_intent_file"]
        strict_intent_file = paths["strict_intent_file"]
        strict_intent_temp_file = paths["strict_intent_temp_file"]
        stop_wrapper_file = paths["stop_wrapper_file"]
        stop_wrapper = cls._render_generation_bound_stop_wrapper(registry) if current_row else ""
        stop_wrapper_bytes = stop_wrapper.encode("utf-8")
        if current_row and (
            not stop_wrapper_bytes or len(stop_wrapper_bytes) > cls.STOP_WRAPPER_MAX_BYTES_V1
        ):
            raise ValueError("remote watchdog stop wrapper exceeds its UTF-8 byte limit")
        stop_wrapper_digest = (
            hashlib.sha256(stop_wrapper_bytes).hexdigest() if current_row else ""
        )
        retired_file = paths["retired_file"]
        transaction_token = uuid.uuid4().hex
        command = (
            "set -eu; umask 077; "
            f"root={shell_join([root])}; "
            f"jobs_dir={shell_join([jobs_dir])}; "
            f"retired_dir={shell_join([retired_dir])}; "
            f"job_id={shell_join([job_id])}; "
            f"registration_id={shell_join([registration_id])}; "
            f"job_key={shell_join([job_key])}; "
            f"generation_key={shell_join([generation_key])}; "
            f"generation_base={shell_join([generation_base])}; "
            f"current_row_protocol={int(current_row)}; "
            f"job_file={shell_join([job_file])}; "
            f"job_lock_dir={shell_join([job_lock_dir])}; "
            f"job_reclaim_dir={shell_join([job_reclaim_dir])}; "
            f"operation_lock_file={shell_join([operation_lock_file])}; "
            f"stop_intent_file={shell_join([stop_intent_file])}; "
            f"strict_intent_file={shell_join([strict_intent_file])}; "
            f"strict_intent_temp_file={shell_join([strict_intent_temp_file])}; "
            f"stop_wrapper_file={shell_join([stop_wrapper_file])}; "
            f"expected_stop_wrapper_digest={shell_join([stop_wrapper_digest])}; "
            f"stop_wrapper_max_bytes={cls.STOP_WRAPPER_MAX_BYTES_V1}; "
            "job_lock_owner_role=helper; "
            f"retired_file={shell_join([retired_file])}; "
            f"transaction_token={shell_join([transaction_token])}; "
            f"{cls._job_lock_shell_helpers()}"
            f"{cls._operation_flock_shell_helpers()}"
            f"{cls._stop_wrapper_shell_helpers()}"
            f"{cls._stop_intent_shell_helpers()}"
            f"{cls._generation_reservation_shell_helpers(registry)}"
            "registry_uid=$(id -u); "
            "case \"$registry_uid\" in ''|*[!0-9]*) exit 74 ;; esac; "
            'generation_reservation_is_exact || exit 74; '
            'mkdir -p -- "$jobs_dir" "$retired_dir"; '
            'chmod 0700 -- "$jobs_dir" "$retired_dir"; '
            "generic_registry_row_is_safe() { "
            '[ -f "$job_file" ] && [ ! -L "$job_file" ] && '
            '[ "$(stat -c %u -- "$job_file" 2>/dev/null || true)" = '
            '"$registry_uid" ] && '
            '[ "$(stat -c %a -- "$job_file" 2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$job_file" 2>/dev/null || true)" = 1 ]; '
            "}; "
            "operation_lock_acquired=0; "
            "acquire_job_lock; "
            "trap 'release_operation_flock; release_job_lock' EXIT; "
            "trap 'exit 75' INT TERM; "
            "if ! operation_lock_file_is_safe; then "
            '[ ! -e "$operation_lock_file" ] && [ ! -L "$operation_lock_file" ] '
            "|| exit 74; "
            "any_stop_intent_exists && exit 75; "
            "any_strict_intent_exists && exit 75; "
            "any_terminal_fence_exists && exit 75; "
            'for extant_current_row in "$jobs_dir"/\\\\v5-"$job_key"-*.job; do '
            '[ -e "$extant_current_row" ] || [ -L "$extant_current_row" ] || continue; '
            'exit 75; done; '
            'for extant_stop_wrapper in "$jobs_dir"/\\\\v5-"$job_key"-*.stop; do '
            '[ -e "$extant_stop_wrapper" ] || [ -L "$extant_stop_wrapper" ] || continue; '
            'exit 75; done; '
            'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            '[ -f "$job_file" ] && [ ! -L "$job_file" ] || exit 74; '
            'existing_row_protocol_count=$(grep -c "^ROW_PROTOCOL=" "$job_file" '
            '2>/dev/null || true); '
            '[ "$existing_row_protocol_count" -eq 0 ] || exit 75; fi; '
            "provision_operation_lock_file || exit 75; "
            "fi; "
            "acquire_operation_flock; "
            "generation_reservation_is_exact || exit 74; "
            "cleanup_terminal_stop_intents || exit 74; "
            "validate_strict_intent_set || exit 75; "
            "any_stop_intent_exists && exit 75; "
            "matching_row_validated=0; "
            'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            "generic_registry_row_is_safe || exit 74; "
            'current_registration_id=$(sed -n "s/^REGISTRATION_ID=//p" "$job_file" | '
            'tail -n 1); '
            '[ -n "$current_registration_id" ] || current_registration_id="$job_id"; '
            'if [ "$current_row_protocol" -eq 1 ]; then '
            '[ "$current_registration_id" = "$registration_id" ] || exit 74; '
            'stop_wrapper_file_is_exact || exit 74; fi; '
            'if [ "$current_registration_id" = "$registration_id" ]; then '
            'matching_row_identity=$(stat -c "%d:%i" -- "$job_file") || exit 74; '
            'matching_row_digest=$(sha256sum <"$job_file" | '
            "awk 'NR == 1 { print $1 }') || exit 74; "
            'current_status=$(sed -n "s/^STATUS=//p" "$job_file" | tail -n 1); '
            'current_stop_claim_count=$(grep -c "^STOP_CLAIMED=" "$job_file" '
            '2>/dev/null || true); '
            'if [ "$current_status" != remote_stopped ]; then '
            '[ "$current_stop_claim_count" = 0 ] || exit 75; '
            "fi; "
            "matching_row_validated=1; "
            "fi; fi; "
            'if [ "$current_strict_intent_count" -eq 1 ]; then '
            'inspect_generation_terminal_records "$registration_id" || exit 74; '
            '[ "$retired_record_present" -eq 0 ] && '
            '[ "$terminal_fence_present" -eq 0 ] || exit 75; '
            'else ensure_generation_terminal_records "$registration_id" || exit 74; fi; '
            'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            "generic_registry_row_is_safe || exit 74; "
            'current_registration_id=$(sed -n "s/^REGISTRATION_ID=//p" "$job_file" | tail -n 1); '
            '[ -n "$current_registration_id" ] || current_registration_id="$job_id"; '
            'if [ "$current_registration_id" = "$registration_id" ]; then '
            '[ "$matching_row_validated" -eq 1 ] || exit 74; '
            '[ "$(stat -c "%d:%i" -- "$job_file" 2>/dev/null || true)" = '
            '"$matching_row_identity" ] || exit 74; '
            'current_matching_row_digest=$(sha256sum <"$job_file" | '
            "awk 'NR == 1 { print $1 }') || exit 74; "
            '[ "$current_matching_row_digest" = "$matching_row_digest" ] || exit 74; '
            'rm -- "$job_file" || exit 74; '
            '[ ! -e "$job_file" ] && [ ! -L "$job_file" ] || exit 74; '
            "fi; "
            "fi; "
            'if [ "$current_row_protocol" -eq 1 ]; then '
            '[ ! -e "$job_file" ] && [ ! -L "$job_file" ] || exit 74; '
            'remove_exact_stop_wrapper || exit 74; fi'
        )
        cls._validate_remote_command(command, context="watchdog unregister")
        session.exec(command, check=True)

    @classmethod
    def _unregister_active_generation(
        cls,
        session,
        registry: dict[str, Any],
        *,
        allow_absent_generation: bool = False,
    ) -> None:
        """Strictly retire one still-running exact registry generation."""

        cls._require_current_mutation_row_protocol(registry)
        if type(allow_absent_generation) is not bool:
            raise TypeError("allow_absent_generation must be a boolean")
        cls.validate_registry(registry)
        if registry.get("status") != "running":
            raise ValueError("active-generation unregister requires running registry status")
        if registry.get("stop_command_protocol") != cls.STOP_COMMAND_PROTOCOL_V1:
            raise ValueError("active-generation unregister requires the current stop protocol")
        if registry.get("row_protocol") != cls.ACTIVE_ROW_PROTOCOL_V1:
            raise ValueError("active-generation unregister requires the current row protocol")
        if "registration_id" not in registry:
            raise ValueError("active-generation unregister requires an explicit registration id")
        lease_until = registry.get(
            _SENSOR_LEASE_UNTIL_KEY,
            registry.get("lease_until"),
        )
        if (
            (not allow_absent_generation or lease_until is not None)
            and (type(lease_until) is not int or lease_until <= 0)
        ):
            raise ValueError("active-generation unregister requires a positive canonical lease")

        remote_base_dir = validate_remote_base_dir(registry["remote_base_dir"])
        paths = cls._registry_paths(registry)
        root = paths["root"]
        jobs_dir = paths["jobs_dir"]
        retired_dir = paths["retired_dir"]
        job_id = paths["job_id"]
        registration_id = paths["registration_id"]
        job_key = paths["job_key"]
        generation_key = paths["generation_key"]
        generation_base = paths["generation_base"]
        job_file = paths["job_file"]
        job_lock_dir = paths["job_lock_dir"]
        job_reclaim_dir = paths["job_reclaim_dir"]
        operation_lock_file = paths["operation_lock_file"]
        stop_intent_file = paths["stop_intent_file"]
        strict_intent_file = paths["strict_intent_file"]
        strict_intent_temp_file = paths["strict_intent_temp_file"]
        stop_wrapper_file = paths["stop_wrapper_file"]
        retired_file = paths["retired_file"]
        operation_id = uuid.uuid4().hex
        template_file = f"{generation_base}.strict-{operation_id}.tmp"
        path_guard = cls._path_guard_shell(remote_base_dir=remote_base_dir, root=root)
        template = cls._render_registry_template(registry)
        template_digest = hashlib.sha256(template.encode("utf-8")).hexdigest()
        stop_wrapper = cls._render_generation_bound_stop_wrapper(registry)
        stop_wrapper_bytes = stop_wrapper.encode("utf-8")
        if not stop_wrapper_bytes or len(stop_wrapper_bytes) > cls.STOP_WRAPPER_MAX_BYTES_V1:
            raise ValueError("remote watchdog stop wrapper exceeds its UTF-8 byte limit")
        stop_wrapper_digest = hashlib.sha256(stop_wrapper_bytes).hexdigest()

        # Refuse before SFTP upload when the established private tree is absent
        # or unsafe. The mutation command repeats this proof under the job lock.
        preflight_command = (
            "set -eu; umask 077; "
            + path_guard
            + f"template_file={shell_join([template_file])}; "
            + f"{cls._generation_reservation_shell_helpers(registry)}"
            + "registry_uid=$uid; "
            + "validate_chain; validate_secure_dir \"$root\"; "
            + 'validate_secure_dir "$jobs"; validate_secure_dir "$retired"; '
            'generation_reservation_is_exact; '
            '[ ! -e "$template_file" ] && [ ! -L "$template_file" ]'
        )
        mutation_command = (
            "set -eu; umask 077; "
            + path_guard
            + f"job_id={shell_join([job_id])}; "
            f"registration_id={shell_join([registration_id])}; "
            f"job_key={shell_join([job_key])}; "
            f"generation_key={shell_join([generation_key])}; "
            f"generation_base={shell_join([generation_base])}; "
            f"jobs_dir={shell_join([jobs_dir])}; "
            f"retired_dir={shell_join([retired_dir])}; "
            f"job_file={shell_join([job_file])}; "
            f"job_lock_dir={shell_join([job_lock_dir])}; "
            f"job_reclaim_dir={shell_join([job_reclaim_dir])}; "
            f"operation_lock_file={shell_join([operation_lock_file])}; "
            f"stop_intent_file={shell_join([stop_intent_file])}; "
            f"strict_intent_file={shell_join([strict_intent_file])}; "
            f"strict_intent_temp_file={shell_join([strict_intent_temp_file])}; "
            f"stop_wrapper_file={shell_join([stop_wrapper_file])}; "
            f"expected_stop_wrapper_digest={shell_join([stop_wrapper_digest])}; "
            f"stop_wrapper_max_bytes={cls.STOP_WRAPPER_MAX_BYTES_V1}; "
            "job_lock_owner_role=helper; "
            f"retired_file={shell_join([retired_file])}; "
            f"template_file={shell_join([template_file])}; "
            f"expected_template_digest={shell_join([template_digest])}; "
            f"allow_absent_generation={int(allow_absent_generation)}; "
            f"transaction_token={shell_join([operation_id])}; "
            f"{cls._job_lock_shell_helpers()}"
            f"{cls._operation_flock_shell_helpers()}"
            f"{cls._stop_wrapper_shell_helpers()}"
            f"{cls._stop_intent_shell_helpers()}"
            f"{cls._generation_reservation_shell_helpers(registry)}"
            "registry_uid=$(id -u); "
            "case \"$registry_uid\" in ''|*[!0-9]*) exit 74 ;; esac; "
            "validate_uploaded_template() { "
            '[ -f "$template_file" ] && [ ! -L "$template_file" ] && '
            '[ "$(stat -c %u -- "$template_file" 2>/dev/null || true)" = '
            '"$registry_uid" ] && '
            '[ "$(stat -c %a -- "$template_file" 2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$template_file" 2>/dev/null || true)" = 1 ] '
            '|| return 1; '
            'uploaded_template_digest=$(sha256sum <"$template_file" | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            '[ "$uploaded_template_digest" = "$expected_template_digest" ]; '
            "}; "
            "validate_current_stop_intent_set() { "
            "current_stop_intent_count=0; "
            'for observed_stop_intent in "$jobs_dir"/\\\\v5-"$job_key"-*.intent; do '
            '[ -e "$observed_stop_intent" ] || [ -L "$observed_stop_intent" ] '
            '|| continue; '
            '[ "$observed_stop_intent" = "$stop_intent_file" ] || return 1; '
            'stop_intent_file_is_safe "$observed_stop_intent" || return 1; '
            'current_stop_intent_count=$((current_stop_intent_count + 1)); '
            '[ "$current_stop_intent_count" -eq 1 ] || return 1; done; '
            "}; "
            "strict_row_is_exact_unclaimed() { "
            '[ -f "$job_file" ] && [ ! -L "$job_file" ] && '
            '[ "$(stat -c %u -- "$job_file" 2>/dev/null || true)" = '
            '"$registry_uid" ] && '
            '[ "$(stat -c %a -- "$job_file" 2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$job_file" 2>/dev/null || true)" = 1 ] '
            '|| return 1; '
            'validated_job_identity=$(stat -c "%d:%i" -- "$job_file") || return 1; '
            'template_size=$(stat -c %s -- "$template_file") || return 1; '
            'job_size=$(stat -c %s -- "$job_file") || return 1; '
            '[ "$job_size" -gt "$template_size" ] || return 1; '
            'sed \'$d\' "$job_file" | cmp -s -- "$template_file" - || return 1; '
            'lease_line=$(tail -c +$((template_size + 1)) -- "$job_file") || return 1; '
            'case "$lease_line" in LEASE_UNTIL=*) '
            'active_lease_until=${lease_line#LEASE_UNTIL=} ;; *) return 1 ;; esac; '
            'case "$active_lease_until" in \'\'|0*|*[!0-9]*) return 1 ;; esac; '
            '[ "$active_lease_until" -gt 0 ] 2>/dev/null || return 1; '
            '[ $((job_size - template_size)) -eq $((${#lease_line} + 1)) ] || return 1; '
            "validated_claim_count=0; "
            "}; "
            "strict_row_is_exact_cancellable() { "
            "if strict_row_is_exact_unclaimed; then return 0; fi; "
            '[ -f "$job_file" ] && [ ! -L "$job_file" ] && '
            '[ "$(stat -c %u -- "$job_file" 2>/dev/null || true)" = '
            '"$registry_uid" ] && '
            '[ "$(stat -c %a -- "$job_file" 2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$job_file" 2>/dev/null || true)" = 1 ] '
            '|| return 1; '
            '[ "$(grep -c "^STOP_CLAIMED=" "$job_file" 2>/dev/null || true)" = 1 ] '
            '|| return 1; '
            '[ "$(grep -c "^LEASE_UNTIL=" "$job_file" 2>/dev/null || true)" = 1 ] '
            '|| return 1; '
            'claimed_registration=$(tail -n 2 "$job_file" | '
            'sed -n \'1s/^STOP_CLAIMED=//p\') || return 1; '
            '[ "$claimed_registration" = "$registration_id" ] || return 1; '
            'lease_line=$(tail -n 1 "$job_file" 2>/dev/null || true); '
            'case "$lease_line" in LEASE_UNTIL=*) '
            'active_lease_until=${lease_line#LEASE_UNTIL=} ;; *) return 1 ;; esac; '
            'case "$active_lease_until" in \'\'|0*|*[!0-9]*) return 1 ;; esac; '
            '[ "$active_lease_until" -gt 0 ] 2>/dev/null || return 1; '
            'sed \'$d\' "$job_file" | sed \'$d\' | cmp -s -- "$template_file" - '
            '|| return 1; '
            'validated_job_identity=$(stat -c "%d:%i" -- "$job_file") || return 1; '
            'validated_job_digest=$(sha256sum <"$job_file" | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            "validated_claim_count=1; "
            "}; "
            'validate_chain; validate_secure_dir "$root"; '
            'validate_secure_dir "$jobs"; validate_secure_dir "$retired"; '
            'generation_reservation_is_exact || exit 74; '
            'validate_uploaded_template; '
            "operation_lock_acquired=0; "
            "acquire_job_lock; "
            "trap 'rm -f -- \"$template_file\" 2>/dev/null || true; "
            "release_operation_flock; release_job_lock' EXIT; "
            "trap 'exit 75' INT TERM; "
            "if ! operation_lock_file_is_safe; then "
            '[ "$allow_absent_generation" -eq 1 ] || exit 75; '
            '[ ! -e "$operation_lock_file" ] && [ ! -L "$operation_lock_file" ] '
            '|| exit 74; '
            'any_stop_intent_exists && exit 75; '
            'any_strict_intent_exists && exit 75; '
            'any_terminal_fence_exists && exit 75; '
            '[ ! -e "$retired_file" ] && [ ! -L "$retired_file" ] || exit 75; '
            'for extant_current_row in "$jobs_dir"/\\\\v5-"$job_key"-*.job; do '
            '[ -e "$extant_current_row" ] || [ -L "$extant_current_row" ] || continue; '
            'exit 75; done; '
            'for extant_stop_wrapper in "$jobs_dir"/\\\\v5-"$job_key"-*.stop; do '
            '[ -e "$extant_stop_wrapper" ] || [ -L "$extant_stop_wrapper" ] || continue; '
            'exit 75; done; '
            'provision_operation_lock_file || exit 75; fi; '
            "acquire_operation_flock; "
            "generation_reservation_is_exact || exit 74; "
            "cleanup_terminal_stop_intents || exit 74; "
            "validate_strict_intent_set || exit 75; "
            "validate_current_stop_intent_set || exit 75; "
            '[ "$allow_absent_generation" -eq 1 ] || '
            '[ "$current_stop_intent_count" -eq 0 ] || exit 75; '
            'validate_chain; validate_secure_dir "$root"; '
            'validate_secure_dir "$jobs"; validate_secure_dir "$retired"; '
            'validate_uploaded_template; '
            'inspect_generation_terminal_records "$registration_id"; '
            'if [ "$retired_record_present" -eq 1 ] || '
            '[ "$terminal_fence_present" -eq 1 ]; then '
            '[ "$allow_absent_generation" -eq 1 ] || exit 75; '
            '[ "$current_strict_intent_count" -eq 0 ] || exit 75; '
            'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            'strict_row_is_exact_cancellable || exit 75; '
            'fi; '
            'if [ -e "$stop_wrapper_file" ] || [ -L "$stop_wrapper_file" ]; then '
            'stop_wrapper_file_is_exact || exit 75; fi; '
            'ensure_generation_terminal_records "$registration_id" || exit 74; '
            'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            'strict_row_is_exact_cancellable || exit 74; '
            'rm -- "$job_file" || exit 74; '
            '[ ! -e "$job_file" ] && [ ! -L "$job_file" ] || exit 74; fi; '
            'if [ -e "$stop_wrapper_file" ] || [ -L "$stop_wrapper_file" ]; then '
            'remove_exact_stop_wrapper || exit 74; fi; '
            'if [ "$current_stop_intent_count" -eq 1 ]; then '
            'validate_current_stop_intent_set || exit 74; '
            '[ "$current_stop_intent_count" -eq 1 ] || exit 74; '
            'rm -- "$stop_intent_file" || exit 74; fi; '
            'validate_current_stop_intent_set || exit 74; '
            '[ "$current_stop_intent_count" -eq 0 ] || exit 74; '
            'ensure_generation_terminal_records "$registration_id" || exit 74; '
            'rm -- "$template_file"; '
            '[ ! -e "$template_file" ] && [ ! -L "$template_file" ] || exit 74; '
            'release_operation_flock; release_job_lock; trap - EXIT; '
            "printf 'ACTIVE_GENERATION_UNREGISTERED=%s\\n' \"$registration_id\"; exit 0; fi; "
            '[ "$retired_record_present" -eq 0 ] && '
            '[ "$terminal_fence_present" -eq 0 ] || exit 75; '
            'if [ "$current_strict_intent_count" -eq 0 ]; then '
            'if [ "$allow_absent_generation" -eq 1 ]; then '
            'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            'strict_row_is_exact_cancellable || exit 75; '
            'if [ "$validated_claim_count" -eq 1 ]; then '
            '[ "$current_stop_intent_count" -eq 1 ] || exit 75; fi; '
            'else [ "$current_stop_intent_count" -eq 0 ] || exit 75; fi; '
            'if [ -e "$stop_wrapper_file" ] || [ -L "$stop_wrapper_file" ]; then '
            'stop_wrapper_file_is_exact || exit 75; fi; '
            'else stop_wrapper_file_is_exact || exit 75; '
            'strict_row_is_exact_unclaimed || exit 75; fi; '
            'ensure_current_strict_intent || exit 75; '
            'else '
            '[ "$current_strict_intent_count" -eq 1 ] || exit 75; '
            'strict_intent_file_is_exact "$strict_intent_file" '
            '"$registration_id" || exit 75; '
            'if [ "$allow_absent_generation" -eq 1 ]; then '
            'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            'strict_row_is_exact_cancellable || exit 75; '
            'fi; '
            'if [ -e "$stop_wrapper_file" ] || [ -L "$stop_wrapper_file" ]; then '
            'stop_wrapper_file_is_exact || exit 75; fi; '
            'else if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            'stop_wrapper_file_is_exact || exit 75; '
            'strict_row_is_exact_unclaimed || exit 75; '
            'elif [ -e "$stop_wrapper_file" ] || [ -L "$stop_wrapper_file" ]; then '
            'stop_wrapper_file_is_exact || exit 75; fi; fi; fi; '
            'if [ "$allow_absent_generation" -eq 1 ] && '
            '[ "$current_stop_intent_count" -eq 1 ]; then '
            'validate_current_stop_intent_set || exit 74; '
            '[ "$current_stop_intent_count" -eq 1 ] || exit 74; '
            'rm -- "$stop_intent_file" || exit 74; fi; '
            'validate_current_stop_intent_set || exit 74; '
            '[ "$current_stop_intent_count" -eq 0 ] || exit 74; '
            'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            'if [ "$allow_absent_generation" -eq 1 ]; then '
            'strict_row_is_exact_cancellable || exit 74; '
            'else strict_row_is_exact_unclaimed || exit 74; fi; '
            'rm -- "$job_file" || exit 74; '
            '[ ! -e "$job_file" ] && [ ! -L "$job_file" ] || exit 74; fi; '
            'if [ -e "$stop_wrapper_file" ] || [ -L "$stop_wrapper_file" ]; then '
            'remove_exact_stop_wrapper || exit 74; fi; '
            '[ ! -e "$job_file" ] && [ ! -L "$job_file" ] || exit 74; '
            'strict_intent_file_is_exact "$strict_intent_file" '
            '"$registration_id" || exit 74; '
            'inspect_generation_terminal_records "$registration_id"; '
            '[ "$retired_record_present" -eq 0 ] && '
            '[ "$terminal_fence_present" -eq 0 ] || exit 74; '
            'rm -- "$template_file"; '
            '[ ! -e "$template_file" ] && [ ! -L "$template_file" ]; '
            "release_operation_flock; release_job_lock; "
            "trap - EXIT; printf 'ACTIVE_GENERATION_UNREGISTERED=%s\\n' "
            '"$registration_id"'
        )
        cls._validate_remote_command(preflight_command, context="watchdog strict preflight")
        cls._validate_remote_command(mutation_command, context="watchdog strict unregister")
        session.exec(preflight_command, check=True)
        try:
            session.upload_text(template_file, template, mode=0o600)
            result = session.exec(mutation_command, check=True)
        except BaseException:
            cls._cleanup_registry_temp_best_effort(session, template_file)
            raise

        expected_acknowledgement = f"ACTIVE_GENERATION_UNREGISTERED={registration_id}\n"
        if getattr(result, "stdout", None) != expected_acknowledgement:
            cls._cleanup_registry_temp_best_effort(session, template_file)
            raise RemoteStateError(
                "strict active-generation unregister acknowledgement is missing or malformed"
            )

    @classmethod
    def render_registry_file(cls, registry: dict[str, Any]) -> str:
        return cls._render_registry_file(registry, include_lease_until=True)

    @classmethod
    def _render_registry_template(cls, registry: dict[str, Any]) -> str:
        return cls._render_registry_file(registry, include_lease_until=False)

    @classmethod
    def _remote_active_status(cls, registry: dict[str, Any]) -> str:
        cls._require_supported_registry_row_protocol(registry)
        if "row_protocol" not in registry:
            return "running"
        return cls.ACTIVE_ROW_STATUS_V1

    @classmethod
    def _generation_stop_bundle_identity_v1(cls, registry: dict[str, Any]) -> dict[str, str]:
        if registry.get("row_protocol") != cls.ACTIVE_ROW_PROTOCOL_V1:
            raise ValueError("watchdog row_protocol is unsupported")
        if registry.get("stop_command_protocol") != cls.STOP_COMMAND_PROTOCOL_V1:
            raise ValueError("watchdog stop_command_protocol is unsupported")
        job_id = validate_remote_leaf_name(registry["job_id"], field_name="watchdog job_id")
        registration_id = cls._registration_id(registry)
        remote_base_dir = validate_remote_base_dir(registry["remote_base_dir"])
        identity = {
            "job_id": job_id,
            "registration_id": registration_id,
            "remote_base_dir": remote_base_dir,
            "row_protocol": cls.ACTIVE_ROW_PROTOCOL_V1,
            "stop_command_protocol": cls.STOP_COMMAND_PROTOCOL_V1,
        }
        for field_name in ("remote_workdir", "stop_command"):
            value = registry.get(field_name)
            if type(value) is not str or not value:
                raise ValueError(f"watchdog {field_name} must be a non-empty string")
            cls._render_registry_value(field_name.upper(), value)
            identity[field_name] = value
        return identity

    @classmethod
    def _build_current_registry_template_v1(
        cls,
        registry: dict[str, Any],
        *,
        stop_loader: str,
    ) -> str:
        identity = cls._generation_stop_bundle_identity_v1(registry)
        fields = {
            "JOB_ID": identity["job_id"],
            "REGISTRATION_ID": identity["registration_id"],
            "STATUS": cls.ACTIVE_ROW_STATUS_V1,
            "ROW_PROTOCOL": cls.ACTIVE_ROW_PROTOCOL_V1,
            "STOP_COMMAND_PROTOCOL": cls.STOP_COMMAND_PROTOCOL_V1,
            "STOP_COMMAND": stop_loader,
            "REMOTE_WORKDIR": identity["remote_workdir"],
        }
        return "".join(
            f"{name}={cls._render_registry_value(name, value)}\n" for name, value in fields.items()
        )

    @classmethod
    def _generation_stop_bundle_fingerprint_v1(
        cls,
        registry: dict[str, Any],
        *,
        stop_wrapper: str,
        stop_loader: str,
        registry_template: str,
    ) -> str:
        identity = cls._generation_stop_bundle_identity_v1(registry)
        paths = cls._registry_paths_v5_assets_v1(registry, current_row=True)
        fields = (
            ("watchdog_protocol", str(cls.WATCHDOG_PROTOCOL_VERSION_V1)),
            ("bundle_protocol", cls.STOP_BUNDLE_PROTOCOL_V1),
            ("row_protocol", identity["row_protocol"]),
            ("stop_command_protocol", identity["stop_command_protocol"]),
            ("job_id", identity["job_id"]),
            ("registration_id", identity["registration_id"]),
            ("remote_base_dir", identity["remote_base_dir"]),
            ("remote_workdir", identity["remote_workdir"]),
            ("stop_command", identity["stop_command"]),
            ("stop_wrapper", stop_wrapper),
            ("stop_loader", stop_loader),
            ("registry_template", registry_template),
        ) + tuple((f"path:{name}", paths[name]) for name in sorted(paths))
        framed = bytearray(b"wirestride-stop-bundle\x00v1\x00")
        for field_name, value in fields:
            name_bytes = field_name.encode("ascii")
            value_bytes = value.encode("utf-8")
            framed.extend(len(name_bytes).to_bytes(4, "big"))
            framed.extend(name_bytes)
            framed.extend(len(value_bytes).to_bytes(8, "big"))
            framed.extend(value_bytes)
        return hashlib.sha256(framed).hexdigest()

    @classmethod
    def _bind_generation_stop_bundle(cls, registry: dict[str, Any]) -> None:
        """Persist the exact generation assets before the registry enters the journal."""

        if registry.get("stop_bundle_protocol") != cls.STOP_BUNDLE_PROTOCOL_V1:
            raise ValueError("watchdog stop bundle protocol is missing or unsupported")
        cls._generation_stop_bundle_identity_v1(registry)
        if registry.get("status", "running") != "running":
            raise ValueError("watchdog stop bundle can only be bound for a running generation")
        stop_wrapper = cls._build_generation_bound_stop_wrapper_v1(registry)
        stop_loader = cls._build_generation_bound_stop_loader_v1(
            registry,
            stop_wrapper=stop_wrapper,
        )
        registry_template = cls._build_current_registry_template_v1(
            registry,
            stop_loader=stop_loader,
        )
        registry.update(
            {
                "stop_bundle_protocol": cls.STOP_BUNDLE_PROTOCOL_V1,
                "stop_wrapper": stop_wrapper,
                "stop_loader": stop_loader,
                "registry_template": registry_template,
            }
        )
        registry["stop_bundle_fingerprint"] = cls._generation_stop_bundle_fingerprint_v1(
            registry,
            stop_wrapper=stop_wrapper,
            stop_loader=stop_loader,
            registry_template=registry_template,
        )

    @classmethod
    def _validated_generation_stop_bundle(
        cls,
        registry: dict[str, Any],
    ) -> tuple[str, str, str]:
        bundle_protocol = registry.get("stop_bundle_protocol")
        if bundle_protocol not in cls.SUPPORTED_STOP_BUNDLE_PROTOCOLS:
            raise ValueError("watchdog stop bundle protocol is missing or unsupported")
        if bundle_protocol != cls.STOP_BUNDLE_PROTOCOL_V1:
            raise ValueError("watchdog stop bundle protocol is unsupported")
        cls._generation_stop_bundle_identity_v1(registry)
        values: dict[str, str] = {}
        for field_name in ("stop_wrapper", "stop_loader", "registry_template"):
            value = registry.get(field_name)
            if type(value) is not str or not value:
                raise ValueError(f"watchdog {field_name} must be a non-empty string")
            values[field_name] = value
        stop_wrapper = values["stop_wrapper"]
        stop_loader = values["stop_loader"]
        registry_template = values["registry_template"]
        wrapper_bytes = stop_wrapper.encode("utf-8")
        if len(wrapper_bytes) > cls.STOP_WRAPPER_MAX_BYTES_V1:
            raise ValueError("remote watchdog stop wrapper exceeds its UTF-8 byte limit")
        loader_bytes = stop_loader.encode("utf-8")
        if len(loader_bytes) > cls.STOP_LOADER_MAX_BYTES_V1:
            raise ValueError("remote watchdog stop loader exceeds its UTF-8 byte limit")
        cls._render_registry_value("STOP_COMMAND", stop_loader)
        expected_loader = cls._build_generation_bound_stop_loader_v1(
            registry,
            stop_wrapper=stop_wrapper,
        )
        if stop_loader != expected_loader:
            raise ValueError("remote watchdog persisted stop loader does not match its wrapper")
        expected_template = cls._build_current_registry_template_v1(
            registry,
            stop_loader=stop_loader,
        )
        if registry_template != expected_template:
            raise ValueError("remote watchdog persisted registry template is not canonical")
        fingerprint = registry.get("stop_bundle_fingerprint")
        if (
            type(fingerprint) is not str
            or len(fingerprint) != 64
            or any(character not in "0123456789abcdef" for character in fingerprint)
        ):
            raise ValueError("remote watchdog stop bundle fingerprint is invalid")
        expected_fingerprint = cls._generation_stop_bundle_fingerprint_v1(
            registry,
            stop_wrapper=stop_wrapper,
            stop_loader=stop_loader,
            registry_template=registry_template,
        )
        if fingerprint != expected_fingerprint:
            raise ValueError("remote watchdog stop bundle fingerprint does not match")
        return stop_wrapper, stop_loader, registry_template

    @classmethod
    def _has_supported_generation_stop_bundle(cls, registry: dict[str, Any]) -> bool:
        if (
            registry.get("stop_bundle_protocol") != cls.STOP_BUNDLE_PROTOCOL_V1
            or registry.get("row_protocol") != cls.ACTIVE_ROW_PROTOCOL_V1
            or registry.get("stop_command_protocol") != cls.STOP_COMMAND_PROTOCOL_V1
        ):
            return False
        try:
            cls._validated_generation_stop_bundle(registry)
        except (KeyError, TypeError, ValueError):
            return False
        return True

    @classmethod
    def _has_supported_generation_admission(cls, registry: dict[str, Any]) -> bool:
        try:
            cls._require_generation_admission_identity(
                registry,
                require_admitted=True,
            )
        except (KeyError, TypeError, ValueError):
            return False
        return True

    @classmethod
    def _render_registry_file(cls, registry: dict[str, Any], *, include_lease_until: bool) -> str:
        cls._require_supported_registry_row_protocol(registry)
        if "row_protocol" in registry:
            _, _, registry_template = cls._validated_generation_stop_bundle(registry)
            if not include_lease_until:
                return registry_template
            sensor_lease_until = registry.get(_SENSOR_LEASE_UNTIL_KEY)
            if type(sensor_lease_until) is not int or sensor_lease_until <= 0:
                raise ValueError("remote watchdog sensor lease deadline is missing or invalid")
            return registry_template + (
                "LEASE_UNTIL="
                f"{cls._render_registry_value('LEASE_UNTIL', sensor_lease_until)}\n"
            )

        local_status = registry.get("status", "running")
        remote_status = (
            cls._remote_active_status(registry) if local_status == "running" else local_status
        )
        fields = {
            "JOB_ID": registry["job_id"],
            "REGISTRATION_ID": cls._registration_id(registry),
            "STATUS": remote_status,
            "STOP_COMMAND": registry["stop_command"],
            "REMOTE_WORKDIR": registry["remote_workdir"],
        }
        if include_lease_until:
            fields["LEASE_UNTIL"] = str(int(registry["lease_until"]))
        return "".join(
            f"{name}={cls._render_registry_value(name, value)}\n" for name, value in fields.items()
        )

    @staticmethod
    def _render_registry_value(name: str, value: Any) -> str:
        text = str(value)
        if any(ord(character) < 32 or ord(character) == 127 for character in text):
            raise ValueError(f"remote watchdog registry field {name} contains a control character")
        return text

    @classmethod
    def _build_generation_bound_stop_loader_v1(
        cls,
        registry: dict[str, Any],
        *,
        stop_wrapper: str,
    ) -> str:
        """Load the immutable generation-bound stop wrapper through a verified FD."""

        paths = cls._registry_paths_v5_assets_v1(registry, current_row=True)
        wrapper_bytes = stop_wrapper.encode("utf-8")
        if not wrapper_bytes or len(wrapper_bytes) > cls.STOP_WRAPPER_MAX_BYTES_V1:
            raise ValueError("remote watchdog stop wrapper exceeds its UTF-8 byte limit")
        wrapper_digest = hashlib.sha256(wrapper_bytes).hexdigest()
        stop_wrapper_file = paths["stop_wrapper_file"]
        loader = (
            "set -eu; "
            f"w={shell_join([stop_wrapper_file])}; "
            f"d={shell_join([wrapper_digest])}; "
            f"m={cls.STOP_WRAPPER_MAX_BYTES_V1}; "
            "u=$(id -u); f=/proc/$$/fd/8; "
            '[ -f "$w" ] && [ ! -L "$w" ] || exit 75; '
            '[ "$(stat -c %u -- "$w" 2>/dev/null || true)" = "$u" ] || exit 75; '
            '[ "$(stat -c %a -- "$w" 2>/dev/null || true)" = 600 ] || exit 75; '
            '[ "$(stat -c %h -- "$w" 2>/dev/null || true)" = 1 ] || exit 75; '
            's=$(stat -c %s -- "$w" 2>/dev/null) || exit 75; '
            'case "$s" in \'\'|0*|*[!0-9]*) exit 75 ;; esac; '
            '[ "$s" -gt 0 ] 2>/dev/null && [ "$s" -le "$m" ] 2>/dev/null || exit 75; '
            'i=$(stat -c "%d:%i" -- "$w" 2>/dev/null) || exit 75; '
            'exec 8<"$w" || exit 75; '
            '[ "$(stat -L -c "%d:%i" -- "$f" 2>/dev/null || true)" = "$i" ] || exit 75; '
            '[ -f "$f" ] || exit 75; '
            '[ "$(stat -L -c %u -- "$f" 2>/dev/null || true)" = "$u" ] || exit 75; '
            '[ "$(stat -L -c %a -- "$f" 2>/dev/null || true)" = 600 ] || exit 75; '
            '[ "$(stat -L -c %h -- "$f" 2>/dev/null || true)" = 1 ] || exit 75; '
            '[ "$(stat -L -c %s -- "$f" 2>/dev/null || true)" = "$s" ] || exit 75; '
            'a=$(sha256sum <"$f" | awk \'NR == 1 { print $1 }\') || exit 75; '
            '[ "$a" = "$d" ] || exit 75; '
            '[ "$(stat -c "%d:%i" -- "$w" 2>/dev/null || true)" = "$i" ] || exit 75; '
            'b=$(sha256sum <"$w" | awk \'NR == 1 { print $1 }\') || exit 75; '
            '[ "$b" = "$d" ] || exit 75; '
            'export WIRESTRIDE_STOP_WRAPPER_DIGEST="$d" '
            'WIRESTRIDE_STOP_WRAPPER_MAX_BYTES="$m"; exec sh "$f"'
        )
        if len(loader.encode("utf-8")) > cls.STOP_LOADER_MAX_BYTES_V1:
            raise ValueError("remote watchdog stop loader exceeds its UTF-8 byte limit")
        return loader

    @classmethod
    def _render_generation_bound_stop_command(cls, registry: dict[str, Any]) -> str:
        return cls._validated_generation_stop_bundle(registry)[1]

    @classmethod
    def _render_generation_bound_stop_wrapper(cls, registry: dict[str, Any]) -> str:
        return cls._validated_generation_stop_bundle(registry)[0]

    @classmethod
    def _build_generation_bound_stop_wrapper_v1(cls, registry: dict[str, Any]) -> str:
        """Fence destructive scanner stops in the exact registry generation."""

        cls._require_generation_admission_identity(registry, require_admitted=False)
        remote_base_dir = validate_remote_base_dir(registry["remote_base_dir"])
        paths = cls._registry_paths_v5_assets_v1(registry, current_row=True)
        root = paths["root"]
        jobs_dir = paths["jobs_dir"]
        retired_dir = paths["retired_dir"]
        job_id = paths["job_id"]
        registration_id = paths["registration_id"]
        job_key = paths["job_key"]
        generation_key = paths["generation_key"]
        generation_base = paths["generation_base"]
        job_file = paths["job_file"]
        operation_lock_file = paths["operation_lock_file"]
        stop_intent_file = paths["stop_intent_file"]
        strict_intent_file = paths["strict_intent_file"]
        stop_wrapper_file = paths["stop_wrapper_file"]
        claim_temp_file = paths["claim_temp_file"]
        path_guard = cls._path_guard_shell(remote_base_dir=remote_base_dir, root=root)
        stop_command = registry["stop_command"]
        wrapper = (
            "set -eu; umask 077; "
            + path_guard
            + f"job_id={shell_join([job_id])}; "
            f"registration_id={shell_join([registration_id])}; "
            f"job_key={shell_join([job_key])}; "
            f"generation_key={shell_join([generation_key])}; "
            f"generation_base={shell_join([generation_base])}; "
            f"jobs_dir={shell_join([jobs_dir])}; "
            f"retired_dir={shell_join([retired_dir])}; "
            f"job_file={shell_join([job_file])}; "
            f"operation_lock_file={shell_join([operation_lock_file])}; "
            f"stop_intent_file={shell_join([stop_intent_file])}; "
            f"strict_intent_file={shell_join([strict_intent_file])}; "
            f"stop_wrapper_file={shell_join([stop_wrapper_file])}; "
            f"claim_temp_file={shell_join([claim_temp_file])}; "
            f"transaction_token={shell_join([registration_id])}; "
            "registry_uid=$uid; "
            "expected_stop_wrapper_digest=${WIRESTRIDE_STOP_WRAPPER_DIGEST:-}; "
            "stop_wrapper_max_bytes=${WIRESTRIDE_STOP_WRAPPER_MAX_BYTES:-}; "
            "case \"$expected_stop_wrapper_digest\" in ''|*[!0-9a-f]*) exit 75 ;; esac; "
            '[ "${#expected_stop_wrapper_digest}" -eq 64 ] || exit 75; '
            f'[ "$stop_wrapper_max_bytes" = {cls.STOP_WRAPPER_MAX_BYTES_V1} ] || exit 75; '
            f"{cls._operation_flock_shell_helpers()}"
            f"{cls._stop_wrapper_shell_helpers()}"
            f"{cls._stop_intent_shell_helpers()}"
            f"{cls._generation_reservation_shell_helpers(registry, require_admitted=False)}"
            "validate_chain; validate_secure_dir \"$root\"; "
            'validate_secure_dir "$jobs"; validate_secure_dir "$retired"; '
            "generation_reservation_is_exact || exit 75; "
            "stop_wrapper_fd_open=1; "
            'stop_wrapper_size=$(stat -L -c %s -- "/proc/$$/fd/8" 2>/dev/null) '
            '|| exit 75; '
            "stop_wrapper_path_is_safe || exit 75; "
            "stop_wrapper_fd_is_current || exit 75; "
            "operation_lock_acquired=0; "
            "trap 'wirestride_stop_status=$?; "
            "release_operation_flock || wirestride_stop_status=75; "
            "trap - EXIT; exit \"$wirestride_stop_status\"' EXIT; "
            "trap 'exit 75' INT TERM; "
            "validate_stop_intent_set() { "
            "stop_intent_count=0; "
            'for observed_stop_intent in "$jobs_dir"/\\\\v5-"$job_key"-*.intent; do '
            '[ -e "$observed_stop_intent" ] || [ -L "$observed_stop_intent" ] || continue; '
            '[ "$observed_stop_intent" = "$stop_intent_file" ] || return 1; '
            'stop_intent_file_is_safe "$observed_stop_intent" || return 1; '
            'stop_intent_count=$((stop_intent_count + 1)); '
            '[ "$stop_intent_count" -eq 1 ] || return 1; '
            "done; "
            "}; "
            "registry_row_is_safe() { "
            '[ -f "$job_file" ] && [ ! -L "$job_file" ] && '
            '[ "$(stat -c %u -- "$job_file" 2>/dev/null || true)" = '
            '"$registry_uid" ] && '
            '[ "$(stat -c %a -- "$job_file" 2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$job_file" 2>/dev/null || true)" = 1 ]; '
            "}; "
            "validate_current_generation_row() { "
            "require_expired_row=$1; "
            "registry_row_is_safe || return 1; "
            '[ "$(sed -n "s/^JOB_ID=//p" "$job_file")" = "$job_id" ] || return 1; '
            '[ "$(sed -n "s/^REGISTRATION_ID=//p" "$job_file")" = '
            '"$registration_id" ] || return 1; '
            '[ "$(sed -n "s/^STATUS=//p" "$job_file")" = running ] || return 1; '
            '[ "$(sed -n "s/^ROW_PROTOCOL=//p" "$job_file")" = '
            f'{shell_join([cls.ACTIVE_ROW_PROTOCOL_V1])} ] || return 1; '
            '[ "$(sed -n "s/^STOP_COMMAND_PROTOCOL=//p" "$job_file")" = '
            f'{shell_join([cls.STOP_COMMAND_PROTOCOL_V1])} ] || return 1; '
            '[ "$(grep -c "^STOP_COMMAND=" "$job_file" 2>/dev/null || true)" = 1 ] '
            "|| return 1; "
            'validated_lease_line=$(tail -n 1 "$job_file" 2>/dev/null || true); '
            'case "$validated_lease_line" in LEASE_UNTIL=*) '
            'validated_lease=${validated_lease_line#LEASE_UNTIL=} ;; *) return 1 ;; esac; '
            'case "$validated_lease" in \'\'|0*|*[!0-9]*) return 1 ;; esac; '
            '[ "$validated_lease" -gt 0 ] 2>/dev/null || return 1; '
            '[ "$(sed -n "s/^LEASE_UNTIL=//p" "$job_file")" = '
            '"$validated_lease" ] || return 1; '
            'validated_claim_count=$(grep -c "^STOP_CLAIMED=" "$job_file" '
            '2>/dev/null || true); '
            'case "$validated_claim_count" in '
            "0) validated_claim= ;; "
            "1) "
            'validated_claim=$(sed -n "s/^STOP_CLAIMED=//p" "$job_file"); '
            '[ "$validated_claim" = "$registration_id" ] || return 1; '
            'validated_claim_line=$(tail -n 2 "$job_file" | sed -n \'1p\'); '
            '[ "$validated_claim_line" = "STOP_CLAIMED=$registration_id" ] '
            "|| return 1 ;; "
            "*) return 1 ;; esac; "
            'if [ "$require_expired_row" -eq 1 ]; then '
            "validated_now=$(date +%s) || return 1; "
            'case "$validated_now" in \'\'|0*|*[!0-9]*) return 1 ;; esac; '
            '[ "$validated_now" -ge "$validated_lease" ] 2>/dev/null || return 1; '
            "fi; "
            'validated_job_identity=$(stat -c "%d:%i" -- "$job_file") || return 1; '
            'validated_job_digest=$(sha256sum <"$job_file" | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            "}; "
            "remove_validated_generation_row() { "
            '[ "$(stat -c "%d:%i" -- "$job_file" 2>/dev/null || true)" = '
            '"$validated_job_identity" ] || return 1; '
            'current_job_digest=$(sha256sum <"$job_file" | '
            "awk 'NR == 1 { print $1 }') || return 1; "
            '[ "$current_job_digest" = "$validated_job_digest" ] || return 1; '
            'rm -- "$job_file" || return 1; '
            '[ ! -e "$job_file" ] && [ ! -L "$job_file" ]; '
            "}; "
            "finish_committed_stop_transaction() { "
            "validate_stop_intent_set || return 1; "
            'ensure_generation_terminal_records "$registration_id" || return 1; '
            'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            'validate_current_generation_row 0 || return 1; '
            'remove_validated_generation_row || return 1; '
            "fi; "
            '[ ! -e "$job_file" ] && [ ! -L "$job_file" ] || return 1; '
            "remove_executing_stop_wrapper || return 1; "
            "validate_stop_intent_set || return 1; "
            'if [ "$stop_intent_count" -eq 1 ]; then '
            'stop_intent_file_is_safe "$stop_intent_file" || return 1; '
            'rm -- "$stop_intent_file" || return 1; '
            "fi; "
            "any_stop_intent_exists && return 1; "
            "}; "
            "finish_committed_strict_unregister() { "
            "validate_strict_intent_set || return 1; "
            '[ "$current_strict_intent_count" -eq 1 ] || return 1; '
            "validate_stop_intent_set || return 1; "
            'inspect_generation_terminal_records "$registration_id" || return 1; '
            '[ "$retired_record_present" -eq 0 ] && '
            '[ "$terminal_fence_present" -eq 0 ] || return 1; '
            'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            'validate_current_generation_row 0 || return 1; '
            'fi; '
            'if [ "$stop_intent_count" -eq 1 ]; then '
            'stop_intent_file_is_safe "$stop_intent_file" || return 1; '
            'rm -- "$stop_intent_file" || return 1; fi; '
            'validate_stop_intent_set || return 1; '
            '[ "$stop_intent_count" -eq 0 ] || return 1; '
            'if [ -e "$job_file" ] || [ -L "$job_file" ]; then '
            'remove_validated_generation_row || return 1; fi; '
            '[ ! -e "$job_file" ] && [ ! -L "$job_file" ] || return 1; '
            'if [ -e "$stop_wrapper_file" ] || [ -L "$stop_wrapper_file" ]; then '
            'remove_executing_stop_wrapper || return 1; fi; '
            'any_stop_intent_exists && return 1; '
            'strict_intent_file_is_exact "$strict_intent_file" '
            '"$registration_id"; '
            "}; "
            "wirestride_run_base_stop() {\n"
            + stop_command
            + "\n}; "
            "acquire_operation_flock || exit 75; "
            'validate_strict_intent_set || exit 75; '
            'inspect_generation_terminal_records "$registration_id" || exit 75; '
            'if [ "$current_strict_intent_count" -eq 1 ]; then '
            'finish_committed_strict_unregister || exit 75; '
            'release_operation_flock || exit 75; '
            'trap - EXIT INT TERM; exit 75; fi; '
            'if [ "$retired_record_present" -eq 1 ] || '
            '[ "$terminal_fence_present" -eq 1 ]; then '
            "finish_committed_stop_transaction || exit 75; "
            "release_operation_flock || exit 75; trap - EXIT INT TERM; exit 75; fi; "
            "validate_current_generation_row 1 || exit 75; "
            "validate_stop_intent_set || exit 75; "
            'if [ "$stop_intent_count" -eq 0 ]; then '
            "set -C; "
            'if : >"$stop_intent_file" 2>/dev/null; then :; '
            "else set +C; exit 75; fi; "
            "set +C; "
            "stop_intent_file_is_safe \"$stop_intent_file\" || exit 75; fi; "
            "validate_current_generation_row 1 || exit 75; "
            'if [ "$validated_claim_count" -eq 0 ]; then '
            'claim_temp="$claim_temp_file"; '
            'if [ -e "$claim_temp" ] || [ -L "$claim_temp" ]; then '
            'transaction_temp_file_is_safe "$claim_temp" || exit 75; '
            'rm -- "$claim_temp" || exit 75; fi; '
            "set -C; "
            'if : >"$claim_temp" 2>/dev/null; then :; '
            "else set +C; exit 75; fi; "
            "set +C; chmod 0600 -- \"$claim_temp\" || exit 75; "
            'claim_temp_identity=$(stat -c "%d:%i" -- "$claim_temp") || exit 75; '
            'exec 6<>"$claim_temp" || exit 75; '
            'claim_temp_fd_path="/proc/$$/fd/6"; '
            'claim_temp_fd_is_current() { '
            '[ "$(stat -L -c "%d:%i" -- "$claim_temp_fd_path" '
            '2>/dev/null || true)" = "$claim_temp_identity" ] || return 1; '
            '[ -f "$claim_temp_fd_path" ] || return 1; '
            '[ "$(stat -L -c %u -- "$claim_temp_fd_path" '
            '2>/dev/null || true)" = "$registry_uid" ] && '
            '[ "$(stat -L -c %a -- "$claim_temp_fd_path" '
            '2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -L -c %h -- "$claim_temp_fd_path" '
            '2>/dev/null || true)" = 1 ] && '
            '[ "$(stat -c "%d:%i" -- "$claim_temp" 2>/dev/null || true)" = '
            '"$claim_temp_identity" ]; }; '
            'claim_temp_fd_is_current || exit 75; '
            '[ "$(stat -L -c %s -- "$claim_temp_fd_path" '
            '2>/dev/null || true)" = 0 ] || exit 75; '
            'sed \'$d\' "$job_file" >"$claim_temp_fd_path" || exit 75; '
            'claim_temp_fd_is_current || exit 75; '
            '[ "$(stat -L -c %s -- "$claim_temp_fd_path" '
            '2>/dev/null || true)" -gt 0 ] 2>/dev/null || exit 75; '
            "printf 'STOP_CLAIMED=%s\\n' \"$registration_id\" "
            '>>"$claim_temp_fd_path" '
            "|| exit 75; "
            'claim_temp_fd_is_current || exit 75; '
            "printf '%s\\n' \"$validated_lease_line\" >>\"$claim_temp_fd_path\" "
            "|| exit 75; "
            'claim_temp_fd_is_current || exit 75; '
            '[ "$(tail -n 2 "$claim_temp_fd_path" | sed -n \'1p\')" = '
            '"STOP_CLAIMED=$registration_id" ] || exit 75; '
            '[ "$(tail -n 1 "$claim_temp_fd_path")" = "$validated_lease_line" ] '
            '|| exit 75; '
            '[ "$(grep -c "^STOP_CLAIMED=" "$claim_temp_fd_path" '
            '2>/dev/null || true)" = 1 ] || exit 75; '
            '[ "$(grep -c "^LEASE_UNTIL=" "$claim_temp_fd_path" '
            '2>/dev/null || true)" = 1 ] || exit 75; '
            'source_template_digest=$(sed \'$d\' "$job_file" | sha256sum | '
            "awk 'NR == 1 { print $1 }') || exit 75; "
            'claimed_template_digest=$(sed \'$d\' "$claim_temp_fd_path" | sed \'$d\' | '
            "sha256sum | awk 'NR == 1 { print $1 }') || exit 75; "
            '[ "$claimed_template_digest" = "$source_template_digest" ] || exit 75; '
            'claim_temp_fd_is_current || exit 75; '
            'claim_temp_digest=$(sha256sum <"$claim_temp_fd_path" | '
            "awk 'NR == 1 { print $1 }') || exit 75; "
            'claim_temp_fd_is_current || exit 75; '
            '[ "$(stat -c "%d:%i" -- "$job_file" 2>/dev/null || true)" = '
            '"$validated_job_identity" ] || exit 75; '
            'current_job_digest=$(sha256sum <"$job_file" | '
            "awk 'NR == 1 { print $1 }') || exit 75; "
            '[ "$current_job_digest" = "$validated_job_digest" ] || exit 75; '
            'mv -f -T -- "$claim_temp" "$job_file" || exit 75; '
            '[ "$(stat -c "%d:%i" -- "$job_file" 2>/dev/null || true)" = '
            '"$claim_temp_identity" ] || exit 75; '
            'claimed_job_digest=$(sha256sum <"$job_file" | '
            "awk 'NR == 1 { print $1 }') || exit 75; "
            '[ "$claimed_job_digest" = "$claim_temp_digest" ] || exit 75; '
            'exec 6>&-; '
            "fi; "
            "validate_current_generation_row 1 || exit 75; "
            '[ "$validated_claim_count" -eq 1 ] || exit 75; '
            "operation_lock_fd_is_current || exit 75; "
            "wirestride_verified_stop_output=$(wirestride_run_base_stop) || exit 75; "
            '[ "$wirestride_verified_stop_output" = WATCHDOG_STOPPED ] || exit 75; '
            "operation_lock_fd_is_current || exit 75; "
            "validate_current_generation_row 0 || exit 75; "
            '[ "$validated_claim_count" -eq 1 ] || exit 75; '
            'ensure_generation_terminal_records "$registration_id" || exit 75; '
            "validate_current_generation_row 0 || exit 75; "
            '[ "$validated_claim_count" -eq 1 ] || exit 75; '
            "remove_validated_generation_row || exit 75; "
            "remove_executing_stop_wrapper || exit 75; "
            "validate_stop_intent_set || exit 75; "
            '[ "$stop_intent_count" -eq 1 ] || exit 75; '
            "stop_intent_file_is_safe \"$stop_intent_file\" || exit 75; "
            "rm -- \"$stop_intent_file\" || exit 75; "
            "any_stop_intent_exists && exit 75; "
            "release_operation_flock || exit 75; "
            "trap - EXIT INT TERM; printf 'WATCHDOG_STOPPED\\n'"
        )
        return wrapper + "\n"

    @staticmethod
    def _build_stop_command(
        handle: JobHandle,
        *,
        chosen_signal,
        requires_sudo_stop: bool = False,
    ) -> str:
        runner_path = f"{handle.remote_workdir}/runner.sh"
        identity_path = handle.identity_path or f"{handle.remote_workdir}/job.identity"
        payload_path = handle.payload_path or f"{handle.remote_workdir}/payload.sh"
        token_digest = hashlib.sha256(handle.job_token.encode("utf-8")).hexdigest()
        token_loader = (
            f"wirestride_token=$(cat -- {shell_join([identity_path])} 2>/dev/null || true); "
            f"wirestride_digest=$(printf '%s' \"$wirestride_token\" | sha256sum | awk '{{print $1}}'); "
            f"[ \"$wirestride_digest\" = {shell_join([token_digest])} ]"
        )
        stop_argv = [
            "sh",
            runner_path,
            "watchdog-stop",
            handle.pid_path,
            handle.child_pid_path,
            identity_path,
        ]
        stop_tail = [payload_path, handle.exit_path, chosen_signal.value]
        if requires_sudo_stop:
            stop_tail.append("defer")
        stop_invocation = " ".join(
            [
                shell_join(stop_argv),
                '"$wirestride_token"',
                shell_join(stop_tail),
            ]
        )
        if not requires_sudo_stop:
            return token_loader + " && " + stop_invocation

        operation_lock_proof = (
            "wirestride_operation_lock=$1; wirestride_expected_uid=$2; "
            "case \"$wirestride_expected_uid\" in ''|*[!0-9]*) exit 75 ;; esac; "
            "command -v flock >/dev/null 2>&1 && "
            '[ -f "$wirestride_operation_lock" ] && '
            '[ ! -L "$wirestride_operation_lock" ] && '
            '[ "$(stat -c %u -- "$wirestride_operation_lock" 2>/dev/null || true)" = '
            '"$wirestride_expected_uid" ] && '
            '[ "$(stat -c %a -- "$wirestride_operation_lock" 2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -c %h -- "$wirestride_operation_lock" 2>/dev/null || true)" = 1 ] && '
            '[ "$(stat -c %s -- "$wirestride_operation_lock" 2>/dev/null || true)" = 0 ] && '
            'wirestride_operation_lock_identity=$(stat -c "%d:%i" -- '
            '"$wirestride_operation_lock") && '
            'wirestride_operation_lock_fd="/proc/$$/fd/0"; '
            '[ "$(stat -L -c "%d:%i" -- "$wirestride_operation_lock_fd" '
            '2>/dev/null || true)" = "$wirestride_operation_lock_identity" ] && '
            '[ -f "$wirestride_operation_lock_fd" ] && '
            '[ "$(stat -L -c %u -- "$wirestride_operation_lock_fd" '
            '2>/dev/null || true)" = "$wirestride_expected_uid" ] && '
            '[ "$(stat -L -c %a -- "$wirestride_operation_lock_fd" '
            '2>/dev/null || true)" = 600 ] && '
            '[ "$(stat -L -c %h -- "$wirestride_operation_lock_fd" '
            '2>/dev/null || true)" = 1 ] && '
            '[ "$(stat -L -c %s -- "$wirestride_operation_lock_fd" '
            '2>/dev/null || true)" = 0 ] && '
            "flock -n -x 0"
        )
        privileged_payload = token_loader + " && " + operation_lock_proof + " && " + stop_invocation
        privileged_stop_invocation = shell_join(
            [
                "sudo",
                "-n",
                "--",
                "sh",
                "-c",
                privileged_payload,
                "wirestride-privileged-stop",
            ]
        ) + ' "$operation_lock_file" "$registry_uid" <&9'
        publish_invocation = " ".join(
            [
                shell_join(["sh", runner_path, "watchdog-publish-exit", identity_path]),
                '"$wirestride_token"',
                shell_join([handle.exit_path]),
                '"$wirestride_stop_status"',
            ]
        )
        return (
            token_loader
            + " && wirestride_stop_output=$("
            + privileged_stop_invocation
            + ") && case \"$wirestride_stop_output\" in "
            + "WATCHDOG_STOPPED:130) wirestride_stop_status=130 ;; "
            + "WATCHDOG_STOPPED:137) wirestride_stop_status=137 ;; "
            + "WATCHDOG_STOPPED:143) wirestride_stop_status=143 ;; "
            + "*) exit 75 ;; esac && "
            + publish_invocation
            + " && printf 'WATCHDOG_STOPPED\\n'"
        )


def _artifact_move_sidecar_destination_name(sidecar_name: str) -> str | None:
    token = sidecar_name[-32:]
    if len(token) != 32 or not all(character in "0123456789abcdef" for character in token):
        return None
    name_prefix = sidecar_name[:-32]
    # Keep sidecar markers short enough for 208-byte names (205 for backups).
    for marker in (".wstride-tmp-", ".wstride-backup-"):
        if name_prefix.startswith(".") and name_prefix.endswith(marker):
            destination_name = name_prefix[1 : -len(marker)]
            return destination_name or None
    return None


def _is_artifact_move_sidecar_name(sidecar_name: str, destination_name: str) -> bool:
    return _artifact_move_sidecar_destination_name(sidecar_name) == Path(destination_name).name


def _cleanup_artifact_move_sidecars(
    destination_dir: Path,
    destination_names: tuple[str, ...],
    *,
    protected_paths: tuple[Path, ...],
) -> None:
    for sidecar in _preflight_artifact_move_sidecars(
        destination_dir,
        destination_names,
        protected_paths=protected_paths,
    ):
        try:
            sidecar.unlink()
        except FileNotFoundError:
            continue


def _preflight_artifact_move_sidecars(
    destination_dir: Path,
    destination_names: tuple[str, ...],
    *,
    protected_paths: tuple[Path, ...],
) -> tuple[Path, ...]:
    protected_path_keys = {_local_artifact_path_key(path) for path in protected_paths}
    destination_name_set = {Path(destination_name).name for destination_name in destination_names}
    sidecars = [
        sidecar
        for sidecar in destination_dir.iterdir()
        if _artifact_move_sidecar_destination_name(sidecar.name) in destination_name_set
        and _local_artifact_path_key(sidecar) not in protected_path_keys
    ]
    for sidecar in sidecars:
        _reject_local_artifact_symlink(sidecar, "artifact move sidecar")
        _reject_existing_non_regular_local_artifact_file(sidecar, "artifact move sidecar")
    return tuple(sidecars)


def _preflight_artifact_move_paths(
    sources: tuple[Path, ...] | list[Path],
    destinations: tuple[Path, ...] | list[Path],
    protected_paths: tuple[Path, ...],
) -> None:
    for source in sources:
        _reject_existing_local_artifact_symlink_components(source, "artifact source")
        _reject_local_artifact_symlink(source, "artifact source")
    for destination in destinations:
        _reject_existing_local_artifact_symlink_components(destination, "artifact destination")
        _reject_local_artifact_symlink(destination, "artifact destination")
        _reject_existing_non_regular_artifact_destination(destination)
    for protected_path in protected_paths:
        _reject_existing_local_artifact_symlink_components(
            protected_path,
            "protected artifact path",
        )
        _reject_local_artifact_symlink(protected_path, "protected artifact path")


def atomic_move_files(
    sources: tuple[Path, ...] | list[Path],
    destination_dir: Path,
    *,
    overwrite: bool,
    destination_names: tuple[str, ...] | list[str] | None = None,
) -> tuple[Path, ...]:
    return _atomic_move_files(
        sources,
        destination_dir,
        overwrite=overwrite,
        destination_names=destination_names,
        protected_paths=(),
    )


def _atomic_move_files(
    sources: tuple[Path, ...] | list[Path],
    destination_dir: Path,
    *,
    overwrite: bool,
    destination_names: tuple[str, ...] | list[str] | None,
    protected_paths: tuple[Path, ...],
    move_plan: tuple[_ArtifactMovePlanEntry, ...] | None = None,
) -> tuple[Path, ...]:
    destination_dir = _prepare_artifact_destination_dir(destination_dir)
    source_paths = [Path(source) for source in sources]
    if destination_names is None:
        destination_names = tuple(source.name for source in source_paths)
    if len(destination_names) != len(source_paths):
        raise ValueError("destination_names length must match sources length")
    if move_plan is not None and len(move_plan) != len(source_paths):
        raise ValueError("move_plan length must match sources length")
    destinations = [destination_dir / Path(name).name for name in destination_names]
    duplicate_names = {
        destination.name
        for destination in destinations
        if sum(1 for candidate in destinations if candidate == destination) > 1
    }
    if duplicate_names:
        names = ", ".join(sorted(duplicate_names))
        raise FileExistsError(f"duplicate destination artifact names: {names}")
    _preflight_artifact_move_paths(source_paths, destinations, protected_paths)
    destination_names_to_clean = tuple(destination.name for destination in destinations)
    operation_protected_paths = tuple(source_paths) + tuple(destinations) + protected_paths
    _preflight_artifact_move_sidecars(
        destination_dir,
        destination_names_to_clean,
        protected_paths=operation_protected_paths,
    )
    if not overwrite:
        for destination in destinations:
            if destination.exists():
                raise FileExistsError(f"destination already exists: {destination}")
    _cleanup_artifact_move_sidecars(
        destination_dir,
        destination_names_to_clean,
        protected_paths=operation_protected_paths,
    )
    staged: list[tuple[Path, Path, Path | None]] = []
    temp_paths: list[Path] = []
    committed: list[tuple[Path, Path | None]] = []
    try:
        for index, (source_path, destination) in enumerate(
            zip(source_paths, destinations, strict=True)
        ):
            entry = move_plan[index] if move_plan is not None else None
            if entry is not None:
                if (
                    _local_artifact_path_key(source_path)
                    != _local_artifact_path_key(entry.source)
                    or os.path.normcase(destination.name)
                    != os.path.normcase(entry.destination_name)
                ):
                    raise ValueError("recorded artifact move does not match its plan")
                if not _artifact_matches_move_plan_structure(
                    source_path,
                    entry,
                    description="artifact source",
                ):
                    raise ValueError(
                        f"recorded artifact source changed before staging: {source_path}"
                    )
            temp_destination = destination_dir / f".{destination.name}.wstride-tmp-{uuid.uuid4().hex}"
            temp_paths.append(temp_destination)
            if destination.exists() and not overwrite:
                raise FileExistsError(f"destination already exists: {destination}")
            shutil.copy2(source_path, temp_destination)
            if entry is not None and not _artifact_matches_move_plan(temp_destination, entry):
                raise ValueError(
                    f"staged artifact does not match recorded move plan: {source_path}"
                )
            backup_destination = (
                destination_dir / f".{destination.name}.wstride-backup-{uuid.uuid4().hex}"
                if destination.exists()
                else None
            )
            staged.append((temp_destination, destination, backup_destination))
        for temp_destination, destination, backup_destination in staged:
            if backup_destination is not None:
                os.replace(destination, backup_destination)
            os.replace(temp_destination, destination)
            committed.append((destination, backup_destination))
    except Exception:
        for destination, backup_destination in reversed(committed):
            try:
                if destination.exists():
                    destination.unlink()
                if backup_destination is not None and backup_destination.exists():
                    os.replace(backup_destination, destination)
            except OSError:
                pass
        for _, destination, backup_destination in staged:
            try:
                if backup_destination is not None and backup_destination.exists():
                    if destination.exists():
                        destination.unlink()
                    os.replace(backup_destination, destination)
            except OSError:
                pass
        for temp_path in temp_paths:
            try:
                if temp_path.exists():
                    temp_path.unlink()
            except OSError:
                pass
        raise

    if move_plan is None:
        for source_path in source_paths:
            source_path.unlink()
    for _, backup_destination in committed:
        if backup_destination is not None and backup_destination.exists():
            backup_destination.unlink()
    _cleanup_artifact_move_sidecars(
        destination_dir,
        destination_names_to_clean,
        protected_paths=operation_protected_paths,
    )
    return tuple(destination for _, destination, _ in staged)


def _same_file_contents(left: Path, right: Path, *, chunk_size: int = 1024 * 1024) -> bool:
    if left.stat().st_size != right.stat().st_size:
        return False
    with left.open("rb") as left_file, right.open("rb") as right_file:
        while True:
            left_chunk = left_file.read(chunk_size)
            right_chunk = right_file.read(chunk_size)
            if left_chunk != right_chunk:
                return False
            if not left_chunk:
                return True


def _artifact_file_sha256(path: Path, *, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as file:
        while True:
            chunk = file.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _artifact_matches_move_plan_structure(
    path: Path,
    entry: _ArtifactMovePlanEntry,
    *,
    description: str,
) -> bool:
    _reject_local_artifact_symlink(path, description)
    if not path.exists() or not path.is_file():
        return False
    return path.stat().st_size == entry.size


def _artifact_matches_move_plan(path: Path, entry: _ArtifactMovePlanEntry) -> bool:
    if not _artifact_matches_move_plan_structure(
        path,
        entry,
        description="artifact destination",
    ):
        return False
    return _artifact_file_sha256(path) == entry.sha256


def _create_artifact_move_plan(artifacts: tuple[tuple[Path, str], ...]) -> tuple[_ArtifactMovePlanEntry, ...]:
    plan: list[_ArtifactMovePlanEntry] = []
    for source, destination_name in artifacts:
        _reject_existing_local_artifact_symlink_components(source, "artifact source")
        _reject_local_artifact_symlink(source, "artifact source")
        if not source.exists() or not source.is_file():
            raise FileNotFoundError(f"recorded artifact source is missing: {source}")
        plan.append(
            _ArtifactMovePlanEntry(
                source=source,
                destination_name=Path(destination_name).name,
                size=source.stat().st_size,
                sha256=_artifact_file_sha256(source),
            )
        )
    return tuple(plan)


def _serialize_artifact_move_plan(plan: tuple[_ArtifactMovePlanEntry, ...]) -> list[dict[str, Any]]:
    return [
        {
            "source": str(entry.source),
            "destination_name": entry.destination_name,
            "size": entry.size,
            "sha256": entry.sha256,
        }
        for entry in plan
    ]


def _deserialize_artifact_move_plan(value: Any) -> tuple[_ArtifactMovePlanEntry, ...] | None:
    if value is None:
        return None
    if not isinstance(value, list):
        raise ValueError("recorded artifact move plan is invalid")
    plan: list[_ArtifactMovePlanEntry] = []
    for raw_entry in value:
        if not isinstance(raw_entry, dict):
            raise ValueError("recorded artifact move plan is invalid")
        source_text = raw_entry.get("source")
        destination_name = raw_entry.get("destination_name")
        size = raw_entry.get("size")
        sha256 = raw_entry.get("sha256")
        if (
            not isinstance(source_text, str)
            or not isinstance(destination_name, str)
            or Path(destination_name).name != destination_name
            or not destination_name
            or not isinstance(size, int)
            or isinstance(size, bool)
            or size < 0
            or not isinstance(sha256, str)
            or len(sha256) != 64
        ):
            raise ValueError("recorded artifact move plan is invalid")
        plan.append(
            _ArtifactMovePlanEntry(
                source=Path(source_text),
                destination_name=destination_name,
                size=size,
                sha256=sha256,
            )
        )
    return tuple(plan)


def _artifact_move_plan_destination_matches_source_group(
    entry: _ArtifactMovePlanEntry,
    *,
    filename_suffix: str | None,
) -> bool:
    base_name = _recorded_artifact_destination_name(entry.source.name, filename_suffix)
    normalized_destination_name = os.path.normcase(entry.destination_name)
    normalized_base_name = os.path.normcase(base_name)
    if normalized_destination_name == normalized_base_name:
        return True
    collision_prefix = f"{normalized_base_name}."
    if not normalized_destination_name.startswith(collision_prefix):
        return False
    collision_index = normalized_destination_name[len(collision_prefix) :]
    return (
        collision_index.isdigit()
        and int(collision_index) > 0
        and str(int(collision_index)) == collision_index
    )


def _validate_recovery_artifact_move_plan_entries(
    plan: tuple[_ArtifactMovePlanEntry, ...],
    sources: tuple[Path, ...],
    destination_dir: Path,
    *,
    filename_suffix: str | None = None,
) -> None:
    destination_dir = _validate_artifact_destination_dir(destination_dir)
    journaled_source_keys = {_local_artifact_path_key(source) for source in sources}
    planned_source_keys: set[str] = set()
    for entry in plan:
        source_key = _local_artifact_path_key(entry.source)
        if source_key in planned_source_keys:
            raise ValueError(
                f"recorded artifact move plan contains duplicate source: {entry.source}"
            )
        planned_source_keys.add(source_key)
        if source_key not in journaled_source_keys:
            raise ValueError(
                f"recorded artifact move plan contains unjournaled source: {entry.source}"
            )
        if not _artifact_move_plan_destination_matches_source_group(
            entry,
            filename_suffix=filename_suffix,
        ):
            raise ValueError(
                "recorded artifact move plan destination does not match source: "
                f"{entry.destination_name}"
            )
        base_destination = destination_dir / _recorded_artifact_destination_name(
            entry.source.name,
            filename_suffix,
        )
        if source_key == _local_artifact_path_key(base_destination):
            raise ValueError(f"recorded artifact move plan contains self-move: {entry.source}")


def _validate_recovery_artifact_move_plan_source_bindings(
    plan: tuple[_ArtifactMovePlanEntry, ...],
    sources: tuple[Path, ...],
    destination_dir: Path,
    *,
    filename_suffix: str | None = None,
) -> tuple[Path, ...]:
    destination_dir = _validate_artifact_destination_dir(destination_dir)
    _validate_recovery_artifact_move_plan_destinations(plan, destination_dir)
    _validate_recovery_artifact_move_plan_entries(
        plan,
        sources,
        destination_dir,
        filename_suffix=filename_suffix,
    )
    planned_source_keys = {_local_artifact_path_key(entry.source) for entry in plan}
    journaled_sources_by_key: dict[str, Path] = {}
    direct_target_sources: list[Path] = []
    direct_target_source_keys: set[str] = set()
    for source in sources:
        source = Path(source)
        source_key = _local_artifact_path_key(source)
        journaled_sources_by_key.setdefault(source_key, source)
        destination_name = _recorded_artifact_destination_name(source.name, filename_suffix)
        destination = destination_dir / destination_name
        if source_key == _local_artifact_path_key(destination):
            _reject_local_artifact_symlink(source, "artifact source")
            _reject_local_artifact_symlink(destination, "artifact destination")
            if not source.exists() or not source.is_file():
                raise FileNotFoundError(f"recorded artifact source is missing: {source}")
            if source_key not in direct_target_source_keys:
                direct_target_sources.append(source)
                direct_target_source_keys.add(source_key)

    for source in sources:
        source = Path(source)
        source_key = _local_artifact_path_key(source)
        if source_key in planned_source_keys or source_key in direct_target_source_keys:
            continue
        destination_name = _recorded_artifact_destination_name(source.name, filename_suffix)
        destination = destination_dir / destination_name
        _reject_local_artifact_symlink(source, "artifact source")
        _reject_local_artifact_symlink(destination, "artifact destination")
        if not source.exists() or not source.is_file():
            raise FileNotFoundError(f"recorded artifact source is missing: {source}")
        source_size = source.stat().st_size
        source_sha256: str | None = None
        for entry in plan:
            entry_destination_name = _recorded_artifact_destination_name(
                entry.source.name,
                filename_suffix,
            )
            if (
                _local_artifact_path_key(destination_dir / entry_destination_name)
                != _local_artifact_path_key(destination)
                or entry.size != source_size
            ):
                continue
            if source_sha256 is None:
                source_sha256 = _artifact_file_sha256(source)
            if entry.sha256 == source_sha256:
                break
        else:
            raise ValueError(f"recorded artifact move plan does not cover source: {source}")
    direct_target_sources_by_key = {
        _local_artifact_path_key(source): source for source in direct_target_sources
    }
    for entry in plan:
        destination_key = _local_artifact_path_key(
            destination_dir / entry.destination_name
        )
        if destination_key not in journaled_sources_by_key:
            continue
        direct_target_source = direct_target_sources_by_key.get(destination_key)
        if direct_target_source is None:
            raise ValueError(
                "recorded artifact move plan destination conflicts with journaled source: "
                f"{entry.destination_name}"
            )
        if not _artifact_matches_move_plan(direct_target_source, entry):
            raise ValueError(
                "recorded artifact move plan destination conflicts with direct target: "
                f"{entry.destination_name}"
            )
    return tuple(direct_target_sources)


def _recovery_direct_target_deduplication_destination_names(
    plan: tuple[_ArtifactMovePlanEntry, ...],
    direct_target_sources: tuple[Path, ...],
    destination_dir: Path,
) -> frozenset[str]:
    direct_target_source_keys = {
        _local_artifact_path_key(source) for source in direct_target_sources
    }
    return frozenset(
        entry.destination_name
        for entry in plan
        if _local_artifact_path_key(destination_dir / entry.destination_name)
        in direct_target_source_keys
    )


def _create_recovery_direct_target_evidence(
    sources: tuple[Path, ...],
    *,
    filename_suffix: str | None,
) -> tuple[_ArtifactMovePlanEntry, ...]:
    return _create_artifact_move_plan(
        tuple(
            (
                source,
                _recorded_artifact_destination_name(source.name, filename_suffix),
            )
            for source in sources
        )
    )


def _validate_recovery_direct_target_evidence(
    evidence: tuple[_ArtifactMovePlanEntry, ...],
    sources: tuple[Path, ...],
    destination_dir: Path,
    *,
    filename_suffix: str | None,
) -> None:
    destination_dir = _validate_artifact_destination_dir(destination_dir)
    expected_sources: dict[str, Path] = {}
    for source in sources:
        source = Path(source)
        destination_name = _recorded_artifact_destination_name(source.name, filename_suffix)
        destination = destination_dir / destination_name
        source_key = _local_artifact_path_key(source)
        if source_key == _local_artifact_path_key(destination):
            expected_sources.setdefault(source_key, source)

    evidence_by_source: dict[str, _ArtifactMovePlanEntry] = {}
    for entry in evidence:
        source_key = _local_artifact_path_key(entry.source)
        if source_key in evidence_by_source:
            raise ValueError(
                f"recorded direct-target artifact evidence contains duplicate source: {entry.source}"
            )
        evidence_by_source[source_key] = entry
    if set(evidence_by_source) != set(expected_sources):
        raise ValueError(
            "recorded direct-target artifact evidence does not match journaled sources"
        )

    for source_key, source in expected_sources.items():
        entry = evidence_by_source[source_key]
        expected_destination_name = _recorded_artifact_destination_name(
            source.name,
            filename_suffix,
        )
        if (
            _local_artifact_path_key(destination_dir / entry.destination_name)
            != _local_artifact_path_key(destination_dir / expected_destination_name)
            or source_key
            != _local_artifact_path_key(destination_dir / entry.destination_name)
        ):
            raise ValueError(
                "recorded direct-target artifact evidence destination does not match source: "
                f"{entry.destination_name}"
            )
        if not _artifact_matches_move_plan(source, entry):
            raise ValueError(
                f"recorded direct-target artifact changed after publication: {source}"
            )


def _recovery_duplicate_artifact_sources(
    plan: tuple[_ArtifactMovePlanEntry, ...],
    direct_target_evidence: tuple[_ArtifactMovePlanEntry, ...],
    sources: tuple[Path, ...],
) -> tuple[Path, ...]:
    bound_source_keys = {
        _local_artifact_path_key(entry.source)
        for entry in plan + direct_target_evidence
    }
    duplicate_sources: list[Path] = []
    duplicate_source_keys: set[str] = set()
    for source in sources:
        source = Path(source)
        source_key = _local_artifact_path_key(source)
        if source_key in bound_source_keys or source_key in duplicate_source_keys:
            continue
        duplicate_sources.append(source)
        duplicate_source_keys.add(source_key)
    return tuple(duplicate_sources)


def _recovery_duplicate_source_binding_candidates(
    source: Path,
    plan: tuple[_ArtifactMovePlanEntry, ...],
    direct_target_evidence: tuple[_ArtifactMovePlanEntry, ...],
    *,
    filename_suffix: str | None,
) -> tuple[_ArtifactMovePlanEntry, ...]:
    candidates: dict[tuple[str, int, str], _ArtifactMovePlanEntry] = {}
    for entry in plan + direct_target_evidence:
        candidate = _ArtifactMovePlanEntry(
            source=source,
            destination_name=entry.destination_name,
            size=entry.size,
            sha256=entry.sha256,
        )
        if not _artifact_move_plan_destination_matches_source_group(
            candidate,
            filename_suffix=filename_suffix,
        ):
            continue
        candidate_key = (os.path.normcase(entry.destination_name), entry.size, entry.sha256)
        candidates.setdefault(candidate_key, candidate)
    return tuple(candidates.values())


def _create_recovery_duplicate_source_evidence(
    plan: tuple[_ArtifactMovePlanEntry, ...],
    direct_target_evidence: tuple[_ArtifactMovePlanEntry, ...],
    sources: tuple[Path, ...],
    *,
    filename_suffix: str | None,
) -> tuple[_ArtifactMovePlanEntry, ...]:
    evidence: list[_ArtifactMovePlanEntry] = []
    for source in _recovery_duplicate_artifact_sources(
        plan,
        direct_target_evidence,
        sources,
    ):
        _reject_existing_local_artifact_symlink_components(source, "artifact source")
        _reject_local_artifact_symlink(source, "artifact source")
        if not source.exists() or not source.is_file():
            raise FileNotFoundError(f"recorded artifact source is missing: {source}")
        size = source.stat().st_size
        sha256 = _artifact_file_sha256(source)
        candidates = tuple(
            candidate
            for candidate in _recovery_duplicate_source_binding_candidates(
                source,
                plan,
                direct_target_evidence,
                filename_suffix=filename_suffix,
            )
            if candidate.size == size and candidate.sha256 == sha256
        )
        if len(candidates) != 1:
            raise ValueError(
                "recorded duplicate artifact source does not have exactly one "
                f"published binding: {source}"
            )
        evidence.append(candidates[0])
    return tuple(evidence)


def _validate_recovery_duplicate_source_evidence(
    evidence: tuple[_ArtifactMovePlanEntry, ...],
    plan: tuple[_ArtifactMovePlanEntry, ...],
    direct_target_evidence: tuple[_ArtifactMovePlanEntry, ...],
    sources: tuple[Path, ...],
    destination_dir: Path,
    *,
    filename_suffix: str | None,
    sources_may_be_missing: bool = False,
    require_destinations: bool = False,
) -> None:
    destination_dir = _validate_artifact_destination_dir(destination_dir)
    expected_sources = {
        _local_artifact_path_key(source): source
        for source in _recovery_duplicate_artifact_sources(
            plan,
            direct_target_evidence,
            sources,
        )
    }
    evidence_by_source: dict[str, _ArtifactMovePlanEntry] = {}
    for entry in evidence:
        source_key = _local_artifact_path_key(entry.source)
        if source_key in evidence_by_source:
            raise ValueError(
                "recorded duplicate artifact evidence contains duplicate source: "
                f"{entry.source}"
            )
        evidence_by_source[source_key] = entry
    if set(evidence_by_source) != set(expected_sources):
        raise ValueError(
            "recorded duplicate artifact evidence does not match journaled sources"
        )

    for source_key, source in expected_sources.items():
        entry = evidence_by_source[source_key]
        destination = destination_dir / entry.destination_name
        if source_key == _local_artifact_path_key(destination):
            raise ValueError(
                f"recorded duplicate artifact evidence contains self-path: {source}"
            )
        matching_bindings = tuple(
            candidate
            for candidate in _recovery_duplicate_source_binding_candidates(
                source,
                plan,
                direct_target_evidence,
                filename_suffix=filename_suffix,
            )
            if (
                os.path.normcase(candidate.destination_name)
                == os.path.normcase(entry.destination_name)
                and candidate.size == entry.size
                and candidate.sha256 == entry.sha256
            )
        )
        if len(matching_bindings) != 1:
            raise ValueError(
                "recorded duplicate artifact evidence is not bound to the move plan: "
                f"{source}"
            )
        _reject_existing_local_artifact_symlink_components(source, "artifact source")
        _reject_existing_local_artifact_symlink_components(
            destination,
            "artifact destination",
        )
        _reject_local_artifact_symlink(source, "artifact source")
        _reject_local_artifact_symlink(destination, "artifact destination")
        if source.exists():
            if not _artifact_matches_move_plan(source, entry):
                raise ValueError(
                    f"recorded duplicate artifact source changed after publication: {source}"
                )
        elif not sources_may_be_missing:
            raise FileNotFoundError(f"recorded artifact source is missing: {source}")
        if require_destinations and not _artifact_matches_move_plan(destination, entry):
            raise ValueError(
                "recorded duplicate artifact destination changed after publication: "
                f"{destination}"
            )


def _verified_recovery_artifact_move_destinations(
    plan: tuple[_ArtifactMovePlanEntry, ...],
    destination_dir: Path,
) -> tuple[Path, ...]:
    destination_dir = _validate_artifact_destination_dir(destination_dir)
    _validate_recovery_artifact_move_plan_destinations(plan, destination_dir)
    destinations: list[Path] = []
    for entry in plan:
        destination = destination_dir / entry.destination_name
        if not _artifact_matches_move_plan(destination, entry):
            raise ValueError(
                f"recorded artifact destination changed after move: {destination}"
            )
        destinations.append(destination)
    return tuple(destinations)


def _validate_recovery_artifact_move_plan(
    plan: tuple[_ArtifactMovePlanEntry, ...],
    destination_dir: Path,
    *,
    artifact_limits: ArtifactLimits,
    direct_target_evidence: tuple[_ArtifactMovePlanEntry, ...] = (),
    duplicate_source_evidence: tuple[_ArtifactMovePlanEntry, ...] = (),
) -> tuple[int, int]:
    destination_dir = _validate_artifact_destination_dir(destination_dir)
    _validate_recovery_artifact_move_plan_destinations(plan, destination_dir)
    planned_destination_names = {Path(entry.destination_name).name for entry in plan}
    published_entries_by_destination = {
        _local_artifact_path_key(destination_dir / entry.destination_name): entry
        for entry in plan + direct_target_evidence
    }
    removable_source_keys = {
        _local_artifact_path_key(entry.source)
        for entry in plan + duplicate_source_evidence
        if _local_artifact_path_key(entry.source)
        != _local_artifact_path_key(destination_dir / entry.destination_name)
    }
    inventory_by_path: dict[str, int] = {}

    def ignore_unbound_move_sidecar(artifact: Path) -> bool:
        artifact_key = _local_artifact_path_key(artifact)
        ignored = (
            artifact_key not in published_entries_by_destination
            and artifact_key not in removable_source_keys
            and _artifact_move_sidecar_destination_name(artifact.name)
            in planned_destination_names
        )
        if not ignored:
            inventory_by_path[artifact_key] = artifact.stat().st_size
        return ignored

    local_artifact_inventory(
        destination_dir,
        directory_description="recovery artifact directory",
        path_description="recovery artifact path",
        artifact_description="recovery artifact",
        ignore_file=ignore_unbound_move_sidecar,
    )

    for source_key in removable_source_keys:
        inventory_by_path.pop(source_key, None)

    for destination_key, entry in published_entries_by_destination.items():
        if (
            artifact_limits.max_file_bytes is not None
            and entry.size > artifact_limits.max_file_bytes
        ):
            raise ResourceLimitError(
                f"recovery artifact {entry.source} exceeded "
                f"max_file_bytes={artifact_limits.max_file_bytes}"
            )
        inventory_by_path[destination_key] = entry.size

    file_count = len(inventory_by_path)
    total_size = sum(inventory_by_path.values())
    check_artifact_count(count=file_count, limits=artifact_limits)
    check_artifact_total_size(total_size=total_size, limits=artifact_limits)
    return file_count, total_size


def _validate_recovery_artifact_move_plan_destinations(
    plan: tuple[_ArtifactMovePlanEntry, ...],
    destination_dir: Path,
) -> None:
    planned_destination_keys: set[str] = set()
    for entry in plan:
        destination = destination_dir / entry.destination_name
        _reject_existing_local_artifact_symlink_components(
            destination,
            "artifact destination",
        )
        _reject_local_artifact_symlink(destination, "artifact destination")
        _reject_existing_non_regular_artifact_destination(destination)
        destination_key = _local_artifact_path_key(destination)
        if destination_key in planned_destination_keys:
            raise ValueError(
                "recorded artifact move plan contains duplicate destination: "
                f"{entry.destination_name}"
            )
        planned_destination_keys.add(destination_key)


def _remaining_recovery_artifact_limits(
    artifact_limits: ArtifactLimits,
    *,
    consumed_files: int,
    consumed_bytes: int,
) -> ArtifactLimits:
    return ArtifactLimits(
        max_files=(
            None
            if artifact_limits.max_files is None
            else artifact_limits.max_files - consumed_files
        ),
        max_file_bytes=artifact_limits.max_file_bytes,
        max_total_bytes=(
            None
            if artifact_limits.max_total_bytes is None
            else artifact_limits.max_total_bytes - consumed_bytes
        ),
    )


def _complete_planned_artifact_move(
    plan: tuple[_ArtifactMovePlanEntry, ...],
    destination_dir: Path,
    *,
    overwrite: bool,
    deduplicate_only_destination_names: frozenset[str] = frozenset(),
    protected_paths: tuple[Path, ...] = (),
) -> tuple[Path, ...]:
    destination_dir = _prepare_artifact_destination_dir(destination_dir)
    planned_destination_names = {entry.destination_name for entry in plan}
    operation_protected_paths = (
        tuple(entry.source for entry in plan)
        + tuple(destination_dir / entry.destination_name for entry in plan)
        + protected_paths
    )
    if not deduplicate_only_destination_names <= planned_destination_names:
        raise ValueError("deduplicate-only artifact destination is not present in move plan")
    _preflight_artifact_move_paths(
        tuple(entry.source for entry in plan),
        tuple(destination_dir / entry.destination_name for entry in plan),
        protected_paths,
    )
    _preflight_artifact_move_sidecars(
        destination_dir,
        tuple(entry.destination_name for entry in plan),
        protected_paths=operation_protected_paths,
    )
    for entry in plan:
        if entry.destination_name not in deduplicate_only_destination_names:
            continue
        destination = destination_dir / entry.destination_name
        if not _artifact_matches_move_plan(entry.source, entry):
            raise ValueError(
                f"recorded artifact source changed before deduplication: {entry.source}"
            )
        if not _artifact_matches_move_plan(destination, entry):
            raise ValueError(
                "recorded direct-target artifact changed before deduplication: "
                f"{destination}"
            )
    move_sources: list[Path] = []
    move_entries: list[_ArtifactMovePlanEntry] = []
    move_destination_names: list[str] = []
    move_indices: list[int] = []
    moved_by_index: dict[int, Path] = {}
    for index, entry in enumerate(plan):
        destination = destination_dir / entry.destination_name
        if entry.destination_name in deduplicate_only_destination_names:
            moved_by_index[index] = destination
            continue
        if entry.source.exists():
            if destination.exists():
                if not _artifact_matches_move_plan(entry.source, entry):
                    raise ValueError(
                        f"recorded artifact source changed before move: {entry.source}"
                    )
                if _artifact_matches_move_plan(destination, entry):
                    moved_by_index[index] = destination
                    continue
            move_sources.append(entry.source)
            move_entries.append(entry)
            move_destination_names.append(entry.destination_name)
            move_indices.append(index)
            continue
        if _artifact_matches_move_plan(destination, entry):
            _cleanup_artifact_move_sidecars(
                destination_dir,
                (entry.destination_name,),
                protected_paths=operation_protected_paths,
            )
            moved_by_index[index] = destination
            continue
        raise FileNotFoundError(f"recorded artifact source is missing: {entry.source}")

    if move_sources:
        moved_paths = _atomic_move_files(
            tuple(move_sources),
            destination_dir,
            overwrite=overwrite,
            destination_names=tuple(move_destination_names),
            protected_paths=operation_protected_paths,
            move_plan=tuple(move_entries),
        )
        for index, moved_path in zip(move_indices, moved_paths, strict=True):
            moved_by_index[index] = moved_path
    if plan:
        _cleanup_artifact_move_sidecars(
            destination_dir,
            tuple(entry.destination_name for entry in plan),
            protected_paths=operation_protected_paths,
        )
    return tuple(moved_by_index[index] for index in range(len(plan)))


def complete_recorded_artifact_move(
    sources: tuple[Path, ...],
    destination_dir: Path,
    *,
    overwrite: bool,
    filename_suffix: str | None = None,
    destination_names: tuple[str, ...] | None = None,
) -> tuple[Path, ...]:
    return _complete_recorded_artifact_move(
        sources,
        destination_dir,
        overwrite=overwrite,
        filename_suffix=filename_suffix,
        destination_names=destination_names,
        protected_paths=(),
    )


def _complete_recorded_artifact_move(
    sources: tuple[Path, ...],
    destination_dir: Path,
    *,
    overwrite: bool,
    filename_suffix: str | None = None,
    destination_names: tuple[str, ...] | None = None,
    protected_paths: tuple[Path, ...],
) -> tuple[Path, ...]:
    destination_dir = _prepare_artifact_destination_dir(destination_dir)
    if destination_names is not None and len(destination_names) != len(sources):
        raise ValueError("destination_names length must match sources length")
    destinations = (
        [destination_dir / Path(name).name for name in destination_names]
        if destination_names is not None
        else [
            destination_dir / _recorded_artifact_destination_name(source.name, filename_suffix)
            for source in sources
        ]
    )
    duplicate_names = {
        destination.name
        for destination in destinations
        if sum(1 for candidate in destinations if candidate == destination) > 1
    }
    if duplicate_names:
        names = ", ".join(sorted(duplicate_names))
        raise FileExistsError(f"duplicate destination artifact names: {names}")

    _preflight_artifact_move_paths(sources, destinations, protected_paths)
    missing_sources = [source for source in sources if not source.exists()]
    if missing_sources:
        missing = ", ".join(str(path) for path in missing_sources)
        raise FileNotFoundError(f"recorded artifact source is missing: {missing}")
    _preflight_artifact_move_sidecars(
        destination_dir,
        tuple(destination.name for destination in destinations),
        protected_paths=tuple(sources) + tuple(destinations) + protected_paths,
    )

    removable_indexes: list[int] = []
    sources_to_move: list[tuple[int, Path, str]] = []
    for index, (source, destination) in enumerate(zip(sources, destinations, strict=True)):
        if source.exists() and destination.exists():
            if _same_file_contents(source, destination):
                removable_indexes.append(index)
            elif overwrite:
                sources_to_move.append((index, source, destination.name))
            else:
                raise FileExistsError(f"destination already exists: {destination}")
        elif source.exists():
            sources_to_move.append((index, source, destination.name))

    for index in removable_indexes:
        sources[index].unlink()

    existing_sources = tuple(source for _, source, _ in sources_to_move)
    existing_destination_names = tuple(destination_name for _, _, destination_name in sources_to_move)
    moved_paths = (
        tuple(
            _atomic_move_files(
                existing_sources,
                destination_dir,
                overwrite=overwrite,
                destination_names=existing_destination_names,
                protected_paths=tuple(sources) + tuple(destinations) + protected_paths,
            )
        )
        if existing_sources
        else ()
    )
    moved_by_index = {
        index: moved_path
        for (index, _, _), moved_path in zip(sources_to_move, moved_paths, strict=True)
    }
    moved_by_index.update({index: destinations[index] for index in removable_indexes})
    return tuple(moved_by_index[index] for index in range(len(sources)))


def _local_artifact_path_key(path: Path) -> str:
    return os.path.normcase(os.path.abspath(path))


def _guardian_temp_root_for_path(path: Path, state_dir: Path) -> Path | None:
    state_root = Path(os.path.abspath(state_dir))
    try:
        relative = Path(os.path.abspath(path)).relative_to(state_root)
    except ValueError:
        return None
    if not relative.parts:
        return None
    temp_root = state_root / relative.parts[0]
    if not temp_root.name.startswith("wirestride-guardian-"):
        return None
    return temp_root


def _remove_empty_guardian_temp_parents(path: Path, temp_root: Path) -> None:
    current = path
    while current != temp_root.parent:
        try:
            current.rmdir()
        except OSError:
            return
        if current == temp_root:
            return
        current = current.parent


def _cleanup_recovery_published_sources(
    plan: tuple[_ArtifactMovePlanEntry, ...],
    destination_dir: Path,
    *,
    duplicate_source_evidence: tuple[_ArtifactMovePlanEntry, ...] = (),
    state_dir: Path,
) -> None:
    destination_dir = _validate_artifact_destination_dir(destination_dir)
    cleanup_entries = plan + duplicate_source_evidence
    sources_to_remove: list[Path] = []
    cleanup_parent_sources: list[Path] = []
    source_keys: set[str] = set()
    for entry in cleanup_entries:
        source = entry.source
        destination = destination_dir / entry.destination_name
        source_key = _local_artifact_path_key(source)
        if source_key in source_keys:
            raise ValueError(
                f"recorded artifact cleanup contains duplicate source: {source}"
            )
        source_keys.add(source_key)
        if source_key == _local_artifact_path_key(destination):
            continue
        cleanup_parent_sources.append(source)
        _reject_existing_local_artifact_symlink_components(source, "artifact source")
        _reject_existing_local_artifact_symlink_components(
            destination,
            "artifact destination",
        )
        _reject_local_artifact_symlink(source, "artifact source")
        _reject_local_artifact_symlink(destination, "artifact destination")
        if not _artifact_matches_move_plan(destination, entry):
            raise ValueError(
                "recorded direct-target artifact changed before source cleanup: "
                f"{destination}"
            )
        if not source.exists():
            continue
        if not _artifact_matches_move_plan(source, entry):
            raise ValueError(
                f"recorded artifact source changed before cleanup: {source}"
            )
        sources_to_remove.append(source)

    for source in sources_to_remove:
        source.unlink()
    for source in cleanup_parent_sources:
        temp_root = _guardian_temp_root_for_path(source, state_dir)
        if temp_root is not None:
            _remove_empty_guardian_temp_parents(source.parent, temp_root)


def _normalize_recovery_artifact_sources(
    sources: tuple[Path, ...],
    destination_dir: Path,
    *,
    filename_suffix: str | None = None,
) -> tuple[tuple[Path, str], ...]:
    destination_dir = _validate_artifact_destination_dir(destination_dir)
    selected: list[tuple[Path, str]] = []
    fingerprints_by_destination: dict[str, set[tuple[int, str]]] = {}
    selected_sources_without_fingerprints: dict[str, Path] = {}
    selected_source_keys: set[str] = set()
    collision_cursors: dict[str, int] = {}
    reserved_destination_keys = {
        _local_artifact_path_key(Path(source)) for source in sources
    }
    direct_target_destination_keys: set[str] = set()
    direct_target_destination_binding_keys: set[str] = set()
    for source in sources:
        source = Path(source)
        destination = destination_dir / _recorded_artifact_destination_name(
            source.name,
            filename_suffix,
        )
        if _local_artifact_path_key(source) == _local_artifact_path_key(destination):
            direct_target_destination_keys.add(_local_artifact_path_key(destination))
    for source in sources:
        source = Path(source)
        destination_name = _recorded_artifact_destination_name(source.name, filename_suffix)
        destination = destination_dir / destination_name
        _reject_existing_local_artifact_symlink_components(source, "artifact source")
        _reject_local_artifact_symlink(source, "artifact source")
        _reject_local_artifact_symlink(destination, "artifact destination")
        source_key = _local_artifact_path_key(source)
        source_is_destination = source_key == _local_artifact_path_key(destination)
        if not source_is_destination:
            _reject_existing_non_regular_artifact_destination(destination)
        source_exists = source.exists()
        destination_exists = destination.exists()
        destination_key = _local_artifact_path_key(destination)
        if not source_exists or not source.is_file():
            raise FileNotFoundError(f"recorded artifact source is missing: {source}")
        if source_is_destination:
            if destination_exists:
                if not destination.is_file():
                    raise FileNotFoundError(f"recorded artifact source is missing: {source}")
                reserved_destination_keys.add(destination_key)
                continue
        if source_key in selected_source_keys:
            continue
        selected_fingerprints = fingerprints_by_destination.setdefault(destination_key, set())
        if (
            destination_key in direct_target_destination_keys
            and destination_key not in direct_target_destination_binding_keys
            and destination_exists
        ):
            if _same_file_contents(source, destination):
                source_fingerprint = (source.stat().st_size, _artifact_file_sha256(source))
                selected_fingerprints.add(source_fingerprint)
                selected.append((source, destination_name))
                selected_source_keys.add(source_key)
                direct_target_destination_binding_keys.add(destination_key)
                continue
        if not selected_fingerprints and destination_key not in reserved_destination_keys:
            selected_sources_without_fingerprints[destination_key] = source
            reserved_destination_keys.add(destination_key)
            selected.append((source, destination_name))
            selected_source_keys.add(source_key)
            continue
        selected_source = selected_sources_without_fingerprints.pop(destination_key, None)
        if selected_source is not None:
            selected_fingerprints.add(
                (selected_source.stat().st_size, _artifact_file_sha256(selected_source))
            )
        source_fingerprint = (source.stat().st_size, _artifact_file_sha256(source))
        if source_fingerprint in selected_fingerprints:
            continue
        collision_destination_name, collision_cursor = _next_recovery_destination_name(
            destination_dir,
            destination_name,
            reserved_destination_keys,
            start_index=collision_cursors.get(destination_key, 1),
        )
        collision_cursors[destination_key] = collision_cursor
        selected_fingerprints.add(source_fingerprint)
        collision_destination_key = _local_artifact_path_key(
            destination_dir / collision_destination_name
        )
        fingerprints_by_destination.setdefault(collision_destination_key, set()).add(
            source_fingerprint
        )
        selected.append((source, collision_destination_name))
        selected_source_keys.add(source_key)
    return tuple(selected)


def _next_recovery_destination_name(
    destination_dir: Path,
    destination_name: str,
    reserved_destination_keys: set[str],
    *,
    start_index: int,
) -> tuple[str, int]:
    index = start_index
    while True:
        candidate = f"{destination_name}.{index}"
        destination = destination_dir / candidate
        destination_key = _local_artifact_path_key(destination)
        if destination_key not in reserved_destination_keys and not destination.exists():
            reserved_destination_keys.add(destination_key)
            return candidate, index + 1
        index += 1


def _recorded_artifact_destination_name(source_name: str, filename_suffix: str | None) -> str:
    source_path = Path(source_name)
    if filename_suffix is None:
        return source_path.name
    suffixes = source_path.suffixes
    if len(suffixes) >= 2 and suffixes[-2:] == [".tar", ".gz"]:
        file_suffix = ".tar.gz"
        stem = source_path.name[: -len(file_suffix)]
    else:
        file_suffix = source_path.suffix
        stem = source_path.stem
    return f"{stem}-{filename_suffix}{file_suffix}"


def _prepare_artifact_destination_dir(destination_dir: str | os.PathLike[str]) -> Path:
    path = Path(destination_dir)
    path = _validate_artifact_destination_dir(path)
    path.mkdir(parents=True, exist_ok=True)
    _reject_local_artifact_symlink(path, "artifact destination directory")
    return path


def _validate_artifact_destination_dir(destination_dir: str | os.PathLike[str]) -> Path:
    path = Path(destination_dir)
    _reject_existing_local_artifact_symlink_components(path, "artifact destination directory")
    _reject_local_artifact_symlink(path, "artifact destination directory")
    return path


def _reject_local_artifact_symlink(path: Path, description: str) -> None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if stat.S_ISLNK(mode):
        raise PermissionError(f"refusing to use symlinked {description}: {path}")


def _reject_existing_non_regular_artifact_destination(path: Path) -> None:
    _reject_existing_non_regular_local_artifact_file(path, "artifact destination")


def _reject_existing_non_regular_local_artifact_file(path: Path, description: str) -> None:
    try:
        mode = path.lstat().st_mode
    except FileNotFoundError:
        return
    if not stat.S_ISREG(mode):
        raise ValueError(f"{description} is not a regular file: {path}")


def _reject_existing_local_artifact_symlink_components(path: Path, description: str) -> None:
    current = path.anchor
    components = path.parts[1:] if path.anchor else path.parts
    candidate = Path(current) if current else Path()
    for component in components:
        candidate = candidate / component
        if candidate.exists() or candidate.is_symlink():
            _reject_local_artifact_symlink(candidate, description)
        else:
            break


class SupervisionCoordinator:
    """Coordinates local journal writes and remote watchdog registration during start."""

    def __init__(
        self,
        *,
        policy: SupervisionPolicy,
        batch_id: str,
        remote_base_dir: str,
        recovery_targets: dict[str, RecoveryTarget] | None = None,
        artifact_limits: ArtifactLimits | None = None,
        transfer_limits: TransferLimits | None = None,
        _expected_controller_lease_clock_id: str | None = None,
    ) -> None:
        self.policy = policy
        self.batch_id = batch_id
        self.remote_base_dir = validate_remote_base_dir(remote_base_dir)
        self.recovery_targets = recovery_targets or {}
        self.artifact_limits = artifact_limits
        self.transfer_limits = transfer_limits
        self._expected_controller_lease_clock_id = (
            _expected_controller_lease_clock_id
        )
        self.owner_pid = os.getpid()
        self.owner_start_time = _require_current_process_start_time()
        self.journal = GuardianJournal(policy.state_dir)
        self._heartbeat_stop = Event()
        self._heartbeat_thread: Thread | None = None
        self._warnings: list[str] = []
        self._recovery_owned_planned_handles: set[tuple[str, str, str, str]] = set()

    @property
    def enabled(self) -> bool:
        return self.policy.enabled

    def add_warnings(self, warnings: list[str] | tuple[str, ...]) -> None:
        self._warnings.extend(str(warning) for warning in warnings)

    def start_status(self) -> SupervisionStartStatus:
        return SupervisionStartStatus(
            requested=self.policy.enabled,
            active=self.policy.enabled,
            local_guardian=self.policy.enabled,
            remote_watchdog=self._has_active_remote_watchdog_registration(),
            mode=self.policy.mode,
            warnings=tuple(self._warnings),
        )

    def _has_active_remote_watchdog_registration(self) -> bool:
        """Report confirmed protection, retaining fieldless legacy publications."""

        return any(
            _remote_watchdog_requires_terminal_group_proof(
                record.state,
                record.remote_registry,
            )
            and (
                record.remote_registry.get("remote_publish_confirmed") is True
                or (
                    "row_protocol" not in record.remote_registry
                    and "remote_publish_confirmed" not in record.remote_registry
                )
            )
            for record in self.journal.list_jobs(batch_id=self.batch_id)
        )

    @classmethod
    def create(
        cls,
        *,
        policy: SupervisionPolicy | None,
        batch_id: str,
        remote_base_dir: str,
        recovery_targets: dict[str, RecoveryTarget] | None = None,
        artifact_limits: ArtifactLimits | None = None,
        transfer_limits: TransferLimits | None = None,
        _expected_controller_lease_clock_id: str | None = None,
    ) -> SupervisionCoordinator | None:
        policy = _coerce_policy(policy)
        if not policy.enabled:
            return None
        return cls(
            policy=policy,
            batch_id=batch_id,
            remote_base_dir=remote_base_dir,
            recovery_targets=recovery_targets,
            artifact_limits=artifact_limits,
            transfer_limits=transfer_limits,
            _expected_controller_lease_clock_id=(
                _expected_controller_lease_clock_id
            ),
        )

    def _require_controller_lease_clock_snapshot(self) -> tuple[str, float]:
        snapshot = _strict_controller_lease_clock_snapshot()
        expected_clock_id = self._expected_controller_lease_clock_id
        if expected_clock_id is not None and snapshot[0] != expected_clock_id:
            raise _ControllerLeaseClockError(
                "verified controller lease clock changed after guardian readiness"
            )
        return snapshot

    def record_pending(
        self,
        *,
        requests: tuple[ExecutionRequest, ...],
        local_dir_names: dict[str, str],
    ) -> None:
        for request in requests:
            ensure_supervised_spec_supported(self.policy, request.spec)
            serialize_execution_request(request, include_secrets=True)
        recovery_root = self.journal.state_dir / "recovery" / self.batch_id
        for request in requests:
            target = self.recovery_targets.get(request.label)
            if target is None:
                target = RecoveryTarget(
                    label=request.label,
                    local_dir=recovery_root / local_dir_names[request.label],
                )
            try:
                target.local_dir.relative_to(recovery_root.resolve())
            except ValueError:
                if request.label not in self.recovery_targets:
                    raise
            self.journal.record_pending(
                batch_id=self.batch_id,
                label=request.label,
                request=request,
                recovery_target=target,
                owner_pid=self.owner_pid,
                owner_start_time=self.owner_start_time,
            )
        self.start_heartbeat()

    def start_heartbeat(self) -> None:
        if self._heartbeat_thread is not None:
            return
        interval = max(_MIN_SUPERVISION_HEARTBEAT_INTERVAL, float(self.policy.heartbeat_interval))

        def loop() -> None:
            heartbeat_warning_recorded = False
            while not self._heartbeat_stop.wait(interval):
                try:
                    self.journal.heartbeat(self.batch_id)
                except Exception as exc:  # noqa: BLE001 - heartbeat must retry after transient journal failures
                    if not heartbeat_warning_recorded:
                        self._warnings.append(f"owner heartbeat write failed; retrying: {exc}")
                        heartbeat_warning_recorded = True

        self._heartbeat_thread = Thread(target=loop, name=f"wirestride-guardian-heartbeat-{self.batch_id}", daemon=True)
        self._heartbeat_thread.start()

    def stop_heartbeat(self) -> None:
        self._heartbeat_stop.set()
        if self._heartbeat_thread is not None and self._heartbeat_thread is not current_thread():
            self._heartbeat_thread.join(timeout=1.0)

    def discard_labels(self, labels: tuple[str, ...] | list[str]) -> None:
        self.journal.delete_jobs(self.batch_id, labels)

    def _require_matching_start_record(
        self,
        record: GuardianJobRecord,
        entry: ExecutionHandle,
    ) -> dict[str, Any]:
        if record.state is not SupervisionState.RUNNING:
            raise RuntimeError("planned start is no longer in the running state")
        expected_snapshot = HandleSnapshot.from_execution_handle(entry)
        if record.snapshot is None or _snapshot_sha256(record.snapshot) != _snapshot_sha256(
            expected_snapshot
        ):
            raise RuntimeError("planned start does not match its durable supervision snapshot")
        registry = record.remote_registry
        if registry.get("job_id") != entry.job_handle.job_id:
            raise RuntimeError("planned start job id does not match its durable watchdog registry")
        if registry.get("remote_base_dir") != self.remote_base_dir:
            raise RuntimeError("planned start watchdog base directory changed")
        if registry.get("remote_workdir") != entry.job_handle.remote_workdir:
            raise RuntimeError("planned start workdir does not match its durable watchdog registry")
        if type(registry.get("start_confirmed")) is not bool:
            raise RuntimeError("planned start confirmation state is invalid")
        watchdog_enabled = registry.get("remote_watchdog_enabled")
        unregister_required = registry.get("remote_unregister_required")
        if type(watchdog_enabled) is not bool or type(unregister_required) is not bool:
            raise RuntimeError("planned start watchdog state is invalid")
        if watchdog_enabled:
            if unregister_required is not True or registry.get("status") != "running":
                raise RuntimeError("planned start watchdog registration is not active")
            RemoteWatchdog.validate_registry(registry)
            _terminal_group_verification_identity(record, entry)
        elif unregister_required:
            raise RuntimeError("disabled planned start cannot require watchdog unregister")
        return dict(registry)

    @staticmethod
    def _same_watchdog_generation(
        left: dict[str, Any],
        right: dict[str, Any],
    ) -> bool:
        try:
            left_registration_id = RemoteWatchdog._registration_id(left)
            right_registration_id = RemoteWatchdog._registration_id(right)
        except Exception:
            return False
        return (
            left.get("job_id") == right.get("job_id")
            and left_registration_id == right_registration_id
            and left.get("remote_base_dir") == right.get("remote_base_dir")
        )

    def _persist_registry_if_current(
        self,
        record: GuardianJobRecord,
        registry: dict[str, Any],
    ) -> bool:
        if record.snapshot is None:
            return False
        return self.journal.transition_if_current(
            record.batch_id,
            record.label,
            expected_state=record.state,
            expected_remote_registry=record.remote_registry,
            expected_snapshot=record.snapshot,
            state=record.state,
            remote_registry=registry,
        )

    def record_started(
        self,
        *,
        entry: ExecutionHandle,
        request: ExecutionRequest,
        session,
        start_confirmed: bool = True,
    ) -> bool:
        publication_controller_clock_id, _ = (
            self._require_controller_lease_clock_snapshot()
        )
        initial_registry = {
            "job_id": entry.job_handle.job_id,
            "remote_base_dir": self.remote_base_dir,
            "remote_workdir": entry.job_handle.remote_workdir,
            "status": "running",
            "start_confirmed": bool(start_confirmed),
            "remote_scan_interval": self.policy.remote_scan_interval,
            "remote_watchdog_enabled": False,
            "remote_unregister_required": False,
        }
        self._add_download_limits_to_registry(initial_registry)
        self.journal.record_running(
            batch_id=self.batch_id,
            entry=entry,
            remote_registry=initial_registry,
        )
        initial_record = self.journal.get_job(self.batch_id, entry.label)
        if initial_record is None:
            raise RuntimeError("planned start journal record disappeared")
        registry: dict[str, Any] | None = None
        durable_pre_exposure_record: GuardianJobRecord | None = None
        durable_exposure_record: GuardianJobRecord | None = None
        publication_dispatch = {"called": False}

        def require_publication_controller_clock() -> tuple[str, float]:
            snapshot = self._require_controller_lease_clock_snapshot()
            if snapshot[0] != publication_controller_clock_id:
                raise _ControllerLeaseClockError(
                    "verified controller lease clock changed during watchdog setup"
                )
            return snapshot

        class PublicationDispatchSession:
            def __init__(self, target) -> None:
                self._target = target
                # The durable attempted flag was committed immediately before
                # this first publication attempt; it is recovery ownership,
                # not evidence of an older remote mutation.
                self._wirestride_initial_precommitted_publication = True

            def __getattr__(self, name: str):
                return getattr(self._target, name)

            def _wirestride_mark_mutation_dispatch(self) -> None:
                publication_dispatch["called"] = True

        def same_durable_exposure(candidate: GuardianJobRecord) -> bool:
            if durable_exposure_record is None:
                return False
            if (
                candidate.state is not durable_exposure_record.state
                or candidate.snapshot != durable_exposure_record.snapshot
            ):
                return False
            candidate_registry = candidate.remote_registry
            expected_registry = durable_exposure_record.remote_registry
            if (
                candidate_registry.get("status") != "running"
                or candidate_registry.get("start_confirmed") is not bool(start_confirmed)
                or candidate_registry.get("remote_watchdog_enabled") is not True
                or candidate_registry.get("remote_unregister_required") is not True
                or candidate_registry.get("remote_publish_attempted") is not True
                or candidate_registry.get("remote_publish_refused") is True
                or not self._same_watchdog_generation(candidate_registry, expected_registry)
            ):
                return False
            confirmed = candidate_registry.get("remote_publish_confirmed")
            if confirmed is True:
                if _confirmed_remote_lease_metadata(candidate_registry) is None:
                    return False
            elif confirmed is False:
                if (
                    candidate_registry.get("lease_protocol_version")
                    != _WATCHDOG_LEASE_PROTOCOL_VERSION
                    or type(candidate_registry.get(_CONTROLLER_LEASE_CLOCK_ID_KEY))
                    is not str
                    or _valid_controller_lease_deadline(
                        candidate_registry.get(_CONTROLLER_LEASE_DEADLINE_KEY)
                    )
                    is None
                    or _SENSOR_LEASE_UNTIL_KEY in candidate_registry
                ):
                    return False
            elif confirmed is not None:
                return False
            try:
                RemoteWatchdog.validate_registry(candidate_registry)
                RemoteWatchdog._require_generation_admission_identity(
                    candidate_registry,
                    require_admitted=True,
                )
                RemoteWatchdog._require_generation_admission_identity(
                    expected_registry,
                    require_admitted=True,
                )
                candidate_bundle = RemoteWatchdog._validated_generation_stop_bundle(
                    candidate_registry
                )
                expected_bundle = RemoteWatchdog._validated_generation_stop_bundle(
                    expected_registry
                )
            except (KeyError, TypeError, ValueError):
                return False
            return (
                candidate_bundle == expected_bundle
                and candidate_registry.get("stop_bundle_protocol")
                == expected_registry.get("stop_bundle_protocol")
                and candidate_registry.get("stop_bundle_fingerprint")
                == expected_registry.get("stop_bundle_fingerprint")
            )

        def persist_never_dispatched(
            observed_registry: dict[str, Any],
            *,
            cause: BaseException,
        ) -> GuardianJobRecord:
            if durable_exposure_record is None or durable_exposure_record.snapshot is None:
                raise RuntimeError("watchdog exposure has no durable planned-start snapshot") from cause
            snapshot_digest = _snapshot_sha256(durable_exposure_record.snapshot)
            marker = {
                "registration_id": durable_exposure_record.remote_registry["registration_id"],
                "snapshot_sha256": snapshot_digest,
            }
            for _ in range(32):
                fresh = self.journal.get_job(self.batch_id, entry.label)
                if not same_durable_exposure(fresh):
                    raise RuntimeError(
                        "watchdog exposure changed before never-dispatched proof was committed"
                    ) from cause
                existing_marker = _never_dispatched_marker(fresh.remote_registry)
                if existing_marker is not None:
                    if existing_marker == (marker["registration_id"], snapshot_digest):
                        return fresh
                    raise RuntimeError(
                        "watchdog exposure has a conflicting never-dispatched proof"
                    ) from cause
                fenced_registry = dict(fresh.remote_registry)
                fenced_registry.pop("remote_publish_refused", None)
                observed_confirmed = observed_registry.get("remote_publish_confirmed")
                if observed_confirmed is True:
                    if _confirmed_remote_lease_metadata(observed_registry) is None:
                        raise RuntimeError(
                            "watchdog confirmed lease metadata is not canonical while fencing publication"
                        ) from cause
                elif observed_confirmed is False:
                    if (
                        observed_registry.get("lease_protocol_version")
                        != _WATCHDOG_LEASE_PROTOCOL_VERSION
                        or type(observed_registry.get(_CONTROLLER_LEASE_CLOCK_ID_KEY))
                        is not str
                        or _valid_controller_lease_deadline(
                            observed_registry.get(_CONTROLLER_LEASE_DEADLINE_KEY)
                        )
                        is None
                        or _SENSOR_LEASE_UNTIL_KEY in observed_registry
                    ):
                        raise RuntimeError(
                            "watchdog unconfirmed lease metadata is not canonical while fencing publication"
                        ) from cause
                elif observed_confirmed is not None or publication_dispatch["called"]:
                    raise RuntimeError(
                        "watchdog publication confirmation is missing while fencing publication"
                    ) from cause
                if _confirmed_remote_lease_metadata(fenced_registry) is None:
                    for field_name in (
                        "lease_protocol_version",
                        _SENSOR_LEASE_UNTIL_KEY,
                        _CONTROLLER_LEASE_CLOCK_ID_KEY,
                        _CONTROLLER_LEASE_DEADLINE_KEY,
                        "remote_publish_confirmed",
                    ):
                        if field_name in observed_registry:
                            fenced_registry[field_name] = observed_registry[field_name]
                        else:
                            fenced_registry.pop(field_name, None)
                fenced_registry.pop("lease_until", None)
                fenced_registry.pop(_LEGACY_CONTROLLER_LEASE_DEADLINE_KEY, None)
                fenced_registry[_RUNNER_START_NEVER_DISPATCHED_KEY] = marker
                if self._persist_registry_if_current(fresh, fenced_registry):
                    return replace(fresh, remote_registry=fenced_registry)
            raise RuntimeError(
                "watchdog exposure kept changing before never-dispatched proof was committed"
            ) from cause

        def accept_fresher_successful_exposure(
            *,
            require_local_lease: bool,
        ) -> GuardianJobRecord | None:
            if registry is None:
                return None
            try:
                fresh = self.journal.get_job(self.batch_id, entry.label)
                marker = _never_dispatched_marker(fresh.remote_registry)
                controller_clock_id, controller_now = require_publication_controller_clock()
            except (KeyError, TypeError, ValueError, RemoteStateError):
                return None
            fresh_metadata = _confirmed_remote_lease_metadata(
                fresh.remote_registry,
                controller_clock_id=controller_clock_id,
            )
            if fresh_metadata is None:
                return None
            fresh_lease, fresh_deadline = fresh_metadata
            if (
                not same_durable_exposure(fresh)
                or marker is not None
                or "remote_publish_refused" in fresh.remote_registry
                or fresh_deadline <= controller_now
            ):
                return None
            if require_local_lease:
                expected_metadata = _confirmed_remote_lease_metadata(
                    registry,
                    controller_clock_id=controller_clock_id,
                )
                if expected_metadata is None or fresh_lease < expected_metadata[0]:
                    return None
            return fresh

        try:
            registry = RemoteWatchdog.build_registry(
                entry.job_handle,
                spec=request.spec,
                remote_base_dir=self.remote_base_dir,
                remote_lease=self.policy.remote_lease,
            )
            self._add_download_limits_to_registry(registry)
            registry["remote_scan_interval"] = self.policy.remote_scan_interval
            registry["start_confirmed"] = bool(start_confirmed)
            registry["remote_watchdog_enabled"] = False
            registry["remote_unregister_required"] = False
            if not all(hasattr(session, name) for name in ("mkdir", "upload_text", "exec")):
                raise UnsupportedSupervisionError("remote session cannot manage watchdog files")
            RemoteWatchdog._publish_registry(
                None,
                registry,
                create_only=not start_confirmed,
                _validate_only=True,
                _expected_controller_clock_id=publication_controller_clock_id,
            )
            require_publication_controller_clock()
            RemoteWatchdog._admit_generation(None, registry, _validate_only=True)
            if not self._persist_registry_if_current(initial_record, registry):
                raise RuntimeError(
                    "planned start changed before its watchdog bundle was durably prepared"
                )
            durable_pre_exposure_record = replace(
                initial_record,
                remote_registry=dict(registry),
            )
            if start_confirmed:
                host_boot_id = RemoteWatchdog.verify_dedicated_process_group(
                    session,
                    pid_path=entry.job_handle.pid_path,
                    identity_path=(
                        entry.job_handle.identity_path
                        or f"{entry.job_handle.remote_workdir}/job.identity"
                    ),
                    exit_path=entry.job_handle.exit_path,
                    identity_token_digest=hashlib.sha256(
                        entry.job_handle.job_token.encode("utf-8")
                    ).hexdigest(),
                )
                if host_boot_id:
                    verified_registry = dict(registry)
                    verified_registry[_HOST_BOOT_ID_REGISTRY_KEY] = host_boot_id
                    if not self._persist_registry_if_current(
                        durable_pre_exposure_record,
                        verified_registry,
                    ):
                        raise RuntimeError(
                            "planned start changed before its watchdog identity proof was committed"
                        )
                    registry.clear()
                    registry.update(verified_registry)
                    durable_pre_exposure_record = replace(
                        durable_pre_exposure_record,
                        remote_registry=dict(registry),
                    )
            require_publication_controller_clock()
            RemoteWatchdog.ensure_running(
                session,
                remote_base_dir=self.remote_base_dir,
                scan_interval=self.policy.remote_scan_interval,
            )
            require_publication_controller_clock()
            RemoteWatchdog._admit_generation(session, registry)
            admitted_registry = dict(registry)
            if not self._persist_registry_if_current(
                durable_pre_exposure_record,
                admitted_registry,
            ):
                raise RuntimeError(
                    "planned start changed before generation admission was committed"
                )
            registry.clear()
            registry.update(admitted_registry)
            durable_pre_exposure_record = replace(
                durable_pre_exposure_record,
                remote_registry=dict(registry),
            )
            exposure_registry = dict(registry)
            exposure_registry["remote_watchdog_enabled"] = True
            exposure_registry["remote_unregister_required"] = True
            exposure_registry["remote_publish_attempted"] = True
            require_publication_controller_clock()
            if not self._persist_registry_if_current(
                durable_pre_exposure_record,
                exposure_registry,
            ):
                raise RuntimeError("planned start changed before watchdog exposure was committed")
            registry.clear()
            registry.update(exposure_registry)
            durable_exposure_record = replace(
                durable_pre_exposure_record,
                remote_registry=dict(registry),
            )
            require_publication_controller_clock()
            if not start_confirmed:
                self._claim_planned_handle_recovery(entry)
            publication_session = PublicationDispatchSession(session)
            if start_confirmed:
                call_with_optional_kwargs(
                    RemoteWatchdog.register_job,
                    publication_session,
                    registry,
                    optional_kwargs={
                        "_expected_controller_clock_id": publication_controller_clock_id
                    },
                )
            else:
                call_with_optional_kwargs(
                    RemoteWatchdog._register_planned_job,
                    publication_session,
                    registry,
                    optional_kwargs={
                        "_expected_controller_clock_id": publication_controller_clock_id
                    },
                )
            if not publication_dispatch["called"]:
                fresher = accept_fresher_successful_exposure(require_local_lease=False)
                if fresher is None:
                    raise RuntimeError(
                        "watchdog publication returned without dispatching its remote mutation"
                    )
                registry.clear()
                registry.update(fresher.remote_registry)
        except Exception as exc:
            if isinstance(exc, _ControlledDrainRequiredError):
                raise
            if isinstance(exc, _ControllerLeaseClockError):
                if (
                    durable_exposure_record is not None
                    and durable_pre_exposure_record is not None
                    and not publication_dispatch["called"]
                ):
                    exposure_rolled_back = self._persist_registry_if_current(
                        durable_exposure_record,
                        dict(durable_pre_exposure_record.remote_registry),
                    )
                    if exposure_rolled_back and not start_confirmed:
                        self._recovery_owned_planned_handles.discard(
                            self._planned_handle_recovery_key(entry)
                        )
                raise
            planned_publication_fatal = not start_confirmed and isinstance(
                exc,
                (
                    _RemoteWatchdogPlannedLeaseExpiredError,
                    _RemoteWatchdogPlannedLeaseAcknowledgementError,
                    _RemoteWatchdogPlannedRefusalAcknowledgementError,
                ),
            )

            def persist_no_exposure(
                expected_record: GuardianJobRecord,
                *,
                cause: BaseException,
            ) -> None:
                local_only_registry = dict(expected_record.remote_registry)
                if (
                    registry is not None
                    and registry.get("remote_generation_admitted") is True
                ):
                    local_only_registry["remote_generation_admitted"] = True
                local_only_registry["remote_watchdog_enabled"] = False
                local_only_registry["remote_unregister_required"] = False
                local_only_registry.pop("remote_publish_attempted", None)
                local_only_registry.pop("remote_publish_refused", None)
                local_only_registry.pop(_RUNNER_START_NEVER_DISPATCHED_KEY, None)
                local_only_registry.pop("lease_protocol_version", None)
                local_only_registry.pop("lease_until", None)
                local_only_registry.pop(_SENSOR_LEASE_UNTIL_KEY, None)
                local_only_registry.pop(_CONTROLLER_LEASE_CLOCK_ID_KEY, None)
                local_only_registry.pop(_CONTROLLER_LEASE_DEADLINE_KEY, None)
                local_only_registry.pop(_LEGACY_CONTROLLER_LEASE_DEADLINE_KEY, None)
                local_only_registry.pop("remote_publish_confirmed", None)
                if not self._persist_registry_if_current(expected_record, local_only_registry):
                    raise RuntimeError(
                        "planned start changed before watchdog fallback was committed"
                    ) from cause
            definitive_refusal = (
                registry is not None
                and registry.get("remote_publish_attempted") is False
                and registry.get("remote_publish_refused") is True
            )
            if (
                durable_exposure_record is not None
                and definitive_refusal
                and registry is not None
            ):
                refusal_registry = dict(durable_exposure_record.remote_registry)
                registry.clear()
                registry.update(refusal_registry)

            if (
                durable_exposure_record is not None
                and not definitive_refusal
                and not planned_publication_fatal
                and not publication_dispatch["called"]
            ):
                fresher = accept_fresher_successful_exposure(require_local_lease=False)
                if fresher is not None and registry is not None:
                    registry.clear()
                    registry.update(fresher.remote_registry)
                    return True
            if (
                durable_exposure_record is not None
                and not publication_dispatch["called"]
                and start_confirmed
            ):
                raise

            if registry is not None and registry.get("remote_publish_attempted") is True:
                registry["remote_watchdog_enabled"] = True
                registry["remote_unregister_required"] = True
                if not start_confirmed:
                    self._claim_planned_handle_recovery(entry)
                    fenced_record = persist_never_dispatched(registry, cause=exc)
                    registry.clear()
                    registry.update(fenced_record.remote_registry)
                    raise
                if definitive_refusal:
                    raise
                if durable_exposure_record is None:
                    raise RuntimeError(
                        "watchdog exposure changed before its failure state was committed"
                    ) from exc
                if not self._persist_registry_if_current(durable_exposure_record, registry):
                    raise RuntimeError(
                        "watchdog exposure changed before its failure state was committed"
                    ) from exc
                raise
            if not start_confirmed and isinstance(
                exc,
                (
                    _RemoteWatchdogStoppedError,
                    _RemoteWatchdogRegistrationConflictError,
                    _RemoteWatchdogPlannedLeaseExpiredError,
                    _RemoteWatchdogPlannedLeaseAcknowledgementError,
                    _RemoteWatchdogPlannedRefusalAcknowledgementError,
                ),
            ):
                raise
            if self.policy.mode != "best_effort":
                raise
            self._warnings.append(f"remote watchdog disabled for {entry.label}: {exc}")
            if durable_exposure_record is not None:
                raise RuntimeError(
                    "ambiguous watchdog exposure cannot be downgraded to local-only"
                ) from exc
            persist_no_exposure(
                durable_pre_exposure_record or initial_record,
                cause=exc,
            )
            return False
        if durable_exposure_record is None:
            raise RuntimeError("watchdog exposure disappeared before its lease was committed")
        if not self._persist_registry_if_current(durable_exposure_record, registry):
            fresher = accept_fresher_successful_exposure(require_local_lease=True)
            if fresher is not None:
                registry.clear()
                registry.update(fresher.remote_registry)
                return True
            if not start_confirmed:
                self._claim_planned_handle_recovery(entry)
                persist_never_dispatched(
                    registry,
                    cause=RuntimeError("watchdog exposure lease commit lost its journal CAS"),
                )
            raise RuntimeError("watchdog exposure changed before its lease was committed")
        return True

    @staticmethod
    def _planned_handle_recovery_key(entry: ExecutionHandle) -> tuple[str, str, str, str]:
        handle = entry.job_handle
        return (entry.label, handle.job_id, handle.job_token, handle.remote_workdir)

    def _claim_planned_handle_recovery(self, entry: ExecutionHandle) -> None:
        self._recovery_owned_planned_handles.add(self._planned_handle_recovery_key(entry))

    def _owns_planned_handle_recovery(self, entry: ExecutionHandle) -> bool:
        """Return whether remote publication made this planned handle recovery-owned."""

        return self._planned_handle_recovery_key(entry) in self._recovery_owned_planned_handles

    def _has_fenced_never_dispatched_start(self, entry: ExecutionHandle) -> bool:
        """Return whether exact never-dispatched proof is durably fenced."""

        try:
            record = self.journal.get_job(self.batch_id, entry.label)
        except KeyError:
            return False
        return _never_dispatched_registration_state(record, entry) == "fenced"

    def mark_planned_start_never_dispatched(self, entry: ExecutionHandle) -> None:
        """Persist proof that a recovery-owned planned start was never dispatched."""

        if not self._owns_planned_handle_recovery(entry):
            raise RuntimeError("planned handle is not owned by supervision recovery")
        record = self.journal.get_job(self.batch_id, entry.label)
        if record.state is not SupervisionState.RUNNING or record.snapshot is None:
            raise RuntimeError("planned handle has no current running supervision snapshot")
        registry = dict(record.remote_registry)
        if _never_dispatched_marker(registry) is not None:
            if _never_dispatched_registration_state(record, entry) not in ("active", "fenced"):
                raise RuntimeError("planned handle never-dispatched marker is invalid")
            return
        registration_id = registry.get("registration_id")
        if (
            type(registration_id) is not str
            or len(registration_id) != 32
            or any(character not in "0123456789abcdef" for character in registration_id)
        ):
            raise RuntimeError("planned handle has no durable watchdog registration generation")
        if (
            registry.get("start_confirmed") is not False
            or registry.get("remote_publish_attempted") is not True
            or registry.get("remote_publish_refused") is True
            or registry.get("remote_watchdog_enabled") is not True
            or registry.get("remote_unregister_required") is not True
        ):
            raise RuntimeError("planned handle has no ambiguous active watchdog publication")
        snapshot = HandleSnapshot.from_execution_handle(entry)
        if _snapshot_sha256(record.snapshot) != _snapshot_sha256(snapshot):
            raise RuntimeError("planned handle does not match its durable supervision snapshot")
        registry[_RUNNER_START_NEVER_DISPATCHED_KEY] = {
            "registration_id": registration_id,
            "snapshot_sha256": _snapshot_sha256(snapshot),
        }
        candidate = replace(record, remote_registry=registry)
        if _never_dispatched_registration_state(candidate, entry) != "active":
            raise RuntimeError("planned handle never-dispatched marker is invalid")
        if not self.journal.transition_if_current(
            record.batch_id,
            record.label,
            expected_state=record.state,
            expected_remote_registry=record.remote_registry,
            expected_snapshot=record.snapshot,
            state=record.state,
            remote_registry=registry,
        ):
            raise RuntimeError("supervision record changed while recording pre-dispatch failure")
        current = self.journal.get_job(record.batch_id, record.label)
        if _never_dispatched_registration_state(current, entry) not in ("active", "fenced"):
            raise RuntimeError("pre-dispatch failure proof was not durably recorded")

    def _add_download_limits_to_registry(self, registry: dict[str, Any]) -> None:
        artifact_limits_payload = _serialize_artifact_limits(self.artifact_limits)
        if artifact_limits_payload is not None:
            registry[_ARTIFACT_LIMITS_REGISTRY_KEY] = artifact_limits_payload
        transfer_limits_payload = _serialize_transfer_limits(self.transfer_limits)
        if transfer_limits_payload is not None:
            registry[_TRANSFER_LIMITS_REGISTRY_KEY] = transfer_limits_payload

    def mark_start_confirmed(self, entry: ExecutionHandle, *, session) -> None:
        try:
            record = self.journal.get_job(self.batch_id, entry.label)
        except KeyError as exc:
            raise RuntimeError("planned start has no durable supervision record") from exc
        registry = self._require_matching_start_record(record, entry)
        if registry["start_confirmed"] is True:
            return
        if registry["remote_watchdog_enabled"] is not True:
            local_only_registry = dict(registry)
            local_only_registry["start_confirmed"] = True
            if self._persist_registry_if_current(record, local_only_registry):
                return
            current = self.journal.get_job(record.batch_id, record.label)
            current_registry = self._require_matching_start_record(current, entry)
            if current_registry["start_confirmed"] is True:
                return
            raise RuntimeError("supervision record changed while confirming local-only start")

        activation_controller_clock_id, _ = (
            self._require_controller_lease_clock_snapshot()
        )
        initial_registry = dict(registry)
        try:
            host_boot_id = RemoteWatchdog.verify_dedicated_process_group(
                session,
                pid_path=entry.job_handle.pid_path,
                identity_path=(
                    entry.job_handle.identity_path
                    or f"{entry.job_handle.remote_workdir}/job.identity"
                ),
                exit_path=entry.job_handle.exit_path,
                identity_token_digest=hashlib.sha256(
                    entry.job_handle.job_token.encode("utf-8")
                ).hexdigest(),
            )
        except Exception as exc:
            if self.policy.mode != "best_effort":
                raise
            current = self.journal.get_job(record.batch_id, record.label)
            current_registry = self._require_matching_start_record(current, entry)
            if current_registry["start_confirmed"] is True and self._same_watchdog_generation(
                current_registry,
                initial_registry,
            ):
                return
            if (
                current_registry["start_confirmed"] is not False
                or not self._same_watchdog_generation(current_registry, initial_registry)
            ):
                raise RuntimeError(
                    "supervision record changed while verifying the planned process group"
                ) from exc
            try:
                RemoteWatchdog._unregister_active_generation(session, current_registry)
            except Exception as unregister_exc:
                raise RuntimeError(
                    "remote watchdog process-group verification failed and its lease "
                    "could not be unregistered"
                ) from unregister_exc
            disabled_registry = dict(current_registry)
            disabled_registry["remote_watchdog_enabled"] = False
            disabled_registry["remote_unregister_required"] = False
            disabled_registry["start_confirmed"] = True
            if not self._persist_registry_if_current(current, disabled_registry):
                raise RuntimeError(
                    "supervision record changed while disabling an unverified planned start"
                ) from exc
            self._warnings.append(f"remote watchdog disabled for {entry.label}: {exc}")
            return

        current = self.journal.get_job(record.batch_id, record.label)
        current_registry = self._require_matching_start_record(current, entry)
        if current_registry["start_confirmed"] is True:
            if self._same_watchdog_generation(current_registry, initial_registry):
                return
            raise RuntimeError("planned start watchdog generation changed during group proof")
        if (
            current_registry["remote_watchdog_enabled"] is not True
            or current_registry["remote_unregister_required"] is not True
            or not self._same_watchdog_generation(current_registry, initial_registry)
        ):
            raise RuntimeError("planned start watchdog state or generation changed during group proof")

        activated_registry = dict(current_registry)
        try:
            call_with_optional_kwargs(
                RemoteWatchdog.register_job,
                session,
                activated_registry,
                optional_kwargs={
                    "_expected_controller_clock_id": activation_controller_clock_id
                },
            )
        except Exception:
            if (
                activated_registry.get("remote_publish_attempted") is True
                and activated_registry.get("remote_publish_refused") is not True
            ):
                activated_registry["start_confirmed"] = False
                if not self._persist_registry_if_current(current, activated_registry):
                    try:
                        latest = self.journal.get_job(record.batch_id, record.label)
                        latest_registry = self._require_matching_start_record(latest, entry)
                    except (KeyError, RuntimeError):
                        latest = None
                        latest_registry = None
                    if (
                        latest is not None
                        and latest_registry is not None
                        and latest_registry["start_confirmed"] is False
                        and latest_registry["remote_watchdog_enabled"] is True
                        and latest_registry["remote_unregister_required"] is True
                        and self._same_watchdog_generation(
                            latest_registry,
                            activated_registry,
                        )
                    ):
                        self._persist_registry_if_current(latest, activated_registry)
            raise

        if host_boot_id:
            activated_registry[_HOST_BOOT_ID_REGISTRY_KEY] = host_boot_id
        activated_registry["start_confirmed"] = True
        if self._persist_registry_if_current(current, activated_registry):
            return

        try:
            latest = self.journal.get_job(record.batch_id, record.label)
        except KeyError:
            RemoteWatchdog.unregister_job(session, activated_registry)
            raise RuntimeError("supervision record disappeared while confirming start") from None
        try:
            latest_registry = self._require_matching_start_record(latest, entry)
        except RuntimeError as exc:
            if not LocalGuardianService._record_keeps_watchdog_registration(
                latest,
                activated_registry,
            ):
                RemoteWatchdog.unregister_job(session, activated_registry)
            raise RuntimeError("supervision record changed while confirming start") from exc
        if latest_registry["start_confirmed"] is True and self._same_watchdog_generation(
            latest_registry,
            activated_registry,
        ):
            return
        if (
            latest_registry["start_confirmed"] is False
            and latest_registry["remote_watchdog_enabled"] is True
            and latest_registry["remote_unregister_required"] is True
            and self._same_watchdog_generation(latest_registry, activated_registry)
        ):
            retry_registry = dict(activated_registry)
            try:
                latest_lease_until = int(latest_registry.get(_SENSOR_LEASE_UNTIL_KEY, 0))
                activated_lease_until = int(
                    activated_registry.get(_SENSOR_LEASE_UNTIL_KEY, 0)
                )
            except (TypeError, ValueError, OverflowError):
                latest_lease_until = 0
                activated_lease_until = 0
            if latest_lease_until > activated_lease_until:
                retry_registry = dict(latest_registry)
                if host_boot_id:
                    retry_registry[_HOST_BOOT_ID_REGISTRY_KEY] = host_boot_id
                retry_registry["start_confirmed"] = True
            if self._persist_registry_if_current(latest, retry_registry):
                return

        try:
            final_record = self.journal.get_job(record.batch_id, record.label)
        except KeyError:
            final_record = None
        if final_record is None or not LocalGuardianService._record_keeps_watchdog_registration(
            final_record,
            activated_registry,
        ):
            RemoteWatchdog.unregister_job(session, activated_registry)
        raise RuntimeError("supervision record changed while confirming start")

    def verify_terminal_group_for_cleanup(self, entry: ExecutionHandle, *, session) -> bool:
        """Require a terminal group; return true for a reboot-lost workdir."""

        try:
            record = self.journal.get_job(self.batch_id, entry.label)
        except KeyError:
            return False
        registry = record.remote_registry
        never_dispatched_state = _never_dispatched_registration_state(record, entry)
        if never_dispatched_state is not None:
            if never_dispatched_state == "active":
                fenced_registry = dict(registry)
                if not self._unregister_remote_registry(
                    record,
                    fenced_registry,
                    session=session,
                    strict_cancellation=True,
                ):
                    raise RuntimeError("never-dispatched watchdog registration could not be unregistered")
                fenced_registry["remote_watchdog_enabled"] = False
                fenced_registry["remote_unregister_required"] = False
                if record.snapshot is None or not self.journal.transition_if_current(
                    record.batch_id,
                    record.label,
                    expected_state=record.state,
                    expected_remote_registry=record.remote_registry,
                    expected_snapshot=record.snapshot,
                    state=record.state,
                    remote_registry=fenced_registry,
                ):
                    raise RuntimeError(
                        "supervision record changed while fencing never-dispatched registration"
                    )
                record = self.journal.get_job(record.batch_id, record.label)
                if _never_dispatched_registration_state(record, entry) != "fenced":
                    raise RuntimeError("never-dispatched watchdog fence was not durably recorded")
            return False
        if not _remote_watchdog_requires_terminal_group_proof(record.state, registry):
            return False
        terminal_group_verified = registry.get(_TERMINAL_GROUP_VERIFIED_KEY) is True
        expected_host_boot_id = _registry_host_boot_id(registry)
        refresh_cached_terminal_for_reboot = (
            terminal_group_verified
            and expected_host_boot_id is not None
            and registry.get(_HOST_REBOOT_VERIFIED_KEY) is not True
        )
        if terminal_group_verified and not refresh_cached_terminal_for_reboot:
            return (
                expected_host_boot_id is not None
                and registry.get(_HOST_REBOOT_VERIFIED_KEY) is True
                and registry.get(_REMOTE_WORKDIR_LOST_AFTER_REBOOT_KEY) is True
            )
        if session is None:
            from wirestride.route import RouteConnector
            from wirestride.session import RemoteSession

            request = deserialize_execution_request(record.request_payload)
            with RemoteSession(RouteConnector(request.route).connect()) as remote_session:
                return self.verify_terminal_group_for_cleanup(entry, session=remote_session)
        if refresh_cached_terminal_for_reboot:
            assert expected_host_boot_id is not None
            if not RemoteWatchdog.host_rebooted_since(session, expected_host_boot_id):
                return False
        pid_path, identity_path, exit_path, identity_token_digest = (
            _terminal_group_verification_identity(record, entry)
        )
        host_reboot_verified = RemoteWatchdog.verify_dedicated_process_group(
            session,
            pid_path=pid_path,
            identity_path=identity_path,
            exit_path=exit_path,
            identity_token_digest=identity_token_digest,
            terminal_only=True,
            expected_host_boot_id=expected_host_boot_id,
        )
        remote_workdir_lost = bool(
            host_reboot_verified
            and _remote_path_is_absent(session, entry.job_handle.remote_workdir)
        )
        verified_registry = dict(registry)
        verified_registry[_TERMINAL_GROUP_VERIFIED_KEY] = True
        if host_reboot_verified:
            verified_registry[_HOST_REBOOT_VERIFIED_KEY] = True
        if remote_workdir_lost:
            verified_registry[_REMOTE_WORKDIR_LOST_AFTER_REBOOT_KEY] = True
        if not self.journal.transition_if_current(
            record.batch_id,
            record.label,
            expected_state=record.state,
            expected_remote_registry=record.remote_registry,
            state=record.state,
            remote_registry=verified_registry,
        ):
            raise RuntimeError("supervision record changed while recording terminal group proof")
        return remote_workdir_lost

    def mark_collected(self, entry: ExecutionHandle, *, session=None) -> bool:
        self.verify_terminal_group_for_cleanup(entry, session=session)
        try:
            record = self.journal.get_job(self.batch_id, entry.label)
        except KeyError:
            return True
        registry = dict(record.remote_registry)
        if registry:
            registry["status"] = "collected"
            if registry.get("remote_unregister_required", True) and not self._unregister_remote_registry(
                record,
                registry,
                session=session,
            ):
                self.journal.transition(
                    self.batch_id,
                    entry.label,
                    SupervisionState.CLEANUP_FAILED,
                    remote_registry=dict(record.remote_registry),
                    error="remote watchdog unregister failed",
                )
                return False
            registry["remote_unregister_required"] = False
            registry.pop(_RUNNER_START_NEVER_DISPATCHED_KEY, None)
        self.journal.transition(
            self.batch_id,
            entry.label,
            SupervisionState.COLLECTED,
            remote_registry=registry,
        )
        return True

    def record_artifact_sources(
        self,
        entry: ExecutionHandle,
        *,
        downloaded_artifacts: dict[str, tuple[Path, ...]],
        source_key: str = "artifact_sources",
    ) -> None:
        artifact_sources = [
            str(path.resolve())
            for paths in downloaded_artifacts.values()
            for path in paths
        ]
        if not artifact_sources:
            return
        try:
            record = self.journal.get_job(self.batch_id, entry.label)
        except KeyError:
            return
        if (
            source_key == "artifact_sources"
            and _remote_watchdog_requires_terminal_group_proof(
                record.state,
                record.remote_registry,
            )
            and record.remote_registry.get(_TERMINAL_GROUP_VERIFIED_KEY) is not True
        ):
            raise RuntimeError(
                "remote process group must be terminally verified before recording final artifacts"
            )
        registry = dict(record.remote_registry)
        existing_sources = [
            str(path)
            for path in registry.get(source_key, ())
        ]
        registry[source_key] = existing_sources + [
            path for path in artifact_sources if path not in existing_sources
        ]
        registry["artifacts_moved"] = False
        updated = self.journal.transition_if_current(
            record.batch_id,
            record.label,
            expected_state=record.state,
            expected_remote_registry=record.remote_registry,
            state=record.state,
            remote_registry=registry,
        )
        if not updated:
            raise RuntimeError("supervision record changed while recording artifact sources")

    def mark_cleanup_failed(self, entry: ExecutionHandle, *, error: str) -> None:
        try:
            self.journal.transition(
                self.batch_id,
                entry.label,
                SupervisionState.CLEANUP_FAILED,
                error=error,
            )
        except KeyError:
            return

    def retire_labels(self, labels: tuple[str, ...] | list[str]) -> None:
        for label in labels:
            try:
                record = self.journal.get_job(self.batch_id, label)
                registry = dict(record.remote_registry)
                if record.state is not SupervisionState.COLLECTED and registry:
                    registry["status"] = "collected"
                    if registry.get("remote_unregister_required", True) and not self._unregister_remote_registry(
                        record,
                        registry,
                    ):
                        self.journal.transition(
                            self.batch_id,
                            label,
                            SupervisionState.CLEANUP_FAILED,
                            remote_registry=dict(record.remote_registry),
                            error="remote watchdog unregister failed",
                        )
                        continue
                    registry["remote_unregister_required"] = False
                self.journal.transition(
                    self.batch_id,
                    label,
                    SupervisionState.COLLECTED,
                    remote_registry=registry if registry else None,
                )
            except KeyError:
                continue

    def _retire_pending_start_labels(
        self,
        labels: tuple[str, ...] | list[str],
    ) -> dict[str, str]:
        """Retire only empty pending-start rows after remote cleanup completed."""

        failures: dict[str, str] = {}
        for label in labels:
            try:
                retired = self.journal.transition_if_current(
                    self.batch_id,
                    label,
                    expected_state=SupervisionState.PENDING_START,
                    expected_remote_registry={},
                    expected_snapshot_absent=True,
                    state=SupervisionState.COLLECTED,
                )
                if retired:
                    continue
                try:
                    record = self.journal.get_job(self.batch_id, label)
                except KeyError:
                    continue
                if record.state is SupervisionState.COLLECTED:
                    continue
                failures[label] = "supervision record is no longer an empty pending start"
            except Exception as exc:
                failures[label] = str(exc)
        return failures

    @staticmethod
    def _unregister_remote_registry(
        record: GuardianJobRecord,
        registry: dict[str, Any],
        *,
        session=None,
        strict_cancellation: bool = False,
    ) -> bool:
        try:
            RemoteWatchdog._require_current_mutation_row_protocol(registry)
            if strict_cancellation:
                def unregister(remote_session) -> None:
                    RemoteWatchdog._unregister_active_generation(
                        remote_session,
                        registry,
                        allow_absent_generation=True,
                    )
            else:
                def unregister(remote_session) -> None:
                    RemoteWatchdog.unregister_job(
                        remote_session,
                        registry,
                    )
            if session is not None:
                unregister(session)
                return True
            from wirestride.route import RouteConnector
            from wirestride.session import RemoteSession

            request = deserialize_execution_request(record.request_payload)
            with RemoteSession(RouteConnector(request.route).connect()) as remote_session:
                unregister(remote_session)
            return True
        except Exception:
            return False


class _GuardianRecoveryCollectionGate:
    """Bridge guardian recovery proof into BatchRunner's pre-collect gate."""

    def __init__(
        self,
        service: LocalGuardianService,
        record: GuardianJobRecord,
        entry: ExecutionHandle,
    ) -> None:
        self.service = service
        self.record = record
        self.entry = entry

    def verify_terminal_group_for_cleanup(self, entry: ExecutionHandle, *, session) -> bool:
        del session
        if entry != self.entry:
            raise ResumeContextError("guardian recovery collection entry changed")
        self.record = self.service._verify_terminal_group_for_recovery(
            self.record,
            self.entry,
        )
        registry = self.record.remote_registry
        return (
            registry.get(_TERMINAL_GROUP_VERIFIED_KEY) is True
            and registry.get(_HOST_REBOOT_VERIFIED_KEY) is True
            and registry.get(_REMOTE_WORKDIR_LOST_AFTER_REBOOT_KEY) is True
        )

    def record_artifact_sources(self, *args, **kwargs) -> None:
        # Guardian recovery journals sources with its recovery-claim CAS after
        # BatchRunner returns, so the coordinator-style hook must not race it.
        del args, kwargs

    def mark_cleanup_failed(self, *args, **kwargs) -> None:
        # LocalGuardianService records the BatchResult failure against the
        # recovery claim after stop_and_collect returns.
        del args, kwargs

    def mark_collected(self, *args, **kwargs) -> bool:
        # Guardian finalizes and unregisters only after the local move and
        # cleanup journal transitions complete.
        del args, kwargs
        return True

    def stop_heartbeat(self) -> None:
        return


class LocalGuardianService:
    """Local recovery service used by the guardian CLI and tests."""

    def __init__(
        self,
        state_dir: str | os.PathLike[str] | None = None,
        *,
        owner_timeout: float = 10.0,
        lease_poll_interval: float = _DEFAULT_GUARDIAN_LEASE_POLL_INTERVAL,
        _strict_clock: bool = False,
        _lease_renewal_enabled: bool = True,
        _startup_lease_clock_snapshot: tuple[str, float] | None = None,
    ) -> None:
        self._strict_clock = _strict_clock
        self._lease_renewal_enabled = _lease_renewal_enabled
        if _startup_lease_clock_snapshot is None:
            initial_lease_clock_snapshot = self._service_lease_clock_snapshot()
        else:
            initial_lease_clock_snapshot = _startup_lease_clock_snapshot
        initial_clock_id, initial_clock_value = initial_lease_clock_snapshot
        if (
            type(initial_clock_id) is not str
            or not initial_clock_id
            or any(ord(character) <= 32 or ord(character) == 127 for character in initial_clock_id)
            or type(initial_clock_value) not in (int, float)
            or not math.isfinite(float(initial_clock_value))
            or float(initial_clock_value) < 0.0
        ):
            raise _ControllerLeaseClockError(
                "guardian startup lease clock snapshot is unavailable or invalid"
            )
        if _startup_lease_clock_snapshot is not None and self._strict_clock:
            current_clock_id, _ = _strict_controller_lease_clock_snapshot()
            if current_clock_id != initial_clock_id:
                raise _ControllerLeaseClockError(
                    "verified controller lease clock changed before guardian service construction"
                )
        self._controller_lease_clock_id = initial_clock_id
        self.recovery_owner_pid = os.getpid()
        self.recovery_owner_start_time = _require_current_process_start_time()
        self.journal = GuardianJournal(state_dir)
        self.owner_timeout = float(owner_timeout)
        parsed_lease_poll_interval = float(lease_poll_interval)
        if not math.isfinite(parsed_lease_poll_interval) or parsed_lease_poll_interval <= 0:
            raise ValueError("guardian lease poll interval must be positive and finite")
        self.lease_poll_interval = max(_MIN_GUARDIAN_LEASE_INTERVAL, parsed_lease_poll_interval)
        self.next_lease_poll_interval = self.lease_poll_interval
        self.recovery_owner_id = uuid.uuid4().hex
        self._lease_schedule_lock = Lock()
        self._lease_workers_lock = Lock()
        self._lease_workers: dict[tuple[str, str], Thread] = {}
        self._lease_worker_routes: dict[tuple[str, str], _LeaseRouteKey] = {}
        self._lease_pending: dict[tuple[str, str], _GuardianLeaseRecord] = {}
        self._lease_pending_candidates: dict[
            tuple[str, str], _LeaseDispatchCandidate
        ] = {}
        self._lease_attempts: dict[tuple[str, str], _LeaseAttempt] = {}
        self._lease_attempt_sequence = 0
        self._fresh_current_lease_dispatches_since_retry = 0
        self._route_fresh_current_lease_dispatches_since_retry: dict[
            _LeaseRouteKey, int
        ] = {}

    def _service_lease_clock_snapshot(self) -> tuple[str, float]:
        if self._strict_clock:
            snapshot = _strict_controller_lease_clock_snapshot()
        elif not self._lease_renewal_enabled:
            snapshot = (f"process-monotonic-v1:{_PROCESS_LEASE_CLOCK_ID}", time.monotonic())
        else:
            snapshot = _controller_lease_clock_snapshot()
        expected_clock_id = getattr(self, "_controller_lease_clock_id", snapshot[0])
        if self._strict_clock and snapshot[0] != expected_clock_id:
            raise _ControllerLeaseClockError(
                "verified controller lease clock changed during guardian service lifetime"
            )
        return snapshot

    def _controller_lease_deadline_after(
        self,
        duration: float,
        *,
        cap: _ControllerLeaseDeadline | None = None,
    ) -> _ControllerLeaseDeadline:
        clock_id, now = self._service_lease_clock_snapshot()
        if (
            type(clock_id) is not str
            or not clock_id
            or type(now) not in (int, float)
            or not math.isfinite(float(now))
            or float(now) < 0.0
        ):
            raise _ControllerLeaseClockError(
                "controller lease deadline clock is unavailable or invalid"
            )
        parsed_duration = float(duration)
        if not math.isfinite(parsed_duration):
            raise ValueError("controller lease deadline duration must be finite")
        value = float(now) + max(0.0, parsed_duration)
        if cap is not None:
            if cap.clock_id != clock_id:
                raise _ControllerLeaseClockError(
                    "controller lease deadline cap uses another clock"
                )
            value = min(value, cap.value)
        return _ControllerLeaseDeadline(clock_id=clock_id, value=value)

    def _controller_lease_deadline_remaining(
        self,
        deadline: _ControllerLeaseDeadline,
    ) -> float:
        return deadline.remaining_at(self._service_lease_clock_snapshot())

    def _wait_for_controller_lease_deadline(
        self,
        deadline: _ControllerLeaseDeadline,
        *,
        stop: Event | None = None,
    ) -> bool:
        """Wait in suspend-bounded slices; return true when explicitly stopped."""

        while True:
            if stop is not None and stop.is_set():
                return True
            remaining = self._controller_lease_deadline_remaining(deadline)
            if remaining <= 0.0:
                return False
            wait_for = min(_MIN_GUARDIAN_LEASE_INTERVAL, remaining)
            if stop is None:
                time.sleep(wait_for)
            elif stop.wait(wait_for):
                return True

    def recover_once(self, *, wait_for_lease_workers: bool = True) -> dict[str, str]:
        if not self._lease_renewal_enabled:
            return self._recover_records_once()
        lease_stop = Event()
        try:
            initial_lease_interval = self._schedule_live_remote_lease_renewals_once()
        except Exception:
            initial_lease_interval = _MIN_GUARDIAN_LEASE_INTERVAL
            self.next_lease_poll_interval = initial_lease_interval
            self._wait_for_lease_workers(timeout=None if wait_for_lease_workers else 1.0)
            raise RuntimeError("initial guardian lease scheduling did not complete") from None
        lease_thread = Thread(
            target=self._maintain_live_remote_leases,
            args=(lease_stop, initial_lease_interval),
            name=f"wirestride-guardian-lease-maintenance-{self.recovery_owner_pid}",
            daemon=True,
        )
        lease_thread_started = False
        try:
            lease_thread.start()
            lease_thread_started = True
        except RuntimeError:
            lease_stop.set()
            self._wait_for_lease_workers(timeout=None if wait_for_lease_workers else 1.0)
            raise RuntimeError("guardian lease maintenance thread did not start") from None
        recovery_succeeded = False
        final_lease_schedule_succeeded = wait_for_lease_workers
        try:
            result = self._recover_records_once()
            recovery_succeeded = True
            return result
        finally:
            if wait_for_lease_workers:
                lease_stop.set()
                if lease_thread_started:
                    lease_thread.join(timeout=None)
                self._wait_for_lease_workers(timeout=None)
            elif lease_thread_started:
                try:
                    self._wait_for_lease_workers(timeout=1.0)
                finally:
                    lease_stop.set()
                    lease_thread.join(timeout=1.0)
            else:
                lease_stop.set()
            if not wait_for_lease_workers:
                try:
                    self._schedule_live_remote_lease_renewals_once()
                except Exception:
                    self.next_lease_poll_interval = _MIN_GUARDIAN_LEASE_INTERVAL
                else:
                    final_lease_schedule_succeeded = True
            if recovery_succeeded and not final_lease_schedule_succeeded:
                raise RuntimeError("guardian lease scheduling did not complete successfully")

    def _recover_records_once(self) -> dict[str, str]:
        failures: dict[str, str] = {}
        (
            records,
            corrupt_row_count,
            unsupported_lease_protocol_count,
            corrupt_lease_records,
        ) = self.journal._list_recovery_jobs(
            states=(
                SupervisionState.PENDING_START,
                SupervisionState.RUNNING,
                SupervisionState.OWNER_SUSPECT,
                SupervisionState.STOPPING,
                SupervisionState.OWNER_LOST,
                SupervisionState.REMOTE_STOPPED,
                SupervisionState.COLLECTING,
                SupervisionState.CLEANUP_FAILED,
                SupervisionState.RECOVERY_FAILED,
            )
        )
        self._mark_corrupt_running_owners_suspect(corrupt_lease_records)
        for record in records:
            if record.snapshot is None:
                if record.state is SupervisionState.PENDING_START and self._owner_is_lost(record):
                    current = self._lost_current_record(
                        record,
                        expected_states=(SupervisionState.PENDING_START,),
                    )
                    if current is None:
                        continue
                    message = (
                        "owner exited before the job handle was journaled; "
                        "remote state cannot be recovered automatically"
                    )
                    updated = self.journal.transition_if_current(
                        current.batch_id,
                        current.label,
                        expected_state=current.state,
                        expected_remote_registry=current.remote_registry,
                        expected_last_heartbeat=current.last_heartbeat,
                        state=SupervisionState.RECOVERY_FAILED,
                        error=message,
                    )
                    if updated:
                        failures[f"{current.batch_id}/{current.label}"] = message
                continue
            if record.state in (SupervisionState.RUNNING, SupervisionState.OWNER_SUSPECT):
                current = self._current_record_in_states(
                    record,
                    expected_states=(SupervisionState.RUNNING, SupervisionState.OWNER_SUSPECT),
                )
                if current is None:
                    continue
                if not self._owner_is_lost(current):
                    heartbeat_age = time.time() - current.last_heartbeat
                    if heartbeat_age > self.owner_timeout:
                        self.journal.transition_if_current(
                            current.batch_id,
                            current.label,
                            expected_state=current.state,
                            expected_remote_registry=current.remote_registry,
                            expected_last_heartbeat=current.last_heartbeat,
                            state=SupervisionState.OWNER_SUSPECT,
                        )
                    elif current.state is SupervisionState.OWNER_SUSPECT:
                        self.journal.transition_if_current(
                            current.batch_id,
                            current.label,
                            expected_state=current.state,
                            expected_remote_registry=current.remote_registry,
                            state=SupervisionState.RUNNING,
                        )
                    continue
                current = self._lost_current_record(
                    current,
                    expected_states=(SupervisionState.RUNNING, SupervisionState.OWNER_SUSPECT),
                )
                if current is None:
                    continue
                record = current
                updated = self.journal.transition_if_current(
                    record.batch_id,
                    record.label,
                    expected_state=record.state,
                    expected_remote_registry=record.remote_registry,
                    expected_last_heartbeat=record.last_heartbeat,
                    state=SupervisionState.OWNER_LOST,
                )
                if not updated:
                    continue
                record = self.journal.get_job(record.batch_id, record.label)
                if record.state is not SupervisionState.OWNER_LOST:
                    continue
                if not _remote_registries_match(record.remote_registry, current.remote_registry):
                    continue
            else:
                current = self._current_record_matches_snapshot(record)
                if current is None:
                    continue
                if (
                    current.state is SupervisionState.COLLECTING
                    and not self._is_self_owned_recovery_claim(current)
                    and not self._owner_is_lost(current)
                ):
                    continue
                record = current
            try:
                self._recover_record(record)
            except _RecordedRecoveryFailure as exc:
                failures[f"{record.batch_id}/{record.label}"] = str(exc)
            except Exception as exc:  # noqa: BLE001 - recovery reports all per-job failures
                if self._mark_recovery_failed_if_current(record, str(exc)):
                    failures[f"{record.batch_id}/{record.label}"] = str(exc)
        if unsupported_lease_protocol_count:
            message = (
                "guardian journal contains "
                f"{unsupported_lease_protocol_count} active row(s) with a newer unsupported "
                "lease protocol; a newer WireStride guardian is required"
            )
            if corrupt_row_count:
                message += (
                    f"; it also contains {corrupt_row_count} undecodable active row(s)"
                )
            raise _UnsupportedGuardianLeaseProtocolError(message)
        if corrupt_row_count:
            raise _GuardianJournalCorruptionError(
                f"guardian journal contains {corrupt_row_count} undecodable active row(s)"
            )
        return failures

    def _mark_corrupt_running_owners_suspect(
        self,
        records: tuple[_GuardianLeaseRecord, ...],
    ) -> None:
        now = time.time()
        for record in records:
            if record.state is not SupervisionState.RUNNING:
                continue
            if now - record.last_heartbeat <= self.owner_timeout:
                continue
            if not self._process_matches(record.owner_pid, record.owner_start_time):
                continue
            self.journal.transition_if_current(
                record.batch_id,
                record.label,
                expected_state=record.state,
                expected_remote_registry=record.remote_registry,
                expected_last_heartbeat=record.last_heartbeat,
                state=SupervisionState.OWNER_SUSPECT,
            )

    def _maintain_live_remote_leases(
        self,
        stop: Event,
        interval: float,
    ) -> None:
        deadline = self._controller_lease_deadline_after(interval)
        while not self._wait_for_controller_lease_deadline(deadline, stop=stop):
            try:
                interval = self._schedule_live_remote_lease_renewals_once()
            except Exception:
                interval = _MIN_GUARDIAN_LEASE_INTERVAL
                self.next_lease_poll_interval = interval
            deadline = self._controller_lease_deadline_after(interval)

    def _maintain_live_remote_leases_once_best_effort(self) -> None:
        """Best-effort schedule healthy lease renewals between recovery retries."""

        try:
            self._schedule_live_remote_lease_renewals_once()
        except Exception:
            self.next_lease_poll_interval = _MIN_GUARDIAN_LEASE_INTERVAL

    def _schedule_live_remote_lease_renewals_once(self) -> float:
        with self._lease_schedule_lock:
            return self._schedule_live_remote_lease_renewals_once_locked()

    def _schedule_live_remote_lease_renewals_once_locked(self) -> float:
        if not self._lease_renewal_enabled:
            self.next_lease_poll_interval = self.lease_poll_interval
            return self.lease_poll_interval
        controller_clock_snapshot = self._service_lease_clock_snapshot()
        lease_durations: list[float] = []
        renewal_records: list[_GuardianLeaseRecord] = []
        try:
            records = call_with_optional_kwargs(
                self.journal._list_decodable_lease_jobs,
                required_kwargs={
                    "states": (
                        SupervisionState.RUNNING,
                        SupervisionState.OWNER_SUSPECT,
                    )
                },
                optional_kwargs={"_timeout": 0.0},
            )
        except sqlite3.OperationalError as exc:
            if not _sqlite_busy_or_locked(exc):
                raise
            self.next_lease_poll_interval = _MIN_GUARDIAN_LEASE_INTERVAL
            return self.next_lease_poll_interval
        for record in records:
            if not _remote_watchdog_is_enabled(record.state, record.remote_registry):
                continue
            if self._owner_is_lost(record):
                continue
            try:
                lease_duration = float(record.remote_registry.get("lease_duration", 60.0))
            except (TypeError, ValueError, OverflowError):
                lease_duration = 60.0
            if math.isfinite(lease_duration) and lease_duration > 0.0:
                lease_durations.append(lease_duration)
            renewal_records.append(record)
        renewal_keys = {(record.batch_id, record.label) for record in renewal_records}
        with self._lease_workers_lock:
            for pending_key in tuple(self._lease_pending):
                if pending_key not in renewal_keys:
                    self._lease_pending.pop(pending_key, None)
                    self._lease_pending_candidates.pop(pending_key, None)
            for attempted_key in tuple(self._lease_attempts):
                if attempted_key not in renewal_keys:
                    self._lease_attempts.pop(attempted_key, None)
            self._enqueue_lease_workers_locked(renewal_records)
            renewal_route_keys: set[_LeaseRouteKey] = set()
            for record in renewal_records:
                key = (record.batch_id, record.label)
                pending_record = self._lease_pending.get(key)
                if pending_record is not None:
                    renewal_route_keys.add(
                        self._lease_dispatch_candidate_locked(key, pending_record).route_key
                    )
                elif key in self._lease_worker_routes:
                    renewal_route_keys.add(self._lease_worker_routes[key])
            for route_key in tuple(
                self._route_fresh_current_lease_dispatches_since_retry
            ):
                if route_key not in renewal_route_keys:
                    self._route_fresh_current_lease_dispatches_since_retry.pop(
                        route_key
                    )
            self._dispatch_lease_workers_locked(
                controller_clock_snapshot=controller_clock_snapshot
            )
        if not lease_durations:
            interval = self.lease_poll_interval
        else:
            interval = max(
                _MIN_GUARDIAN_LEASE_INTERVAL,
                min(self.lease_poll_interval, 5.0, min(lease_durations) / 3.0),
            )
        self.next_lease_poll_interval = interval
        return interval

    def _lease_renewal_priority(
        self,
        record: _GuardianLeaseRecord,
        *,
        controller_clock_snapshot: tuple[str, float] | None = None,
        attempt_snapshot: Mapping[tuple[str, str], _LeaseAttempt] | None = None,
        registry_fingerprint: bytes | None = None,
        retry_generation_fingerprint: bytes | None = None,
        route_fingerprint: bytes | None = None,
    ) -> tuple[int, float, float, str, str]:
        RemoteWatchdog._require_supported_registry_row_protocol(record.remote_registry)
        if attempt_snapshot is None:
            with self._lease_workers_lock:
                attempt_snapshot = dict(self._lease_attempts)
        key = (record.batch_id, record.label)
        if registry_fingerprint is None:
            registry_fingerprint = self._lease_registry_fingerprint(record.remote_registry)
        if retry_generation_fingerprint is None:
            retry_generation_fingerprint = self._lease_retry_generation_fingerprint(
                record.remote_registry
            )
        previous_attempt = attempt_snapshot.get(key)
        if previous_attempt is not None and route_fingerprint is None:
            route_fingerprint = self._lease_route_fingerprint(record.route)
        try:
            lease_duration = _validated_remote_lease_duration(
                record.remote_registry.get("lease_duration")
            )
        except RouteValidationError:
            lease_duration = math.inf
        if "row_protocol" not in record.remote_registry:
            if (
                previous_attempt is not None
                and previous_attempt.route_fingerprint == route_fingerprint
                and previous_attempt.registry_fingerprint == registry_fingerprint
            ):
                return (3, 1.0, previous_attempt.sequence, record.batch_id, record.label)
            return (3, 0.0, lease_duration, record.batch_id, record.label)
        if (
            previous_attempt is not None
            and previous_attempt.route_fingerprint == route_fingerprint
            and (
                previous_attempt.registry_fingerprint == registry_fingerprint
                or (
                    (
                        record.remote_registry.get("remote_publish_confirmed") is False
                        or record.remote_registry.get("start_confirmed") is False
                    )
                    and previous_attempt.retry_generation_fingerprint
                    == retry_generation_fingerprint
                )
            )
        ):
            return (2, previous_attempt.sequence, 0.0, record.batch_id, record.label)
        if controller_clock_snapshot is None:
            controller_clock_snapshot = self._service_lease_clock_snapshot()
        controller_clock_id, controller_now = controller_clock_snapshot
        if (
            controller_clock_id != self._controller_lease_clock_id
            or not math.isfinite(controller_now)
            or controller_now < 0.0
        ):
            return (0, lease_duration, 0.0, record.batch_id, record.label)
        metadata = _confirmed_remote_lease_metadata(
            record.remote_registry,
            controller_clock_id=self._controller_lease_clock_id,
        )
        if metadata is None or not math.isfinite(lease_duration):
            return (0, lease_duration, 0.0, record.batch_id, record.label)
        maximum_remaining: float
        if record.remote_registry.get("start_confirmed") is False:
            maximum_remaining = max(
                math.ceil(lease_duration),
                _MIN_PLANNED_START_GRACE_SECONDS,
            )
        else:
            maximum_remaining = lease_duration
        if metadata[1] > controller_now + maximum_remaining:
            return (0, lease_duration, 0.0, record.batch_id, record.label)
        return (1, metadata[1], 0.0, record.batch_id, record.label)

    @staticmethod
    def _lease_registry_fingerprint(registry: dict[str, Any]) -> bytes:
        return hashlib.sha256(_json_dumps(registry).encode("utf-8")).digest()

    @staticmethod
    def _lease_retry_generation_fingerprint(registry: dict[str, Any]) -> bytes:
        stable_registry = {
            key: value
            for key, value in registry.items()
            if key not in _LEASE_RETRY_VOLATILE_REGISTRY_KEYS
        }
        return hashlib.sha256(_json_dumps(stable_registry).encode("utf-8")).digest()

    @staticmethod
    def _lease_route_fingerprint(route: RouteSpec) -> bytes:
        durable_payload = route.to_resume_dict(include_secrets=True)
        return hashlib.sha256(_json_dumps(durable_payload).encode("utf-8")).digest()

    def _start_lease_worker(self, record: _GuardianLeaseRecord) -> None:
        if not self._lease_renewal_enabled:
            return
        with self._lease_workers_lock:
            self._enqueue_lease_workers_locked((record,))
            self._dispatch_lease_workers_locked()

    def _enqueue_lease_workers_locked(
        self,
        records: Iterable[_GuardianLeaseRecord],
    ) -> None:
        for record in records:
            key = (record.batch_id, record.label)
            existing = self._lease_workers.get(key)
            if existing is not None and existing.is_alive():
                continue
            pending_record = self._lease_pending.get(key)
            if pending_record is not None and _guardian_lease_records_match(pending_record, record):
                continue
            self._lease_pending[key] = record
            self._lease_pending_candidates.pop(key, None)

    def _lease_dispatch_candidate_locked(
        self,
        key: tuple[str, str],
        record: _GuardianLeaseRecord,
    ) -> _LeaseDispatchCandidate:
        candidate = self._lease_pending_candidates.get(key)
        if candidate is not None and candidate.record_identity == id(record):
            return candidate
        candidate = _LeaseDispatchCandidate(
            record_identity=id(record),
            route_key=self._lease_route_key(record),
            registry_fingerprint=self._lease_registry_fingerprint(record.remote_registry),
            retry_generation_fingerprint=self._lease_retry_generation_fingerprint(
                record.remote_registry
            ),
            route_fingerprint=self._lease_route_fingerprint(record.route),
        )
        self._lease_pending_candidates[key] = candidate
        return candidate

    def _dispatch_lease_workers_locked(
        self,
        *,
        controller_clock_snapshot: tuple[str, float] | None = None,
    ) -> None:
        for cached_key in tuple(self._lease_pending_candidates):
            if cached_key not in self._lease_pending:
                self._lease_pending_candidates.pop(cached_key, None)
        if not self._lease_renewal_enabled:
            return
        if len(self._lease_workers) >= _MAX_GUARDIAN_LEASE_WORKERS or not self._lease_pending:
            return
        active_route_counts: dict[_LeaseRouteKey, int] = {}
        for active_route in self._lease_worker_routes.values():
            active_route_counts[active_route] = active_route_counts.get(active_route, 0) + 1
        eligible: dict[tuple[str, str], _LeaseDispatchCandidate] = {}
        for pending_key, record in self._lease_pending.items():
            candidate = self._lease_dispatch_candidate_locked(pending_key, record)
            if (
                active_route_counts.get(candidate.route_key, 0)
                < _MAX_GUARDIAN_LEASE_WORKERS_PER_ROUTE
            ):
                eligible[pending_key] = candidate
        if not eligible:
            return
        if controller_clock_snapshot is None:
            controller_clock_snapshot = self._service_lease_clock_snapshot()
        attempt_snapshot = dict(self._lease_attempts)
        priorities = {
            pending_key: self._lease_renewal_priority(
                self._lease_pending[pending_key],
                controller_clock_snapshot=controller_clock_snapshot,
                attempt_snapshot=attempt_snapshot,
                registry_fingerprint=candidate.registry_fingerprint,
                retry_generation_fingerprint=candidate.retry_generation_fingerprint,
                route_fingerprint=candidate.route_fingerprint,
            )
            for pending_key, candidate in eligible.items()
        }
        candidates = dict(eligible)
        while len(self._lease_workers) < _MAX_GUARDIAN_LEASE_WORKERS and candidates:
            dispatchable = {
                pending_key: candidate
                for pending_key, candidate in candidates.items()
                if active_route_counts.get(candidate.route_key, 0)
                < _MAX_GUARDIAN_LEASE_WORKERS_PER_ROUTE
            }
            if not dispatchable:
                return
            current_keys_by_route: dict[
                _LeaseRouteKey,
                tuple[list[tuple[str, str]], list[tuple[str, str]]],
            ] = {}
            background_keys: list[tuple[str, str]] = []
            for pending_key, candidate in dispatchable.items():
                priority = priorities[pending_key]
                selected_class = priority[0]
                if selected_class > 2:
                    background_keys.append(pending_key)
                    continue
                route_fresh_keys, route_retry_keys = current_keys_by_route.setdefault(
                    candidate.route_key,
                    ([], []),
                )
                if selected_class < 2:
                    route_fresh_keys.append(pending_key)
                else:
                    route_retry_keys.append(pending_key)
            fair_keys: list[tuple[str, str]] = []
            for route_key, (route_fresh_keys, route_retry_keys) in current_keys_by_route.items():
                if route_fresh_keys and route_retry_keys:
                    route_fresh_dispatches = (
                        self._route_fresh_current_lease_dispatches_since_retry.get(
                            route_key, 0
                        )
                    )
                    fair_keys.extend(
                        route_fresh_keys
                        if route_fresh_dispatches
                        < _MAX_FRESH_CURRENT_LEASE_DISPATCHES_BEFORE_RETRY
                        else route_retry_keys
                    )
                else:
                    fair_keys.extend((*route_fresh_keys, *route_retry_keys))
            fair_keys.extend(background_keys)
            fair_fresh_current_keys = [
                pending_key for pending_key in fair_keys if priorities[pending_key][0] < 2
            ]
            fair_current_retry_keys = [
                pending_key for pending_key in fair_keys if priorities[pending_key][0] == 2
            ]
            if (
                fair_fresh_current_keys
                and fair_current_retry_keys
                and self._fresh_current_lease_dispatches_since_retry
                < _MAX_FRESH_CURRENT_LEASE_DISPATCHES_BEFORE_RETRY
            ):
                key = min(fair_fresh_current_keys, key=priorities.__getitem__)
            elif fair_current_retry_keys:
                key = min(fair_current_retry_keys, key=priorities.__getitem__)
            else:
                key = min(fair_keys, key=priorities.__getitem__)
            candidate = candidates.pop(key)
            record = self._lease_pending.pop(key)
            self._lease_pending_candidates.pop(key, None)
            route_key = candidate.route_key
            worker = Thread(
                target=self._renew_remote_lease_worker,
                args=(record, key),
                name=f"wirestride-guardian-lease-{record.batch_id}-{record.label}",
                daemon=True,
            )
            self._lease_workers[key] = worker
            self._lease_worker_routes[key] = route_key
            try:
                worker.start()
            except Exception:
                self._lease_workers.pop(key, None)
                self._lease_worker_routes.pop(key, None)
                raise
            active_route_counts[route_key] = active_route_counts.get(route_key, 0) + 1
            selected_class = priorities[key][0]
            if selected_class < 2:
                self._fresh_current_lease_dispatches_since_retry = min(
                    _MAX_FRESH_CURRENT_LEASE_DISPATCHES_BEFORE_RETRY,
                    self._fresh_current_lease_dispatches_since_retry + 1,
                )
                self._route_fresh_current_lease_dispatches_since_retry[route_key] = min(
                    _MAX_FRESH_CURRENT_LEASE_DISPATCHES_BEFORE_RETRY,
                    self._route_fresh_current_lease_dispatches_since_retry.get(route_key, 0) + 1,
                )
            elif selected_class == 2:
                self._fresh_current_lease_dispatches_since_retry = 0
                self._route_fresh_current_lease_dispatches_since_retry[route_key] = 0
            self._lease_attempt_sequence += 1
            self._lease_attempts[key] = _LeaseAttempt(
                registry_fingerprint=candidate.registry_fingerprint,
                retry_generation_fingerprint=candidate.retry_generation_fingerprint,
                route_fingerprint=candidate.route_fingerprint,
                sequence=self._lease_attempt_sequence,
            )

    @staticmethod
    def _lease_route_key(record: _GuardianLeaseRecord) -> _LeaseRouteKey:
        return tuple(
            (hop.host, hop.port, hop.user, hop.host_key_alias)
            for hop in record.route.hops
        )

    def _renew_remote_lease_worker(
        self,
        record: _GuardianLeaseRecord,
        key: tuple[str, str],
    ) -> None:
        try:
            try:
                self._service_lease_clock_snapshot()
            except _ControllerLeaseClockError:
                return
            self._renew_remote_lease_best_effort(record)
        finally:
            with self._lease_workers_lock:
                if self._lease_workers.get(key) is current_thread():
                    self._lease_workers.pop(key, None)
                    self._lease_worker_routes.pop(key, None)
                try:
                    self._dispatch_lease_workers_locked()
                except _ControllerLeaseClockError:
                    pass

    def _wait_for_lease_workers(self, *, timeout: float | None) -> None:
        deadline = None if timeout is None else time.monotonic() + max(0.0, timeout)
        while True:
            with self._lease_workers_lock:
                self._dispatch_lease_workers_locked()
                workers = tuple(self._lease_workers.values())
                pending = bool(self._lease_pending)
            if not workers and not pending:
                return
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                return
            for worker in workers:
                remaining = None if deadline is None else deadline - time.monotonic()
                if remaining is not None and remaining <= 0:
                    return
                worker.join(timeout=0.05 if remaining is None else min(0.05, remaining))

    def _current_record_in_states(
        self,
        record: GuardianJobRecord,
        *,
        expected_states: tuple[SupervisionState, ...],
    ) -> GuardianJobRecord | None:
        try:
            current = self.journal.get_job(record.batch_id, record.label)
        except KeyError:
            return None
        if current.state not in expected_states:
            return None
        return current

    def _current_record_matches_snapshot(self, record: GuardianJobRecord) -> GuardianJobRecord | None:
        try:
            current = self.journal.get_job(record.batch_id, record.label)
        except KeyError:
            return None
        if current.state is not record.state:
            return None
        if not _remote_registries_match(current.remote_registry, record.remote_registry):
            return None
        if current.last_heartbeat != record.last_heartbeat:
            return None
        return current

    def _mark_recovery_failed_if_current(self, record: GuardianJobRecord, error: str) -> bool:
        try:
            current = self.journal.get_job(record.batch_id, record.label)
        except KeyError:
            return False
        expected_record = record
        if (
            current.state is not record.state
            or not _remote_registries_match(current.remote_registry, record.remote_registry)
            or current.last_heartbeat != record.last_heartbeat
        ):
            if not self._is_self_owned_recovery_claim(current):
                return False
            expected_record = current
        if current.state is SupervisionState.COLLECTED:
            return False
        if current.state not in (
            SupervisionState.STOPPING,
            SupervisionState.OWNER_LOST,
            SupervisionState.REMOTE_STOPPED,
            SupervisionState.COLLECTING,
            SupervisionState.CLEANUP_FAILED,
            SupervisionState.RECOVERY_FAILED,
        ):
            return False
        return self.journal.transition_if_current(
            expected_record.batch_id,
            expected_record.label,
            expected_state=expected_record.state,
            expected_remote_registry=expected_record.remote_registry,
            expected_last_heartbeat=expected_record.last_heartbeat,
            state=SupervisionState.RECOVERY_FAILED,
            remote_registry=self._clear_recovery_claim(expected_record.remote_registry),
            error=error,
        )

    def _lost_current_record(
        self,
        record: GuardianJobRecord,
        *,
        expected_states: tuple[SupervisionState, ...],
    ) -> GuardianJobRecord | None:
        try:
            current = self.journal.get_job(record.batch_id, record.label)
        except KeyError:
            return None
        if current.state not in expected_states:
            return None
        if not self._owner_is_lost(current):
            return None
        return current

    def _owner_is_lost(self, record: GuardianJobRecord | _GuardianLeaseRecord) -> bool:
        heartbeat_age = time.time() - record.last_heartbeat
        if heartbeat_age < 0.0:
            return not self._process_matches(record.owner_pid, record.owner_start_time)
        if heartbeat_age <= self.owner_timeout:
            return False
        if not self._process_matches(record.owner_pid, record.owner_start_time):
            return True
        return record.state is SupervisionState.OWNER_SUSPECT and heartbeat_age > (self.owner_timeout * 2)

    @staticmethod
    def _process_matches(pid: int, start_time: float) -> bool:
        if type(pid) is not int or pid <= 0:
            return False
        if is_linux_platform():
            if type(start_time) not in (int, float):
                return False
            try:
                parsed_start_time = float(start_time)
            except OverflowError:
                return False
            if not math.isfinite(parsed_start_time) or parsed_start_time <= 0.0:
                return False
            stat_path = Path(f"/proc/{pid}/stat")
            try:
                proc_fields = parse_proc_stat_fields(stat_path.read_text(encoding="utf-8"))
                if proc_fields[0] in {"Z", "X", "x"}:
                    return False
                os_module = cast(Any, os)
                sysconf = os_module.sysconf
                sysconf_names = os_module.sysconf_names
                ticks_per_second = sysconf(sysconf_names["SC_CLK_TCK"])
                start_ticks = int(proc_fields[19])
                boot_time = 0.0
                for line in Path("/proc/stat").read_text(encoding="utf-8").splitlines():
                    if line.startswith("btime "):
                        boot_time = float(line.split()[1])
                        break
                if boot_time:
                    observed = boot_time + (start_ticks / float(ticks_per_second))
                    return abs(observed - parsed_start_time) <= (0.5 / float(ticks_per_second))
            except Exception:
                return False
            return False
        if os.name != "posix":
            return False
        try:
            os.kill(pid, 0)
        except (OSError, OverflowError):
            return False
        return True

    def _renew_remote_lease_best_effort(self, record: _GuardianLeaseRecord) -> None:
        if not self._lease_renewal_enabled:
            return
        try:
            self._service_lease_clock_snapshot()
        except _ControllerLeaseClockError:
            return
        try:
            _require_supported_watchdog_lease_protocol(record.remote_registry)
        except _UnsupportedGuardianLeaseProtocolError:
            return
        if not record.remote_registry:
            return
        if not _remote_watchdog_is_enabled(record.state, record.remote_registry):
            return
        registry = dict(record.remote_registry)
        try:
            RemoteWatchdog._require_supported_registry_row_protocol(registry)
        except ValueError:
            return
        legacy_predecessor_registration = "row_protocol" not in registry
        if (
            not legacy_predecessor_registration
            and registry["row_protocol"] != RemoteWatchdog.ACTIVE_ROW_PROTOCOL_V1
        ):
            return
        if not legacy_predecessor_registration and (
            not RemoteWatchdog._has_supported_generation_stop_bundle(registry)
            or not RemoteWatchdog._has_supported_generation_admission(registry)
        ):
            return
        try:
            lease_duration = float(registry.get("lease_duration", 60.0))
        except (TypeError, ValueError, OverflowError):
            lease_duration = 60.0
        if not math.isfinite(lease_duration) or lease_duration <= 0.0:
            lease_duration = 60.0
            registry["lease_duration"] = lease_duration
        else:
            normalized_lease_duration = min(
                _MAX_SUPERVISION_REMOTE_LEASE,
                max(_MIN_SUPERVISION_REMOTE_LEASE, lease_duration),
            )
            if normalized_lease_duration != lease_duration:
                lease_duration = normalized_lease_duration
                registry["lease_duration"] = lease_duration
        confirmed_lease = _confirmed_remote_lease_metadata(
            record.remote_registry,
            controller_clock_id=self._controller_lease_clock_id,
        )
        confirmed_deadline = (
            _ControllerLeaseDeadline(
                clock_id=self._controller_lease_clock_id,
                value=confirmed_lease[1],
            )
            if confirmed_lease is not None
            else None
        )
        try:
            renewal_deadline = self._controller_lease_deadline_after(
                self._lease_renewal_timeout_for_duration(lease_duration),
                cap=confirmed_deadline,
            )
        except _ControllerLeaseClockError:
            return
        registry["lease_duration"] = lease_duration

        def get_current(*, timeout: float = 0.0) -> _GuardianLeaseRecord:
            return call_with_optional_kwargs(
                self.journal._get_lease_job,
                record.batch_id,
                record.label,
                optional_kwargs={"_timeout": timeout},
            )

        def get_current_before_remote_mutation() -> _GuardianLeaseRecord | None:
            remaining = self._controller_lease_deadline_remaining(renewal_deadline)
            timeout = min(
                _MIN_GUARDIAN_LEASE_INTERVAL,
                max(0.0, remaining - _MIN_GUARDIAN_LEASE_INTERVAL),
            )
            if timeout <= 0.0:
                return None
            current = get_current(timeout=timeout)
            if (
                self._controller_lease_deadline_remaining(renewal_deadline)
                < _MIN_GUARDIAN_LEASE_INTERVAL
            ):
                return None
            return current

        def transition_current(
            *,
            state: SupervisionState,
            remote_registry: dict[str, Any],
        ) -> bool:
            return call_with_optional_kwargs(
                self.journal.transition_if_current,
                record.batch_id,
                record.label,
                required_kwargs={
                    "expected_state": record.state,
                    "expected_remote_registry": record.remote_registry,
                    "state": state,
                    "remote_registry": remote_registry,
                },
                optional_kwargs={"_timeout": 0.0},
            )

        try:
            current = get_current_before_remote_mutation()
            if current is None:
                return
            if current.state in (
                SupervisionState.COLLECTED,
                SupervisionState.CLEANUP_FAILED,
                SupervisionState.RECOVERY_FAILED,
            ):
                return
            if current.state is not record.state or not _remote_registries_match(
                current.remote_registry,
                record.remote_registry,
            ):
                return
            scan_interval = float(registry.get("remote_scan_interval", 2.0))
            scan_ceiling = _MAX_REMOTE_WATCHDOG_SCAN_INTERVAL
            if math.isfinite(lease_duration) and lease_duration > 0.0:
                scan_ceiling = min(
                    scan_ceiling,
                    max(_MIN_REMOTE_WATCHDOG_SCAN_INTERVAL, lease_duration),
                )
            scan_interval_migrated = False
            if scan_interval == math.inf:
                scan_interval = scan_ceiling
                scan_interval_migrated = True
            elif math.isnan(scan_interval):
                scan_interval = min(2.0, scan_ceiling)
                scan_interval_migrated = True
            elif math.isfinite(scan_interval) and scan_interval > 0.0 and (
                scan_interval < _MIN_REMOTE_WATCHDOG_SCAN_INTERVAL
                or scan_interval > scan_ceiling
            ):
                scan_interval = min(
                    scan_ceiling,
                    max(_MIN_REMOTE_WATCHDOG_SCAN_INTERVAL, scan_interval),
                )
                scan_interval_migrated = True
            if scan_interval_migrated:
                registry["remote_scan_interval"] = scan_interval
            current = get_current_before_remote_mutation()
            if current is None:
                return
            if current.state is not record.state or not _remote_registries_match(
                current.remote_registry,
                record.remote_registry,
            ):
                return
            self._service_lease_clock_snapshot()
            with self._lease_remote_session(record.route, deadline=renewal_deadline) as session:
                self._service_lease_clock_snapshot()
                current = get_current_before_remote_mutation()
                if current is None:
                    return
                if current.state is not record.state or not _remote_registries_match(
                    current.remote_registry,
                    record.remote_registry,
                ):
                    return
                if legacy_predecessor_registration:
                    RemoteWatchdog.ensure_running(
                        session,
                        remote_base_dir=registry.get("remote_base_dir", "/tmp/wirestride"),
                        scan_interval=scan_interval,
                        _require_known_predecessor=True,
                    )
                    return
                RemoteWatchdog.ensure_running(
                    session,
                    remote_base_dir=registry.get("remote_base_dir", "/tmp/wirestride"),
                    scan_interval=scan_interval,
                )
                identity_path = registry.get("identity_path")
                exit_path = registry.get("exit_path")
                identity_token_digest = registry.get("identity_token_digest")
                if not isinstance(identity_path, str) or not identity_path:
                    return
                if not isinstance(exit_path, str) or not exit_path:
                    return
                if not isinstance(identity_token_digest, str) or not identity_token_digest:
                    return
                RemoteWatchdog.verify_dedicated_process_group(
                    session,
                    pid_path=registry["pid_path"],
                    identity_path=identity_path,
                    exit_path=exit_path,
                    identity_token_digest=identity_token_digest,
                )
                current = get_current_before_remote_mutation()
                if current is None:
                    return
                if current.state is not record.state or not _remote_registries_match(
                    current.remote_registry,
                    record.remote_registry,
                ):
                    return
                if self._controller_lease_deadline_remaining(renewal_deadline) <= 0.0:
                    return
                try:
                    call_with_optional_kwargs(
                        RemoteWatchdog.register_job,
                        session,
                        registry,
                        optional_kwargs={
                            "_expected_controller_clock_id": (
                                self._controller_lease_clock_id
                            ),
                            "_renewal_deadline": renewal_deadline,
                        },
                    )
                except _ControllerLeaseClockError:
                    return
                except _RemoteWatchdogStoppedError:
                    current = get_current()
                    if current.state is record.state and _remote_registries_match(
                        current.remote_registry,
                        record.remote_registry,
                    ):
                        remote_registry = dict(record.remote_registry)
                        remote_registry["status"] = "remote_stopped"
                        transition_current(
                            state=SupervisionState.REMOTE_STOPPED,
                            remote_registry=remote_registry,
                        )
                    return
                except Exception:
                    if (
                        registry.get("remote_publish_attempted") is True
                        and registry.get("remote_publish_refused") is not True
                    ):
                        transition_current(
                            state=record.state,
                            remote_registry=registry,
                        )
                    return
                current = get_current()
                if current.state is not record.state or not _remote_registries_match(
                    current.remote_registry,
                    record.remote_registry,
                ):
                    if not self._record_keeps_watchdog_registration(current, registry):
                        RemoteWatchdog.unregister_job(session, registry)
                    return
                updated = transition_current(
                    state=record.state,
                    remote_registry=registry,
                )
                if not updated:
                    current = get_current()
                    if not self._record_keeps_watchdog_registration(current, registry):
                        RemoteWatchdog.unregister_job(session, registry)
                    return
        except Exception:
            return

    @staticmethod
    def _lease_renewal_timeout(record: _GuardianLeaseRecord) -> float:
        try:
            lease_duration = float(record.remote_registry.get("lease_duration", 60.0))
        except (TypeError, ValueError, OverflowError):
            lease_duration = 60.0
        return LocalGuardianService._lease_renewal_timeout_for_duration(lease_duration)

    @staticmethod
    def _lease_renewal_timeout_for_duration(lease_duration: float) -> float:
        return max(
            _MIN_GUARDIAN_LEASE_INTERVAL,
            min(_MAX_GUARDIAN_LEASE_RENEWAL_TIMEOUT, lease_duration / 3.0),
        )

    @contextmanager
    def _lease_remote_session(
        self,
        route,
        *,
        deadline: _ControllerLeaseDeadline,
    ) -> Iterator[Any]:
        if not self._lease_renewal_enabled:
            raise _ControllerLeaseClockError(
                "guardian lease remote sessions are disabled in recovery-only mode"
            )
        from wirestride.route import RouteConnector
        from wirestride.session import RemoteSession

        remaining = self._controller_lease_deadline_remaining(deadline)
        if remaining <= 0.0:
            raise TimeoutError("guardian lease remote session deadline expired")
        connector = RouteConnector(route)
        set_timeout_cap = getattr(connector, "_set_timeout_cap", None)
        if callable(set_timeout_cap):
            set_timeout_cap(max(remaining, 0.001))
        enable_bounded_resolution = getattr(connector, "_enable_bounded_first_hop_resolution", None)
        if callable(enable_bounded_resolution):
            enable_bounded_resolution()
        cancel = getattr(connector, "_cancel", getattr(connector, "cancel", lambda: None))
        abort_stop = Event()

        def cancel_at_deadline() -> None:
            try:
                stopped = self._wait_for_controller_lease_deadline(
                    deadline,
                    stop=abort_stop,
                )
            except _ControllerLeaseClockError:
                stopped = False
            if not stopped:
                cancel()

        abort = Thread(
            target=cancel_at_deadline,
            name="wirestride-guardian-lease-session-deadline",
            daemon=True,
        )
        abort.start()
        try:
            connected_route = connector.connect()
            try:
                remaining = self._controller_lease_deadline_remaining(deadline)
                if remaining <= 0.0:
                    raise TimeoutError("guardian lease remote session deadline expired")
            except BaseException:
                with suppress(BaseException):
                    cancel()
                close_connected_route = getattr(connected_route, "close", None)
                if callable(close_connected_route):
                    with suppress(BaseException):
                        close_connected_route()
                raise
            session = call_with_optional_kwargs(
                RemoteSession,
                connected_route,
                optional_kwargs={
                    "default_timeout": remaining,
                    "transfer_idle_timeout": remaining,
                },
            )
            with session:
                yield session
        finally:
            abort_stop.set()
            abort.join(timeout=_MIN_GUARDIAN_LEASE_INTERVAL)

    @contextmanager
    def _recovery_remote_session(self, route) -> Iterator[Any]:
        from wirestride.route import RouteConnector
        from wirestride.session import RemoteSession

        connector = RouteConnector(route)
        set_timeout_cap = getattr(connector, "_set_timeout_cap", None)
        if callable(set_timeout_cap):
            set_timeout_cap(_GUARDIAN_RECOVERY_SESSION_TIMEOUT)
        enable_bounded_resolution = getattr(connector, "_enable_bounded_first_hop_resolution", None)
        if callable(enable_bounded_resolution):
            enable_bounded_resolution()
        connected_route = connector.connect()
        try:
            session = call_with_optional_kwargs(
                RemoteSession,
                connected_route,
                optional_kwargs={
                    "default_timeout": _GUARDIAN_RECOVERY_SESSION_TIMEOUT,
                    "transfer_idle_timeout": _GUARDIAN_RECOVERY_SESSION_TIMEOUT,
                },
            )
        except BaseException:
            close_connected_route = getattr(connected_route, "close", None)
            if callable(close_connected_route):
                with suppress(BaseException):
                    close_connected_route()
            raise
        with session:
            yield session

    @contextmanager
    def _recovery_operation_remote_session(
        self,
        route,
        registry: dict[str, Any],
    ) -> Iterator[Any]:
        if not self._lease_renewal_enabled:
            with self._recovery_remote_session(route) as session:
                yield session
            return
        try:
            lease_duration = float(registry.get("lease_duration", 60.0))
        except (TypeError, ValueError, OverflowError):
            lease_duration = 60.0
        deadline = self._controller_lease_deadline_after(
            self._lease_renewal_timeout_for_duration(lease_duration)
        )
        with self._lease_remote_session(route, deadline=deadline) as session:
            yield session

    @staticmethod
    def _record_keeps_watchdog_registration(
        record: GuardianJobRecord | _GuardianLeaseRecord,
        published_registry: dict[str, Any],
    ) -> bool:
        if record.state is SupervisionState.COLLECTED:
            return False
        registry = record.remote_registry
        if registry.get("remote_unregister_required", True) is False:
            return False
        return (
            registry.get("job_id") == published_registry.get("job_id")
            and registry.get("registration_id", registry.get("job_id"))
            == published_registry.get("registration_id", published_registry.get("job_id"))
            and registry.get("remote_base_dir") == published_registry.get("remote_base_dir")
        )

    def _verify_terminal_group_for_recovery(
        self,
        record: GuardianJobRecord,
        entry: ExecutionHandle,
        *,
        reboot_only: bool = False,
    ) -> GuardianJobRecord:
        registry = record.remote_registry
        never_dispatched_state = _never_dispatched_registration_state(record, entry)
        if never_dispatched_state is not None:
            if reboot_only or never_dispatched_state == "fenced":
                return record
            with self._recovery_operation_remote_session(
                entry.job_handle.route,
                registry,
            ) as session:
                RemoteWatchdog._unregister_active_generation(
                    session,
                    registry,
                    allow_absent_generation=True,
                )
            fenced_registry = dict(registry)
            fenced_registry["remote_watchdog_enabled"] = False
            fenced_registry["remote_unregister_required"] = False
            updated = self._transition_recovery_if_current(
                record,
                record.state,
                remote_registry=fenced_registry,
                expected_snapshot=record.snapshot,
            )
            if updated is None:
                raise RuntimeError(
                    "supervision record changed while fencing never-dispatched registration"
                )
            if _never_dispatched_registration_state(updated, entry) != "fenced":
                raise RuntimeError("never-dispatched watchdog fence was not durably recorded")
            return updated
        if not _remote_watchdog_requires_terminal_group_proof(record.state, registry):
            return record
        expected_host_boot_id = _registry_host_boot_id(registry)
        terminal_group_verified = registry.get(_TERMINAL_GROUP_VERIFIED_KEY) is True
        refresh_cached_terminal_for_reboot = (
            reboot_only
            and terminal_group_verified
            and expected_host_boot_id is not None
            and registry.get(_HOST_REBOOT_VERIFIED_KEY) is not True
        )
        if terminal_group_verified and not refresh_cached_terminal_for_reboot:
            return record
        if reboot_only and expected_host_boot_id is None:
            return record
        handle = entry.job_handle
        pid_path, expected_identity_path, exit_path, expected_digest = (
            _terminal_group_verification_identity(record, entry)
        )
        with self._recovery_operation_remote_session(handle.route, registry) as session:
            if reboot_only:
                if expected_host_boot_id is None:
                    return record
                if not RemoteWatchdog.host_rebooted_since(
                    session,
                    expected_host_boot_id,
                ):
                    return record
            host_reboot_verified = RemoteWatchdog.verify_dedicated_process_group(
                session,
                pid_path=pid_path,
                identity_path=expected_identity_path,
                exit_path=exit_path,
                identity_token_digest=expected_digest,
                terminal_only=True,
                expected_host_boot_id=expected_host_boot_id,
            )
            remote_workdir_lost = bool(
                host_reboot_verified
                and _remote_path_is_absent(session, handle.remote_workdir)
            )
        verified_registry = dict(registry)
        verified_registry[_TERMINAL_GROUP_VERIFIED_KEY] = True
        if host_reboot_verified:
            verified_registry[_HOST_REBOOT_VERIFIED_KEY] = True
        if remote_workdir_lost:
            verified_registry[_REMOTE_WORKDIR_LOST_AFTER_REBOOT_KEY] = True
        updated = self._transition_recovery_if_current(
            record,
            record.state,
            remote_registry=verified_registry,
        )
        if updated is None:
            raise RuntimeError("supervision record changed while recording terminal group proof")
        return updated

    def _publish_reboot_terminal_status_for_recovery(
        self,
        record: GuardianJobRecord,
        entry: ExecutionHandle,
    ) -> bool:
        """Publish a token-bound exit marker after an independently proven reboot."""

        from wirestride._handle_validation import validate_job_handle_for_runner
        from wirestride.runner import RUNNER_SCRIPT, JobRunner

        registry = record.remote_registry
        handle = entry.job_handle
        if (
            registry.get(_TERMINAL_GROUP_VERIFIED_KEY) is not True
            or registry.get(_HOST_REBOOT_VERIFIED_KEY) is not True
            or registry.get(_REMOTE_WORKDIR_LOST_AFTER_REBOOT_KEY) is True
            or not RemoteWatchdog._has_supported_generation_stop_bundle(registry)
            or JobRunner._artifact_manifest_references_external_paths(
                handle,
                tuple(handle.artifact_manifest),
            )
        ):
            return False

        remote_base_dir = registry.get("remote_base_dir", "/tmp/wirestride")
        validate_job_handle_for_runner(handle, remote_base_dir=remote_base_dir)
        _, identity_path, exit_path, expected_identity_digest = (
            _terminal_group_verification_identity(record, entry)
        )
        runner_path = f"{handle.remote_workdir}/runner.sh"
        expected_runner_digest = hashlib.sha256(RUNNER_SCRIPT.encode("utf-8")).hexdigest()
        command = (
            "set -eu; "
            f"runner_path={shell_join([runner_path])}; "
            f"identity_path={shell_join([identity_path])}; "
            f"exit_path={shell_join([exit_path])}; "
            f"expected_identity_digest={shell_join([expected_identity_digest])}; "
            f"expected_runner_digest={shell_join([expected_runner_digest])}; "
            "[ -f \"$runner_path\" ] && [ ! -L \"$runner_path\" ]; "
            "[ -f \"$identity_path\" ] && [ ! -L \"$identity_path\" ]; "
            "[ \"$(stat -c %a \"$runner_path\" 2>/dev/null)\" = 700 ]; "
            "[ \"$(stat -c %a \"$identity_path\" 2>/dev/null)\" = 600 ]; "
            "runner_owner=$(stat -c '%u:%g' \"$runner_path\" 2>/dev/null); "
            "identity_owner=$(stat -c '%u:%g' \"$identity_path\" 2>/dev/null); "
            "publisher_owner=\"$(id -u):$(id -g)\"; "
            "[ \"$runner_owner\" = \"$identity_owner\" ] "
            "&& [ \"$identity_owner\" = \"$publisher_owner\" ]; "
            "runner_digest=$(sha256sum <\"$runner_path\" | awk '{print $1}'); "
            "[ \"$runner_digest\" = \"$expected_runner_digest\" ]; "
            "wirestride_token=$(cat -- \"$identity_path\"); "
            "identity_digest=$(printf '%s' \"$wirestride_token\" | sha256sum | awk '{print $1}'); "
            "[ \"$identity_digest\" = \"$expected_identity_digest\" ]; "
            "sh \"$runner_path\" watchdog-publish-exit \"$identity_path\" "
            "\"$wirestride_token\" \"$exit_path\" 137"
        )
        with self._recovery_operation_remote_session(handle.route, registry) as session:
            session.exec(command, check=True)
        return True

    def _recover_record(self, record: GuardianJobRecord) -> None:
        from wirestride.batch import BatchRunner
        from wirestride.runner import JobRunner

        if self._has_active_foreign_recovery_claim(record.remote_registry):
            return
        if record.snapshot is None:
            raise ResumeContextError("supervised job has no persisted handle snapshot")
        request = deserialize_execution_request(record.request_payload)
        entry = record.snapshot.to_execution_handle()
        batch = BatchHandle(entries=(entry,), batch_id=record.batch_id)
        remote_base_dir = record.remote_registry.get("remote_base_dir", "/tmp/wirestride")

        def internal_workdir_lost_after_reboot(current: GuardianJobRecord) -> bool:
            registry = current.remote_registry
            return (
                registry.get(_TERMINAL_GROUP_VERIFIED_KEY) is True
                and registry.get(_HOST_REBOOT_VERIFIED_KEY) is True
                and registry.get(_REMOTE_WORKDIR_LOST_AFTER_REBOOT_KEY) is True
                and not JobRunner._artifact_manifest_references_external_paths(
                    entry.job_handle,
                    tuple(entry.job_handle.artifact_manifest),
                )
            )

        def build_runner(
            *,
            include_download_limits: bool,
            artifact_limits_override: ArtifactLimits | None = None,
        ) -> BatchRunner:
            runner_kwargs: dict[str, Any] = {"remote_base_dir": remote_base_dir}
            if include_download_limits:
                artifact_limits = artifact_limits_override
                if artifact_limits is None:
                    artifact_limits = _artifact_limits_from_registry(record.remote_registry)
                if artifact_limits is not None:
                    runner_kwargs["artifact_limits"] = artifact_limits
                transfer_limits = _transfer_limits_from_registry(record.remote_registry)
                if transfer_limits is not None:
                    runner_kwargs["transfer_limits"] = transfer_limits
            runner = BatchRunner(**runner_kwargs)
            runner._remember_batch_requests(
                record.batch_id,
                {record.label: request},
                {record.label: tuple(entry.job_handle.artifact_manifest)},
                {record.label: (entry.job_handle.job_id, entry.job_handle.job_token)},
            )
            return runner

        harvest_artifact_sources = tuple(
            Path(path) for path in record.remote_registry.get("harvest_artifact_sources", ())
        )
        artifact_sources = tuple(Path(path) for path in record.remote_registry.get("artifact_sources", ()))

        def cleanup_published_local_sources(current: GuardianJobRecord) -> None:
            # Legacy journals used artifacts_moved as the complete publication marker.
            if (
                current.remote_registry.get("artifacts_moved") is True
                and "artifact_move_plan" not in current.remote_registry
                and _DIRECT_TARGET_ARTIFACT_EVIDENCE_KEY not in current.remote_registry
                and _DUPLICATE_ARTIFACT_SOURCE_EVIDENCE_KEY not in current.remote_registry
            ):
                return
            move_plan = _deserialize_artifact_move_plan(
                current.remote_registry.get("artifact_move_plan")
            )
            has_direct_target_evidence = (
                _DIRECT_TARGET_ARTIFACT_EVIDENCE_KEY in current.remote_registry
            )
            has_duplicate_source_evidence = (
                _DUPLICATE_ARTIFACT_SOURCE_EVIDENCE_KEY in current.remote_registry
            )
            current_harvest_sources = tuple(
                Path(path)
                for path in current.remote_registry.get("harvest_artifact_sources", ())
            )
            current_artifact_sources = tuple(
                Path(path) for path in current.remote_registry.get("artifact_sources", ())
            )
            current_sources = current_harvest_sources + current_artifact_sources
            direct_target_evidence: tuple[_ArtifactMovePlanEntry, ...] = ()
            duplicate_source_evidence: tuple[_ArtifactMovePlanEntry, ...] = ()
            if move_plan is not None:
                _validate_recovery_artifact_move_plan_entries(
                    move_plan,
                    current_sources,
                    current.recovery_target.local_dir,
                    filename_suffix=current.recovery_target.filename_suffix,
                )
            if has_direct_target_evidence:
                deserialized_direct_target_evidence = _deserialize_artifact_move_plan(
                    current.remote_registry[_DIRECT_TARGET_ARTIFACT_EVIDENCE_KEY]
                )
                if deserialized_direct_target_evidence is None:
                    raise ValueError("recorded direct-target artifact evidence is invalid")
                direct_target_evidence = deserialized_direct_target_evidence
                _validate_recovery_direct_target_evidence(
                    direct_target_evidence,
                    current_sources,
                    current.recovery_target.local_dir,
                    filename_suffix=current.recovery_target.filename_suffix,
                )
            if has_duplicate_source_evidence:
                deserialized_duplicate_source_evidence = _deserialize_artifact_move_plan(
                    current.remote_registry[_DUPLICATE_ARTIFACT_SOURCE_EVIDENCE_KEY]
                )
                if deserialized_duplicate_source_evidence is None:
                    raise ValueError("recorded duplicate artifact evidence is invalid")
                duplicate_source_evidence = deserialized_duplicate_source_evidence
            _validate_recovery_duplicate_source_evidence(
                duplicate_source_evidence,
                move_plan or (),
                direct_target_evidence,
                current_sources,
                current.recovery_target.local_dir,
                filename_suffix=current.recovery_target.filename_suffix,
                sources_may_be_missing=True,
                require_destinations=True,
            )
            if move_plan is not None or duplicate_source_evidence:
                _cleanup_recovery_published_sources(
                    move_plan or (),
                    current.recovery_target.local_dir,
                    duplicate_source_evidence=duplicate_source_evidence,
                    state_dir=self.journal.state_dir,
                )

        if (
            record.remote_registry.get(_REMOTE_WORKDIR_LOST_AFTER_REBOOT_KEY) is not True
            and _registry_host_boot_id(record.remote_registry) is not None
        ):
            record = self._verify_terminal_group_for_recovery(
                record,
                entry,
                reboot_only=True,
            )
        remote_workdir_lost_after_reboot = internal_workdir_lost_after_reboot(record)

        if record.state is SupervisionState.CLEANUP_FAILED and record.remote_registry.get("artifacts_moved"):
            runner = build_runner(include_download_limits=False)
            updated_record = self._claim_recovery_step(record, SupervisionState.CLEANUP_FAILED)
            if updated_record is None:
                return
            record = updated_record
            try:
                record = self._verify_terminal_group_for_recovery(record, entry)
            except Exception as exc:  # noqa: BLE001 - recovery preserves unverified remote state
                self._raise_recorded_recovery_failure(
                    record,
                    str(exc),
                    state=SupervisionState.CLEANUP_FAILED,
                )
                return
            remote_workdir_lost_after_reboot = internal_workdir_lost_after_reboot(record)
            try:
                cleanup_published_local_sources(record)
            except Exception as exc:  # noqa: BLE001 - preserve retryable local cleanup state
                self._raise_recorded_recovery_failure(
                    record,
                    str(exc),
                    state=SupervisionState.CLEANUP_FAILED,
                )
                return
            registry = dict(record.remote_registry)
            if not registry.get("cleanup_completed"):
                if remote_workdir_lost_after_reboot:
                    cleanup_failures = {}
                else:
                    try:
                        cleanup_failures = runner.cleanup(batch)
                    except Exception as exc:  # noqa: BLE001 - recovery reports per-job failures
                        self._raise_recorded_recovery_failure(
                            record,
                            str(exc),
                            state=SupervisionState.CLEANUP_FAILED,
                        )
                        return
                if cleanup_failures:
                    self._raise_recorded_recovery_failure(
                        record,
                        cleanup_failures.get(record.label) or "cleanup failed",
                        state=SupervisionState.CLEANUP_FAILED,
                    )
                    return
                registry["cleanup_completed"] = True
                updated_record = self._transition_recovery_if_current(
                    record,
                    SupervisionState.CLEANUP_FAILED,
                    remote_registry=registry,
                )
                if updated_record is None:
                    return
                record = updated_record
                registry = dict(record.remote_registry)
            if registry:
                registry["status"] = "collected"
                unregister_ok = (
                    not registry.get("remote_unregister_required", True)
                    or SupervisionCoordinator._unregister_remote_registry(record, registry)
                )
                if not unregister_ok:
                    self._raise_recorded_recovery_failure(
                        record,
                        "remote watchdog unregister failed",
                        state=SupervisionState.CLEANUP_FAILED,
                        remote_registry=registry,
                    )
                    return
                registry["remote_unregister_required"] = False
            registry = self._finalize_collected_registry(registry)
            self._transition_recovery_if_current(
                record,
                SupervisionState.COLLECTED,
                remote_registry=registry if registry else None,
            )
            return

        unconfirmed_planned_start = record.remote_registry.get("start_confirmed") is False
        runner_includes_download_limits = (
            not artifact_sources
            and not unconfirmed_planned_start
            and not remote_workdir_lost_after_reboot
        )
        runner = build_runner(include_download_limits=runner_includes_download_limits)
        recovery_artifact_limits: ArtifactLimits | None = None
        temp_root: Path | None = None
        if not artifact_sources and not remote_workdir_lost_after_reboot:
            status_unavailable = False
            try:
                status = runner._entry_status(batch, record.label)
            except Exception:
                status = None
                status_unavailable = True
            if (
                status_unavailable or (status is not None and status.state is JobState.UNKNOWN)
            ) and record.remote_registry.get(_HOST_REBOOT_VERIFIED_KEY) is True:
                try:
                    terminal_status_published = self._publish_reboot_terminal_status_for_recovery(
                        record,
                        entry,
                    )
                    if terminal_status_published:
                        status = runner._entry_status(batch, record.label)
                        status_unavailable = False
                except Exception as exc:  # noqa: BLE001 - preserve fail-closed recovery state
                    self._raise_recorded_recovery_failure(record, str(exc))
                    return
            if (
                unconfirmed_planned_start
                and (status_unavailable or (status is not None and status.state is JobState.UNKNOWN))
            ):
                updated_record = self._claim_recovery_step(record, SupervisionState.CLEANUP_FAILED)
                if updated_record is None:
                    return
                record = updated_record
                try:
                    record = self._verify_terminal_group_for_recovery(record, entry)
                except Exception as exc:  # noqa: BLE001 - planned cleanup must preserve ambiguity
                    self._raise_recorded_recovery_failure(
                        record,
                        str(exc),
                        state=SupervisionState.CLEANUP_FAILED,
                    )
                    return
                try:
                    verified_never_dispatched_entries = (
                        (entry,)
                        if _never_dispatched_registration_state(record, entry) == "fenced"
                        else ()
                    )
                    cleanup_failures = call_with_optional_kwargs(
                        runner._cleanup_planned_start_failures,
                        batch,
                        optional_kwargs={
                            "verified_never_dispatched_entries": (
                                verified_never_dispatched_entries
                            )
                        },
                    )
                except Exception as exc:  # noqa: BLE001 - recovery reports per-job failures
                    self._raise_recorded_recovery_failure(record, str(exc), state=SupervisionState.CLEANUP_FAILED)
                    return
                if cleanup_failures:
                    self._raise_recorded_recovery_failure(
                        record,
                        cleanup_failures.get(record.label) or "cleanup failed",
                        state=SupervisionState.CLEANUP_FAILED,
                    )
                    return
                registry = dict(record.remote_registry)
                registry["cleanup_completed"] = True
                if registry:
                    registry["status"] = "collected"
                    unregister_ok = (
                        not registry.get("remote_unregister_required", True)
                        or SupervisionCoordinator._unregister_remote_registry(record, registry)
                    )
                    if not unregister_ok:
                        self._raise_recorded_recovery_failure(
                            record,
                            "remote watchdog unregister failed",
                            state=SupervisionState.CLEANUP_FAILED,
                            remote_registry=registry,
                        )
                        return
                    registry["remote_unregister_required"] = False
                registry = self._finalize_collected_registry(registry)
                self._transition_recovery_if_current(
                    record,
                    SupervisionState.COLLECTED,
                    remote_registry=registry if registry else None,
                )
                return
            if status is not None and status.state is JobState.UNKNOWN:
                self._raise_recorded_recovery_failure(
                    record,
                    "job state is unknown and start was not recorded as planned-only",
                )
                return
        if not artifact_sources and not remote_workdir_lost_after_reboot:
            updated_record = self._claim_recovery_step(record, SupervisionState.COLLECTING)
            if updated_record is None:
                return
            record = updated_record
            if not runner_includes_download_limits:
                runner = build_runner(include_download_limits=True)
                runner_includes_download_limits = True
            recovery_artifact_limits = runner.artifact_limits
            baseline_artifacts = _normalize_recovery_artifact_sources(
                harvest_artifact_sources,
                record.recovery_target.local_dir,
                filename_suffix=record.recovery_target.filename_suffix,
            )
            baseline_plan = _create_artifact_move_plan(baseline_artifacts)
            try:
                baseline_direct_target_sources = (
                    _validate_recovery_artifact_move_plan_source_bindings(
                        baseline_plan,
                        harvest_artifact_sources,
                        record.recovery_target.local_dir,
                        filename_suffix=record.recovery_target.filename_suffix,
                    )
                )
                baseline_direct_target_evidence = (
                    _create_recovery_direct_target_evidence(
                        baseline_direct_target_sources,
                        filename_suffix=record.recovery_target.filename_suffix,
                    )
                )
                _validate_recovery_direct_target_evidence(
                    baseline_direct_target_evidence,
                    harvest_artifact_sources,
                    record.recovery_target.local_dir,
                    filename_suffix=record.recovery_target.filename_suffix,
                )
                baseline_duplicate_source_evidence = (
                    _create_recovery_duplicate_source_evidence(
                        baseline_plan,
                        baseline_direct_target_evidence,
                        harvest_artifact_sources,
                        filename_suffix=record.recovery_target.filename_suffix,
                    )
                )
                _validate_recovery_duplicate_source_evidence(
                    baseline_duplicate_source_evidence,
                    baseline_plan,
                    baseline_direct_target_evidence,
                    harvest_artifact_sources,
                    record.recovery_target.local_dir,
                    filename_suffix=record.recovery_target.filename_suffix,
                )
                consumed_files, consumed_bytes = _validate_recovery_artifact_move_plan(
                    baseline_plan,
                    record.recovery_target.local_dir,
                    artifact_limits=recovery_artifact_limits,
                    direct_target_evidence=baseline_direct_target_evidence,
                    duplicate_source_evidence=baseline_duplicate_source_evidence,
                )
                _validate_recovery_direct_target_evidence(
                    baseline_direct_target_evidence,
                    harvest_artifact_sources,
                    record.recovery_target.local_dir,
                    filename_suffix=record.recovery_target.filename_suffix,
                )
                _validate_recovery_duplicate_source_evidence(
                    baseline_duplicate_source_evidence,
                    baseline_plan,
                    baseline_direct_target_evidence,
                    harvest_artifact_sources,
                    record.recovery_target.local_dir,
                    filename_suffix=record.recovery_target.filename_suffix,
                )
            except Exception as exc:  # noqa: BLE001 - preserve recovery sources on limit failure
                self._raise_recorded_recovery_failure(record, str(exc))
                return
            if consumed_files or consumed_bytes:
                runner = build_runner(
                    include_download_limits=True,
                    artifact_limits_override=_remaining_recovery_artifact_limits(
                        recovery_artifact_limits,
                        consumed_files=consumed_files,
                        consumed_bytes=consumed_bytes,
                    ),
                )
            self._restore_harvest_state_dir_from_sources(
                runner,
                record,
                harvest_artifact_sources=harvest_artifact_sources,
            )
            remember_supervision = getattr(runner, "_remember_batch_supervision", None)
            if not callable(remember_supervision):
                self._raise_recorded_recovery_failure(
                    record,
                    "recovery runner cannot gate final artifact collection on terminal group proof",
                )
                return
            collection_gate = _GuardianRecoveryCollectionGate(self, record, entry)
            remember_supervision(record.batch_id, collection_gate)
            temp_root = Path(tempfile.mkdtemp(prefix="wirestride-guardian-", dir=self.journal.state_dir))
            artifact_sources_journaled = False
            source_registry: dict[str, Any] | None = None
            try:
                try:
                    result = runner.stop_and_collect(
                        batch,
                        local_base_dir=temp_root,
                        cleanup_on_success=False,
                        forget_on_complete=False,
                    )
                except Exception as exc:  # noqa: BLE001 - recovery reports per-job failures
                    self._raise_recorded_recovery_failure(record, str(exc))
                    return
                record = collection_gate.record
                if result.failures:
                    message = result.failures[record.label]
                    self._raise_recorded_recovery_failure(record, message)
                    return
                try:
                    # BatchRunner performs this proof before its download. Repeat
                    # it here as a fail-closed boundary for recovery-runner
                    # compatibility and before source journaling.
                    record = self._verify_terminal_group_for_recovery(record, entry)
                except Exception as exc:  # noqa: BLE001 - preserve unverified sources for retry
                    self._raise_recorded_recovery_failure(record, str(exc))
                    return
                job_result = result.results[record.label]
                artifact_sources = tuple(
                    Path(path)
                    for paths in job_result.downloaded_artifacts.values()
                    for path in paths
                )
                source_registry = dict(record.remote_registry)
                source_registry["artifact_sources"] = [str(path) for path in artifact_sources]
                source_registry["artifacts_moved"] = False
                try:
                    updated_record = self._transition_recovery_if_current(
                        record,
                        SupervisionState.COLLECTING,
                        remote_registry=source_registry,
                    )
                except BaseException:
                    artifact_sources_journaled = bool(source_registry.get("artifact_sources"))
                    artifact_sources_journaled = self._journal_references_artifact_sources(
                        record,
                        source_registry,
                    )
                    raise
                if updated_record is None:
                    artifact_sources_journaled = bool(source_registry.get("artifact_sources"))
                    artifact_sources_journaled = self._journal_references_artifact_sources(
                        record,
                        source_registry,
                    )
                    return
                artifact_sources_journaled = True
                record = updated_record
                harvest_artifact_sources = tuple(
                    Path(path) for path in record.remote_registry.get("harvest_artifact_sources", ())
                )
            finally:
                if not artifact_sources_journaled and source_registry is not None:
                    # The registry transition may already be durable even if an asynchronous
                    # BaseException lands between its return and the assignment above. Default to
                    # preservation while the final journal check is itself in progress.
                    artifact_sources_journaled = bool(source_registry.get("artifact_sources"))
                    artifact_sources_journaled = self._journal_references_artifact_sources(
                        record,
                        source_registry,
                    )
                if not artifact_sources_journaled and temp_root is not None:
                    shutil.rmtree(temp_root, ignore_errors=True)
                    temp_root = None

        try:
            # Existing source lists and move plans can survive a prior crash (or
            # an older WireStride version), so gate every retry before planning or
            # publishing any artifact move.
            record = self._verify_terminal_group_for_recovery(record, entry)
        except Exception as exc:  # noqa: BLE001 - sources remain journaled for retry
            self._raise_recorded_recovery_failure(record, str(exc))
            return
        remote_workdir_lost_after_reboot = internal_workdir_lost_after_reboot(record)
        updated_record = self._claim_recovery_step(record, SupervisionState.COLLECTING)
        if updated_record is None:
            return
        record = updated_record
        try:
            journaled_artifact_sources = harvest_artifact_sources + artifact_sources
            move_plan = _deserialize_artifact_move_plan(record.remote_registry.get("artifact_move_plan"))
            persist_move_plan = move_plan is None
            if not move_plan:
                artifacts_to_move = _normalize_recovery_artifact_sources(
                    journaled_artifact_sources,
                    record.recovery_target.local_dir,
                    filename_suffix=record.recovery_target.filename_suffix,
                )
                rebuilt_move_plan = _create_artifact_move_plan(artifacts_to_move)
                move_plan = rebuilt_move_plan
                persist_move_plan = persist_move_plan or bool(move_plan)
            if persist_move_plan:
                plan_registry = dict(record.remote_registry)
                plan_registry["artifact_move_plan"] = _serialize_artifact_move_plan(move_plan)
                updated_record = self._transition_recovery_if_current(
                    record,
                    SupervisionState.COLLECTING,
                    remote_registry=plan_registry,
                )
                if updated_record is None:
                    return
                record = updated_record
            direct_target_sources = _validate_recovery_artifact_move_plan_source_bindings(
                move_plan,
                journaled_artifact_sources,
                record.recovery_target.local_dir,
                filename_suffix=record.recovery_target.filename_suffix,
            )
            deduplicate_only_destination_names = (
                _recovery_direct_target_deduplication_destination_names(
                    move_plan,
                    direct_target_sources,
                    record.recovery_target.local_dir,
                )
            )
            if journaled_artifact_sources and recovery_artifact_limits is None:
                if _ARTIFACT_LIMITS_REGISTRY_KEY in record.remote_registry:
                    recovery_artifact_limits = _artifact_limits_from_registry(
                        record.remote_registry
                    )
                else:
                    recovery_artifact_limits = runner.artifact_limits

            has_direct_target_evidence = (
                _DIRECT_TARGET_ARTIFACT_EVIDENCE_KEY in record.remote_registry
            )
            direct_target_evidence: tuple[_ArtifactMovePlanEntry, ...] = ()
            if has_direct_target_evidence:
                deserialized_direct_target_evidence = _deserialize_artifact_move_plan(
                    record.remote_registry[_DIRECT_TARGET_ARTIFACT_EVIDENCE_KEY]
                )
                if deserialized_direct_target_evidence is None:
                    raise ValueError("recorded direct-target artifact evidence is invalid")
                direct_target_evidence = deserialized_direct_target_evidence
            elif direct_target_sources:
                direct_target_evidence = _create_recovery_direct_target_evidence(
                    direct_target_sources,
                    filename_suffix=record.recovery_target.filename_suffix,
                )
                evidence_registry = dict(record.remote_registry)
                evidence_registry[_DIRECT_TARGET_ARTIFACT_EVIDENCE_KEY] = (
                    _serialize_artifact_move_plan(direct_target_evidence)
                )
                updated_record = self._transition_recovery_if_current(
                    record,
                    SupervisionState.COLLECTING,
                    remote_registry=evidence_registry,
                )
                if updated_record is None:
                    return
                record = updated_record
                has_direct_target_evidence = True
            if has_direct_target_evidence:
                _validate_recovery_direct_target_evidence(
                    direct_target_evidence,
                    journaled_artifact_sources,
                    record.recovery_target.local_dir,
                    filename_suffix=record.recovery_target.filename_suffix,
                )
            has_duplicate_source_evidence = (
                _DUPLICATE_ARTIFACT_SOURCE_EVIDENCE_KEY in record.remote_registry
            )
            duplicate_source_evidence: tuple[_ArtifactMovePlanEntry, ...] = ()
            if has_duplicate_source_evidence:
                deserialized_duplicate_source_evidence = _deserialize_artifact_move_plan(
                    record.remote_registry[_DUPLICATE_ARTIFACT_SOURCE_EVIDENCE_KEY]
                )
                if deserialized_duplicate_source_evidence is None:
                    raise ValueError("recorded duplicate artifact evidence is invalid")
                duplicate_source_evidence = deserialized_duplicate_source_evidence
            else:
                duplicate_source_evidence = _create_recovery_duplicate_source_evidence(
                    move_plan,
                    direct_target_evidence,
                    journaled_artifact_sources,
                    filename_suffix=record.recovery_target.filename_suffix,
                )
                if duplicate_source_evidence:
                    evidence_registry = dict(record.remote_registry)
                    evidence_registry[_DUPLICATE_ARTIFACT_SOURCE_EVIDENCE_KEY] = (
                        _serialize_artifact_move_plan(duplicate_source_evidence)
                    )
                    updated_record = self._transition_recovery_if_current(
                        record,
                        SupervisionState.COLLECTING,
                        remote_registry=evidence_registry,
                    )
                    if updated_record is None:
                        return
                    record = updated_record
            _validate_recovery_duplicate_source_evidence(
                duplicate_source_evidence,
                move_plan,
                direct_target_evidence,
                journaled_artifact_sources,
                record.recovery_target.local_dir,
                filename_suffix=record.recovery_target.filename_suffix,
            )
            if recovery_artifact_limits is not None:
                _validate_recovery_artifact_move_plan(
                    move_plan,
                    record.recovery_target.local_dir,
                    artifact_limits=recovery_artifact_limits,
                    direct_target_evidence=direct_target_evidence,
                    duplicate_source_evidence=duplicate_source_evidence,
                )
            else:
                _validate_recovery_artifact_move_plan_destinations(
                    move_plan,
                    record.recovery_target.local_dir,
                )
            if has_direct_target_evidence:
                _validate_recovery_direct_target_evidence(
                    direct_target_evidence,
                    journaled_artifact_sources,
                    record.recovery_target.local_dir,
                    filename_suffix=record.recovery_target.filename_suffix,
                )
            _complete_planned_artifact_move(
                move_plan,
                record.recovery_target.local_dir,
                overwrite=record.recovery_target.overwrite,
                deduplicate_only_destination_names=deduplicate_only_destination_names,
                protected_paths=tuple(
                    record.recovery_target.local_dir / entry.destination_name
                    for entry in direct_target_evidence
                )
                + tuple(entry.source for entry in duplicate_source_evidence)
                + tuple(
                    record.recovery_target.local_dir / entry.destination_name
                    for entry in duplicate_source_evidence
                ),
            )
            if recovery_artifact_limits is not None:
                _validate_recovery_artifact_move_plan(
                    move_plan,
                    record.recovery_target.local_dir,
                    artifact_limits=recovery_artifact_limits,
                    direct_target_evidence=direct_target_evidence,
                    duplicate_source_evidence=duplicate_source_evidence,
                )
            _verified_recovery_artifact_move_destinations(
                move_plan,
                record.recovery_target.local_dir,
            )
            if has_direct_target_evidence:
                _validate_recovery_direct_target_evidence(
                    direct_target_evidence,
                    journaled_artifact_sources,
                    record.recovery_target.local_dir,
                    filename_suffix=record.recovery_target.filename_suffix,
                )
            _validate_recovery_duplicate_source_evidence(
                duplicate_source_evidence,
                move_plan,
                direct_target_evidence,
                journaled_artifact_sources,
                record.recovery_target.local_dir,
                filename_suffix=record.recovery_target.filename_suffix,
                require_destinations=True,
            )
        except Exception as exc:  # noqa: BLE001 - recovery reports per-job failures
            self._raise_recorded_recovery_failure(record, str(exc))
            return
        moved_registry = dict(record.remote_registry)
        moved_registry["artifacts_moved"] = True
        updated_record = self._transition_recovery_if_current(
            record,
            SupervisionState.CLEANUP_FAILED,
            remote_registry=moved_registry,
        )
        if updated_record is None:
            return
        record = updated_record
        try:
            cleanup_published_local_sources(record)
            if temp_root is not None:
                shutil.rmtree(temp_root, ignore_errors=True)
                temp_root = None
        except Exception as exc:  # noqa: BLE001 - preserve retryable local cleanup state
            self._raise_recorded_recovery_failure(
                record,
                str(exc),
                state=SupervisionState.CLEANUP_FAILED,
            )
            return
        if remote_workdir_lost_after_reboot:
            cleanup_failures = {}
        else:
            try:
                cleanup_failures = runner.cleanup(batch)
            except Exception as exc:  # noqa: BLE001 - recovery reports per-job failures
                self._raise_recorded_recovery_failure(
                    record,
                    str(exc),
                    state=SupervisionState.CLEANUP_FAILED,
                )
                return
        if cleanup_failures:
            self._raise_recorded_recovery_failure(
                record,
                cleanup_failures.get(record.label) or "cleanup failed",
                state=SupervisionState.CLEANUP_FAILED,
                remote_registry=moved_registry,
            )
            return
        registry = dict(record.remote_registry)
        registry["artifacts_moved"] = True
        registry["cleanup_completed"] = True
        updated_record = self._transition_recovery_if_current(
            record,
            SupervisionState.CLEANUP_FAILED,
            remote_registry=registry,
        )
        if updated_record is None:
            return
        record = updated_record
        registry = dict(record.remote_registry)
        if registry:
            registry["status"] = "collected"
            unregister_ok = (
                not registry.get("remote_unregister_required", True)
                or SupervisionCoordinator._unregister_remote_registry(record, registry)
            )
            if not unregister_ok:
                self._raise_recorded_recovery_failure(
                    record,
                    "remote watchdog unregister failed",
                    state=SupervisionState.CLEANUP_FAILED,
                    remote_registry=registry,
                )
                return
            registry["remote_unregister_required"] = False
        registry = self._finalize_collected_registry(registry)
        self._transition_recovery_if_current(
            record,
            SupervisionState.COLLECTED,
            remote_registry=registry if registry else None,
        )

    def _raise_recorded_recovery_failure(
        self,
        record: GuardianJobRecord,
        error: str,
        *,
        state: SupervisionState = SupervisionState.RECOVERY_FAILED,
        remote_registry: dict[str, Any] | None = None,
    ) -> None:
        failure_registry = remote_registry if remote_registry is not None else record.remote_registry
        registry = self._clear_recovery_claim(failure_registry)
        if self._transition_recovery_if_current(record, state, remote_registry=registry, error=error):
            raise _RecordedRecoveryFailure(error)

    def _claim_recovery_step(
        self,
        record: GuardianJobRecord,
        state: SupervisionState,
    ) -> GuardianJobRecord | None:
        if self._has_active_foreign_recovery_claim(record.remote_registry):
            return None
        registry = dict(record.remote_registry)
        registry["recovery_attempt_token"] = uuid.uuid4().hex
        registry["recovery_claimed_at"] = time.time()
        registry["recovery_claim_owner_pid"] = self.recovery_owner_pid
        registry["recovery_claim_owner_start_time"] = self.recovery_owner_start_time
        registry["recovery_claim_owner_id"] = self.recovery_owner_id
        registry["recovery_claim_expires_at"] = time.time() + max(self.owner_timeout * 60.0, 3600.0)
        return self._transition_recovery_if_current(record, state, remote_registry=registry)

    def _has_active_foreign_recovery_claim(self, registry: dict[str, Any]) -> bool:
        if not registry.get("recovery_attempt_token"):
            return False
        if self._is_self_owned_recovery_registry(registry):
            return False
        identity = self._recovery_claim_process_identity(registry)
        if identity is None:
            return False
        return self._process_matches(*identity)

    def _is_self_owned_recovery_claim(self, record: GuardianJobRecord) -> bool:
        return self._is_self_owned_recovery_registry(record.remote_registry)

    def _is_self_owned_recovery_registry(self, registry: dict[str, Any]) -> bool:
        if registry.get("recovery_claim_owner_id") != self.recovery_owner_id:
            return False
        identity = self._recovery_claim_process_identity(registry)
        if identity is None:
            return False
        claim_pid, claim_start_time = identity
        return (
            claim_pid == self.recovery_owner_pid
            and claim_start_time == self.recovery_owner_start_time
        )

    @staticmethod
    def _recovery_claim_process_identity(registry: dict[str, Any]) -> tuple[int, float] | None:
        claim_pid = registry.get("recovery_claim_owner_pid")
        if type(claim_pid) is not int:
            return None
        normalized_pid = claim_pid
        if normalized_pid <= 0:
            return None
        claim_start_time = registry.get("recovery_claim_owner_start_time")
        if type(claim_start_time) not in (int, float):
            return None
        numeric_start_time = cast(int | float, claim_start_time)
        try:
            normalized_start_time = float(numeric_start_time)
        except OverflowError:
            return None
        if not math.isfinite(normalized_start_time) or normalized_start_time <= 0.0:
            return None
        return normalized_pid, normalized_start_time

    @staticmethod
    def _clear_recovery_claim(registry: dict[str, Any]) -> dict[str, Any]:
        cleaned = dict(registry)
        for key in (
            "recovery_attempt_token",
            "recovery_claimed_at",
            "recovery_claim_owner_pid",
            "recovery_claim_owner_start_time",
            "recovery_claim_owner_id",
            "recovery_claim_expires_at",
        ):
            cleaned.pop(key, None)
        return cleaned

    @classmethod
    def _finalize_collected_registry(cls, registry: dict[str, Any]) -> dict[str, Any]:
        cleaned = cls._clear_recovery_claim(registry)
        cleaned.pop("cleanup_completed", None)
        cleaned.pop("artifact_move_plan", None)
        cleaned.pop(_DIRECT_TARGET_ARTIFACT_EVIDENCE_KEY, None)
        cleaned.pop(_DUPLICATE_ARTIFACT_SOURCE_EVIDENCE_KEY, None)
        cleaned.pop(_RUNNER_START_NEVER_DISPATCHED_KEY, None)
        return cleaned

    def _transition_recovery_if_current(
        self,
        record: GuardianJobRecord,
        state: SupervisionState,
        *,
        remote_registry: dict[str, Any] | None = None,
        expected_snapshot: HandleSnapshot | None = None,
        error: str | None = None,
    ) -> GuardianJobRecord | None:
        updated = self.journal.transition_if_current(
            record.batch_id,
            record.label,
            expected_state=record.state,
            expected_remote_registry=record.remote_registry,
            expected_snapshot=expected_snapshot,
            state=state,
            remote_registry=remote_registry,
            error=error,
        )
        if not updated:
            return None
        updated_record = self.journal.get_job(record.batch_id, record.label)
        expected_registry = remote_registry if remote_registry is not None else record.remote_registry
        if updated_record.state is not state:
            return None
        if not _remote_registries_match(updated_record.remote_registry, expected_registry):
            return None
        return updated_record

    def _journal_references_artifact_sources(
        self,
        record: GuardianJobRecord,
        source_registry: dict[str, Any],
    ) -> bool:
        artifact_sources = source_registry.get("artifact_sources")
        if not artifact_sources:
            return False
        try:
            current = self.journal.get_job(record.batch_id, record.label)
        except KeyError:
            return False
        except Exception:
            # A failed post-commit refetch is ambiguous. Preserve the files rather than
            # deleting data that the durable journal may already reference.
            return True
        return current.remote_registry.get("artifact_sources") == artifact_sources

    @staticmethod
    def _restore_harvest_state_dir_from_sources(
        runner,
        record: GuardianJobRecord,
        *,
        harvest_artifact_sources: tuple[Path, ...],
    ) -> None:
        if not harvest_artifact_sources:
            return
        harvest_dirs = {source.parent for source in harvest_artifact_sources}
        if len(harvest_dirs) != 1:
            # Ambiguous harvest layout: the journaled sources span multiple directories, so we
            # cannot point the runner at a single harvest-state directory. This degrades
            # gracefully -- the following stop_and_collect just re-downloads any remaining remote
            # slices -- so it is a non-fatal skip rather than a hard failure.
            return
        remember_harvest_state = getattr(runner, "_remember_batch_harvest_state_dir", None)
        if not callable(remember_harvest_state):
            # Contract violation, not a data condition: the recovery runner does not support
            # harvest-state restoration at all, so fail loudly instead of silently losing state.
            raise RuntimeError(
                f"recovery runner cannot restore harvest state for batch entry {record.label!r}"
            )
        remember_harvest_state(record.batch_id, record.label, harvest_dirs.pop())


class _RecordedRecoveryFailure(RuntimeError):
    pass
