"""Command line entry point for the local WireStride guardian."""

from __future__ import annotations

import argparse
import errno
import json
import math
import os
import select
import signal
import stat
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO, cast

from wirestride.errors import UnsupportedSupervisionError
from wirestride.models import SupervisionPolicy, _timing_at_least
from wirestride.supervision import (
    _MIN_GUARDIAN_LEASE_INTERVAL,
    GuardianJournal,
    LocalGuardianService,
    _ControllerLeaseDeadline,
    _require_current_process_start_time,
    _verified_controller_lease_clock_snapshot,
    current_process_start_time,
    default_state_dir,
)

ARTIFACT_LIMITS_RECOVERY_CAPABILITY = "artifact_limits_recovery"
RECOVERY_BACKOFF_CAPABILITY = "recovery_backoff"
SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY = "sensor_relative_watchdog_leases_v1"
TRANSFER_LIMITS_RECOVERY_CAPABILITY = "transfer_limits_recovery"


def _guardian_capabilities(
    *,
    sensor_relative_leases: bool = False,
) -> frozenset[str]:
    capabilities = {
        ARTIFACT_LIMITS_RECOVERY_CAPABILITY,
        RECOVERY_BACKOFF_CAPABILITY,
        TRANSFER_LIMITS_RECOVERY_CAPABILITY,
    }
    if sensor_relative_leases:
        capabilities.add(SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY)
    return frozenset(capabilities)


_RECOVERY_ERROR_BACKOFF_INITIAL_SECONDS = 0.1
_RECOVERY_ERROR_BACKOFF_MAX_SECONDS = 5.0
# Bounds the integer exponent, not the delay. _RECOVERY_ERROR_BACKOFF_MAX_SECONDS
# already clamps the value once consecutive failures reach ~7, so this only stops
# 2 ** (consecutive_failures - 1) from growing into an unbounded big-int over a
# long-lived daemon whose recovery cycle keeps failing.
_RECOVERY_ERROR_BACKOFF_MAX_EXPONENT = 16
_RECOVERY_GATE_RETRY_MAX_SECONDS = 0.05
_RECOVERY_READY_MIN_SECONDS = 0.01
_RECOVERY_BUSY_WARNINGS = (
    "running local guardian recovery is busy or degraded; retry after a successful recovery cycle",
)


def _error_type_label(error: BaseException) -> str:
    """Return a fixed non-secret category without inspecting the exception class name."""

    categories: tuple[tuple[type[BaseException], str], ...] = (
        (TimeoutError, "TimeoutError"),
        (PermissionError, "PermissionError"),
        (FileNotFoundError, "FileNotFoundError"),
        (OSError, "OSError"),
        (ValueError, "ValueError"),
        (TypeError, "TypeError"),
        (LookupError, "LookupError"),
        (RuntimeError, "RuntimeError"),
    )
    for category, label in categories:
        if isinstance(error, category):
            return label
    return "Exception"


def _write_recovery_error_diagnostic(message: str) -> None:
    """Write one bounded diagnostic without letting a full OS pipe stop lease upkeep."""

    stream = sys.stderr
    try:
        descriptor = stream.fileno()
    except (AttributeError, OSError, ValueError):
        try:
            print(message, file=stream, flush=True)
        except Exception:  # noqa: BLE001 - diagnostics must remain best effort
            pass
        return
    except Exception:  # noqa: BLE001 - unexpected stream failures must remain best effort
        return

    os_module = cast(Any, os)
    try:
        was_blocking = os_module.get_blocking(descriptor)
    except Exception:  # noqa: BLE001 - diagnostics must not stop lease upkeep
        return
    try:
        if was_blocking:
            os_module.set_blocking(descriptor, False)
        os_module.write(descriptor, f"{message}\n".encode("utf-8", errors="replace"))
    except Exception:  # noqa: BLE001 - diagnostics must not stop lease upkeep
        pass
    finally:
        if was_blocking:
            try:
                os_module.set_blocking(descriptor, True)
            except Exception:  # noqa: BLE001 - restore failures must remain isolated
                pass


def _positive_finite_float(value: str) -> float:
    try:
        parsed = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive finite number") from exc
    if not math.isfinite(parsed) or parsed <= 0:
        raise argparse.ArgumentTypeError("must be a positive finite number")
    return parsed


def _is_linux() -> bool:
    return sys.platform.startswith("linux")


def _pid_path(state_dir: Path) -> Path:
    return state_dir / "guardian.pid"


def _identity_path(state_dir: Path) -> Path:
    return state_dir / "guardian.identity.json"


def _lock_path(state_dir: Path) -> Path:
    return state_dir / "guardian.lock"


def _recovery_gate_path(state_dir: Path) -> Path:
    return state_dir / "guardian.recovery.lock"


def _recovery_error_path(state_dir: Path) -> Path:
    return state_dir / "guardian.last-error.json"


def _cleanup_recovery_gate_temps(state_dir: Path) -> None:
    try:
        for candidate in state_dir.glob("guardian.recovery.lock.tmp-*"):
            try:
                candidate.unlink()
            except OSError:
                pass
    except OSError:
        pass


def _cleanup_recovery_error_temps(state_dir: Path, *, best_effort: bool = True) -> None:
    for candidate in state_dir.glob("guardian.last-error.json.tmp-*"):
        try:
            candidate.unlink()
        except OSError:
            if not best_effort:
                raise


@dataclass(frozen=True)
class GuardianStartResult:
    """Result of attempting to ensure the local guardian daemon is available."""

    running: bool
    warnings: tuple[str, ...] = ()
    _controller_lease_clock_id: str | None = None


@dataclass(frozen=True)
class _GuardianIdentitySnapshot:
    pid: int
    start_time: float
    interval: float | None
    owner_timeout: float | None
    capabilities: frozenset[str]
    recovery_gate_device: int | None
    recovery_gate_inode: int | None
    controller_lease_clock_id: str | None = None

    @property
    def process_identity(self) -> tuple[int, float]:
        return self.pid, self.start_time


@dataclass(frozen=True)
class _GuardianEvaluation:
    result: GuardianStartResult
    snapshot: _GuardianIdentitySnapshot


def _write_guardian_identity(
    state_dir: Path,
    *,
    interval: float = 2.0,
    owner_timeout: float = 10.0,
    recovery_gate=None,
    _lease_clock_snapshot: tuple[str, float] | None = None,
) -> None:
    pid = os.getpid()
    start_time = current_process_start_time()
    if not math.isfinite(start_time) or start_time <= 0.0:
        raise RuntimeError("guardian process start identity is unavailable")
    recovery_gate_identity = None
    if recovery_gate is not None:
        gate_status = os.fstat(recovery_gate.fileno())
        recovery_gate_identity = {
            "device": int(gate_status.st_dev),
            "inode": int(gate_status.st_ino),
        }
    _atomic_write_identity_file(_pid_path(state_dir), str(pid))
    _atomic_write_identity_file(
        _identity_path(state_dir),
        json.dumps(
            {
                "pid": pid,
                "start_time": start_time,
                "state_dir": str(state_dir.resolve()),
                "interval": float(interval),
                "owner_timeout": float(owner_timeout),
                "capabilities": sorted(
                    _guardian_capabilities(
                        sensor_relative_leases=_lease_clock_snapshot is not None,
                    )
                ),
                "controller_lease_clock_id": (
                    _lease_clock_snapshot[0] if _lease_clock_snapshot is not None else None
                ),
                "recovery_gate": recovery_gate_identity,
            },
            sort_keys=True,
        ),
    )


def _atomic_write_identity_file(path: Path, contents: str) -> None:
    """Publish a complete private file while the caller owns guardian.lock."""

    descriptor, temporary_name = tempfile.mkstemp(dir=path.parent, prefix=f"{path.name}.tmp-")
    temporary_path = Path(temporary_name)
    try:
        try:
            stream = os.fdopen(descriptor, "w", encoding="utf-8")
        except BaseException:
            os.close(descriptor)
            raise
        with stream:
            stream.write(contents)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary_path, path)
    finally:
        try:
            temporary_path.unlink(missing_ok=True)
        except OSError:
            pass


def _parse_guardian_process_identity(payload: dict[str, Any]) -> tuple[int, float] | None:
    pid_value = payload.get("pid")
    start_time_value = payload.get("start_time")
    if type(pid_value) is not int or pid_value <= 0:
        return None
    if type(start_time_value) not in (int, float):
        return None
    try:
        start_time = float(cast(int | float, start_time_value))
    except OverflowError:
        return None
    if not math.isfinite(start_time) or start_time <= 0.0:
        return None
    return pid_value, start_time


def _parse_positive_finite_identity_float(value: Any) -> float | None:
    if type(value) not in (int, float):
        return None
    try:
        parsed = float(cast(int | float, value))
    except OverflowError:
        return None
    if not math.isfinite(parsed) or parsed <= 0.0:
        return None
    return parsed


def _parse_controller_lease_clock_id(value: Any) -> str | None:
    if (
        type(value) is not str
        or not value
        or any(ord(character) <= 32 or ord(character) == 127 for character in value)
    ):
        return None
    return value


def _read_guardian_snapshot(state_dir: Path) -> _GuardianIdentitySnapshot | None:
    try:
        payload = json.loads(_identity_path(state_dir).read_text(encoding="utf-8"))
    except Exception:
        return None
    if not isinstance(payload, dict):
        return None
    persisted_state_dir = payload.get("state_dir")
    if type(persisted_state_dir) is not str or not persisted_state_dir:
        return None
    try:
        persisted_path = Path(persisted_state_dir)
        if not persisted_path.is_absolute() or persisted_path.resolve() != state_dir.resolve():
            return None
    except (OSError, RuntimeError, ValueError):
        return None
    process_identity = _parse_guardian_process_identity(payload)
    if process_identity is None:
        return None
    pid, start_time = process_identity
    capabilities_payload = payload.get("capabilities", ())
    capabilities: frozenset[str] = frozenset()
    if isinstance(capabilities_payload, list) and all(
        type(value) is str for value in capabilities_payload
    ):
        capabilities = frozenset(capabilities_payload)
    gate_payload = payload.get("recovery_gate")
    gate_device = None
    gate_inode = None
    if isinstance(gate_payload, dict):
        device_value = gate_payload.get("device")
        inode_value = gate_payload.get("inode")
        if type(device_value) is int and device_value >= 0:
            gate_device = device_value
        if type(inode_value) is int and inode_value > 0:
            gate_inode = inode_value
    return _GuardianIdentitySnapshot(
        pid=pid,
        start_time=start_time,
        interval=_parse_positive_finite_identity_float(payload.get("interval")),
        owner_timeout=_parse_positive_finite_identity_float(payload.get("owner_timeout")),
        capabilities=capabilities,
        controller_lease_clock_id=_parse_controller_lease_clock_id(
            payload.get("controller_lease_clock_id")
        ),
        recovery_gate_device=gate_device,
        recovery_gate_inode=gate_inode,
    )


def _read_guardian_identity(state_dir: Path) -> tuple[int, float] | None:
    snapshot = _read_guardian_snapshot(state_dir)
    return snapshot.process_identity if snapshot is not None else None


def _guardian_is_running(state_dir: Path) -> bool:
    identity = _read_guardian_identity(state_dir)
    if identity is None:
        return False
    pid, start_time = identity
    return LocalGuardianService._process_matches(pid, start_time)


def _incompatible_guardian_result(missing_capabilities: tuple[str, ...]) -> GuardianStartResult:
    return GuardianStartResult(
        running=False,
        warnings=(
            "running local guardian lacks required capabilities: "
            + ", ".join(missing_capabilities)
            + "; stop and restart it with the current WireStride version",
        ),
    )


def _incompatible_guardian_interval_result(interval: float | None, remote_lease: float) -> GuardianStartResult:
    detail = "missing or invalid cadence metadata" if interval is None else f"interval {interval:g}s"
    return GuardianStartResult(
        running=False,
        warnings=(
            f"running local guardian has incompatible cadence ({detail}) for remote lease {remote_lease:g}s; "
            "stop and restart it with the current WireStride settings",
        ),
    )


def _incompatible_guardian_owner_timeout_result(
    actual_owner_timeout: float | None,
    requested_owner_timeout: float,
) -> GuardianStartResult:
    detail = "missing or invalid owner-timeout metadata"
    if actual_owner_timeout is not None:
        detail = f"owner timeout {actual_owner_timeout:g}s"
    return GuardianStartResult(
        running=False,
        warnings=(
            f"running local guardian has incompatible recovery timing ({detail}; requested "
            f"{requested_owner_timeout:g}s); stop and restart it with the current WireStride settings",
        ),
    )


def _incompatible_guardian_lease_clock_result() -> GuardianStartResult:
    return GuardianStartResult(
        running=False,
        warnings=(
            "running local guardian has a missing, invalid, or different controller lease clock "
            "identity; stop and restart it in the current controller time namespace",
        ),
    )


def _busy_guardian_result() -> GuardianStartResult:
    return GuardianStartResult(
        running=False,
        warnings=_RECOVERY_BUSY_WARNINGS,
    )


def _evaluate_guardian_snapshot(
    state_dir: Path,
    policy: SupervisionPolicy,
    required_capabilities: frozenset[str],
    snapshot: _GuardianIdentitySnapshot,
    *,
    controller_lease_clock_id: str | None = None,
) -> GuardianStartResult:
    missing_capabilities = tuple(sorted(required_capabilities - snapshot.capabilities))
    if missing_capabilities:
        return _incompatible_guardian_result(missing_capabilities)
    if SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY in required_capabilities:
        expected_clock_id = _parse_controller_lease_clock_id(controller_lease_clock_id)
        actual_clock_id = _parse_controller_lease_clock_id(
            snapshot.controller_lease_clock_id
        )
        if (
            expected_clock_id is None
            or actual_clock_id is None
            or actual_clock_id != expected_clock_id
        ):
            return _incompatible_guardian_lease_clock_result()
    interval = snapshot.interval
    if interval is None or not _timing_at_least(policy.remote_lease, max(1.0, interval * 3.0)):
        return _incompatible_guardian_interval_result(interval, policy.remote_lease)
    actual_owner_timeout = snapshot.owner_timeout
    if actual_owner_timeout is None or actual_owner_timeout != policy.owner_timeout:
        return _incompatible_guardian_owner_timeout_result(actual_owner_timeout, policy.owner_timeout)
    if RECOVERY_BACKOFF_CAPABILITY in required_capabilities and _guardian_recovery_is_blocked(
        state_dir,
        expected_snapshot=snapshot,
    ):
        return _busy_guardian_result()
    return GuardianStartResult(
        running=True,
        _controller_lease_clock_id=(
            expected_clock_id
            if SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY in required_capabilities
            else None
        ),
    )


def _guardian_snapshot_is_current(
    state_dir: Path,
    snapshot: _GuardianIdentitySnapshot,
) -> bool:
    return (
        _read_guardian_snapshot(state_dir) == snapshot
        and LocalGuardianService._process_matches(*snapshot.process_identity)
    )


def _running_guardian_evaluation(
    state_dir: Path,
    policy: SupervisionPolicy,
    required_capabilities: frozenset[str],
    *,
    controller_lease_clock_id: str | None = None,
) -> _GuardianEvaluation | None:
    clock_kwargs = (
        {"controller_lease_clock_id": controller_lease_clock_id}
        if controller_lease_clock_id is not None
        else {}
    )
    # One retry linearizes the common A-to-B daemon handoff without allowing an
    # identity file under continuous mutation to keep this check spinning.
    for _ in range(2):
        snapshot = _read_guardian_snapshot(state_dir)
        if snapshot is None or not LocalGuardianService._process_matches(*snapshot.process_identity):
            continue
        result = _evaluate_guardian_snapshot(
            state_dir,
            policy,
            required_capabilities,
            snapshot,
            **clock_kwargs,
        )
        if _guardian_snapshot_is_current(state_dir, snapshot):
            return _GuardianEvaluation(result=result, snapshot=snapshot)
    return None


def _running_guardian_result(
    state_dir: Path,
    policy: SupervisionPolicy,
    required_capabilities: frozenset[str],
    *,
    controller_lease_clock_id: str | None = None,
) -> GuardianStartResult:
    evaluation = _running_guardian_evaluation(
        state_dir,
        policy,
        required_capabilities,
        controller_lease_clock_id=controller_lease_clock_id,
    )
    return evaluation.result if evaluation is not None else _busy_guardian_result()


def _cleanup_guardian_identity(
    state_dir: Path,
    *,
    expected_snapshot: _GuardianIdentitySnapshot | None = None,
) -> None:
    """Remove only the observed generation; the caller must own guardian.lock.

    Publication uses that same lock, so the comparison and unlink cannot race a
    cooperating successor. A mismatched snapshot is always retained.
    """

    if _read_guardian_snapshot(state_dir) != expected_snapshot:
        return
    for path in (_pid_path(state_dir), _identity_path(state_dir)):
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


def _pidfd_exited(pidfd: int, timeout: float = 0.0) -> bool:
    select_module = cast(Any, select)
    poller = select_module.poll()
    poller.register(pidfd, select_module.POLLIN)
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        remaining = max(0.0, deadline - time.monotonic())
        events = poller.poll(math.ceil(min(60.0, remaining) * 1000))
        if any(mask & (select_module.POLLIN | select_module.POLLHUP) for _, mask in events):
            return True
        if events:
            raise OSError("guardian process identity handle is invalid")
        if time.monotonic() >= deadline:
            return False


def _guardian_identity_file_is_absent(state_dir: Path) -> bool:
    """Distinguish a missing identity from present or uninspectable state."""

    try:
        _identity_path(state_dir).lstat()
    except FileNotFoundError:
        return True
    return False


def _refuse_unverifiable_guardian_identity() -> int:
    print("guardian stop refused an unverifiable identity file", file=sys.stderr)
    return 1


def _finish_guardian_stop(
    state_dir: Path,
    snapshot: _GuardianIdentitySnapshot | None,
    deadline: float,
) -> int:
    while True:
        lock_file = _acquire_guardian_lock(state_dir)
        if lock_file is not None:
            try:
                if snapshot is None:
                    try:
                        identity_absent = _guardian_identity_file_is_absent(state_dir)
                    except OSError:
                        return _refuse_unverifiable_guardian_identity()
                    if not identity_absent:
                        return _refuse_unverifiable_guardian_identity()
                _cleanup_guardian_identity(state_dir, expected_snapshot=snapshot)
            finally:
                lock_file.close()
            return 0
        remaining = deadline - time.monotonic()
        if remaining <= 0.0:
            print("guardian stop timed out waiting for the state directory lock", file=sys.stderr)
            return 1
        time.sleep(min(0.05, remaining))


def _stop_guardian(state_dir: Path, *, timeout: float) -> int:
    """Stop one exact snapshot without ever signalling a reusable numeric PID."""

    snapshot = _read_guardian_snapshot(state_dir)
    if not _is_linux():
        if snapshot is None:
            try:
                identity_absent = _guardian_identity_file_is_absent(state_dir)
            except OSError:
                return _refuse_unverifiable_guardian_identity()
            if not identity_absent:
                return _refuse_unverifiable_guardian_identity()
            return 0
        print("identity-bound guardian stop requires Linux pidfd support", file=sys.stderr)
        return 1
    deadline = time.monotonic() + timeout
    if snapshot is None:
        # A missing/invalid snapshot while the daemon lock is held is not proof
        # of absence. Never delete a concurrently published identity.
        return _finish_guardian_stop(state_dir, None, deadline)
    pidfd_open = getattr(os, "pidfd_open", None)
    pidfd_send_signal = getattr(signal, "pidfd_send_signal", None)
    if not callable(pidfd_open) or not callable(pidfd_send_signal):
        print("identity-bound guardian stop requires Linux pidfd support", file=sys.stderr)
        return 1
    try:
        pidfd = pidfd_open(snapshot.pid, 0)
    except ProcessLookupError:
        return _finish_guardian_stop(state_dir, snapshot, deadline)
    except (OSError, OverflowError):
        print("guardian stop could not acquire a process identity handle", file=sys.stderr)
        return 1
    try:
        if not _pidfd_exited(pidfd):
            if not _guardian_snapshot_is_current(state_dir, snapshot):
                if _read_guardian_snapshot(state_dir) != snapshot or not _pidfd_exited(pidfd):
                    print("guardian stop refused a changed or unverifiable process identity", file=sys.stderr)
                    return 1
            else:
                try:
                    pidfd_send_signal(pidfd, signal.SIGTERM, None, 0)
                except ProcessLookupError:
                    pass
                except OSError:
                    print("guardian stop could not signal the verified process", file=sys.stderr)
                    return 1
                if not _pidfd_exited(pidfd, max(0.0, deadline - time.monotonic())):
                    print("guardian stop timed out waiting for process termination", file=sys.stderr)
                    return 1
    except OSError:
        print("guardian stop could not verify process termination", file=sys.stderr)
        return 1
    finally:
        os.close(pidfd)
    return _finish_guardian_stop(state_dir, snapshot, deadline)


def _record_recovery_error(
    state_dir: Path,
    *,
    error: Exception,
    consecutive_failures: int,
    retry_delay: float,
    guardian_identity: tuple[int, float] | None = None,
) -> None:
    """Best-effort atomically expose bounded, non-secret failure metadata."""

    if guardian_identity is None:
        guardian_identity = _read_guardian_identity(state_dir)
    if guardian_identity is None:
        guardian_identity = (os.getpid(), current_process_start_time())
    guardian_pid, guardian_start_time = guardian_identity
    payload = {
        "consecutive_failures": int(consecutive_failures),
        "error_type": _error_type_label(error),
        "guardian_pid": int(guardian_pid),
        "guardian_start_time": float(guardian_start_time),
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "retry_delay_seconds": float(retry_delay),
    }
    _cleanup_recovery_error_temps(state_dir)
    descriptor, temp_name = tempfile.mkstemp(
        dir=state_dir,
        prefix="guardian.last-error.json.tmp-",
    )
    temp_path = Path(temp_name)
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(payload, stream, sort_keys=True)
            stream.write("\n")
        os.chmod(temp_path, 0o600)
        os.replace(temp_path, _recovery_error_path(state_dir))
    finally:
        try:
            temp_path.unlink()
        except FileNotFoundError:
            pass


def _clear_recovery_error(state_dir: Path) -> None:
    try:
        _recovery_error_path(state_dir).unlink()
    except FileNotFoundError:
        pass
    _cleanup_recovery_error_temps(state_dir, best_effort=False)


def _wait_for_controller_lease_deadline(
    service: LocalGuardianService,
    deadline: _ControllerLeaseDeadline,
) -> None:
    while True:
        remaining = service._controller_lease_deadline_remaining(deadline)
        if remaining <= 0.0:
            return
        time.sleep(min(_MIN_GUARDIAN_LEASE_INTERVAL, remaining))


def _sleep_with_lease_maintenance(service: LocalGuardianService, retry_delay: float) -> None:
    deadline = service._controller_lease_deadline_after(max(0.0, float(retry_delay)))
    while True:
        remaining = service._controller_lease_deadline_remaining(deadline)
        if remaining <= 0.0:
            return
        lease_poll_interval = max(0.001, float(service.next_lease_poll_interval))
        maintenance_deadline = service._controller_lease_deadline_after(
            min(remaining, lease_poll_interval),
            cap=deadline,
        )
        _wait_for_controller_lease_deadline(service, maintenance_deadline)
        if service._controller_lease_deadline_remaining(deadline) <= 0.0:
            return
        service._maintain_live_remote_leases_once_best_effort()


def _prepare_guardian_state_dir(state_dir: str | os.PathLike[str] | None) -> Path:
    return GuardianJournal(state_dir).state_dir


def _acquire_guardian_lock(state_dir: Path):
    if not _is_linux():
        return None
    import fcntl

    descriptor = os.open(
        _lock_path(state_dir),
        os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        0o600,
    )
    try:
        file_status = os.fstat(descriptor)
        if not stat.S_ISREG(file_status.st_mode) or file_status.st_nlink != 1:
            raise PermissionError("refusing to use unsafe guardian lock file")
        lock_file = os.fdopen(descriptor, "r+", encoding="utf-8")
    except BaseException:
        os.close(descriptor)
        raise
    try:
        fcntl_module = cast(Any, fcntl)
        fcntl_module.flock(lock_file.fileno(), fcntl_module.LOCK_EX | fcntl_module.LOCK_NB)
    except OSError:
        lock_file.close()
        return None
    return lock_file


def _open_recovery_gate_file(path: Path, *, create: bool) -> TextIO:
    flags = (
        os.O_RDWR
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    if create:
        flags |= os.O_CREAT
    descriptor = os.open(path, flags, 0o600)
    try:
        file_status = os.fstat(descriptor)
        if not stat.S_ISREG(file_status.st_mode) or file_status.st_nlink != 1:
            raise PermissionError(f"refusing to use unsafe guardian recovery gate: {path}")
        if create:
            os_module = cast(Any, os)
            os_module.fchmod(descriptor, 0o600)
        return os.fdopen(descriptor, "r+", encoding="utf-8")
    except Exception:
        os.close(descriptor)
        raise


def _replace_contended_recovery_gate(state_dir: Path) -> TextIO:
    _cleanup_recovery_gate_temps(state_dir)
    descriptor, temp_name = tempfile.mkstemp(
        dir=state_dir,
        prefix="guardian.recovery.lock.tmp-",
    )
    temp_path = Path(temp_name)
    gate_file = None
    try:
        file_status = os.fstat(descriptor)
        if not stat.S_ISREG(file_status.st_mode) or file_status.st_nlink != 1:
            raise PermissionError(f"refusing to publish unsafe guardian recovery gate: {temp_path}")
        os_module = cast(Any, os)
        os_module.fchmod(descriptor, 0o600)
        gate_file = os.fdopen(descriptor, "r+", encoding="utf-8")
        descriptor = -1
        import fcntl

        fcntl_module = cast(Any, fcntl)
        fcntl_module.flock(
            gate_file.fileno(),
            fcntl_module.LOCK_EX | fcntl_module.LOCK_NB,
        )
        os.replace(temp_path, _recovery_gate_path(state_dir))
        return gate_file
    except Exception:
        if gate_file is not None:
            try:
                gate_file.close()
            except OSError:
                pass
        elif descriptor >= 0:
            try:
                os.close(descriptor)
            except OSError:
                pass
        try:
            temp_path.unlink()
        except OSError:
            pass
        raise


def _acquire_recovery_gate(state_dir: Path, *, replace_contended: bool = False):
    if not _is_linux():
        return None
    import fcntl

    gate_file = _open_recovery_gate_file(_recovery_gate_path(state_dir), create=True)
    try:
        fcntl_module = cast(Any, fcntl)
        fcntl_module.flock(
            gate_file.fileno(),
            fcntl_module.LOCK_EX | fcntl_module.LOCK_NB,
        )
    except OSError as exc:
        gate_file.close()
        if replace_contended and exc.errno in (errno.EACCES, errno.EAGAIN):
            return _replace_contended_recovery_gate(state_dir)
        raise
    return gate_file


def _lock_recovery_gate(gate_file) -> bool:
    if gate_file is None:
        if _is_linux():
            raise RuntimeError("guardian recovery gate is unavailable")
        return True
    if gate_file.closed:
        raise RuntimeError("guardian recovery gate is closed")
    try:
        import fcntl
    except ImportError as exc:
        raise RuntimeError("guardian recovery gate locking is unavailable") from exc

    fcntl_module = cast(Any, fcntl)
    try:
        fcntl_module.flock(
            gate_file.fileno(),
            fcntl_module.LOCK_EX | fcntl_module.LOCK_NB,
        )
    except OSError as exc:
        if exc.errno in (errno.EACCES, errno.EAGAIN):
            return False
        raise
    return True


def _unlock_recovery_gate(gate_file) -> None:
    if gate_file is None or gate_file.closed:
        return
    try:
        import fcntl
    except ImportError:
        return
    try:
        fcntl_module = cast(Any, fcntl)
        fcntl_module.flock(gate_file.fileno(), fcntl_module.LOCK_UN)
    except OSError:
        pass


def _release_recovery_gate(gate_file) -> None:
    if gate_file is None or gate_file.closed:
        return
    _unlock_recovery_gate(gate_file)
    gate_file.close()


def _guardian_recovery_is_blocked(
    state_dir: Path,
    *,
    expected_snapshot: _GuardianIdentitySnapshot | None = None,
) -> bool:
    if not _is_linux():
        return False
    try:
        import fcntl
    except ImportError:
        return True
    snapshot = expected_snapshot or _read_guardian_snapshot(state_dir)
    if (
        snapshot is None
        or snapshot.recovery_gate_device is None
        or snapshot.recovery_gate_inode is None
    ):
        return True
    if not LocalGuardianService._process_matches(*snapshot.process_identity):
        return True
    try:
        gate_file = _open_recovery_gate_file(_recovery_gate_path(state_dir), create=False)
    except OSError:
        return True
    try:
        gate_status = os.fstat(gate_file.fileno())
        if (gate_status.st_dev, gate_status.st_ino) != (
            snapshot.recovery_gate_device,
            snapshot.recovery_gate_inode,
        ):
            return True
        fcntl_module = cast(Any, fcntl)
        try:
            fcntl_module.flock(
                gate_file.fileno(),
                fcntl_module.LOCK_EX | fcntl_module.LOCK_NB,
            )
        except OSError:
            return True
        if (
            _read_guardian_snapshot(state_dir) != snapshot
            or not LocalGuardianService._process_matches(*snapshot.process_identity)
        ):
            return True
        try:
            fcntl_module.flock(gate_file.fileno(), fcntl_module.LOCK_UN)
        except OSError:
            return True
        return False
    finally:
        gate_file.close()


def _daemonize_and_run(
    state_dir: Path,
    interval: float,
    owner_timeout: float,
    lock_file,
    *,
    lease_clock_snapshot: tuple[str, float] | None = None,
) -> None:
    os_module = cast(Any, os)
    if os_module.fork() > 0:
        return
    os_module.setsid()
    if os_module.fork() > 0:
        os._exit(0)
    with open(os.devnull, "rb", buffering=0) as stdin:
        os.dup2(stdin.fileno(), 0)
    with open(os.devnull, "ab", buffering=0) as stdout:
        os.dup2(stdout.fileno(), 1)
        os.dup2(stdout.fileno(), 2)
    recovery_gate = _acquire_recovery_gate(state_dir, replace_contended=True)
    published_snapshot = None
    try:
        service = _build_guardian_service(
            state_dir,
            interval,
            owner_timeout,
            lease_clock_snapshot=lease_clock_snapshot,
        )
        _write_guardian_identity(
            state_dir,
            interval=interval,
            owner_timeout=owner_timeout,
            recovery_gate=recovery_gate,
            _lease_clock_snapshot=lease_clock_snapshot,
        )
        published_snapshot = _read_guardian_snapshot(state_dir)
        _run_loop(
            state_dir,
            interval,
            owner_timeout,
            recovery_gate=recovery_gate,
            lease_clock_snapshot=lease_clock_snapshot,
            _service=service,
        )
    finally:
        _cleanup_guardian_identity(state_dir, expected_snapshot=published_snapshot)
        _release_recovery_gate(recovery_gate)
        if lock_file is not None:
            lock_file.close()


def _wait_for_recovery_gate(service: LocalGuardianService, gate_file) -> None:
    while not _lock_recovery_gate(gate_file):
        service._maintain_live_remote_leases_once_best_effort()
        retry_delay = min(
            _RECOVERY_GATE_RETRY_MAX_SECONDS,
            max(0.001, float(service.next_lease_poll_interval)),
        )
        _wait_for_controller_lease_deadline(
            service,
            service._controller_lease_deadline_after(retry_delay),
        )


def _run_loop(
    state_dir: Path,
    interval: float,
    owner_timeout: float,
    *,
    recovery_gate=None,
    lease_clock_snapshot: tuple[str, float] | None = None,
    _service: LocalGuardianService | None = None,
) -> None:
    service = _service
    if service is None:
        service = _build_guardian_service(
            state_dir,
            interval,
            owner_timeout,
            lease_clock_snapshot=lease_clock_snapshot,
        )
    _run_guardian_service_loop(
        state_dir,
        interval,
        service,
        recovery_gate=recovery_gate,
    )


def _build_guardian_service(
    state_dir: Path,
    interval: float,
    owner_timeout: float,
    *,
    lease_clock_snapshot: tuple[str, float] | None,
) -> LocalGuardianService:
    if lease_clock_snapshot is not None:
        return LocalGuardianService(
            state_dir,
            owner_timeout=owner_timeout,
            lease_poll_interval=interval,
            _strict_clock=True,
            _startup_lease_clock_snapshot=lease_clock_snapshot,
        )
    return LocalGuardianService(
        state_dir,
        owner_timeout=owner_timeout,
        lease_poll_interval=interval,
        _strict_clock=False,
        _lease_renewal_enabled=False,
    )


def _run_guardian_service_loop(
    state_dir: Path,
    interval: float,
    service: LocalGuardianService,
    *,
    recovery_gate=None,
) -> None:
    guardian_identity = _read_guardian_identity(state_dir)
    if guardian_identity is None:
        guardian_identity = (os.getpid(), current_process_start_time())
    consecutive_failures = 0
    # Start pending so a fresh daemon clears a guardian.last-error.json left behind by a
    # previously crashed daemon on its first successful cycle, even when this process itself
    # never fails.
    recovery_error_cleanup_pending = True
    owns_recovery_gate = recovery_gate is None
    if owns_recovery_gate:
        recovery_gate = _acquire_recovery_gate(state_dir)
    try:
        while True:
            try:
                service.recover_once(wait_for_lease_workers=False)
            except Exception as exc:  # noqa: BLE001 - the daemon must survive one failed recovery cycle
                consecutive_failures += 1
                recovery_error_cleanup_pending = True
                error_type = _error_type_label(exc)
                retry_delay = min(
                    _RECOVERY_ERROR_BACKOFF_MAX_SECONDS,
                    _RECOVERY_ERROR_BACKOFF_INITIAL_SECONDS
                    * (2 ** min(consecutive_failures - 1, _RECOVERY_ERROR_BACKOFF_MAX_EXPONENT)),
                )
                try:
                    _record_recovery_error(
                        state_dir,
                        error=exc,
                        consecutive_failures=consecutive_failures,
                        retry_delay=retry_delay,
                        guardian_identity=guardian_identity,
                    )
                except Exception:  # noqa: BLE001 - failure reporting must not terminate the daemon
                    pass
                _write_recovery_error_diagnostic(
                    "wirestride guardian recovery cycle failed "
                    f"({error_type}); retrying in {retry_delay:g}s"
                )
                _sleep_with_lease_maintenance(service, retry_delay)
                continue
            consecutive_failures = 0
            if recovery_error_cleanup_pending:
                try:
                    _clear_recovery_error(state_dir)
                except OSError:
                    pass
                else:
                    recovery_error_cleanup_pending = False
            _unlock_recovery_gate(recovery_gate)
            _wait_for_controller_lease_deadline(
                service,
                service._controller_lease_deadline_after(
                    max(
                        _RECOVERY_READY_MIN_SECONDS,
                        min(interval, service.next_lease_poll_interval),
                    )
                ),
            )
            _wait_for_recovery_gate(service, recovery_gate)
    finally:
        if owns_recovery_gate:
            _release_recovery_gate(recovery_gate)


def _is_recovery_busy_result(result: GuardianStartResult) -> bool:
    return not result.running and result.warnings == _RECOVERY_BUSY_WARNINGS


def _recovery_gate_poll_interval(verify_interval: float) -> float:
    return min(
        _RECOVERY_READY_MIN_SECONDS / 2.0,
        max(0.001, float(verify_interval)),
    )


def _wait_for_existing_guardian(
    state_dir: Path,
    policy: SupervisionPolicy,
    required_capabilities: frozenset[str],
    controller_lease_clock_id: str | None = None,
    *,
    verify_timeout: float,
    verify_interval: float,
    deadline: float | None = None,
) -> GuardianStartResult | None:
    if deadline is None:
        deadline = time.monotonic() + max(0.0, float(verify_timeout))
    handoff_retry_available = True
    while _guardian_is_running(state_dir):
        clock_kwargs = (
            {"controller_lease_clock_id": controller_lease_clock_id}
            if controller_lease_clock_id is not None
            else {}
        )
        evaluation = _running_guardian_evaluation(
            state_dir,
            policy,
            required_capabilities,
            **clock_kwargs,
        )
        if evaluation is None or not _guardian_snapshot_is_current(
            state_dir,
            evaluation.snapshot,
        ):
            if handoff_retry_available and (
                verify_timeout <= 0 or time.monotonic() < deadline
            ):
                handoff_retry_available = False
                continue
            now = time.monotonic()
            if verify_timeout <= 0 or now >= deadline:
                return None
            time.sleep(min(_recovery_gate_poll_interval(verify_interval), deadline - now))
            if time.monotonic() >= deadline:
                return None
            handoff_retry_available = True
            continue
        handoff_retry_available = True
        result = evaluation.result
        if not _is_recovery_busy_result(result):
            if verify_timeout <= 0 or time.monotonic() <= deadline:
                return result
            return None
        now = time.monotonic()
        if verify_timeout <= 0 or now >= deadline:
            if _guardian_snapshot_is_current(state_dir, evaluation.snapshot):
                return result
            return None
        time.sleep(min(_recovery_gate_poll_interval(verify_interval), deadline - now))
        if time.monotonic() >= deadline:
            if _guardian_snapshot_is_current(state_dir, evaluation.snapshot):
                return result
            return None
    return None


def ensure_guardian_running(
    policy: SupervisionPolicy,
    *,
    verify_timeout: float = 10.0,
    verify_interval: float = 0.05,
    required_capabilities: Iterable[str] = (),
) -> GuardianStartResult:
    """Best-effort Linux daemon launcher used by supervised starts."""

    required_capabilities_set = frozenset(required_capabilities)
    if not policy.enabled:
        return GuardianStartResult(running=False)
    if not _is_linux():
        return GuardianStartResult(
            running=False,
            warnings=("local guardian auto-start is supported only on Linux in v1",),
        )
    try:
        _require_current_process_start_time()
    except UnsupportedSupervisionError:
        return GuardianStartResult(
            running=False,
            warnings=(
                "local guardian cannot establish ownership because Linux process start identity is unavailable",
            ),
        )
    lease_clock_snapshot = None
    if SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY in required_capabilities_set:
        lease_clock_snapshot = _verified_controller_lease_clock_snapshot()
    if (
        SENSOR_RELATIVE_WATCHDOG_LEASES_CAPABILITY in required_capabilities_set
        and lease_clock_snapshot is None
    ):
        return GuardianStartResult(
            running=False,
            warnings=(
                "local guardian cannot provide sensor-relative leases because Linux CLOCK_BOOTTIME, "
                "the boot identity, or the time-namespace identity is unavailable",
            ),
        )
    clock_kwargs = (
        {"controller_lease_clock_id": lease_clock_snapshot[0]}
        if lease_clock_snapshot is not None
        else {}
    )
    try:
        state_dir = _prepare_guardian_state_dir(policy.state_dir or default_state_dir())
    except Exception as exc:  # noqa: BLE001 - surfaced to caller as best-effort status
        return GuardianStartResult(
            running=False,
            warnings=(f"local guardian state directory is not usable: {exc}",),
        )
    verification_timeout = max(0.0, float(verify_timeout))
    verification_deadline = time.monotonic() + verification_timeout
    if _guardian_is_running(state_dir):
        existing_result = _wait_for_existing_guardian(
            state_dir,
            policy,
            required_capabilities_set,
            **clock_kwargs,
            verify_timeout=verification_timeout,
            verify_interval=verify_interval,
            deadline=verification_deadline,
        )
        if existing_result is not None:
            return existing_result
    if not policy.auto_start_guardian:
        return GuardianStartResult(
            running=False,
            warnings=("local guardian auto-start is disabled and no guardian is running",),
        )
    if verification_timeout > 0 and time.monotonic() >= verification_deadline:
        return GuardianStartResult(
            running=False,
            warnings=("local guardian verification timeout expired before auto-start",),
        )
    command = [
        sys.executable,
        "-m",
        "wirestride.guardian",
        "start",
        "--state-dir",
        str(state_dir),
        "--interval",
        format(policy.heartbeat_interval, ".17g"),
        "--owner-timeout",
        format(policy.owner_timeout, ".17g"),
        "--daemonize",
    ]
    try:
        subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception as exc:  # noqa: BLE001 - surfaced to caller as best-effort status
        return GuardianStartResult(
            running=False,
            warnings=(f"local guardian auto-start failed: {exc}",),
        )

    deadline = verification_deadline
    busy_evaluation = None
    first_check = verification_timeout <= 0 or time.monotonic() < deadline
    handoff_retry_pending = False
    while first_check or handoff_retry_pending or time.monotonic() < deadline:
        retrying_handoff = handoff_retry_pending
        handoff_retry_pending = False
        first_check = False
        if _guardian_is_running(state_dir):
            evaluation = _running_guardian_evaluation(
                state_dir,
                policy,
                required_capabilities_set,
                **clock_kwargs,
            )
            if evaluation is None or not _guardian_snapshot_is_current(
                state_dir,
                evaluation.snapshot,
            ):
                if not retrying_handoff and (
                    verification_timeout <= 0 or time.monotonic() < deadline
                ):
                    handoff_retry_pending = True
                    continue
                if verification_timeout <= 0:
                    break
            else:
                running_result = evaluation.result
                if not _is_recovery_busy_result(running_result):
                    if verification_timeout <= 0 or time.monotonic() <= deadline:
                        return running_result
                    break
                busy_evaluation = evaluation
        if verification_timeout <= 0:
            break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(_recovery_gate_poll_interval(verify_interval), remaining))
    if (
        busy_evaluation is not None
        and _guardian_snapshot_is_current(state_dir, busy_evaluation.snapshot)
    ):
        return busy_evaluation.result
    return GuardianStartResult(
        running=False,
        warnings=("local guardian did not become reachable after auto-start",),
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="wirestride-guardian")
    subparsers = parser.add_subparsers(dest="command", required=True)

    start_parser = subparsers.add_parser("start")
    start_parser.add_argument("--state-dir", type=Path, default=default_state_dir())
    start_parser.add_argument("--interval", type=_positive_finite_float, default=2.0)
    start_parser.add_argument("--owner-timeout", type=_positive_finite_float, default=10.0)
    start_parser.add_argument("--daemonize", action="store_true")

    status_parser = subparsers.add_parser("status")
    status_parser.add_argument("--state-dir", type=Path, default=default_state_dir())

    recover_parser = subparsers.add_parser("recover")
    recover_parser.add_argument("--state-dir", type=Path, default=default_state_dir())
    recover_parser.add_argument("--owner-timeout", type=_positive_finite_float, default=10.0)

    stop_parser = subparsers.add_parser("stop")
    stop_parser.add_argument("--state-dir", type=Path, default=default_state_dir())
    stop_parser.add_argument("--timeout", type=_positive_finite_float, default=10.0)

    args = parser.parse_args(argv)
    if args.command == "start":
        if not _is_linux():
            print("wirestride-guardian start is supported only on Linux in v1", file=sys.stderr)
            return 1
        try:
            _require_current_process_start_time()
        except UnsupportedSupervisionError:
            print(
                "wirestride guardian start requires a verified Linux process start identity",
                file=sys.stderr,
            )
            return 1
        state_dir = _prepare_guardian_state_dir(args.state_dir)
        if _guardian_is_running(state_dir):
            return 0
        lock_file = _acquire_guardian_lock(state_dir)
        if lock_file is None:
            return 0
        if _guardian_is_running(state_dir):
            lock_file.close()
            return 0
        lease_clock_snapshot = _verified_controller_lease_clock_snapshot()
        if args.daemonize:
            _daemonize_and_run(
                state_dir,
                args.interval,
                args.owner_timeout,
                lock_file,
                lease_clock_snapshot=lease_clock_snapshot,
            )
            return 0
        recovery_gate = _acquire_recovery_gate(state_dir, replace_contended=True)
        published_snapshot = None
        try:
            service = _build_guardian_service(
                state_dir,
                args.interval,
                args.owner_timeout,
                lease_clock_snapshot=lease_clock_snapshot,
            )
            _write_guardian_identity(
                state_dir,
                interval=args.interval,
                owner_timeout=args.owner_timeout,
                recovery_gate=recovery_gate,
                _lease_clock_snapshot=lease_clock_snapshot,
            )
            published_snapshot = _read_guardian_snapshot(state_dir)
            _run_loop(
                state_dir,
                args.interval,
                args.owner_timeout,
                recovery_gate=recovery_gate,
                lease_clock_snapshot=lease_clock_snapshot,
                _service=service,
            )
        finally:
            _cleanup_guardian_identity(state_dir, expected_snapshot=published_snapshot)
            _release_recovery_gate(recovery_gate)
            lock_file.close()
        return 0
    if args.command == "status":
        journal = GuardianJournal(args.state_dir)
        for record in journal.list_jobs():
            print(f"{record.batch_id}\t{record.label}\t{record.state.value}")
        return 0
    if args.command == "recover":
        lock_file = None
        try:
            try:
                if _is_linux():
                    _require_current_process_start_time()
                state_dir = _prepare_guardian_state_dir(args.state_dir)
                if _is_linux():
                    lock_file = _acquire_guardian_lock(state_dir)
                    if lock_file is None:
                        print(
                            "guardian recovery refused: another guardian process holds this state directory lock",
                            file=sys.stderr,
                        )
                        return 1
                lease_clock_snapshot = _verified_controller_lease_clock_snapshot()
                if lease_clock_snapshot is not None:
                    service = LocalGuardianService(
                        state_dir,
                        owner_timeout=args.owner_timeout,
                        _strict_clock=True,
                        _startup_lease_clock_snapshot=lease_clock_snapshot,
                    )
                else:
                    service = LocalGuardianService(
                        state_dir,
                        owner_timeout=args.owner_timeout,
                        _strict_clock=False,
                        _lease_renewal_enabled=False,
                    )
                failures = service.recover_once()
                if failures:
                    for key, message in failures.items():
                        print(f"{key}: {message}", file=sys.stderr)
                    return 1
                return 0
            finally:
                if lock_file is not None:
                    lock_file.close()
        except Exception as exc:  # noqa: BLE001 - CLI failures need a safe bounded diagnostic
            _write_recovery_error_diagnostic(
                f"wirestride guardian recovery failed ({_error_type_label(exc)})"
            )
            return 1
    if args.command == "stop":
        state_dir = _prepare_guardian_state_dir(args.state_dir)
        return _stop_guardian(state_dir, timeout=args.timeout)
    return 64


if __name__ == "__main__":
    raise SystemExit(main())
