"""Typed models used across the package."""

from __future__ import annotations

import math
import os
import posixpath
from collections.abc import Mapping
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from fnmatch import fnmatchcase
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Literal, cast
from unicodedata import category

from wirestride.errors import RouteValidationError
from wirestride.utils import (
    DEFAULT_MAX_ARTIFACT_BYTES,
    DEFAULT_MAX_ARTIFACT_FILES,
    DEFAULT_MAX_ARTIFACT_TOTAL_BYTES,
    SU_PASSWORD_FILE_ENV_VAR,
    SUDO_PASSWORD_ENV_VAR,
    SUDO_PASSWORD_FILE_ENV_VAR,
    build_job_id,
    normalize_local_artifact_name,
    normalize_timeout_seconds,
    safe_name,
    strftime_directive_at,
    validate_posix_account_name,
    validate_remote_leaf_name,
    validate_secret_text,
    validate_user_env,
)


class StopSignal(str, Enum):
    """Signals supported by the remote job runner."""

    INT = "INT"
    TERM = "TERM"
    KILL = "KILL"


class JobState(str, Enum):
    """Observed remote job state."""

    RUNNING = "running"
    EXITED = "exited"
    UNKNOWN = "unknown"


class ObservationOutcome(str, Enum):
    """Outcome of attempting to observe a remote job."""

    OBSERVED = "observed"
    TIMEOUT = "timeout"
    CONNECTION_FAILED = "connection_failed"
    REMOTE_ERROR = "remote_error"


class ExecutionLifecycle(str, Enum):
    """How a remote tool lifecycle is owned."""

    DETACHED = "detached"
    ATTACHED_PTY = "attached_pty"


class PrivilegeStrategy(str, Enum):
    """Privilege boundary for tool start, stop, and artifact collection."""

    NONE = "none"
    SUDO_COMMAND_ONLY = "sudo_command_only"
    SUDO_LIFECYCLE = "sudo_lifecycle"
    SU_LOGIN_SHELL = "su_login_shell"


RUNNER_RESERVED_REMOTE_NAMES = frozenset(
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


@dataclass(frozen=True)
class ExecutionStrategy:
    """Explicit lifecycle and privilege policy for capture tools."""

    lifecycle: ExecutionLifecycle = ExecutionLifecycle.DETACHED
    privilege: PrivilegeStrategy = PrivilegeStrategy.NONE

    def __post_init__(self) -> None:
        try:
            lifecycle = ExecutionLifecycle(self.lifecycle)
            privilege = PrivilegeStrategy(self.privilege)
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "lifecycle", lifecycle)
        object.__setattr__(self, "privilege", privilege)
        if lifecycle == ExecutionLifecycle.DETACHED and privilege == PrivilegeStrategy.SU_LOGIN_SHELL:
            raise RouteValidationError("SU_LOGIN_SHELL requires ExecutionLifecycle.ATTACHED_PTY")

    def to_dict(self) -> dict[str, str]:
        return {
            "lifecycle": self.lifecycle.value,
            "privilege": self.privilege.value,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> ExecutionStrategy | None:
        if data is None:
            return None
        if not isinstance(data, dict):
            raise RouteValidationError("execution strategy must be a mapping")
        return cls(
            lifecycle=data.get("lifecycle", ExecutionLifecycle.DETACHED.value),
            privilege=data.get("privilege", PrivilegeStrategy.NONE.value),
        )


SupervisionMode = Literal["required", "best_effort"]
TcpdumpDirection = Literal["in", "out", "inout"]
TcpdumpTimestampPrecision = Literal["micro", "nano"]
_MIN_SUPERVISION_HEARTBEAT_INTERVAL = 0.01
_MIN_SUPERVISION_REMOTE_LEASE = 1.0
_MIN_REMOTE_WATCHDOG_SCAN_INTERVAL = 0.05
# Keeps the remote sleep duration portable while remaining far beyond practical cadences.
_MAX_REMOTE_WATCHDOG_SCAN_INTERVAL = 1_000_000_000_000.0
# Keeps rendered watchdog epochs within signed 64-bit shell arithmetic with ample clock headroom.
_MAX_SUPERVISION_REMOTE_LEASE = 1_000_000_000_000.0
_TIMING_COMPARISON_ULPS = 4.0


def _timings_equal(left: float, right: float) -> bool:
    if left == right:
        return True
    if not math.isfinite(left) or not math.isfinite(right):
        return False
    tolerance = _TIMING_COMPARISON_ULPS * max(math.ulp(left), math.ulp(right))
    return abs(left - right) <= tolerance


def _timing_at_least(value: float, minimum: float) -> bool:
    return value >= minimum or _timings_equal(value, minimum)


@dataclass(frozen=True)
class SupervisionPolicy:
    """Crash-supervision settings for detached Linux jobs."""

    enabled: bool = False
    state_dir: Path | None = None
    heartbeat_interval: float = 2.0
    owner_timeout: float = 10.0
    remote_lease: float = 60.0
    remote_scan_interval: float = 2.0
    auto_start_guardian: bool = True
    mode: SupervisionMode = "required"

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "enabled",
            _validate_bool_option(self.enabled, field_name="supervision enabled"),
        )
        object.__setattr__(
            self,
            "auto_start_guardian",
            _validate_bool_option(
                self.auto_start_guardian,
                field_name="supervision auto_start_guardian",
            ),
        )
        if self.mode not in ("required", "best_effort"):
            raise RouteValidationError("supervision mode must be 'required' or 'best_effort'")
        if self.state_dir is not None:
            object.__setattr__(self, "state_dir", Path(self.state_dir))
        for field_name in ("heartbeat_interval", "owner_timeout", "remote_lease", "remote_scan_interval"):
            try:
                value = float(getattr(self, field_name))
            except (TypeError, ValueError, OverflowError) as exc:
                raise RouteValidationError(f"supervision {field_name} must be finite") from exc
            if not math.isfinite(value):
                raise RouteValidationError(f"supervision {field_name} must be finite")
            if value <= 0:
                raise RouteValidationError(f"supervision {field_name} must be positive")
            object.__setattr__(self, field_name, value)
        if self.heartbeat_interval < _MIN_SUPERVISION_HEARTBEAT_INTERVAL:
            raise RouteValidationError(
                f"supervision heartbeat_interval must be at least {_MIN_SUPERVISION_HEARTBEAT_INTERVAL:g} seconds"
            )
        if self.remote_scan_interval < _MIN_REMOTE_WATCHDOG_SCAN_INTERVAL:
            raise RouteValidationError(
                "supervision remote_scan_interval must be at least "
                f"{_MIN_REMOTE_WATCHDOG_SCAN_INTERVAL:g} seconds"
            )
        if self.remote_scan_interval > _MAX_REMOTE_WATCHDOG_SCAN_INTERVAL:
            raise RouteValidationError(
                "supervision remote_scan_interval must be at most "
                f"{int(_MAX_REMOTE_WATCHDOG_SCAN_INTERVAL)} seconds"
            )
        if self.heartbeat_interval >= self.owner_timeout:
            raise RouteValidationError("supervision heartbeat_interval must be less than owner_timeout")
        minimum_remote_lease = max(_MIN_SUPERVISION_REMOTE_LEASE, self.heartbeat_interval * 3.0)
        if not _timing_at_least(self.remote_lease, minimum_remote_lease):
            raise RouteValidationError(
                "supervision remote_lease must be at least max(1.0, 3 * heartbeat_interval)"
            )
        if self.remote_lease > _MAX_SUPERVISION_REMOTE_LEASE:
            raise RouteValidationError(
                "supervision remote_lease must be at most "
                f"{int(_MAX_SUPERVISION_REMOTE_LEASE)} seconds"
            )
        if not _timing_at_least(self.remote_lease, self.remote_scan_interval):
            raise RouteValidationError(
                "supervision remote_scan_interval must be no greater than remote_lease"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "mode": self.mode,
            "state_dir": str(self.state_dir) if self.state_dir is not None else None,
            "heartbeat_interval": self.heartbeat_interval,
            "owner_timeout": self.owner_timeout,
            "remote_lease": self.remote_lease,
            "remote_scan_interval": self.remote_scan_interval,
            "auto_start_guardian": self.auto_start_guardian,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SupervisionPolicy:
        return cls(
            enabled=data.get("enabled", False),
            mode=data.get("mode", "required"),
            state_dir=data.get("state_dir"),
            heartbeat_interval=data.get("heartbeat_interval", 2.0),
            owner_timeout=data.get("owner_timeout", 10.0),
            remote_lease=data.get("remote_lease", 60.0),
            remote_scan_interval=data.get("remote_scan_interval", 2.0),
            auto_start_guardian=data.get("auto_start_guardian", True),
        )


@dataclass(frozen=True)
class SupervisionStartStatus:
    """Observed supervision level for a batch start."""

    requested: bool = False
    active: bool = False
    local_guardian: bool = False
    remote_watchdog: bool = False
    mode: SupervisionMode = "required"
    warnings: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for field_name in ("requested", "active", "local_guardian", "remote_watchdog"):
            object.__setattr__(
                self,
                field_name,
                _validate_bool_option(
                    getattr(self, field_name),
                    field_name=f"supervision status {field_name}",
                ),
            )
        if self.mode not in ("required", "best_effort"):
            raise RouteValidationError("supervision mode must be 'required' or 'best_effort'")
        object.__setattr__(self, "warnings", tuple(str(warning) for warning in self.warnings))

    def to_dict(self) -> dict[str, Any]:
        return {
            "requested": self.requested,
            "active": self.active,
            "local_guardian": self.local_guardian,
            "remote_watchdog": self.remote_watchdog,
            "mode": self.mode,
            "warnings": self.warnings,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SupervisionStartStatus:
        return cls(
            requested=data.get("requested", False),
            active=data.get("active", False),
            local_guardian=data.get("local_guardian", False),
            remote_watchdog=data.get("remote_watchdog", False),
            mode=data.get("mode", "required"),
            warnings=tuple(data.get("warnings", ())),
        )


@dataclass(frozen=True)
class RecoveryTarget:
    """Local final artifact destination for a supervised batch entry."""

    label: str
    local_dir: Path
    overwrite: bool = True
    filename_suffix: str | None = None

    def __post_init__(self) -> None:
        if not self.label:
            raise RouteValidationError("recovery target label must not be empty")
        object.__setattr__(self, "local_dir", Path(os.path.abspath(Path(self.local_dir).expanduser())))
        object.__setattr__(
            self,
            "overwrite",
            _validate_bool_option(self.overwrite, field_name="recovery target overwrite"),
        )
        if self.filename_suffix is None:
            return
        raw_filename_suffix = str(self.filename_suffix)
        filename_suffix = raw_filename_suffix.strip()
        if not filename_suffix:
            object.__setattr__(self, "filename_suffix", None)
            return
        if filename_suffix != raw_filename_suffix:
            raise RouteValidationError("recovery target filename_suffix must be a portable file-name fragment")
        if Path(filename_suffix).name != filename_suffix or filename_suffix in (".", ".."):
            raise RouteValidationError("recovery target filename_suffix must be a file-name fragment")
        if normalize_local_artifact_name(filename_suffix, fallback="capture") != filename_suffix:
            raise RouteValidationError("recovery target filename_suffix must be a portable file-name fragment")
        object.__setattr__(self, "filename_suffix", filename_suffix)

    def to_dict(self) -> dict[str, Any]:
        return {
            "label": self.label,
            "local_dir": str(self.local_dir),
            "overwrite": self.overwrite,
            "filename_suffix": self.filename_suffix,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RecoveryTarget:
        return cls(
            label=str(data["label"]),
            local_dir=Path(data["local_dir"]),
            overwrite=data.get("overwrite", True),
            filename_suffix=data.get("filename_suffix"),
        )


def _coerce_execution_strategy(strategy: ExecutionStrategy | dict[str, Any] | None) -> ExecutionStrategy | None:
    if strategy is None or isinstance(strategy, ExecutionStrategy):
        return strategy
    return ExecutionStrategy.from_dict(strategy)


FirstStepMode = Literal["on_output", "immediate"]


def _normalize_privilege_fields(
    *,
    field_prefix: str,
    sudo: bool,
    sudo_password: str | None,
    su_user: str | None,
    su_password: str | None,
    allow_sudo_password_without_sudo: bool = False,
    allow_su_password_without_su: bool = False,
) -> tuple[str | None, str | None]:
    sudo = _validate_bool_option(sudo, field_name=f"{field_prefix} sudo")
    if sudo and su_user is not None:
        raise RouteValidationError(f"{field_prefix} cannot enable both sudo and su_user")
    if sudo_password is not None:
        if not sudo and not allow_sudo_password_without_sudo:
            raise RouteValidationError(f"{field_prefix} sudo_password requires sudo=True")
        try:
            sudo_password = validate_secret_text(
                sudo_password,
                field_name=f"{field_prefix} sudo_password",
            )
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
    if su_user is not None:
        try:
            su_user = validate_posix_account_name(
                su_user,
                field_name=f"{field_prefix} su_user",
            )
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        if su_password is None:
            raise RouteValidationError(f"{field_prefix} su_user requires su_password")
    if su_password is not None:
        if su_user is None and not allow_su_password_without_su:
            raise RouteValidationError(f"{field_prefix} su_password requires su_user")
        try:
            su_password = validate_secret_text(
                su_password,
                field_name=f"{field_prefix} su_password",
            )
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
    return sudo_password, su_password


def _validate_capture_strategy_privilege_fields(
    *,
    field_prefix: str,
    strategy: ExecutionStrategy | None,
    sudo: bool,
    su_user: str | None,
) -> None:
    if strategy is None:
        return
    privilege = strategy.privilege
    if privilege is PrivilegeStrategy.NONE:
        if sudo or su_user is not None:
            raise RouteValidationError(f"{field_prefix} PrivilegeStrategy.NONE cannot be combined with sudo or su_user")
        return
    if privilege in (PrivilegeStrategy.SUDO_COMMAND_ONLY, PrivilegeStrategy.SUDO_LIFECYCLE):
        if not sudo or su_user is not None:
            raise RouteValidationError(f"{field_prefix} {privilege.name} requires sudo=True and no su_user")
        return
    if privilege is PrivilegeStrategy.SU_LOGIN_SHELL and (sudo or su_user is None):
        raise RouteValidationError(f"{field_prefix} SU_LOGIN_SHELL requires su_user and sudo=False")


def _validate_capture_output_filename(name: str, *, field_name: str) -> str:
    try:
        validated = validate_remote_leaf_name(name, field_name=field_name)
    except ValueError as exc:
        raise RouteValidationError(str(exc)) from exc
    for reserved_name in RUNNER_RESERVED_REMOTE_NAMES:
        if validated == reserved_name:
            raise RouteValidationError(f"{field_name} must not use reserved runner filename {reserved_name!r}")
    return validated


def _validate_tcpdump_remote_output_policy(spec: TcpdumpSpec) -> None:
    remote_output_dir = spec.remote_output_dir
    if remote_output_dir is None:
        return
    if spec.has_rotated_output:
        raise RouteValidationError(
            "tcpdump remote_output_dir cannot be combined with rotated output; "
            "leave remote_output_dir unset so WireStride uses its managed per-job output path"
        )
    if not (spec.sudo or spec.su_user is not None):
        return
    if not (remote_output_dir.startswith("/tmp/") or remote_output_dir.startswith("/var/tmp/")):
        raise RouteValidationError(
            "privileged tcpdump remote_output_dir must be below /tmp or /var/tmp"
        )


def _validate_tcpdump_rotation_policy(spec: TcpdumpSpec) -> None:
    if spec.rotation_file_size_mb is not None and spec.rotation_file_duration_seconds is not None:
        raise RouteValidationError(
            "tcpdump rotation_file_size_mb cannot be combined with rotation_file_duration_seconds"
        )
    if (
        spec.rotation_file_count is not None
        and spec.rotation_file_size_mb is None
        and spec.rotation_file_duration_seconds is None
    ):
        raise RouteValidationError(
            "tcpdump rotation_file_count requires rotation_file_size_mb or rotation_file_duration_seconds"
        )


def _validate_tcpdump_output_policy(spec: TcpdumpSpec) -> None:
    strategy = spec.strategy
    if (
        strategy is not None
        and strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY
        and spec.has_rotated_output
        and spec.privilege_drop_user is None
    ):
        raise RouteValidationError(
            "SUDO_COMMAND_ONLY rotated output requires privilege_drop_user so tcpdump (-Z) drops "
            "privileges and writes rotated slices into the user-owned workdir without privileged staging"
        )
    if spec.su_user is not None and spec.su_user != "root" and spec.has_rotated_output:
        raise RouteValidationError(
            "non-root su tcpdump captures cannot use rotated output; "
            "use root su, sudo lifecycle, or an unprivileged tcpdump setup for rotated captures"
        )


def _validate_sudo_command_only_passwordless(
    *,
    field_prefix: str,
    strategy: ExecutionStrategy | None,
    sudo_password: str | None,
) -> None:
    if (
        strategy is not None
        and strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY
        and sudo_password is not None
    ):
        raise RouteValidationError(f"{field_prefix} SUDO_COMMAND_ONLY requires passwordless sudo")


def _validate_dumpcap_output_policy(spec: DumpcapSpec) -> None:
    if spec.rotation_file_size_mb is not None and spec.rotation_file_count is None:
        for index, arg in enumerate(spec.extra_args):
            option, separator, value = arg.partition("=")
            if not (option.startswith("--") and len(option) > 2 and "--compress-type".startswith(option)):
                continue
            if not separator and index + 1 < len(spec.extra_args):
                value = spec.extra_args[index + 1]
            if value == "gzip":
                # Older dumpcap versions replace closed segments asynchronously
                # with .gz files when the ring has no file count.
                raise RouteValidationError(
                    "dumpcap --compress-type gzip with size rotation requires rotation_file_count; "
                    "omit gzip to collect an unlimited number of segments"
                )
    # Unlike tcpdump, dumpcap has no `-Z`-style privilege-drop flag, so there is deliberately no
    # DumpcapSpec.privilege_drop_user escape hatch: command-scoped sudo + rotated dumpcap stays
    # rejected (use SUDO_LIFECYCLE or an unprivileged dumpcap setup for rotated output).
    strategy = spec.strategy
    if (
        strategy is not None
        and strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY
        and (spec.rotation_file_size_mb is not None or spec.rotation_file_count is not None)
    ):
        raise RouteValidationError("SUDO_COMMAND_ONLY cannot be combined with rotated output")
    if spec.su_user is not None and (
        spec.rotation_file_size_mb is not None or spec.rotation_file_count is not None
    ):
        raise RouteValidationError(
            "password-backed su dumpcap captures cannot use rotated output; "
            "use sudo lifecycle or an unprivileged dumpcap setup for rotated captures"
        )


def _serialize_capture_strategy(
    strategy: ExecutionStrategy | None,
    *,
    include_secrets: bool,
) -> dict[str, str] | None:
    if strategy is None:
        return None
    if not include_secrets and strategy.privilege is PrivilegeStrategy.SU_LOGIN_SHELL:
        return None
    return strategy.to_dict()


def _serialize_redacted_capture_strategy(strategy: ExecutionStrategy | None) -> dict[str, str] | None:
    if strategy is None or strategy.privilege is not PrivilegeStrategy.SU_LOGIN_SHELL:
        return None
    return strategy.to_dict()


def _serialize_su_fields(
    *,
    include_secrets: bool,
    su_user: str | None,
    su_password: str | None,
) -> dict[str, Any]:
    """Serialize ``su`` settings without emitting an invalid redacted state.

    ``su_user`` and ``su_password`` form a coupled configuration. If the
    password is redacted, keeping ``su_user`` alone would produce a dictionary
    that ``from_dict()`` cannot validate. Redacted exports therefore omit both
    fields together.
    """

    if su_user is None:
        return {}
    if include_secrets:
        data: dict[str, Any] = {"su_user": su_user}
        if su_password is not None:
            data["su_password"] = su_password
        return data
    if su_password is not None:
        return {}
    return {"su_user": su_user}


def _serialize_env(env: dict[str, str], *, include_secrets: bool) -> dict[str, Any]:
    if include_secrets or not env:
        return {"env": dict(env)}
    return {"env": {name: "[REDACTED]" for name in env}, "redacted_env": True}


def _deserialize_env(data: dict[str, Any]) -> dict[str, str]:
    _reject_redacted_spec_field(data, "env")
    return dict(data.get("env", {}))


def _reject_redacted_spec_field(data: dict[str, Any], field_name: str) -> None:
    marker = data.get(f"redacted_{field_name}", False)
    if type(marker) is not bool:
        raise RouteValidationError(f"redacted_{field_name} must be a boolean")
    if marker:
        raise RouteValidationError(
            f"cannot restore a spec with redacted {field_name}; "
            "export the original spec with include_secrets=True"
        )


def _redact_serialized_request(
    data: dict[str, Any] | None,
    *,
    include_secrets: bool,
) -> dict[str, Any] | None:
    if data is None or include_secrets:
        return data

    redacted = dict(data)
    spec_data = redacted.get("spec")
    if isinstance(spec_data, dict):
        redacted_spec = dict(spec_data)
        if redacted.get("adapter") == "script":
            if redacted_spec.pop("content", None) is not None:
                redacted_spec["redacted_content"] = True
        for key in ("sudo_password", "su_user", "su_password"):
            redacted_spec.pop(key, None)
        env = redacted_spec.get("env")
        if isinstance(env, dict):
            redacted_spec.update(_serialize_env(env, include_secrets=False))
        strategy_data = redacted_spec.get("strategy")
        if isinstance(strategy_data, dict) and strategy_data.get("privilege") == PrivilegeStrategy.SU_LOGIN_SHELL.value:
            redacted_spec["strategy"] = None
            redacted_spec.setdefault("redacted_strategy", dict(strategy_data))
        interaction = redacted_spec.get("interaction")
        if isinstance(interaction, dict):
            redacted_interaction = dict(interaction)
            redacted_steps = []
            for step in redacted_interaction.get("steps", []):
                if isinstance(step, dict) and step.get("sensitive", False):
                    redacted_step = dict(step)
                    redacted_step.pop("input_text", None)
                    redacted_steps.append(redacted_step)
                else:
                    redacted_steps.append(step)
            redacted_interaction["steps"] = redacted_steps
            redacted_spec["interaction"] = redacted_interaction
        redacted["spec"] = redacted_spec
    return redacted


def _capture_has_required_length_guard(
    *,
    packet_count: int | None,
    timeout: float | None,
    rotation_file_size_mb: int | None,
    rotation_file_count: int | None,
    rotation_file_duration_seconds: int | None = None,
) -> bool:
    return (
        packet_count is not None
        or timeout is not None
        or rotation_file_duration_seconds is not None
        or (rotation_file_size_mb is not None and rotation_file_count is not None)
    )


def _validate_integer_capture_bound(value: Any, *, field_name: str) -> None:
    if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
        raise RouteValidationError(f"{field_name} must be an integer when set")


def _validate_positive_capture_bound(value: Any, *, field_name: str) -> None:
    _validate_integer_capture_bound(value, field_name=field_name)
    if value is not None and value <= 0:
        raise RouteValidationError(f"{field_name} must be positive when set")


def _validate_non_negative_capture_bound(value: Any, *, field_name: str) -> None:
    _validate_integer_capture_bound(value, field_name=field_name)
    if value is not None and value < 0:
        raise RouteValidationError(f"{field_name} must be non-negative when set")


def _validate_tcpdump_direction(value: str | None) -> TcpdumpDirection | None:
    if value is None:
        return None
    if value not in ("in", "out", "inout"):
        raise RouteValidationError("tcpdump direction must be one of 'in', 'out', or 'inout'")
    return cast(TcpdumpDirection, value)


def _validate_tcpdump_timestamp_precision(value: str | None) -> TcpdumpTimestampPrecision | None:
    if value is None:
        return None
    if value not in ("micro", "nano"):
        raise RouteValidationError("tcpdump timestamp_precision must be one of 'micro' or 'nano'")
    return cast(TcpdumpTimestampPrecision, value)


_UNSAFE_TCPDUMP_STRFTIME_DIRECTIVES = frozenset(("D", "c", "n", "t", "x"))


def _fnmatch_literal(char: str) -> str:
    if char == "[":
        return "[[]"
    if char == "*":
        return "[*]"
    if char == "?":
        return "[?]"
    return char


def _validate_tcpdump_timed_rotation_filename(name: str) -> None:
    index = 0
    has_strftime_directive = False
    has_literal_anchor = False
    match_glob_parts: list[str] = []
    while index < len(name):
        if name[index] != "%":
            if name[index].isalnum():
                has_literal_anchor = True
            match_glob_parts.append(_fnmatch_literal(name[index]))
            index += 1
            continue
        directive = strftime_directive_at(name, index)
        if directive is None:
            match_glob_parts.append(_fnmatch_literal("%"))
            index += 2 if index + 1 < len(name) and name[index + 1] == "%" else 1
            continue
        directive_end, directive_name = directive
        has_strftime_directive = True
        if not match_glob_parts or match_glob_parts[-1] != "*":
            match_glob_parts.append("*")
        if directive_name in _UNSAFE_TCPDUMP_STRFTIME_DIRECTIVES:
            raise RouteValidationError(
                f"tcpdump output_filename cannot use strftime directive %{directive_name} with timed rotation"
            )
        index = directive_end
    if has_strftime_directive and not has_literal_anchor:
        raise RouteValidationError(
            "tcpdump output_filename with timed rotation must include a literal alphanumeric anchor"
        )
    if has_strftime_directive:
        match_glob = "".join(match_glob_parts)
        for reserved_name in RUNNER_RESERVED_REMOTE_NAMES:
            if fnmatchcase(reserved_name, match_glob):
                raise RouteValidationError(
                    "tcpdump output_filename with timed rotation must not match reserved runner filename "
                    f"{reserved_name!r}"
                )


def _validate_rotated_output_glob_not_reserved(name: str, *, field_name: str) -> None:
    match_glob = f"{_fnmatch_literal(name)}*"
    for reserved_name in RUNNER_RESERVED_REMOTE_NAMES:
        if fnmatchcase(reserved_name, match_glob):
            raise RouteValidationError(
                f"{field_name} must not produce a rotated output glob matching reserved runner filename "
                f"{reserved_name!r}"
            )


def _validate_bool_option(value: Any, *, field_name: str) -> bool:
    if isinstance(value, bool):
        return value
    raise RouteValidationError(f"{field_name} must be a boolean")


def _validate_bool_capture_option(value: Any, *, field_name: str) -> bool:
    return _validate_bool_option(value, field_name=field_name)


def _validate_capture_extra_args(
    extra_args: Any,
    *,
    field_name: str,
    managed_options: frozenset[str],
    value_options: frozenset[str] = frozenset(),
) -> tuple[str, ...]:
    if isinstance(extra_args, str) or isinstance(extra_args, Mapping):
        raise RouteValidationError(f"{field_name} must be a sequence of strings")
    try:
        normalized_args = tuple(extra_args)
    except TypeError as exc:
        raise RouteValidationError(f"{field_name} must be a sequence of strings") from exc
    if any(not isinstance(arg, str) for arg in normalized_args):
        raise RouteValidationError(f"{field_name} must contain only strings")
    managed_short_options = {
        option[1]
        for option in managed_options
        if option.startswith("-") and not option.startswith("--") and len(option) == 2
    }
    managed_long_options = frozenset(option for option in managed_options if option.startswith("--"))
    for index, arg in enumerate(normalized_args):
        if index == len(normalized_args) - 1 and arg in value_options:
            raise RouteValidationError(f"{field_name} must not end with option {arg!r} that requires a value")
        if arg.startswith("--"):
            arg_option = arg.split("=", 1)[0]
            if len(arg_option) > 2:
                for option in managed_long_options:
                    if (
                        arg_option == option
                        or arg_option.startswith(option)
                        or option.startswith(arg_option)
                    ):
                        raise RouteValidationError(
                            f"{field_name} must not override managed capture option {option!r}"
                        )
        for option in managed_options - managed_long_options:
            if arg == option or (arg.startswith(option) and len(arg) > len(option)):
                raise RouteValidationError(
                    f"{field_name} must not override managed capture option {option!r}"
                )
        if (
            arg.startswith("-")
            and not arg.startswith("--")
            and len(arg) > 2
            and arg[:2] in value_options
        ):
            continue
        if (
            managed_short_options
            and arg.startswith("-")
            and not arg.startswith("--")
            and len(arg) > 2
            and any(char in managed_short_options for char in arg[1:])
        ):
            raise RouteValidationError(f"{field_name} must not override managed capture option in {arg!r}")
    return normalized_args


def _contains_disallowed_ssh_identifier_character(value: str) -> bool:
    return any(category(character) in {"Cc", "Cf", "Cs", "Zl", "Zp"} for character in value)


def _deserialize_optional_auth_path(value: Any, *, field_name: str) -> Path | None:
    if value is None:
        return None
    if type(value) is not str or not value:
        raise RouteValidationError(f"auth {field_name} must be a non-empty string or None")
    return Path(value)


@dataclass(frozen=True)
class AuthSpec:
    """Authentication and host-key behavior for a single hop."""

    key_filename: Path | None = None
    passphrase: str | None = field(default=None, repr=False)
    password: str | None = field(default=None, repr=False)
    allow_agent: bool = False
    look_for_keys: bool = False
    known_hosts_path: Path | None = None
    use_system_known_hosts: bool = True
    strict_host_key_checking: bool = True

    def __post_init__(self) -> None:
        for field_name in ("key_filename", "known_hosts_path"):
            value = getattr(self, field_name)
            if value is not None and not isinstance(value, Path):
                raise RouteValidationError(f"auth {field_name} must be a Path or None")
            if value is not None:
                normalized_path = Path(value)
                if "\x00" in str(normalized_path):
                    raise RouteValidationError(f"auth {field_name} must not contain NUL characters")
                object.__setattr__(self, field_name, normalized_path)
        for field_name in ("passphrase", "password"):
            value = getattr(self, field_name)
            if value is not None and type(value) is not str:
                raise RouteValidationError(f"auth {field_name} must be a string or None")
        for field_name in (
            "allow_agent",
            "look_for_keys",
            "use_system_known_hosts",
            "strict_host_key_checking",
        ):
            object.__setattr__(
                self,
                field_name,
                _validate_bool_option(
                    getattr(self, field_name),
                    field_name=f"auth {field_name}",
                ),
            )

    def as_connect_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {
            "allow_agent": self.allow_agent,
            "look_for_keys": self.look_for_keys,
        }
        if self.key_filename is not None:
            kwargs["key_filename"] = str(self.key_filename)
        if self.passphrase is not None:
            kwargs["passphrase"] = self.passphrase
        if self.password is not None:
            kwargs["password"] = self.password
        return kwargs


@dataclass(frozen=True)
class HopSpec:
    """Connection details for a single SSH hop."""

    host: str
    user: str
    auth: AuthSpec
    port: int = 22
    host_key_alias: str | None = None
    connect_timeout: float | None = 10.0
    banner_timeout: float | None = 10.0
    auth_timeout: float | None = 10.0

    def __post_init__(self) -> None:
        self.validate()

    def validate(self) -> None:
        if type(self.auth) is not AuthSpec:
            raise RouteValidationError("hop auth must be an AuthSpec")
        if type(self.host) is not str or not self.host:
            raise RouteValidationError("hop host must be a non-empty string")
        if _contains_disallowed_ssh_identifier_character(self.host):
            raise RouteValidationError("hop host must not contain control or surrogate characters")
        if type(self.user) is not str or not self.user:
            raise RouteValidationError("hop user must be a non-empty string")
        if _contains_disallowed_ssh_identifier_character(self.user):
            raise RouteValidationError("hop user must not contain control or surrogate characters")
        if type(self.port) is not int or not 1 <= self.port <= 65535:
            raise RouteValidationError("hop port must be an integer between 1 and 65535")
        if self.host_key_alias is not None and type(self.host_key_alias) is not str:
            raise RouteValidationError("hop host_key_alias must be a string or None")
        if self.host_key_alias is not None and _contains_disallowed_ssh_identifier_character(
            self.host_key_alias
        ):
            raise RouteValidationError("hop host_key_alias must not contain control or surrogate characters")
        for field_name in ("connect_timeout", "banner_timeout", "auth_timeout"):
            value = getattr(self, field_name)
            if value is None:
                continue
            try:
                is_finite = type(value) in (int, float) and math.isfinite(value)
            except OverflowError:
                is_finite = False
            if not is_finite:
                raise RouteValidationError(f"hop {field_name} must be finite or None")
            if value <= 0:
                raise RouteValidationError(f"hop {field_name} must be positive or None")


@dataclass(frozen=True)
class RouteSpec:
    """Explicit ordered SSH route."""

    hops: tuple[HopSpec, ...]

    def __post_init__(self) -> None:
        if type(self.hops) is not tuple:
            raise RouteValidationError("route hops must be a tuple of HopSpec objects")
        if not self.hops:
            raise RouteValidationError("route must contain at least one hop")
        for hop in self.hops:
            if type(hop) is not HopSpec:
                raise RouteValidationError("route hops must contain only HopSpec objects")
            hop.validate()

    @property
    def target(self) -> HopSpec:
        return self.hops[-1]

    @classmethod
    def direct(cls, hop: HopSpec) -> RouteSpec:
        """Build a direct route to a single hop."""

        return cls(hops=(hop,))

    @classmethod
    def chain(cls, *hops: HopSpec) -> RouteSpec:
        """Build a route from an ordered hop chain."""

        return cls(hops=tuple(hops))

    def prefix_to(self, index: int) -> RouteSpec:
        """Return the route prefix ending at the inclusive zero-based hop index."""

        if type(index) is not int:
            raise RouteValidationError("route hop index must be an integer")
        if index < 0 or index >= len(self.hops):
            raise RouteValidationError(f"route hop index out of range: {index}")
        return RouteSpec(hops=self.hops[: index + 1])

    def prefixes(self) -> tuple[RouteSpec, ...]:
        """Return all route prefixes in upstream-to-target order."""

        return tuple(self.prefix_to(index) for index in range(len(self.hops)))

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return {
            "hops": [
                {
                    "host": hop.host,
                    "user": hop.user,
                    "port": hop.port,
                    "host_key_alias": hop.host_key_alias,
                    "connect_timeout": hop.connect_timeout,
                    "banner_timeout": hop.banner_timeout,
                    "auth_timeout": hop.auth_timeout,
                    "auth": {
                        "key_filename": str(hop.auth.key_filename)
                        if hop.auth.key_filename
                        else None,
                        "passphrase": hop.auth.passphrase if include_secrets else None,
                        "password": hop.auth.password if include_secrets else None,
                        "allow_agent": hop.auth.allow_agent,
                        "look_for_keys": hop.auth.look_for_keys,
                        "known_hosts_path": str(hop.auth.known_hosts_path)
                        if hop.auth.known_hosts_path
                        else None,
                        "use_system_known_hosts": hop.auth.use_system_known_hosts,
                        "strict_host_key_checking": hop.auth.strict_host_key_checking,
                    },
                }
                for hop in self.hops
            ]
        }

    def to_resume_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        """Serialize a route for a resumable handle.

        Secrets are still opt-in so callers do not accidentally log or persist
        credentials while exporting a handle.
        """

        return self.to_dict(include_secrets=include_secrets)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> RouteSpec:
        hops = []
        for hop_data in data["hops"]:
            auth_data = hop_data["auth"]
            auth = AuthSpec(
                key_filename=_deserialize_optional_auth_path(
                    auth_data["key_filename"],
                    field_name="key_filename",
                ),
                passphrase=auth_data.get("passphrase"),
                password=auth_data.get("password"),
                allow_agent=auth_data["allow_agent"],
                look_for_keys=auth_data["look_for_keys"],
                known_hosts_path=_deserialize_optional_auth_path(
                    auth_data["known_hosts_path"],
                    field_name="known_hosts_path",
                ),
                use_system_known_hosts=auth_data["use_system_known_hosts"],
                strict_host_key_checking=auth_data["strict_host_key_checking"],
            )
            hops.append(
                HopSpec(
                    host=hop_data["host"],
                    user=hop_data["user"],
                    auth=auth,
                    port=hop_data["port"],
                    host_key_alias=hop_data["host_key_alias"],
                    connect_timeout=hop_data["connect_timeout"],
                    banner_timeout=hop_data["banner_timeout"],
                    auth_timeout=hop_data["auth_timeout"],
                )
            )
        return cls(hops=tuple(hops))


@dataclass(frozen=True)
class ArtifactLimits:
    """Resource limits enforced while collecting remote artifacts."""

    max_files: int | None = DEFAULT_MAX_ARTIFACT_FILES
    max_file_bytes: int | None = DEFAULT_MAX_ARTIFACT_BYTES
    max_total_bytes: int | None = DEFAULT_MAX_ARTIFACT_TOTAL_BYTES

    def __post_init__(self) -> None:
        for field_name in ("max_files", "max_file_bytes", "max_total_bytes"):
            value = getattr(self, field_name)
            if value is not None and (type(value) is not int or value < 0):
                raise RouteValidationError(
                    f"artifact limit {field_name} must be a non-negative integer or None"
                )


@dataclass(frozen=True)
class TransferLimits:
    """Transfer pacing limits enforced while downloading remote artifacts."""

    max_bytes_per_second: int | None = None

    def __post_init__(self) -> None:
        value = self.max_bytes_per_second
        if value is not None and (type(value) is not int or value <= 0):
            raise RouteValidationError("transfer limit max_bytes_per_second must be a positive integer or None")


@dataclass(frozen=True)
class ArtifactSpec:
    """Remote artifacts produced by a job."""

    name: str
    remote_path: str | None = None
    remote_glob: str | None = None
    local_name: str | None = None
    required: bool = True

    def __post_init__(self) -> None:
        if bool(self.remote_path) == bool(self.remote_glob):
            raise RouteValidationError(
                "artifact must define exactly one of remote_path or remote_glob"
            )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ArtifactSpec:
        return cls(**data)


@dataclass(frozen=True)
class ArchiveArtifactSpec:
    """Remote file or directory that should be archived before download."""

    name: str
    remote_path: str
    archive_name: str | None = None
    required: bool = True

    def __post_init__(self) -> None:
        if not self.name:
            raise RouteValidationError("archive artifact name must not be empty")
        if not self.remote_path:
            raise RouteValidationError("archive artifact remote_path must not be empty")
        if any(char in self.remote_path for char in ("\x00", "\n", "\r")):
            raise RouteValidationError("archive artifact remote_path must not contain NUL or newline characters")
        path = PurePosixPath(self.remote_path)
        normalized_path = posixpath.normpath(self.remote_path)
        if normalized_path in (".", "..", "/") or any(part == ".." for part in path.parts):
            raise RouteValidationError("archive artifact remote_path must not target current or parent directories")
        archive_name = self.archive_name or f"{safe_name(self.name)}.tar.gz"
        try:
            archive_name = validate_remote_leaf_name(archive_name, field_name="archive artifact archive_name")
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "archive_name", archive_name)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ArchiveArtifactSpec:
        return cls(**data)


@dataclass(frozen=True)
class InteractionStep:
    """One automated interactive response step."""

    input_text: str = field(repr=False)
    wait_for: str | None = None
    delay_seconds: float | None = None
    sensitive: bool = False
    append_newline: bool = True

    def __post_init__(self) -> None:
        try:
            normalized_delay = normalize_timeout_seconds(self.delay_seconds)
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "delay_seconds", normalized_delay)
        if self.wait_for == "":
            raise RouteValidationError("interaction step wait_for must not be empty")
        if "\x00" in self.input_text:
            raise RouteValidationError("interaction step input_text must not contain NUL characters")

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        data = {
            "wait_for": self.wait_for,
            "delay_seconds": self.delay_seconds,
            "sensitive": self.sensitive,
            "append_newline": self.append_newline,
        }
        if include_secrets or not self.sensitive:
            data["input_text"] = self.input_text
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InteractionStep:
        return cls(
            input_text=data.get("input_text", ""),
            wait_for=data.get("wait_for"),
            delay_seconds=data.get("delay_seconds"),
            sensitive=data.get("sensitive", False),
            append_newline=data.get("append_newline", True),
        )


@dataclass(frozen=True)
class InteractionSpec:
    """Interactive automation definition for a synchronous remote command."""

    steps: tuple[InteractionStep, ...]
    first_step_mode: FirstStepMode = "on_output"
    step_timeout: float = 30.0
    idle_timeout: float | None = 30.0
    completion_timeout: float | None = None
    stop_on_unmatched_prompt: bool = False
    redact_sensitive_output: bool = True

    def __post_init__(self) -> None:
        if self.first_step_mode not in {"on_output", "immediate"}:
            raise RouteValidationError("interaction first_step_mode must be 'on_output' or 'immediate'")
        try:
            normalized_step_timeout = normalize_timeout_seconds(self.step_timeout)
            normalized_idle_timeout = normalize_timeout_seconds(self.idle_timeout)
            normalized_completion_timeout = normalize_timeout_seconds(self.completion_timeout)
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        if normalized_step_timeout is None:
            raise RouteValidationError("interaction step_timeout must be a finite non-negative number")
        object.__setattr__(self, "step_timeout", normalized_step_timeout)
        object.__setattr__(self, "idle_timeout", normalized_idle_timeout)
        object.__setattr__(self, "completion_timeout", normalized_completion_timeout)

    @classmethod
    def from_inputs(
        cls,
        inputs: list[str] | tuple[str, ...],
        *,
        first_step_mode: FirstStepMode = "on_output",
        step_timeout: float = 30.0,
        idle_timeout: float | None = 30.0,
        completion_timeout: float | None = None,
        stop_on_unmatched_prompt: bool = False,
        redact_sensitive_output: bool = True,
    ) -> InteractionSpec:
        return cls(
            steps=tuple(InteractionStep(input_text=item) for item in inputs),
            first_step_mode=first_step_mode,
            step_timeout=step_timeout,
            idle_timeout=idle_timeout,
            completion_timeout=completion_timeout,
            stop_on_unmatched_prompt=stop_on_unmatched_prompt,
            redact_sensitive_output=redact_sensitive_output,
        )

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return {
            "steps": [step.to_dict(include_secrets=include_secrets) for step in self.steps],
            "first_step_mode": self.first_step_mode,
            "step_timeout": self.step_timeout,
            "idle_timeout": self.idle_timeout,
            "completion_timeout": self.completion_timeout,
            "stop_on_unmatched_prompt": self.stop_on_unmatched_prompt,
            "redact_sensitive_output": self.redact_sensitive_output,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> InteractionSpec:
        return cls(
            steps=tuple(InteractionStep.from_dict(item) for item in data.get("steps", [])),
            first_step_mode=data.get("first_step_mode", "on_output"),
            step_timeout=data.get("step_timeout", 30.0),
            idle_timeout=data.get("idle_timeout", 30.0),
            completion_timeout=data.get("completion_timeout"),
            stop_on_unmatched_prompt=data.get("stop_on_unmatched_prompt", False),
            redact_sensitive_output=data.get("redact_sensitive_output", True),
        )


@dataclass(frozen=True)
class CommandSpec:
    """Generic remote command specification."""

    argv: tuple[str, ...]
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    timeout: float | None = None
    expected_artifacts: tuple[ArtifactSpec, ...] = ()
    interaction: InteractionSpec | None = None
    sudo: bool = False
    sudo_password: str | None = field(default=None, repr=False)
    su_user: str | None = None
    su_password: str | None = field(default=None, repr=False)
    umask: str | None = field(default=None, kw_only=True)
    _allow_sudo_password_without_sudo: bool = field(default=False, kw_only=True, repr=False, compare=False)
    _allow_su_password_without_su: bool = field(default=False, kw_only=True, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not self.argv:
            raise RouteValidationError("command argv must not be empty")
        try:
            normalized_timeout = normalize_timeout_seconds(self.timeout)
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "timeout", normalized_timeout)
        try:
            validated_env = validate_user_env(
                self.env,
                field_name="command env",
                reserved_names={SUDO_PASSWORD_ENV_VAR, SUDO_PASSWORD_FILE_ENV_VAR, SU_PASSWORD_FILE_ENV_VAR},
            )
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "env", validated_env)
        normalized_sudo_password, normalized_su_password = _normalize_privilege_fields(
            field_prefix="command",
            sudo=self.sudo,
            sudo_password=self.sudo_password,
            su_user=self.su_user,
            su_password=self.su_password,
            allow_sudo_password_without_sudo=self._allow_sudo_password_without_sudo,
            allow_su_password_without_su=self._allow_su_password_without_su,
        )
        object.__setattr__(self, "sudo_password", normalized_sudo_password)
        object.__setattr__(self, "su_password", normalized_su_password)
        if self.su_user is not None:
            object.__setattr__(
                self,
                "su_user",
                validate_posix_account_name(self.su_user, field_name="command su_user"),
            )
        if self.umask is not None:
            umask = self.umask.strip()
            if len(umask) not in (3, 4) or any(char not in "01234567" for char in umask):
                raise RouteValidationError("command umask must be a 3- or 4-digit octal value")
            object.__setattr__(self, "umask", umask)

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        data = {
            "argv": list(self.argv),
            **_serialize_env(self.env, include_secrets=include_secrets),
            "cwd": self.cwd,
            "timeout": self.timeout,
            "expected_artifacts": [artifact.to_dict() for artifact in self.expected_artifacts],
            "interaction": self.interaction.to_dict(include_secrets=include_secrets) if self.interaction else None,
            "sudo": self.sudo,
            "umask": self.umask,
        }
        data.update(
            _serialize_su_fields(
                include_secrets=include_secrets,
                su_user=self.su_user,
                su_password=self.su_password,
            )
        )
        if include_secrets and self.sudo_password is not None:
            data["sudo_password"] = self.sudo_password
        return data

    def to_resume_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return self.to_dict(include_secrets=include_secrets)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CommandSpec:
        return cls(
            argv=tuple(data["argv"]),
            env=_deserialize_env(data),
            cwd=data.get("cwd"),
            timeout=data.get("timeout"),
            expected_artifacts=tuple(
                ArtifactSpec.from_dict(item) for item in data.get("expected_artifacts", [])
            ),
            interaction=InteractionSpec.from_dict(data["interaction"]) if data.get("interaction") else None,
            sudo=data.get("sudo", False),
            sudo_password=data.get("sudo_password"),
            su_user=data.get("su_user"),
            su_password=data.get("su_password"),
            umask=data.get("umask"),
        )


@dataclass(frozen=True)
class TcpdumpSpec:
    """tcpdump adapter options."""

    interface: str
    capture_filter: str | None = None
    snaplen: int | None = None
    packet_count: int | None = None
    rotation_file_size_mb: int | None = None
    rotation_file_count: int | None = None
    promiscuous: bool = True
    packet_buffered: bool = False
    output_filename: str = "capture.pcap"
    remote_output_dir: str | None = field(default=None, kw_only=True)
    extra_args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    timeout: float | None = None
    allow_unbounded_capture: bool = False
    strategy: ExecutionStrategy | None = field(default=None, kw_only=True)
    rotation_file_duration_seconds: int | None = field(default=None, kw_only=True)
    direction: TcpdumpDirection | None = field(default=None, kw_only=True)
    buffer_size_kib: int | None = field(default=None, kw_only=True)
    timestamp_precision: TcpdumpTimestampPrecision | None = field(default=None, kw_only=True)
    immediate_mode: bool = field(default=False, kw_only=True)
    sudo: bool = True
    sudo_password: str | None = field(default=None, repr=False)
    su_user: str | None = None
    su_password: str | None = field(default=None, repr=False)
    # Maps to tcpdump -Z <user>: drop root to this account right after opening the interface, so
    # rotated slices are user-owned in the runner workdir (least-privilege capture). Must be the SSH
    # connection user, requires sudo=True and PrivilegeStrategy.SUDO_COMMAND_ONLY. Not a secret.
    privilege_drop_user: str | None = field(default=None, kw_only=True)

    def __post_init__(self) -> None:
        try:
            normalized_timeout = normalize_timeout_seconds(self.timeout)
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "timeout", normalized_timeout)
        _validate_non_negative_capture_bound(self.snaplen, field_name="tcpdump snaplen")
        _validate_positive_capture_bound(self.packet_count, field_name="tcpdump packet_count")
        _validate_positive_capture_bound(
            self.rotation_file_size_mb,
            field_name="tcpdump rotation_file_size_mb",
        )
        _validate_positive_capture_bound(
            self.rotation_file_count,
            field_name="tcpdump rotation_file_count",
        )
        _validate_positive_capture_bound(
            self.rotation_file_duration_seconds,
            field_name="tcpdump rotation_file_duration_seconds",
        )
        _validate_positive_capture_bound(
            self.buffer_size_kib,
            field_name="tcpdump buffer_size_kib",
        )
        object.__setattr__(
            self,
            "promiscuous",
            _validate_bool_capture_option(self.promiscuous, field_name="tcpdump promiscuous"),
        )
        object.__setattr__(
            self,
            "packet_buffered",
            _validate_bool_capture_option(self.packet_buffered, field_name="tcpdump packet_buffered"),
        )
        object.__setattr__(
            self,
            "allow_unbounded_capture",
            _validate_bool_capture_option(
                self.allow_unbounded_capture,
                field_name="tcpdump allow_unbounded_capture",
            ),
        )
        object.__setattr__(
            self,
            "sudo",
            _validate_bool_capture_option(self.sudo, field_name="tcpdump sudo"),
        )
        object.__setattr__(self, "direction", _validate_tcpdump_direction(self.direction))
        object.__setattr__(
            self,
            "timestamp_precision",
            _validate_tcpdump_timestamp_precision(self.timestamp_precision),
        )
        object.__setattr__(
            self,
            "immediate_mode",
            _validate_bool_capture_option(self.immediate_mode, field_name="tcpdump immediate_mode"),
        )
        object.__setattr__(
            self,
            "extra_args",
            _validate_capture_extra_args(
                self.extra_args,
                field_name="tcpdump extra_args",
                managed_options=frozenset(
                    (
                        "-i",
                        "--interface",
                        "-w",
                        "-c",
                        "-C",
                        "-E",
                        "-F",
                        "-G",
                        "-M",
                        "-W",
                        "-B",
                        "--buffer-size",
                        "-Q",
                        "--direction",
                        "--time-stamp-precision",
                        "--micro",
                        "--nano",
                        "--immediate-mode",
                        "-s",
                        "--snapshot-length",
                        "-p",
                        "-r",
                        "--no-promiscuous-mode",
                        "-U",
                        "-V",
                        "--packet-buffered",
                        "-z",
                        "-Z",
                        "--relinquish-privileges",
                    )
                ),
                value_options=frozenset(
                    (
                        "-E",
                        "-j",
                        "-m",
                        "-M",
                        "-T",
                        "-y",
                        "--time-stamp-type",
                    )
                ),
            ),
        )
        _validate_tcpdump_rotation_policy(self)
        if not self.allow_unbounded_capture and not _capture_has_required_length_guard(
            packet_count=self.packet_count,
            timeout=self.timeout,
            rotation_file_size_mb=self.rotation_file_size_mb,
            rotation_file_count=self.rotation_file_count,
            rotation_file_duration_seconds=self.rotation_file_duration_seconds,
        ):
            raise RouteValidationError(
                "tcpdump captures must define packet_count, timeout, rotation duration, or rotation size/count; "
                "set allow_unbounded_capture=True to opt into unbounded capture"
            )
        validated_output_filename = _validate_capture_output_filename(
            self.output_filename,
            field_name="tcpdump output_filename",
        )
        if self.rotation_file_duration_seconds is not None:
            _validate_tcpdump_timed_rotation_filename(validated_output_filename)
        if self.has_rotated_output:
            _validate_rotated_output_glob_not_reserved(
                validated_output_filename,
                field_name="tcpdump output_filename",
            )
        object.__setattr__(self, "output_filename", validated_output_filename)
        if self.remote_output_dir is not None:
            remote_output_dir = self.remote_output_dir.strip().rstrip("/")
            if not remote_output_dir:
                raise RouteValidationError("tcpdump remote_output_dir must not be empty")
            if not remote_output_dir.startswith("/") or remote_output_dir.startswith("//"):
                raise RouteValidationError(
                    "tcpdump remote_output_dir must be an absolute POSIX path with a single leading slash"
                )
            if any(ord(char) < 32 or ord(char) == 127 for char in remote_output_dir):
                raise RouteValidationError("tcpdump remote_output_dir must not contain control characters")
            if any(part == ".." for part in PurePosixPath(remote_output_dir).parts):
                raise RouteValidationError("tcpdump remote_output_dir must not contain parent directories")
            if any(char in remote_output_dir for char in ("*", "?", "[")):
                raise RouteValidationError("tcpdump remote_output_dir must not contain glob metacharacters")
            object.__setattr__(self, "remote_output_dir", posixpath.normpath(remote_output_dir))
        try:
            validated_env = validate_user_env(self.env, field_name="tcpdump env")
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "env", validated_env)
        normalized_sudo_password, normalized_su_password = _normalize_privilege_fields(
            field_prefix="tcpdump",
            sudo=self.sudo,
            sudo_password=self.sudo_password,
            su_user=self.su_user,
            su_password=self.su_password,
        )
        object.__setattr__(self, "sudo_password", normalized_sudo_password)
        object.__setattr__(self, "su_password", normalized_su_password)
        if self.su_user is not None:
            object.__setattr__(
                self,
                "su_user",
                validate_posix_account_name(self.su_user, field_name="tcpdump su_user"),
            )
        object.__setattr__(self, "strategy", _coerce_execution_strategy(self.strategy))
        _validate_capture_strategy_privilege_fields(
            field_prefix="tcpdump",
            strategy=self.strategy,
            sudo=self.sudo,
            su_user=self.su_user,
        )
        if self.privilege_drop_user is not None:
            # privilege_drop_user only drives the least-privilege command-scoped sudo path
            # (tcpdump -Z). Tie it to SUDO_COMMAND_ONLY so the adapter, supervision, and stop paths
            # all agree on when the -Z drop applies; this also rules out su_user (SUDO_COMMAND_ONLY
            # requires sudo=True and no su_user).
            if not self.sudo:
                raise RouteValidationError("tcpdump privilege_drop_user requires sudo=True")
            if self.strategy is None or self.strategy.privilege is not PrivilegeStrategy.SUDO_COMMAND_ONLY:
                raise RouteValidationError(
                    "tcpdump privilege_drop_user requires PrivilegeStrategy.SUDO_COMMAND_ONLY"
                )
            if self.env:
                # The payload would render `sudo -n -- env VAR=... tcpdump ...`, i.e. `sudo env`,
                # which a hardened sudoers granting only `sudo tcpdump` rejects. Keep the drop path
                # to exactly `sudo -n -- tcpdump ...`.
                raise RouteValidationError(
                    "tcpdump privilege_drop_user cannot be combined with env "
                    "(it would require `sudo env`, defeating the command-scoped sudo policy)"
                )
            try:
                object.__setattr__(
                    self,
                    "privilege_drop_user",
                    validate_posix_account_name(
                        self.privilege_drop_user,
                        field_name="tcpdump privilege_drop_user",
                    ),
                )
            except ValueError as exc:
                raise RouteValidationError(str(exc)) from exc
            if self.privilege_drop_user == "root":
                raise RouteValidationError("tcpdump privilege_drop_user cannot be root")
        _validate_sudo_command_only_passwordless(
            field_prefix="tcpdump",
            strategy=self.strategy,
            sudo_password=self.sudo_password,
        )
        _validate_tcpdump_remote_output_policy(self)
        _validate_tcpdump_output_policy(self)

    @property
    def has_rotated_output(self) -> bool:
        return (
            self.rotation_file_size_mb is not None
            or self.rotation_file_duration_seconds is not None
            or self.rotation_file_count is not None
        )

    @property
    def uses_privilege_drop(self) -> bool:
        """The least-privilege command-scoped-sudo capture path (tcpdump ``-Z <user>``).

        Single source of truth for "is this the privilege-drop capture": the tcpdump adapter, the
        supervision admission/watchdog, and the runner stop guard all key off this so they cannot
        disagree. ``privilege_drop_user`` is validated to require ``sudo=True`` and
        ``PrivilegeStrategy.SUDO_COMMAND_ONLY``, so the strategy check here is belt-and-suspenders.
        """

        return (
            self.sudo
            and self.privilege_drop_user is not None
            and self.strategy is not None
            and self.strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY
        )

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        data = {
            "interface": self.interface,
            "capture_filter": self.capture_filter,
            "snaplen": self.snaplen,
            "packet_count": self.packet_count,
            "rotation_file_size_mb": self.rotation_file_size_mb,
            "rotation_file_duration_seconds": self.rotation_file_duration_seconds,
            "rotation_file_count": self.rotation_file_count,
            "direction": self.direction,
            "buffer_size_kib": self.buffer_size_kib,
            "timestamp_precision": self.timestamp_precision,
            "immediate_mode": self.immediate_mode,
            "promiscuous": self.promiscuous,
            "packet_buffered": self.packet_buffered,
            "output_filename": self.output_filename,
            "remote_output_dir": self.remote_output_dir,
            "extra_args": list(self.extra_args),
            **_serialize_env(self.env, include_secrets=include_secrets),
            "timeout": self.timeout,
            "allow_unbounded_capture": self.allow_unbounded_capture,
            "strategy": _serialize_capture_strategy(self.strategy, include_secrets=include_secrets),
            "sudo": self.sudo,
            "privilege_drop_user": self.privilege_drop_user,
        }
        redacted_strategy = None if include_secrets else _serialize_redacted_capture_strategy(self.strategy)
        if redacted_strategy is not None:
            data["redacted_strategy"] = redacted_strategy
        data.update(
            _serialize_su_fields(
                include_secrets=include_secrets,
                su_user=self.su_user,
                su_password=self.su_password,
            )
        )
        if include_secrets and self.sudo_password is not None:
            data["sudo_password"] = self.sudo_password
        return data

    def to_resume_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return self.to_dict(include_secrets=include_secrets)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TcpdumpSpec:
        return cls(
            interface=data["interface"],
            capture_filter=data.get("capture_filter"),
            snaplen=data.get("snaplen"),
            packet_count=data.get("packet_count"),
            rotation_file_size_mb=data.get("rotation_file_size_mb"),
            rotation_file_duration_seconds=data.get("rotation_file_duration_seconds"),
            rotation_file_count=data.get("rotation_file_count"),
            direction=data.get("direction"),
            buffer_size_kib=data.get("buffer_size_kib"),
            timestamp_precision=data.get("timestamp_precision"),
            immediate_mode=data.get("immediate_mode", False),
            promiscuous=data.get("promiscuous", True),
            packet_buffered=data.get("packet_buffered", False),
            output_filename=data.get("output_filename", "capture.pcap"),
            remote_output_dir=data.get("remote_output_dir"),
            extra_args=data.get("extra_args", ()),
            env=_deserialize_env(data),
            timeout=data.get("timeout"),
            allow_unbounded_capture=data.get("allow_unbounded_capture", False),
            strategy=ExecutionStrategy.from_dict(data.get("strategy")),
            sudo=data.get("sudo", True),
            sudo_password=data.get("sudo_password"),
            su_user=data.get("su_user"),
            su_password=data.get("su_password"),
            privilege_drop_user=data.get("privilege_drop_user"),
        )


@dataclass(frozen=True)
class DumpcapSpec:
    """dumpcap adapter options."""

    interfaces: tuple[str, ...]
    capture_filter: str | None = None
    snaplen: int | None = None
    packet_count: int | None = None
    rotation_file_size_mb: int | None = None
    rotation_file_count: int | None = None
    promiscuous: bool = True
    output_filename: str = "capture.pcapng"
    extra_args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    timeout: float | None = None
    allow_unbounded_capture: bool = False
    strategy: ExecutionStrategy | None = field(default=None, kw_only=True)
    sudo: bool = False
    sudo_password: str | None = field(default=None, repr=False)
    su_user: str | None = None
    su_password: str | None = field(default=None, repr=False)

    def __post_init__(self) -> None:
        if not self.interfaces:
            raise RouteValidationError("dumpcap requires at least one interface")
        try:
            normalized_timeout = normalize_timeout_seconds(self.timeout)
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "timeout", normalized_timeout)
        _validate_non_negative_capture_bound(self.snaplen, field_name="dumpcap snaplen")
        _validate_positive_capture_bound(self.packet_count, field_name="dumpcap packet_count")
        _validate_positive_capture_bound(
            self.rotation_file_size_mb,
            field_name="dumpcap rotation_file_size_mb",
        )
        _validate_positive_capture_bound(
            self.rotation_file_count,
            field_name="dumpcap rotation_file_count",
        )
        if self.rotation_file_count is not None and self.rotation_file_size_mb is None:
            raise RouteValidationError("dumpcap rotation_file_count requires rotation_file_size_mb")
        object.__setattr__(
            self,
            "promiscuous",
            _validate_bool_capture_option(self.promiscuous, field_name="dumpcap promiscuous"),
        )
        object.__setattr__(
            self,
            "allow_unbounded_capture",
            _validate_bool_capture_option(
                self.allow_unbounded_capture,
                field_name="dumpcap allow_unbounded_capture",
            ),
        )
        object.__setattr__(
            self,
            "sudo",
            _validate_bool_capture_option(self.sudo, field_name="dumpcap sudo"),
        )
        object.__setattr__(
            self,
            "extra_args",
            _validate_capture_extra_args(
                self.extra_args,
                field_name="dumpcap extra_args",
                managed_options=frozenset(
                    (
                        "-i",
                        "--interface",
                        "-w",
                        "-c",
                        "-a",
                        "--autostop",
                        "-b",
                        "--ring-buffer",
                        "-s",
                        "--snapshot-length",
                        "-f",
                        "--capture-filter",
                        "-p",
                        "--no-promiscuous-mode",
                    )
                ),
            ),
        )
        if not self.allow_unbounded_capture and not _capture_has_required_length_guard(
            packet_count=self.packet_count,
            timeout=self.timeout,
            rotation_file_size_mb=self.rotation_file_size_mb,
            rotation_file_count=self.rotation_file_count,
        ):
            raise RouteValidationError(
                "dumpcap captures must define packet_count, timeout, or rotation_file_size_mb; "
                "set allow_unbounded_capture=True to opt into unbounded capture"
            )
        validated_output_filename = _validate_capture_output_filename(
            self.output_filename,
            field_name="dumpcap output_filename",
        )
        if self.rotation_file_size_mb is not None or self.rotation_file_count is not None:
            _validate_rotated_output_glob_not_reserved(
                validated_output_filename,
                field_name="dumpcap output_filename",
            )
        object.__setattr__(self, "output_filename", validated_output_filename)
        try:
            validated_env = validate_user_env(self.env, field_name="dumpcap env")
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "env", validated_env)
        normalized_sudo_password, normalized_su_password = _normalize_privilege_fields(
            field_prefix="dumpcap",
            sudo=self.sudo,
            sudo_password=self.sudo_password,
            su_user=self.su_user,
            su_password=self.su_password,
        )
        object.__setattr__(self, "sudo_password", normalized_sudo_password)
        object.__setattr__(self, "su_password", normalized_su_password)
        if self.su_user is not None:
            object.__setattr__(
                self,
                "su_user",
                validate_posix_account_name(self.su_user, field_name="dumpcap su_user"),
            )
        object.__setattr__(self, "strategy", _coerce_execution_strategy(self.strategy))
        _validate_capture_strategy_privilege_fields(
            field_prefix="dumpcap",
            strategy=self.strategy,
            sudo=self.sudo,
            su_user=self.su_user,
        )
        _validate_sudo_command_only_passwordless(
            field_prefix="dumpcap",
            strategy=self.strategy,
            sudo_password=self.sudo_password,
        )
        _validate_dumpcap_output_policy(self)

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        data = {
            "interfaces": list(self.interfaces),
            "capture_filter": self.capture_filter,
            "snaplen": self.snaplen,
            "packet_count": self.packet_count,
            "rotation_file_size_mb": self.rotation_file_size_mb,
            "rotation_file_count": self.rotation_file_count,
            "promiscuous": self.promiscuous,
            "output_filename": self.output_filename,
            "extra_args": list(self.extra_args),
            **_serialize_env(self.env, include_secrets=include_secrets),
            "timeout": self.timeout,
            "allow_unbounded_capture": self.allow_unbounded_capture,
            "strategy": _serialize_capture_strategy(self.strategy, include_secrets=include_secrets),
            "sudo": self.sudo,
        }
        redacted_strategy = None if include_secrets else _serialize_redacted_capture_strategy(self.strategy)
        if redacted_strategy is not None:
            data["redacted_strategy"] = redacted_strategy
        data.update(
            _serialize_su_fields(
                include_secrets=include_secrets,
                su_user=self.su_user,
                su_password=self.su_password,
            )
        )
        if include_secrets and self.sudo_password is not None:
            data["sudo_password"] = self.sudo_password
        return data

    def to_resume_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return self.to_dict(include_secrets=include_secrets)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> DumpcapSpec:
        return cls(
            interfaces=tuple(data["interfaces"]),
            capture_filter=data.get("capture_filter"),
            snaplen=data.get("snaplen"),
            packet_count=data.get("packet_count"),
            rotation_file_size_mb=data.get("rotation_file_size_mb"),
            rotation_file_count=data.get("rotation_file_count"),
            promiscuous=data.get("promiscuous", True),
            output_filename=data.get("output_filename", "capture.pcapng"),
            extra_args=data.get("extra_args", ()),
            env=_deserialize_env(data),
            timeout=data.get("timeout"),
            allow_unbounded_capture=data.get("allow_unbounded_capture", False),
            strategy=ExecutionStrategy.from_dict(data.get("strategy")),
            sudo=data.get("sudo", False),
            sudo_password=data.get("sudo_password"),
            su_user=data.get("su_user"),
            su_password=data.get("su_password"),
        )


@dataclass(frozen=True)
class ScriptSpec:
    """Specification for an uploaded remote script."""

    local_path: Path | None = None
    content: str | None = None
    remote_name: str = "script.sh"
    interpreter: str = "/bin/sh"
    args: tuple[str, ...] = ()
    env: dict[str, str] = field(default_factory=dict)
    cwd: str | None = None
    timeout: float | None = None
    expected_artifacts: tuple[ArtifactSpec, ...] = ()
    interaction: InteractionSpec | None = None
    sudo: bool = False
    sudo_password: str | None = field(default=None, repr=False)
    su_user: str | None = None
    su_password: str | None = field(default=None, repr=False)
    mode: int = 0o700
    archive_artifacts: tuple[ArchiveArtifactSpec, ...] = ()

    def __post_init__(self) -> None:
        if bool(self.local_path) == bool(self.content):
            raise RouteValidationError("script spec must define exactly one of local_path or content")
        if not self.remote_name:
            raise RouteValidationError("script remote_name must not be empty")
        try:
            validated_remote_name = validate_remote_leaf_name(
                self.remote_name,
                field_name="script remote_name",
            )
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "remote_name", validated_remote_name)
        try:
            normalized_timeout = normalize_timeout_seconds(self.timeout)
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "timeout", normalized_timeout)
        try:
            validated_env = validate_user_env(self.env, field_name="script env")
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc
        object.__setattr__(self, "env", validated_env)
        normalized_sudo_password, normalized_su_password = _normalize_privilege_fields(
            field_prefix="script",
            sudo=self.sudo,
            sudo_password=self.sudo_password,
            su_user=self.su_user,
            su_password=self.su_password,
        )
        object.__setattr__(self, "sudo_password", normalized_sudo_password)
        object.__setattr__(self, "su_password", normalized_su_password)
        if self.su_user is not None:
            object.__setattr__(
                self,
                "su_user",
                validate_posix_account_name(self.su_user, field_name="script su_user"),
            )

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        data = {
            "local_path": str(self.local_path) if self.local_path is not None else None,
            "content": self.content,
            "remote_name": self.remote_name,
            "interpreter": self.interpreter,
            "args": list(self.args),
            **_serialize_env(self.env, include_secrets=include_secrets),
            "cwd": self.cwd,
            "timeout": self.timeout,
            "expected_artifacts": [artifact.to_dict() for artifact in self.expected_artifacts],
            "archive_artifacts": [artifact.to_dict() for artifact in self.archive_artifacts],
            "interaction": self.interaction.to_dict(include_secrets=include_secrets) if self.interaction else None,
            "sudo": self.sudo,
            "mode": self.mode,
        }
        if not include_secrets and self.content is not None:
            data.pop("content")
            data["redacted_content"] = True
        data.update(
            _serialize_su_fields(
                include_secrets=include_secrets,
                su_user=self.su_user,
                su_password=self.su_password,
            )
        )
        if include_secrets and self.sudo_password is not None:
            data["sudo_password"] = self.sudo_password
        return data

    def to_resume_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return self.to_dict(include_secrets=include_secrets)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScriptSpec:
        _reject_redacted_spec_field(data, "content")
        return cls(
            local_path=Path(data["local_path"]) if data.get("local_path") else None,
            content=data.get("content"),
            remote_name=data.get("remote_name", "script.sh"),
            interpreter=data.get("interpreter", "/bin/sh"),
            args=tuple(data.get("args", [])),
            env=_deserialize_env(data),
            cwd=data.get("cwd"),
            timeout=data.get("timeout"),
            expected_artifacts=tuple(
                ArtifactSpec.from_dict(item) for item in data.get("expected_artifacts", [])
            ),
            interaction=InteractionSpec.from_dict(data["interaction"]) if data.get("interaction") else None,
            sudo=data.get("sudo", False),
            sudo_password=data.get("sudo_password"),
            su_user=data.get("su_user"),
            su_password=data.get("su_password"),
            mode=data.get("mode", 0o700),
            archive_artifacts=tuple(
                ArchiveArtifactSpec.from_dict(item) for item in data.get("archive_artifacts", [])
            ),
        )


@dataclass(frozen=True)
class JobHandle:
    """Serializable job metadata used to reconnect and collect later."""

    job_id: str
    route: RouteSpec
    tool: str
    remote_workdir: str
    pid_path: str
    child_pid_path: str
    exit_path: str
    stdout_path: str
    stderr_path: str
    stop_signal: StopSignal
    artifact_manifest: tuple[ArtifactSpec, ...]
    identity_path: str = ""
    job_token: str = field(default="", repr=False)
    payload_path: str | None = None
    requires_privileged_stop_context: bool | None = None

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "route": self.route.to_dict(include_secrets=include_secrets),
            "tool": self.tool,
            "remote_workdir": self.remote_workdir,
            "pid_path": self.pid_path,
            "child_pid_path": self.child_pid_path,
            "exit_path": self.exit_path,
            "stdout_path": self.stdout_path,
            "stderr_path": self.stderr_path,
            "identity_path": self.identity_path,
            "stop_signal": self.stop_signal.value,
            "artifact_manifest": [artifact.to_dict() for artifact in self.artifact_manifest],
            "job_token": self.job_token if include_secrets else None,
            "payload_path": self.payload_path,
            "requires_privileged_stop_context": self.requires_privileged_stop_context,
        }

    def to_resume_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return self.to_dict(include_secrets=include_secrets)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> JobHandle:
        remote_workdir = data["remote_workdir"]
        requires_privileged_stop_context = data.get("requires_privileged_stop_context")
        if requires_privileged_stop_context is not None and not isinstance(
            requires_privileged_stop_context,
            bool,
        ):
            raise RouteValidationError("job handle requires_privileged_stop_context must be a boolean")
        return cls(
            job_id=data["job_id"],
            route=RouteSpec.from_dict(data["route"]),
            tool=data["tool"],
            remote_workdir=data["remote_workdir"],
            pid_path=data["pid_path"],
            child_pid_path=data["child_pid_path"],
            exit_path=data["exit_path"],
            stdout_path=data["stdout_path"],
            stderr_path=data["stderr_path"],
            identity_path=data.get("identity_path", f"{remote_workdir}/job.identity"),
            stop_signal=StopSignal(data["stop_signal"]),
            artifact_manifest=tuple(ArtifactSpec.from_dict(item) for item in data["artifact_manifest"]),
            job_token=data.get("job_token") or "",
            payload_path=data.get("payload_path"),
            requires_privileged_stop_context=requires_privileged_stop_context,
        )


@dataclass(frozen=True)
class CommandResult:
    """Result of a synchronous command execution."""

    command: str
    exit_code: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class InteractiveResult:
    """Result of a synchronous interactive execution."""

    command: str
    exit_code: int
    transcript: str
    stdout: str
    stderr: str
    downloaded_artifacts: dict[str, tuple[Path, ...]] = field(default_factory=dict)
    sent_step_count: int = 0


@dataclass(frozen=True)
class JobStatus:
    """Observed status of a detached remote job."""

    job_id: str
    state: JobState
    exit_code: int | None = None


@dataclass(frozen=True)
class JobObservation:
    """Timestamped result of attempting to observe one remote job."""

    label: str
    job_id: str
    tool: str
    status: JobStatus | None
    outcome: ObservationOutcome
    observed_at: datetime | None
    latency_seconds: float
    error_code: str | None = None
    message: str | None = None

    def __post_init__(self) -> None:
        for field_name in ("label", "job_id", "tool"):
            value = getattr(self, field_name)
            if not isinstance(value, str) or not value:
                raise RouteValidationError(f"job observation {field_name} must not be empty")

        try:
            outcome = ObservationOutcome(self.outcome)
        except (TypeError, ValueError) as exc:
            raise RouteValidationError("job observation outcome is invalid") from exc
        object.__setattr__(self, "outcome", outcome)

        latency_seconds = self.latency_seconds
        try:
            is_finite = type(latency_seconds) in (int, float) and math.isfinite(latency_seconds)
        except OverflowError:
            is_finite = False
        if not is_finite or latency_seconds < 0:
            raise RouteValidationError("job observation latency_seconds must be a finite non-negative number")
        object.__setattr__(self, "latency_seconds", float(latency_seconds))

        if outcome == ObservationOutcome.OBSERVED:
            if not isinstance(self.status, JobStatus):
                raise RouteValidationError("observed job observation requires a status")
            if self.status.job_id != self.job_id:
                raise RouteValidationError(
                    "observed job observation status job_id must match job_id"
                )
            if not _is_timezone_aware(self.observed_at):
                raise RouteValidationError("observed job observation requires a timezone-aware observed_at")
            if self.error_code is not None or self.message is not None:
                raise RouteValidationError("observed job observation must not include error fields")
            return

        if self.status is not None:
            raise RouteValidationError("failed job observation must not include a status")
        if self.observed_at is not None:
            raise RouteValidationError("failed job observation must not include observed_at")
        if not isinstance(self.error_code, str) or not self.error_code:
            raise RouteValidationError("failed job observation requires a non-empty error_code")
        if self.message is not None and not isinstance(self.message, str):
            raise RouteValidationError("failed job observation message must be a string or None")


@dataclass(frozen=True)
class BatchObservation:
    """Observation snapshot for all jobs in a batch."""

    batch_id: str
    started_at: datetime
    completed_at: datetime
    jobs: Mapping[str, JobObservation]

    def __post_init__(self) -> None:
        if not isinstance(self.batch_id, str) or not self.batch_id:
            raise RouteValidationError("batch observation batch_id must not be empty")
        if not _is_timezone_aware(self.started_at):
            raise RouteValidationError("batch observation started_at must be timezone-aware")
        if not _is_timezone_aware(self.completed_at):
            raise RouteValidationError("batch observation completed_at must be timezone-aware")
        if self.completed_at < self.started_at:
            raise RouteValidationError("batch observation completed_at must not precede started_at")
        if not isinstance(self.jobs, Mapping):
            raise RouteValidationError("batch observation jobs must be a mapping")
        jobs = dict(self.jobs)
        for label, observation in jobs.items():
            if not isinstance(label, str) or not label:
                raise RouteValidationError("batch observation job labels must be non-empty strings")
            if not isinstance(observation, JobObservation):
                raise RouteValidationError(
                    "batch observation jobs must contain only JobObservation values"
                )
            if label != observation.label:
                raise RouteValidationError(
                    "batch observation job key must match the observation label"
                )
            if (
                observation.outcome == ObservationOutcome.OBSERVED
                and observation.observed_at is not None
                and not self.started_at <= observation.observed_at <= self.completed_at
            ):
                raise RouteValidationError(
                    "batch observation observed_at must fall within the batch interval"
                )
        object.__setattr__(self, "jobs", MappingProxyType(jobs))


def _is_timezone_aware(value: object) -> bool:
    """Return whether *value* is a datetime with a usable UTC offset."""

    if not isinstance(value, datetime) or value.tzinfo is None:
        return False
    try:
        return value.utcoffset() is not None
    except (OverflowError, ValueError):
        return False


@dataclass(frozen=True)
class JobResult:
    """Collected result for a remote detached job."""

    job_id: str
    tool: str
    route: RouteSpec
    remote_workdir: str
    exit_code: int
    stdout: str
    stderr: str
    downloaded_artifacts: dict[str, tuple[Path, ...]]


@dataclass(frozen=True)
class ExecutionRequest:
    """A labeled executable request for batch orchestration."""

    label: str
    route: RouteSpec
    adapter: Any
    spec: Any

    def __post_init__(self) -> None:
        if not self.label:
            raise RouteValidationError("execution request label must not be empty")


@dataclass(frozen=True)
class ExecutionHandle:
    """Serializable handle for a labeled execution request."""

    label: str
    job_handle: JobHandle
    local_dir_name: str
    serialized_request: dict[str, Any] | None = field(default=None, repr=False)
    resume_serialized_request: dict[str, Any] | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "local_dir_name",
            normalize_local_artifact_name(
                self.local_dir_name,
                fallback=safe_name(self.label),
            ),
        )

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        serialized_request = self.serialized_request
        if include_secrets and self.resume_serialized_request is not None:
            serialized_request = self.resume_serialized_request
        if not include_secrets:
            serialized_request = _redact_serialized_request(serialized_request, include_secrets=False)

        data = {
            "label": self.label,
            "job_handle": self.job_handle.to_dict(include_secrets=include_secrets),
            "local_dir_name": self.local_dir_name,
            "serialized_request": serialized_request,
        }
        if include_secrets and self.resume_serialized_request is not None:
            data["redacted_serialized_request"] = _redact_serialized_request(
                self.serialized_request,
                include_secrets=False,
            )
        return data

    def to_resume_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return self.to_dict(include_secrets=include_secrets)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ExecutionHandle:
        serialized_request = data.get("serialized_request")
        redacted_serialized_request = data.get("redacted_serialized_request")
        return cls(
            label=data["label"],
            job_handle=JobHandle.from_dict(data["job_handle"]),
            local_dir_name=data.get("local_dir_name", safe_name(data["label"])),
            serialized_request=(
                redacted_serialized_request
                if redacted_serialized_request is not None
                else _redact_serialized_request(serialized_request, include_secrets=False)
            ),
            resume_serialized_request=serialized_request,
        )


@dataclass(frozen=True)
class HandleSnapshot:
    """Serializable snapshot of a started batch entry."""

    label: str
    job_handle: JobHandle
    local_dir_name: str
    serialized_request: dict[str, Any] | None = field(default=None, repr=False)
    resume_serialized_request: dict[str, Any] | None = field(default=None, repr=False, compare=False)

    @classmethod
    def from_execution_handle(cls, entry: ExecutionHandle) -> HandleSnapshot:
        return cls(
            label=entry.label,
            job_handle=entry.job_handle,
            local_dir_name=entry.local_dir_name,
            serialized_request=entry.serialized_request,
            resume_serialized_request=entry.resume_serialized_request,
        )

    def to_execution_handle(self) -> ExecutionHandle:
        return ExecutionHandle(
            label=self.label,
            job_handle=self.job_handle,
            local_dir_name=self.local_dir_name,
            serialized_request=self.serialized_request,
            resume_serialized_request=self.resume_serialized_request,
        )

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return self.to_execution_handle().to_dict(include_secrets=include_secrets)

    def to_resume_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return self.to_dict(include_secrets=include_secrets)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> HandleSnapshot:
        return cls.from_execution_handle(ExecutionHandle.from_dict(data))


@dataclass(frozen=True)
class BatchHandle:
    """Serializable batch handle containing many execution handles."""

    entries: tuple[ExecutionHandle, ...]
    batch_id: str = field(default_factory=build_job_id)

    def to_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return {
            "batch_id": self.batch_id,
            "entries": [entry.to_dict(include_secrets=include_secrets) for entry in self.entries],
        }

    def to_resume_dict(self, *, include_secrets: bool = False) -> dict[str, Any]:
        return self.to_dict(include_secrets=include_secrets)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> BatchHandle:
        return cls(
            batch_id=data.get("batch_id", build_job_id()),
            entries=tuple(ExecutionHandle.from_dict(entry) for entry in data["entries"]),
        )


@dataclass(frozen=True)
class BatchResult:
    """Collected results and failures for a batch run."""

    results: dict[str, JobResult]
    failures: dict[str, str]
