"""Internal validation for trusted detached job handles."""

from __future__ import annotations

from typing import Protocol

from wirestride.errors import ResumeContextError
from wirestride.utils import validate_remote_base_dir, validate_remote_leaf_name


class RunnerHandle(Protocol):
    @property
    def job_id(self) -> str: ...

    @property
    def remote_workdir(self) -> str: ...

    @property
    def pid_path(self) -> str: ...

    @property
    def child_pid_path(self) -> str: ...

    @property
    def exit_path(self) -> str: ...

    @property
    def stdout_path(self) -> str: ...

    @property
    def stderr_path(self) -> str: ...

    @property
    def identity_path(self) -> str | None: ...

    @property
    def payload_path(self) -> str | None: ...


def validate_job_handle_for_runner(handle: RunnerHandle, *, remote_base_dir: str) -> None:
    """Validate that a job handle only references the runner-owned workdir."""

    try:
        job_id = validate_remote_leaf_name(handle.job_id, field_name="job_id")
    except ValueError as exc:
        raise ResumeContextError(str(exc)) from exc

    try:
        base_dir = validate_remote_base_dir(remote_base_dir)
    except ValueError as exc:
        raise ResumeContextError(str(exc)) from exc
    expected_workdir = f"{base_dir}/{job_id}"
    if handle.remote_workdir != expected_workdir:
        raise ResumeContextError(
            f"job handle {handle.job_id!r} remote_workdir must be {expected_workdir!r}, "
            f"got {handle.remote_workdir!r}"
        )

    expected_paths = {
        "pid_path": (f"{expected_workdir}/job.pid", f"{expected_workdir}/.wirestride-private/job.pid"),
        "child_pid_path": (f"{expected_workdir}/child.pid", f"{expected_workdir}/.wirestride-private/child.pid"),
        "exit_path": (f"{expected_workdir}/job.exit", f"{expected_workdir}/.wirestride-private/job.exit"),
        "stdout_path": (f"{expected_workdir}/stdout.log", f"{expected_workdir}/.wirestride-private/stdout.log"),
        "stderr_path": (f"{expected_workdir}/stderr.log", f"{expected_workdir}/.wirestride-private/stderr.log"),
        "payload_path": (f"{expected_workdir}/payload.sh",),
    }
    actual_paths = {
        "pid_path": handle.pid_path,
        "child_pid_path": handle.child_pid_path,
        "exit_path": handle.exit_path,
        "stdout_path": handle.stdout_path,
        "stderr_path": handle.stderr_path,
        "payload_path": handle.payload_path or f"{expected_workdir}/payload.sh",
    }
    for field_name, allowed in expected_paths.items():
        actual = actual_paths[field_name]
        if actual not in allowed:
            raise ResumeContextError(
                f"job handle {handle.job_id!r} {field_name} must be one of {allowed!r}, got {actual!r}"
            )

    identity_path = handle.identity_path or f"{expected_workdir}/job.identity"
    allowed_identity_paths = {
        f"{expected_workdir}/job.identity",
        f"{expected_workdir}/.wirestride-private/job.identity",
    }
    if identity_path not in allowed_identity_paths:
        raise ResumeContextError(
            f"job handle {handle.job_id!r} identity_path must be below the runner workdir private identity path, "
            f"got {identity_path!r}"
        )
