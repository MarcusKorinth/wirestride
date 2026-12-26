from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
import tarfile
import textwrap
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import pytest

from tests.integration._lab import SshLab, build_docker_image
from wirestride import (
    ArchiveArtifactSpec,
    ArtifactSpec,
    AttachedRunner,
    AuthSpec,
    BatchHandle,
    BatchRunner,
    CapturePlan,
    CommandAdapter,
    CommandSpec,
    ConnectedRoute,
    ConnectionHopError,
    DumpcapAdapter,
    DumpcapSpec,
    ExecutionHandle,
    ExecutionLifecycle,
    ExecutionRequest,
    ExecutionStrategy,
    InteractionSpec,
    InteractionStep,
    InteractiveRunner,
    JobHandle,
    JobIdentityError,
    JobRunner,
    JobState,
    JobStateError,
    ObservationOutcome,
    PrivilegeStrategy,
    RecoveryTarget,
    RemoteCommandError,
    RemoteSession,
    ResumeContextError,
    RouteConnector,
    ScriptAdapter,
    ScriptSpec,
    StopSignal,
    SupervisionPolicy,
    TcpdumpAdapter,
    TcpdumpSpec,
    TransferLimits,
)
from wirestride.utils import stable_remote_internal_name


@pytest.fixture(scope="module")
def ssh_lab(integration_assets_dir):
    pytest.importorskip("docker")
    with SshLab(integration_assets_dir) as lab:
        yield lab


def wait_for_running(runner: JobRunner, handle, *, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = runner.status(handle)
        if status.state == JobState.RUNNING:
            return
        time.sleep(0.1)
    raise AssertionError(f"job {handle.job_id} did not enter running state")


def wait_for_capture_ready(
    session: RemoteSession,
    runner: JobRunner,
    handle,
    *phrases: str,
    timeout: float = 10.0,
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            stdout = session.read_text(handle.stdout_path, max_bytes=4096)
            stderr = session.read_text(handle.stderr_path, max_bytes=4096)
        except OSError:
            stdout = ""
            stderr = ""
        combined = stdout + stderr
        if any(phrase in combined for phrase in phrases):
            return
        if runner.status(handle).state != JobState.RUNNING:
            raise AssertionError(f"job {handle.job_id} exited before capture became ready: {combined}")
        time.sleep(0.1)
    raise AssertionError(f"capture job {handle.job_id} did not become ready")


def wait_for_attached_capture_ready(handle, *phrases: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        combined = bytes(handle._worker.stdout + handle._worker.stderr).decode("utf-8", errors="replace")
        if any(phrase in combined for phrase in phrases):
            return
        if not handle._worker.running:
            raise AssertionError(f"attached job {handle.job_id} exited before capture became ready: {combined}")
        time.sleep(0.1)
    raise AssertionError(f"attached capture job {handle.job_id} did not become ready")


def skip_if_tcpdump_timestamp_precision_unsupported(exc: BaseException, precision: str) -> None:
    message = str(exc).lower()
    precision_markers = ("time-stamp precision", "timestamp precision", "tstamp precision", "precision")
    unsupported_markers = ("not supported", "unsupported", "invalid", "unknown")
    if (
        precision in message
        and any(marker in message for marker in precision_markers)
        and any(marker in message for marker in unsupported_markers)
    ):
        pytest.skip(f"tcpdump timestamp precision {precision!r} is not supported by this lab image")


def wait_for_json_file(path: Path, process: subprocess.Popen, *, timeout: float = 20.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        if process.poll() is not None:
            stdout, stderr = process.communicate(timeout=1.0)
            raise AssertionError(
                "owner process exited before writing start status\n"
                f"stdout:\n{stdout.decode('utf-8', errors='replace')}\n"
                f"stderr:\n{stderr.decode('utf-8', errors='replace')}"
            )
        time.sleep(0.1)
    raise AssertionError(f"owner process did not write {path}")


def wait_for_guardian_state(
    state_dir: Path,
    batch_id: str,
    label: str,
    states,
    *,
    timeout: float = 30.0,
):
    from wirestride.supervision import GuardianJournal

    expected = tuple(states)
    deadline = time.monotonic() + timeout
    last_state = "missing"
    while time.monotonic() < deadline:
        try:
            record = GuardianJournal(state_dir).get_job(batch_id, label)
        except KeyError:
            last_state = "missing"
        else:
            last_state = record.state.value
            if record.state in expected:
                return record
        time.sleep(0.1)
    expected_names = ", ".join(state.value for state in expected)
    raise AssertionError(f"guardian job {batch_id}/{label} did not reach {expected_names}; last state was {last_state}")


def managed_tcpdump_capture_dir(handle) -> str:
    capture_dir_name = stable_remote_internal_name(
        handle.remote_workdir,
        fallback=handle.job_id,
        field_name="capture workdir",
    )
    return f"/tmp/wirestride-captures/{capture_dir_name}/tcpdump"


def managed_tcpdump_job_dir(handle) -> str:
    return managed_tcpdump_capture_dir(handle).rsplit("/", 1)[0]


def wait_for_remote_exit(route, job_handle, *, remote_base_dir: str = "/tmp/wirestride", timeout: float = 30.0):
    deadline = time.monotonic() + timeout
    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session, remote_base_dir=remote_base_dir)
        last_status = None
        while time.monotonic() < deadline:
            last_status = runner.status(job_handle)
            if last_status.state != JobState.RUNNING:
                return last_status
            time.sleep(0.1)
    raise AssertionError(f"remote job {job_handle.job_id} did not exit; last status was {last_status}")


def harvest_until_rotated_slices(
    batch: BatchRunner,
    handle: BatchHandle,
    local_base_dir: Path,
    generate_traffic: Callable[[], None],
    *,
    timeout: float = 12.0,
    poll_interval: float = 0.5,
) -> dict[str, tuple[Path, ...]]:
    deadline = time.monotonic() + timeout
    harvested: dict[str, tuple[Path, ...]] = {}
    while time.monotonic() < deadline:
        generate_traffic()
        time.sleep(poll_interval)
        harvested = batch.harvest(handle, local_base_dir=local_base_dir)
        if harvested:
            return harvested
    return harvested


def start_supervised_tcpdump_owner_process(
    *,
    route,
    tmp_path: Path,
    remote_base_dir: str,
    remote_lease: float,
    owner_timeout: float,
    remote_scan_interval: float = 0.5,
    rotated: bool = False,
    least_privilege: bool = False,
    transfer_limit_bps: int | None = None,
    artifact_max_file_bytes: int | None = None,
) -> tuple[subprocess.Popen, BatchHandle, Path, Path]:
    # The least-privilege branch tunes the rotated spec (drops -W, extends timeout); it has no
    # standalone single-file form, so guard the dependency rather than silently producing a
    # non-rotating capture that the crash-recovery glob assertions would then misread.
    if least_privilege and not rotated:
        raise ValueError("least_privilege=True requires rotated=True")
    script_path = tmp_path / "supervised_owner.py"
    status_path = tmp_path / "owner-started.json"
    state_dir = tmp_path / "guardian"
    final_dir = tmp_path / "final"
    config_path = tmp_path / "owner-config.json"
    config_path.write_text(
        json.dumps(
            {
                "route": route.to_dict(include_secrets=True),
                "state_dir": str(state_dir),
                "final_dir": str(final_dir),
                "status_path": str(status_path),
                "remote_base_dir": remote_base_dir,
                "remote_lease": remote_lease,
                "remote_scan_interval": remote_scan_interval,
                "owner_timeout": owner_timeout,
                "rotated": rotated,
                "least_privilege": least_privilege,
                "transfer_limit_bps": transfer_limit_bps,
                "artifact_max_file_bytes": artifact_max_file_bytes,
            }
        ),
        encoding="utf-8",
    )
    script_path.write_text(
        textwrap.dedent(
            """
            from __future__ import annotations

            import json
            import sys
            import time
            from pathlib import Path

            from wirestride import (
                BatchRunner,
                ExecutionLifecycle,
                ExecutionRequest,
                ExecutionStrategy,
                PrivilegeStrategy,
                RecoveryTarget,
                RouteSpec,
                SupervisionPolicy,
                TcpdumpAdapter,
                TcpdumpSpec,
                TransferLimits,
            )

            config = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
            label = "crash-capture"
            spec_kwargs = {
                "interface": "lo",
                "capture_filter": "icmp",
                "timeout": 120.0,
                "output_filename": "crash-capture.pcap",
                "strategy": ExecutionStrategy(
                    lifecycle=ExecutionLifecycle.DETACHED,
                    privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
                ),
                "sudo": True,
            }
            if config.get("rotated"):
                spec_kwargs.update(
                    {
                        "rotation_file_duration_seconds": 1,
                        "rotation_file_count": 3,
                        "output_filename": "crash-%Y%m%d-%H%M%S.pcap",
                        "timeout": 10.0,
                    }
                )
            if config.get("least_privilege"):
                # Least-privilege supervised path: command-scoped sudo + tcpdump -Z drop, so the
                # detached capture is stopped/collected without generic root and writes user-owned
                # slices into the workdir (no privileged /tmp staging). Drop -W so the capture keeps
                # rotating until the guardian stops it: a self-exiting capture would free its PID
                # before recovery, and a reused PID trips the runner's identity check.
                spec_kwargs["strategy"] = ExecutionStrategy(
                    lifecycle=ExecutionLifecycle.DETACHED,
                    privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
                )
                spec_kwargs["privilege_drop_user"] = "hopper"
                spec_kwargs.pop("rotation_file_count", None)
                spec_kwargs["timeout"] = 60.0
            route = RouteSpec.from_dict(config["route"])
            request = ExecutionRequest(
                label=label,
                route=route,
                adapter=TcpdumpAdapter(),
                spec=TcpdumpSpec(**spec_kwargs),
            )
            batch_kwargs = {"remote_base_dir": config["remote_base_dir"]}
            if config.get("artifact_max_file_bytes") is not None:
                from wirestride import ArtifactLimits

                batch_kwargs["artifact_limits"] = ArtifactLimits(
                    max_file_bytes=int(config["artifact_max_file_bytes"])
                )
            if config.get("transfer_limit_bps") is not None:
                batch_kwargs["transfer_limits"] = TransferLimits(
                    max_bytes_per_second=int(config["transfer_limit_bps"])
                )
            batch = BatchRunner(**batch_kwargs)
            handle = batch.start(
                (request,),
                supervision=SupervisionPolicy(
                    enabled=True,
                    mode="required",
                    state_dir=Path(config["state_dir"]),
                    heartbeat_interval=0.2,
                    owner_timeout=float(config["owner_timeout"]),
                    remote_lease=float(config["remote_lease"]),
                    remote_scan_interval=float(config["remote_scan_interval"]),
                ),
                recovery_targets={
                    label: RecoveryTarget(label=label, local_dir=Path(config["final_dir"]))
                },
            )
            status_path = Path(config["status_path"])
            tmp_status = status_path.with_suffix(".tmp")
            tmp_status.write_text(
                json.dumps({"batch_id": handle.batch_id, "label": label}),
                encoding="utf-8",
            )
            tmp_status.replace(status_path)
            while True:
                time.sleep(1.0)
            """
        ),
        encoding="utf-8",
    )
    repo_root = Path(__file__).resolve().parents[2]
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    env["PYTHONPATH"] = str(repo_root) + os.pathsep + env.get("PYTHONPATH", "")
    process = subprocess.Popen(
        [sys.executable, str(script_path), str(config_path)],
        cwd=repo_root,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    status = wait_for_json_file(status_path, process)
    from wirestride.supervision import GuardianJournal

    record = GuardianJournal(state_dir).get_job(status["batch_id"], status["label"])
    if record.snapshot is None:
        raise AssertionError("owner-started journal entry did not include a handle snapshot")
    entry = record.snapshot.to_execution_handle()
    handle = BatchHandle(entries=(entry,), batch_id=status["batch_id"])
    return process, handle, state_dir, final_dir


def stop_guardian(state_dir: Path) -> None:
    from wirestride.guardian import main as guardian_main

    guardian_main(["stop", "--state-dir", str(state_dir)])


def capture_remote_job_group_identity(
    ssh_lab: SshLab,
    *,
    target_node: str,
    handle: JobHandle,
) -> tuple[str, tuple[tuple[str, str], ...]] | None:
    """Capture live PID/start-time anchors before exercising a stop path."""

    command = (
        "set -eu; "
        f"pgrp_path={shlex.quote(handle.pid_path + '.pgrp')}; "
        f"pid_path={shlex.quote(handle.pid_path)}; "
        f"start_path={shlex.quote(handle.pid_path + '.start')}; "
        f"child_path={shlex.quote(handle.child_pid_path)}; "
        "valid_process_id() { case \"$1\" in ''|*[!0-9]*|0*|1) return 1 ;; esac; }; "
        "valid_start_time() { case \"$1\" in ''|*[!0-9]*|0*|1) return 1 ;; esac; }; "
        'safe_marker() { [ -f "$1" ] && [ ! -L "$1" ]; }; '
        "read_identity() { "
        "identity_pid=$1; "
        'stat_line=$(cat "/proc/$identity_pid/stat" 2>/dev/null) || return 1; '
        'stat_tail=${stat_line##*) }; [ -n "$stat_tail" ] && [ "$stat_tail" != "$stat_line" ] || return 1; '
        "set -- $stat_tail; "
        'identity_state=${1:-}; identity_group=${3:-}; identity_start=${20:-}; '
        'case "$identity_state" in Z|X|x|"") return 1 ;; esac; '
        'valid_process_id "$identity_group" || return 1; '
        'valid_start_time "$identity_start" || return 1; '
        'printf "%s:%s\\n" "$identity_group" "$identity_start"; '
        "}; "
        "attempt=0; "
        'while [ "$attempt" -lt 50 ]; do '
        'for marker in "$pgrp_path" "$pid_path" "$start_path" "$child_path"; do '
        'if [ -e "$marker" ] || [ -L "$marker" ]; then safe_marker "$marker" || exit 64; fi; '
        "done; "
        'group=$(cat -- "$pgrp_path" 2>/dev/null || true); '
        'wrapper_pid=$(cat -- "$pid_path" 2>/dev/null || true); '
        'wrapper_start=$(cat -- "$start_path" 2>/dev/null || true); '
        'child_pid=$(cat -- "$child_path" 2>/dev/null || true); '
        'if valid_process_id "$group" && valid_process_id "$wrapper_pid" '
        '&& valid_process_id "$child_pid" && [ "$group" = "$wrapper_pid" ] '
        '&& valid_start_time "$wrapper_start"; then '
        'wrapper_identity=$(read_identity "$wrapper_pid" || true); '
        'child_identity=$(read_identity "$child_pid" || true); '
        'if [ "$wrapper_identity" = "$group:$wrapper_start" ] '
        '&& [ "${child_identity%%:*}" = "$group" ]; then '
        'child_start=${child_identity#*:}; '
        'printf "%s %s %s %s %s\\n" '
        '"$group" "$wrapper_pid" "$wrapper_start" "$child_pid" "$child_start"; '
        "exit 0; fi; fi; "
        'attempt=$((attempt + 1)); sleep 0.1; '
        "done; "
        "exit 75"
    )
    try:
        exit_code, output = ssh_lab.nodes[target_node].container.exec_run(["sh", "-c", command])
        if int(exit_code) != 0:
            return None
        if isinstance(output, bytes):
            output_text = output.decode("ascii", errors="strict")
        else:
            output_text = str(output)
        fields = output_text.strip().split()
        if len(fields) != 5 or any(not field.isdigit() or int(field) <= 1 for field in fields):
            return None
        group, wrapper_pid, wrapper_start, child_pid, child_start = fields
        if group != wrapper_pid:
            return None
        return group, ((wrapper_pid, wrapper_start), (child_pid, child_start))
    except Exception:
        return None


def capture_marked_remote_group_identity(
    ssh_lab: SshLab,
    *,
    target_node: str,
    marker_path: str,
) -> tuple[str, tuple[tuple[str, str], ...]] | None:
    """Read a test-owned process anchor and revalidate it against procfs."""

    command = (
        "set -eu; "
        f"marker={shlex.quote(marker_path)}; "
        '[ -f "$marker" ] && [ ! -L "$marker" ]; '
        'set -- $(cat -- "$marker"); [ "$#" -eq 2 ]; '
        'pid=$1; expected_start=$2; '
        'case "$pid" in ""|*[!0-9]*|0*|1) exit 64 ;; esac; '
        'case "$expected_start" in ""|*[!0-9]*|0*|1) exit 64 ;; esac; '
        'stat_line=$(cat "/proc/$pid/stat" 2>/dev/null) || exit 75; '
        'stat_tail=${stat_line##*) }; [ -n "$stat_tail" ] && [ "$stat_tail" != "$stat_line" ]; '
        "set -- $stat_tail; "
        'state=${1:-}; group=${3:-}; observed_start=${20:-}; '
        'case "$state" in Z|X|x|"") exit 75 ;; esac; '
        '[ "$group" = "$pid" ] && [ "$observed_start" = "$expected_start" ]; '
        'printf "%s %s\\n" "$pid" "$expected_start"'
    )
    for _attempt in range(50):
        try:
            exit_code, output = ssh_lab.nodes[target_node].container.exec_run(
                ["sh", "-c", command]
            )
            if int(exit_code) == 0:
                if isinstance(output, bytes):
                    output_text = output.decode("ascii", errors="strict")
                else:
                    output_text = str(output)
                fields = output_text.strip().split()
                if len(fields) == 2 and all(
                    field.isdigit() and int(field) > 1 for field in fields
                ):
                    pid, start = fields
                    return pid, ((pid, start),)
        except Exception:
            pass
        time.sleep(0.1)
    return None


def start_marked_remote_test_group(
    ssh_lab: SshLab,
    *,
    target_node: str,
    workdir: str,
    marker_path: str,
) -> int:
    """Start a foreign test group whose setup failures clean themselves up."""

    foreign_script = "trap '' TERM INT HUP; while :; do sleep 1; done"
    command = (
        "set -eu; "
        f"workdir={shlex.quote(workdir)}; marker={shlex.quote(marker_path)}; "
        'mkdir -p -- "$workdir"; chmod 0700 "$workdir"; rm -f -- "$marker"; '
        "foreign_pid=; foreign_start=; "
        "cleanup_setup() { "
        "setup_status=$?; trap - EXIT; "
        'if [ "$setup_status" -ne 0 ]; then case "$foreign_pid" in '
        '""|*[!0-9]*|0*|1) ;; *) case "$foreign_start" in '
        '""|*[!0-9]*|0*|1) ;; *) '
        'stat_line=$(cat "/proc/$foreign_pid/stat" 2>/dev/null || true); '
        'stat_tail=${stat_line##*) }; set -- $stat_tail; '
        'if [ "${3:-}" = "$foreign_pid" ] && [ "${20:-}" = "$foreign_start" ]; then '
        'kill -KILL "-$foreign_pid" 2>/dev/null || true; fi ;; esac ;; esac; fi; '
        'rm -rf -- "$workdir"; exit "$setup_status"; '
        "}; trap cleanup_setup EXIT; "
        f"setsid sh -c {shlex.quote(foreign_script)} "
        "</dev/null >/dev/null 2>&1 & foreign_pid=$!; "
        "attempt=0; while [ \"$attempt\" -lt 50 ]; do "
        'stat_line=$(cat "/proc/$foreign_pid/stat" 2>/dev/null || true); '
        'stat_tail=${stat_line##*) }; set -- $stat_tail; foreign_start=${20:-}; '
        'case "${1:-}" in Z|X|x|"") ;; *) '
        'if [ "${3:-}" = "$foreign_pid" ]; then '
        'case "$foreign_start" in ""|*[!0-9]*|0*|1) ;; *) '
        'marker_tmp="${marker}.tmp.$$"; '
        '( umask 077; printf "%s %s\\n" "$foreign_pid" "$foreign_start" '
        '>"$marker_tmp"; chmod 0600 "$marker_tmp"; mv -f "$marker_tmp" "$marker" ); '
        'trap - EXIT; printf "FOREIGN_GROUP_READY\\n"; exit 0; '
        "esac; fi ;; esac; "
        "attempt=$((attempt + 1)); sleep 0.1; done; exit 75"
    )
    try:
        exit_code, output = ssh_lab.nodes[target_node].container.exec_run(["sh", "-c", command])
        if int(exit_code) != 0:
            return int(exit_code)
        if isinstance(output, bytes):
            output_text = output.decode("ascii", errors="strict")
        else:
            output_text = str(output)
        return 0 if output_text == "FOREIGN_GROUP_READY\n" else 74
    except Exception:
        return 1


def force_cleanup_remote_job_group(
    ssh_lab: SshLab,
    *,
    target_node: str,
    handle: JobHandle,
    process_identity: tuple[str, tuple[tuple[str, str], ...]] | None,
) -> int:
    """Best-effort root cleanup that does not depend on the stop path under test."""

    group_value = process_identity[0] if process_identity is not None else ""
    anchors_value = (
        " ".join(f"{pid}:{start}" for pid, start in process_identity[1])
        if process_identity is not None
        else ""
    )
    command = (
        "set +e; "
        f"workdir={shlex.quote(handle.remote_workdir)}; "
        'workdir_exists=0; if [ -e "$workdir" ] || [ -L "$workdir" ]; then workdir_exists=1; fi; '
        f"group={shlex.quote(group_value)}; "
        f"anchors={shlex.quote(anchors_value)}; "
        f"pgrp_path={shlex.quote(handle.pid_path + '.pgrp')}; "
        f"pid_path={shlex.quote(handle.pid_path)}; "
        f"start_path={shlex.quote(handle.pid_path + '.start')}; "
        "valid_process_id() { case \"$1\" in ''|*[!0-9]*|0*|1) return 1 ;; esac; }; "
        "valid_start_time() { case \"$1\" in ''|*[!0-9]*|0*|1) return 1 ;; esac; }; "
        'safe_marker() { [ -f "$1" ] && [ ! -L "$1" ]; }; '
        "read_identity() { "
        "identity_pid=$1; "
        'stat_line=$(cat "/proc/$identity_pid/stat" 2>/dev/null) || return 1; '
        'stat_tail=${stat_line##*) }; [ -n "$stat_tail" ] && [ "$stat_tail" != "$stat_line" ] || return 1; '
        "set -- $stat_tail; "
        'identity_state=${1:-}; identity_group=${3:-}; identity_start=${20:-}; '
        'case "$identity_state" in Z|X|x|"") return 1 ;; esac; '
        'valid_process_id "$identity_group" || return 1; '
        'valid_start_time "$identity_start" || return 1; '
        'printf "%s:%s\\n" "$identity_group" "$identity_start"; '
        "}; "
        "group_is_empty() { "
        'group_listing=$(ps -eo stat=,pgid= 2>/dev/null) || return 2; '
        'printf "%s\\n" "$group_listing" | awk -v group="$group" '
        "'$2 == group && $1 !~ /^[ZX]/ { exit 1 }'; "
        "}; "
        "attempt=0; "
        'while :; do if valid_process_id "$group"; then break; fi; '
        '[ "$workdir_exists" = "1" ] || exit 0; '
        'if [ -e "$pgrp_path" ] || [ -L "$pgrp_path" ]; then '
        'safe_marker "$pgrp_path" || exit 64; '
        'group=$(cat -- "$pgrp_path" 2>/dev/null || true); '
        'valid_process_id "$group" || exit 64; break; '
        "fi; "
        '[ "$attempt" -ge 49 ] && break; '
        'if [ ! -e "$workdir" ] && [ ! -L "$workdir" ]; then exit 0; fi; '
        'attempt=$((attempt + 1)); sleep 0.1; '
        "done; "
        'valid_process_id "$group" || exit 64; '
        "trusted=0; "
        'for anchor in $anchors; do '
        'anchor_pid=${anchor%%:*}; anchor_start=${anchor#*:}; '
        'valid_process_id "$anchor_pid" || continue; '
        'valid_start_time "$anchor_start" || continue; '
        'observed_identity=$(read_identity "$anchor_pid" || true); '
        'if [ "$observed_identity" = "$group:$anchor_start" ]; then trusted=1; break; fi; '
        "done; "
        'if [ "$trusted" != "1" ] && [ -z "$anchors" ]; then '
        'safe_marker "$pid_path" && safe_marker "$start_path" || exit 64; '
        'wrapper_pid=$(cat -- "$pid_path" 2>/dev/null || true); '
        'wrapper_start=$(cat -- "$start_path" 2>/dev/null || true); '
        'if valid_process_id "$wrapper_pid" && valid_start_time "$wrapper_start" '
        '&& [ "$wrapper_pid" = "$group" ]; then '
        'observed_identity=$(read_identity "$wrapper_pid" || true); '
        'if [ "$observed_identity" = "$group:$wrapper_start" ]; then trusted=1; fi; fi; '
        "fi; "
        'if [ "$trusted" != "1" ]; then '
        'attempt=0; while [ "$attempt" -lt 50 ] && ! group_is_empty; do '
        'attempt=$((attempt + 1)); sleep 0.1; done; '
        'if group_is_empty; then rm -rf -- "$workdir"; test ! -e "$workdir"; exit $?; fi; '
        "exit 65; fi; "
        'kill -KILL "-$group" 2>/dev/null || true; '
        "attempt=0; "
        "while [ \"$attempt\" -lt 50 ]; do "
        "if group_is_empty; then break; fi; "
        "attempt=$((attempt + 1)); sleep 0.1; "
        "done; "
        "group_is_empty || exit 75; "
        'rm -rf -- "$workdir"; '
        'test ! -e "$workdir"'
    )
    try:
        exit_code, _output = ssh_lab.nodes[target_node].container.exec_run(["sh", "-c", command])
        return int(exit_code)
    except Exception:
        return 1


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_direct_route_reaches_jump_host(ssh_lab) -> None:
    route = ssh_lab.route_to_jump1()

    with RemoteSession(RouteConnector(route).connect()) as session:
        result = session.exec("printf 'ready'")

    assert result.exit_code == 0
    assert result.stdout == "ready"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_route_reaches_target_over_one_hop(ssh_lab) -> None:
    route = ssh_lab.route_to_target(hop_count=1)

    with RemoteSession(RouteConnector(route).connect()) as session:
        result = session.exec("hostname")

    assert result.exit_code == 0
    assert result.stdout.strip() == "target"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_route_supports_passphrase_protected_key(ssh_lab) -> None:
    route = ssh_lab.route_to_target(passphrase=True, hop_count=3)

    with RemoteSession(RouteConnector(route).connect()) as session:
        result = session.exec("id -un")

    assert result.exit_code == 0
    assert result.stdout.strip() == "hopper"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_later_hop_does_not_use_account_password_as_key_passphrase(ssh_lab) -> None:
    route = ssh_lab.route_to_target(passphrase=True, hop_count=3)
    key = ssh_lab.keys["passphrase"]
    replacement_auth = AuthSpec(
        key_filename=key.private_key_path,
        password=key.passphrase,
        known_hosts_path=route.hops[1].auth.known_hosts_path,
    )
    route = replace(
        route,
        hops=(
            route.hops[0],
            replace(route.hops[1], auth=replacement_auth),
            *route.hops[2:],
        ),
    )

    connected_route = None
    try:
        with pytest.raises(ConnectionHopError) as exc_info:
            connected_route = RouteConnector(route).connect()
    finally:
        if connected_route is not None:
            connected_route.close()

    assert exc_info.value.hop_index == 1
    assert exc_info.value.host == "jump2"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_route_supports_distinct_key_per_hop(ssh_lab) -> None:
    route = ssh_lab.route_to_target(distinct_keys=True, hop_count=3)

    with RemoteSession(RouteConnector(route).connect()) as session:
        result = session.exec("hostname")

    assert result.exit_code == 0
    assert result.stdout.strip() == "target"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_prefix_routes_reach_intermediate_hops_and_target(ssh_lab) -> None:
    route = ssh_lab.route_to_target(hop_count=2)

    observed = []
    for index in range(len(route.hops)):
        with RemoteSession(RouteConnector(route.prefix_to(index)).connect()) as session:
            result = session.exec("hostname")
        assert result.exit_code == 0
        observed.append(result.stdout.strip())

    assert observed == ["jump1", "jump2", "target"]


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_lab_topology_does_not_allow_jump1_to_resolve_three_hop_target_alias(ssh_lab) -> None:
    route = ssh_lab.route_to_jump1()

    with RemoteSession(RouteConnector(route).connect()) as session:
        one_hop_alias = session.exec("getent hosts target1 >/dev/null")
        three_hop_alias = session.exec("getent hosts target3 >/dev/null")

    assert one_hop_alias.exit_code == 0
    assert three_hop_alias.exit_code != 0


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_job_runner_executes_generic_command(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_command(CommandSpec(argv=("sh", "-c", "printf 'alpha'")))
        status = runner.wait(handle, timeout=30.0)
        assert status.exit_code == 0
        result = runner.collect(handle, local_dir=tmp_path)

    assert result.stdout == "alpha"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_interrupted_start_cleanup_fence_survives_lost_ssh_reply(ssh_lab, monkeypatch) -> None:
    """A real disconnected cleanup parent must retain its reservation fence."""
    from wirestride._identity import job_token_digest

    route = ssh_lab.route_to_target(hop_count=3)
    remote_base_dir = f"/tmp/wirestride-interrupted-cleanup-{uuid4().hex}"
    ready_path = f"{remote_base_dir}/ready"
    release_path = f"{remote_base_dir}/release"
    finished_path = f"{remote_base_dir}/finished"
    primary_route: ConnectedRoute | None = None
    primary_session: RemoteSession | None = None
    control_session: RemoteSession | None = None
    retry_session: RemoteSession | None = None
    worker: threading.Thread | None = None
    runner: JobRunner | None = None
    handle: JobHandle | None = None
    original_interrupt = KeyboardInterrupt("interrupted-start-original")
    worker_outcome: dict[str, BaseException] = {}
    reservation_commands: list[str] = []
    pause_injections = 0
    pause_reached = False
    pause_finished = False

    def remote_exists(remote_path: str) -> bool:
        command = f"test -e {shlex.quote(remote_path)}"
        if control_session is not None:
            try:
                return control_session.exec(command).exit_code == 0
            except Exception:
                pass
        try:
            exit_code, _output = ssh_lab.nodes["target"].container.exec_run(["sh", "-c", command])
            return int(exit_code) == 0
        except Exception:
            return False

    try:
        primary_route = RouteConnector(route).connect()
        primary_session = RemoteSession(primary_route)
        runner = JobRunner(primary_session, remote_base_dir=remote_base_dir)
        adapter = CommandAdapter()

        def raise_original_interrupt(*_args) -> None:
            raise original_interrupt

        monkeypatch.setattr(adapter, "prepare_remote_assets", raise_original_interrupt)
        real_exec = primary_session.exec

        def primary_exec(command: str, **kwargs):
            nonlocal pause_injections
            if command.startswith("umask 077; mkdir -- "):
                reservation_commands.append(command)
            if "cleanup_command=${4:?missing cleanup command}" in command:
                args = shlex.split(command)
                child_command = args[-1]
                expected_delete = shlex.join(["rm", "-rf", "--", args[-4]])
                if child_command == expected_delete:
                    assert pause_injections == 0
                    pause_injections += 1
                    args[-1] = "\n".join(
                        (
                            "exec 9<&-",
                            f"trap {shlex.quote(shlex.join(['touch', '--', finished_path]))} EXIT",
                            shlex.join(["touch", ready_path]),
                            "attempt=0; "
                            f"while [ ! -e {shlex.quote(release_path)} ]; do "
                            "attempt=$((attempt + 1)); [ \"$attempt\" -lt 1200 ] || exit 124; "
                            "sleep 0.1; done",
                            child_command,
                        )
                    )
                    command = shlex.join(args)
            return real_exec(command, **kwargs)

        monkeypatch.setattr(primary_session, "exec", primary_exec)

        control_session = RemoteSession(RouteConnector(route).connect())

        def start_in_worker() -> None:
            assert runner is not None
            try:
                runner.start_tool(
                    adapter,
                    CommandSpec(argv=("true",)),
                    job_id="interrupted",
                    preflight=False,
                )
            except BaseException as exc:  # KeyboardInterrupt is the behavior under test.
                worker_outcome["exception"] = exc

        worker = threading.Thread(
            target=start_in_worker,
            name="wirestride-interrupted-start",
            daemon=True,
        )
        worker.start()

        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if remote_exists(ready_path):
                pause_reached = True
                break
            time.sleep(0.1)
        else:
            raise AssertionError("fenced cleanup child did not reach its remote pause")

        handle = runner.last_start_recovery_handle
        assert handle is not None
        assert pause_injections == 1

        # This is the real multi-hop Paramiko connection loss, not a synthesized reply.
        assert worker.is_alive(), "interrupted start worker exited before the explicit route loss"
        assert not primary_route._closed
        primary_route.close()
        worker.join(timeout=20.0)
        assert not worker.is_alive(), "interrupted start worker did not exit after SSH loss"
        assert worker_outcome.get("exception") is original_interrupt

        retry_session = RemoteSession(RouteConnector(route).connect())
        runner.session = retry_session
        with pytest.raises(JobStateError, match="already in progress"):
            runner.cleanup(handle)
        assert retry_session.exec(f"test -d {shlex.quote(handle.remote_workdir)}").exit_code == 0

        control_session.exec(shlex.join(["touch", release_path]), check=True)
        deadline = time.monotonic() + 20.0
        while time.monotonic() < deadline:
            if remote_exists(finished_path):
                pause_finished = True
            if (
                pause_finished
                and retry_session.exec(f"test ! -e {shlex.quote(handle.remote_workdir)}").exit_code == 0
            ):
                break
            time.sleep(0.1)
        else:
            raise AssertionError("old fenced cleanup did not finish and remove its workdir after release")

        assert len(reservation_commands) == 1
        old_generation = job_token_digest(handle.job_token)
        fresh_generation = job_token_digest(uuid4().hex)
        old_reservation = reservation_commands[0]
        assert old_reservation.count(old_generation) == 1
        fresh_reservation = old_reservation.replace(old_generation, fresh_generation)
        assert fresh_reservation != old_reservation
        assert retry_session.exec(fresh_reservation).exit_code == 0
        successor_path = f"{handle.remote_workdir}/successor"
        retry_session.exec(
            f"printf '%s\\n' successor > {shlex.quote(successor_path)}",
            check=True,
        )

        with pytest.raises(JobIdentityError, match="reservation"):
            runner.cleanup(handle)
        marker_path = f"{handle.remote_workdir}/.wirestride-private/start.reservation"
        assert retry_session.read_text(marker_path, max_bytes=128).strip() == fresh_generation
        assert retry_session.read_text(successor_path, max_bytes=128) == "successor\n"
    finally:
        # A lost ready reply can hide a child that is already waiting remotely.
        pause_reached = pause_reached or pause_injections > 0
        release_succeeded = False
        if pause_reached and control_session is not None:
            try:
                control_session.exec(shlex.join(["touch", release_path]), check=True)
                release_succeeded = True
            except Exception:
                pass
        if pause_reached and not release_succeeded:
            try:
                release_exit_code, _release_output = ssh_lab.nodes["target"].container.exec_run(
                    ["sh", "-c", shlex.join(["touch", release_path])],
                )
                release_succeeded = int(release_exit_code) == 0
            except Exception:
                pass
        if primary_route is not None:
            try:
                primary_route.close()
            except Exception:
                pass
        if worker is not None:
            worker.join(timeout=20.0)
        if pause_reached and not pause_finished:
            deadline = time.monotonic() + 20.0
            while time.monotonic() < deadline:
                if remote_exists(finished_path):
                    pause_finished = True
                    break
                time.sleep(0.1)
        cleanup_command = f"rm -rf -- {shlex.quote(remote_base_dir)}"
        cleanup_succeeded = False
        if not pause_reached or pause_finished:
            for session in (retry_session, control_session):
                if session is not None:
                    try:
                        session.exec(cleanup_command, check=True)
                        cleanup_succeeded = True
                        break
                    except Exception:
                        pass
            if not cleanup_succeeded:
                try:
                    cleanup_exit_code, _cleanup_output = ssh_lab.nodes["target"].container.exec_run(
                        ["sh", "-c", cleanup_command],
                    )
                    cleanup_succeeded = int(cleanup_exit_code) == 0
                except Exception:
                    pass
        for session in (retry_session, control_session):
            if session is not None:
                try:
                    session.close()
                except Exception:
                    pass
        if pause_reached:
            assert release_succeeded, "could not release the remote fenced cleanup child"
            assert pause_finished, "remote fenced cleanup child did not finish before namespace removal"
        assert cleanup_succeeded, "could not remove the remote test namespace"
        if worker is not None:
            assert not worker.is_alive(), "interrupted start worker remained alive during cleanup"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_stop_and_collect_refuses_to_collect_when_child_ignores_term(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_command(
            CommandSpec(
                argv=(
                    "sh",
                    "-c",
                    "trap '' TERM INT HUP; while true; do sleep 1; done",
                ),
            )
        )
        wait_for_running(runner, handle)
        process_group = session.read_text(f"{handle.pid_path}.pgrp", max_bytes=64).strip()
        assert process_group.isdigit()
        try:
            with pytest.raises(JobStateError, match="did not stop"):
                runner.stop_and_collect(handle, local_dir=tmp_path, timeout=3.0, poll_interval=0.1)
        finally:
            runner.stop(handle, signal=StopSignal.KILL, force=True)
            terminal_status = runner.wait(handle, timeout=5.0, poll_interval=0.1)
            assert terminal_status.state is JobState.EXITED
            assert terminal_status.exit_code == 137
            group_status = session.exec(
                "ps -eo stat=,pgid= | "
                f"awk -v group={shlex.quote(process_group)} "
                "'$2 == group && $1 !~ /^[ZX]/ { exit 1 }'"
            )
            assert group_status.exit_code == 0
            runner.cleanup(handle)


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_job_runner_force_kill_publishes_exit_without_gnu_stat(ssh_lab) -> None:
    route = ssh_lab.route_to_target(busybox=True, hop_count=3)
    with RemoteSession(RouteConnector(route).connect()) as session:
        assert session.exec("stat -c %u /tmp").exit_code != 0
        runner = JobRunner(session)
        handle = runner.start_command(
            CommandSpec(
                argv=(
                    "sh",
                    "-c",
                    "trap '' TERM INT HUP; while true; do sleep 1; done",
                ),
            )
        )
        process_identity: tuple[str, tuple[tuple[str, str], ...]] | None = None
        cleanup_exit_code = 1
        try:
            process_identity = capture_remote_job_group_identity(
                ssh_lab,
                target_node="targetbusybox",
                handle=handle,
            )
            assert process_identity is not None
            process_group = process_identity[0]
            wait_for_running(runner, handle)

            runner.stop(handle, signal=StopSignal.KILL, force=True)
            terminal_status = runner.wait(handle, timeout=5.0, poll_interval=0.1)
            assert terminal_status.state is JobState.EXITED
            assert terminal_status.exit_code == 137
            assert session.read_text(handle.exit_path, max_bytes=64) == "137\n"
            group_status = session.exec(
                "ps -eo stat=,pgid= | "
                f"awk -v group={shlex.quote(process_group)} "
                "'$2 == group && $1 !~ /^[ZX]/ { exit 1 }'"
            )
            assert group_status.exit_code == 0
            exit_path = shlex.quote(handle.exit_path)
            metadata_status = session.exec(
                f"set -- $(LC_ALL=C ls -ldn {exit_path}); "
                '[ "$1" = "-rw-------" ] && [ "$2" = "1" ] '
                '&& [ "$3" = "$(id -u)" ] && [ "$4" = "$(id -g)" ]'
            )
            assert metadata_status.exit_code == 0

            runner.cleanup(handle)
            assert session.exec(f"test ! -e {shlex.quote(handle.remote_workdir)}").exit_code == 0
        finally:
            cleanup_exit_code = force_cleanup_remote_job_group(
                ssh_lab,
                target_node="targetbusybox",
                handle=handle,
                process_identity=process_identity,
            )
        assert cleanup_exit_code == 0


@pytest.mark.integration
@pytest.mark.integration_ssh
@pytest.mark.parametrize("credential_mode", ("sudo", "root-su"))
def test_job_runner_force_kill_uses_credentialed_privilege_context(
    ssh_lab,
    credential_mode: str,
) -> None:
    if credential_mode == "sudo":
        route = ssh_lab.route_to_target(password_sudo=True, hop_count=3)
        command = CommandSpec(
            argv=("sh", "-c", "trap '' TERM INT HUP; while true; do sleep 1; done"),
            sudo=True,
            sudo_password=ssh_lab.sudo_password,
        )
        unprivileged_probe = "sudo -k; sudo -n true"
    else:
        route = ssh_lab.route_to_target(hop_count=3)
        command = CommandSpec(
            argv=("sh", "-c", "trap '' TERM INT HUP; while true; do sleep 1; done"),
            su_user="root",
            su_password=ssh_lab.sudo_password,
        )
        unprivileged_probe = "su root -c true </dev/null"

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_command(command)
        target_node = "targetpw" if credential_mode == "sudo" else "target"
        process_identity: tuple[str, tuple[tuple[str, str], ...]] | None = None
        cleanup_exit_code = 1
        try:
            process_identity = capture_remote_job_group_identity(
                ssh_lab,
                target_node=target_node,
                handle=handle,
            )
            assert process_identity is not None
            process_group = process_identity[0]
            wait_for_running(runner, handle)
            child_pid = session.read_text(handle.child_pid_path, max_bytes=64).strip()
            assert child_pid.isdigit()
            assert session.exec(f"ps -o uid= -p {child_pid}").stdout.strip() == "0"
            assert session.exec(unprivileged_probe).exit_code != 0

            runner.stop(handle, signal=StopSignal.KILL, force=True)
            terminal_status = runner.wait(handle, timeout=5.0, poll_interval=0.1)
            assert terminal_status.state is JobState.EXITED
            assert terminal_status.exit_code == 137
            assert session.read_text(handle.exit_path, max_bytes=64) == "137\n"
            group_status = session.exec(
                "ps -eo stat=,pgid= | "
                f"awk -v group={shlex.quote(process_group)} "
                "'$2 == group && $1 !~ /^[ZX]/ { exit 1 }'"
            )
            assert group_status.exit_code == 0
            exit_path = shlex.quote(handle.exit_path)
            metadata_status = session.exec(
                f"set -- $(LC_ALL=C ls -ldn {exit_path}); "
                '[ "$1" = "-rw-------" ] && [ "$2" = "1" ] '
                '&& [ "$3" = "$(id -u)" ] && [ "$4" = "$(id -g)" ]'
            )
            assert metadata_status.exit_code == 0

            runner.cleanup(handle)
            assert session.exec(f"test ! -e {shlex.quote(handle.remote_workdir)}").exit_code == 0
        finally:
            cleanup_exit_code = force_cleanup_remote_job_group(
                ssh_lab,
                target_node=target_node,
                handle=handle,
                process_identity=process_identity,
            )
        assert cleanup_exit_code == 0


@pytest.mark.integration
@pytest.mark.integration_ssh
@pytest.mark.parametrize("credential_mode", ("plain", "sudo"))
def test_hard_stop_failure_cleanup_kills_remote_group_and_removes_workdir(
    ssh_lab,
    credential_mode: str,
) -> None:
    if credential_mode == "sudo":
        route = ssh_lab.route_to_target(password_sudo=True, hop_count=3)
        target_node = "targetpw"
        command = CommandSpec(
            argv=("sh", "-c", "trap '' TERM INT HUP; while true; do sleep 1; done"),
            sudo=True,
            sudo_password=ssh_lab.sudo_password,
        )
    else:
        route = ssh_lab.route_to_target(hop_count=3)
        target_node = "target"
        command = CommandSpec(
            argv=("sh", "-c", "trap '' TERM INT HUP; while true; do sleep 1; done"),
        )

    handle: JobHandle | None = None
    process_identity: tuple[str, tuple[tuple[str, str], ...]] | None = None
    foreign_process_identity: tuple[str, tuple[tuple[str, str], ...]] | None = None
    foreign_marker_path: str | None = None
    cleanup_exit_code = 1
    try:
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session)
            handle = runner.start_command(command)
            process_identity = capture_remote_job_group_identity(
                ssh_lab,
                target_node=target_node,
                handle=handle,
            )
            assert process_identity is not None
            process_group = process_identity[0]
            wait_for_running(runner, handle)

            removed_workdir_exit_code, _removed_workdir_output = ssh_lab.nodes[
                target_node
            ].container.exec_run(
                [
                    "sh",
                    "-c",
                    f"rm -rf -- {shlex.quote(handle.remote_workdir)}; "
                    "group_listing=$(ps -eo stat=,pgid= 2>/dev/null) || exit 75; "
                    'printf "%s\\n" "$group_listing" | '
                    f"awk -v group={shlex.quote(process_group)} "
                    "'$2 == group && $1 !~ /^[ZX]/ { found=1 } "
                    "END { exit(found ? 0 : 1) }' && "
                    f"test ! -e {shlex.quote(handle.remote_workdir)}",
                ]
            )
            assert int(removed_workdir_exit_code) == 0

            with pytest.raises(RuntimeError, match="hard-stop cleanup sentinel"):
                try:
                    raise RuntimeError("hard-stop cleanup sentinel")
                finally:
                    cleanup_exit_code = force_cleanup_remote_job_group(
                        ssh_lab,
                        target_node=target_node,
                        handle=handle,
                        process_identity=process_identity,
                    )

        assert cleanup_exit_code == 0
        assert (
            force_cleanup_remote_job_group(
                ssh_lab,
                target_node=target_node,
                handle=handle,
                process_identity=process_identity,
            )
            == 0
        )
        probe_exit_code, _probe_output = ssh_lab.nodes[target_node].container.exec_run(
            [
                "sh",
                "-c",
                "group_listing=$(ps -eo stat=,pgid= 2>/dev/null) || exit 75; "
                'printf "%s\\n" "$group_listing" | '
                f"awk -v group={shlex.quote(process_group)} "
                "'$2 == group && $1 !~ /^[ZX]/ { exit 1 }' && "
                f"test ! -e {shlex.quote(handle.remote_workdir)}",
            ]
        )
        assert int(probe_exit_code) == 0

        foreign_marker_path = f"{handle.remote_workdir}/.foreign-cleanup.identity"
        assert (
            start_marked_remote_test_group(
                ssh_lab,
                target_node=target_node,
                workdir=handle.remote_workdir,
                marker_path=foreign_marker_path,
            )
            == 0
        )
        with pytest.raises(RuntimeError, match="foreign assignment sentinel"):
            try:
                raise RuntimeError("foreign assignment sentinel")
            finally:
                recovered_foreign_identity = capture_marked_remote_group_identity(
                    ssh_lab,
                    target_node=target_node,
                    marker_path=foreign_marker_path,
                )
                assert recovered_foreign_identity is not None
                assert (
                    force_cleanup_remote_job_group(
                        ssh_lab,
                        target_node=target_node,
                        handle=handle,
                        process_identity=recovered_foreign_identity,
                    )
                    == 0
                )

        assert (
            start_marked_remote_test_group(
                ssh_lab,
                target_node=target_node,
                workdir=handle.remote_workdir,
                marker_path=foreign_marker_path,
            )
            == 0
        )
        foreign_process_identity = capture_marked_remote_group_identity(
            ssh_lab,
            target_node=target_node,
            marker_path=foreign_marker_path,
        )
        assert foreign_process_identity is not None
        foreign_group = foreign_process_identity[0]
        stale_reuse_identity = (foreign_group, process_identity[1])
        assert (
            force_cleanup_remote_job_group(
                ssh_lab,
                target_node=target_node,
                handle=handle,
                process_identity=stale_reuse_identity,
            )
            == 65
        )
        foreign_probe_exit_code, _foreign_probe_output = ssh_lab.nodes[
            target_node
        ].container.exec_run(["sh", "-c", f"kill -0 {shlex.quote(foreign_group)}"])
        assert int(foreign_probe_exit_code) == 0
        assert (
            force_cleanup_remote_job_group(
                ssh_lab,
                target_node=target_node,
                handle=handle,
                process_identity=foreign_process_identity,
            )
            == 0
        )
        foreign_process_identity = None
        foreign_marker_path = None

        for malformed_group in ("", "0", "1", "01", "not-a-pgid"):
            pid_parent = handle.pid_path.rsplit("/", 1)[0]
            marker_exit_code, _marker_output = ssh_lab.nodes[target_node].container.exec_run(
                [
                    "sh",
                    "-c",
                    "set -eu; "
                    f"mkdir -p -- {shlex.quote(pid_parent)}; "
                    f"printf '%s\\n' {shlex.quote(malformed_group)} "
                    f"> {shlex.quote(handle.pid_path + '.pgrp')}",
                ]
            )
            assert int(marker_exit_code) == 0
            started_at = time.monotonic()
            assert (
                force_cleanup_remote_job_group(
                    ssh_lab,
                    target_node=target_node,
                    handle=handle,
                    process_identity=None,
                )
                == 64
            )
            assert time.monotonic() - started_at < 2.0
            init_probe_exit_code, _init_probe_output = ssh_lab.nodes[
                target_node
            ].container.exec_run(["sh", "-c", "kill -0 1"])
            assert int(init_probe_exit_code) == 0
            ssh_lab.nodes[target_node].container.exec_run(
                ["rm", "-rf", "--", handle.remote_workdir]
            )
    finally:
        if (
            handle is not None
            and foreign_process_identity is None
            and foreign_marker_path is not None
        ):
            foreign_process_identity = capture_marked_remote_group_identity(
                ssh_lab,
                target_node=target_node,
                marker_path=foreign_marker_path,
            )
        if handle is not None and foreign_process_identity is not None:
            force_cleanup_remote_job_group(
                ssh_lab,
                target_node=target_node,
                handle=handle,
                process_identity=foreign_process_identity,
            )
        if handle is not None:
            force_cleanup_remote_job_group(
                ssh_lab,
                target_node=target_node,
                handle=handle,
                process_identity=process_identity,
            )


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_job_runner_executes_password_backed_sudo_command(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3, password_sudo=True)

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_command(
            CommandSpec(
                argv=("sh", "-c", "id -u"),
                sudo=True,
                sudo_password=ssh_lab.sudo_password,
            )
        )
        status = runner.wait(handle, timeout=30.0)
        assert status.exit_code == 0
        result = runner.collect(handle, local_dir=tmp_path)

    assert result.stdout.strip() == "0"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_interactive_runner_executes_direct_prompted_command(ssh_lab) -> None:
    route = ssh_lab.route_to_jump1()

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = InteractiveRunner(session)
        result = runner.run_command(
            CommandSpec(
                argv=(
                    "sh",
                    "-c",
                    "printf 'Name: '; IFS= read -r name; printf 'Hello %s\\n' \"$name\"",
                ),
                interaction=InteractionSpec.from_inputs(["alice"]),
            ),
            job_id="interactive-direct",
        )

    assert result.exit_code == 0
    assert result.stdout.endswith("Hello alice\r\n") or result.stdout.endswith("Hello alice\n")
    assert result.sent_step_count == 1


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_interactive_runner_executes_multihop_script_and_collects_artifact(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    script_path = "/tmp/wirestride/interactive-script-output.txt"
    spec = ScriptSpec(
        content=(
            "#!/bin/sh\n"
            "printf 'Name: '\n"
            "IFS= read -r name\n"
            "printf 'Token: '\n"
            "IFS= read -r token\n"
            f"printf '%s|%s' \"$name\" \"$token\" > {script_path}\n"
        ),
        interaction=InteractionSpec.from_inputs(["alice", "beta-token"]),
        expected_artifacts=(ArtifactSpec(name="script", remote_path=script_path),),
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = InteractiveRunner(session)
        result = runner.run_tool(
            ScriptAdapter(),
            spec,
            job_id="interactive-script",
            local_dir=tmp_path,
        )

    artifact = result.downloaded_artifacts["script"][0]
    assert result.exit_code == 0
    assert artifact.read_text(encoding="utf-8") == "alice|beta-token"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_interactive_runner_waits_for_explicit_prompt_patterns(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    output_path = "/tmp/wirestride/interactive-wait-for.txt"
    spec = ScriptSpec(
        content=(
            "#!/bin/sh\n"
            "printf 'User prompt> '\n"
            "IFS= read -r user\n"
            "printf 'Secret prompt> '\n"
            "IFS= read -r secret\n"
            f"printf '%s/%s' \"$user\" \"$secret\" > {output_path}\n"
        ),
        interaction=InteractionSpec(
            steps=(
                InteractionStep(input_text="alice", wait_for="User prompt>"),
                InteractionStep(input_text="s3cr3t", wait_for="Secret prompt>", sensitive=True),
            ),
        ),
        expected_artifacts=(ArtifactSpec(name="output", remote_path=output_path),),
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = InteractiveRunner(session)
        result = runner.run_tool(
            ScriptAdapter(),
            spec,
            job_id="interactive-wait-for",
            local_dir=tmp_path,
        )

    assert result.exit_code == 0
    assert result.downloaded_artifacts["output"][0].read_text(encoding="utf-8") == "alice/s3cr3t"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_interactive_runner_executes_password_backed_sudo_script(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3, password_sudo=True)
    output_path = "/tmp/wirestride/interactive-sudo-output.txt"
    spec = ScriptSpec(
        content=(
            "#!/bin/sh\n"
            "printf 'Value: '\n"
            "IFS= read -r value\n"
            f"printf '%s' \"$value\" > {output_path}\n"
        ),
        interaction=InteractionSpec.from_inputs(["root-secret"]),
        expected_artifacts=(ArtifactSpec(name="output", remote_path=output_path),),
        sudo=True,
        sudo_password=ssh_lab.sudo_password,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = InteractiveRunner(session)
        result = runner.run_tool(
            ScriptAdapter(),
            spec,
            job_id="interactive-sudo",
            local_dir=tmp_path,
        )

    artifact = result.downloaded_artifacts["output"][0]
    assert result.exit_code == 0
    assert artifact.read_text(encoding="utf-8") == "root-secret"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_interactive_runner_times_out_when_answers_run_out(ssh_lab) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    spec = ScriptSpec(
        content=(
            "#!/bin/sh\n"
            "printf 'One: '\n"
            "IFS= read -r first\n"
            "printf 'Two: '\n"
            "IFS= read -r second\n"
            "printf '%s/%s' \"$first\" \"$second\"\n"
        ),
        interaction=InteractionSpec.from_inputs(["only-one"], idle_timeout=1.0),
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = InteractiveRunner(session)
        with pytest.raises(TimeoutError):
            runner.run_tool(
                ScriptAdapter(),
                spec,
                job_id="interactive-timeout",
            )


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_script_adapter_uploads_and_collects_artifacts(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = ScriptAdapter()
    spec = ScriptSpec(
        content="#!/bin/sh\nprintf 'script-ok' > \"$WIRESTRIDE_WORKDIR/output.txt\"\n",
        expected_artifacts=(ArtifactSpec(name="script", remote_path="output.txt"),),
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec)
        status = runner.wait(handle, timeout=30.0)
        assert status.exit_code == 0
        result = runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)

    assert result.downloaded_artifacts["script"][0].read_text(encoding="utf-8") == "script-ok"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_script_adapter_collects_artifacts_with_transfer_limits(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = ScriptAdapter()
    artifact_bytes = 256 * 1024
    max_bytes_per_second = 64 * 1024
    spec = ScriptSpec(
        content=(
            "#!/bin/sh\n"
            f"dd if=/dev/zero of=\"$WIRESTRIDE_WORKDIR/output.bin\" bs=1024 count={artifact_bytes // 1024} "
            "2>/dev/null\n"
        ),
        expected_artifacts=(ArtifactSpec(name="script", remote_path="output.bin"),),
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session, transfer_limits=TransferLimits(max_bytes_per_second=max_bytes_per_second))
        handle = runner.start_tool(adapter, spec)
        status = runner.wait(handle, timeout=30.0)
        assert status.exit_code == 0
        started = time.monotonic()
        result = runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)
        elapsed = time.monotonic() - started

    artifact = result.downloaded_artifacts["script"][0]
    assert artifact.stat().st_size == artifact_bytes
    assert elapsed >= 3.5


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_script_adapter_archives_output_directory(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = ScriptAdapter()
    spec = ScriptSpec(
        content=(
            "#!/bin/sh\n"
            "mkdir -p \"$WIRESTRIDE_WORKDIR/results\"\n"
            "printf 'summary-ok' > \"$WIRESTRIDE_WORKDIR/summary.txt\"\n"
            "printf 'payload-ok' > \"$WIRESTRIDE_WORKDIR/results/payload.txt\"\n"
        ),
        expected_artifacts=(ArtifactSpec(name="summary", remote_path="summary.txt"),),
        archive_artifacts=(ArchiveArtifactSpec(name="results", remote_path="results"),),
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec)
        status = runner.wait(handle, timeout=30.0)
        assert status.exit_code == 0
        result = runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)

    summary = result.downloaded_artifacts["summary"][0]
    archive = result.downloaded_artifacts["results"][0]
    assert summary.read_text(encoding="utf-8") == "summary-ok"
    with tarfile.open(archive, "r:gz") as tar:
        payload = tar.extractfile("results/payload.txt")
        assert payload is not None
        assert payload.read().decode("utf-8") == "payload-ok"


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_job_captures_loopback_traffic(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(interface="lo", capture_filter="icmp", timeout=60.0)

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session, transfer_limits=TransferLimits(max_bytes_per_second=1_000_000))
        handle = runner.start_tool(adapter, spec)
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "listening on")
        ssh_lab.generate_loopback_traffic()
        result = runner.stop_and_collect(handle, local_dir=tmp_path, timeout=30.0, adapter=adapter, spec=spec)

    capture_files = result.downloaded_artifacts["capture"]
    assert capture_files
    assert capture_files[0].exists()
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_capture
def test_restored_batch_tcpdump_verifies_remote_payload_before_stop_and_collect(
    ssh_lab,
    tmp_path,
) -> None:
    route = ssh_lab.route_to_target(hop_count=3, file_cap_tcpdump=True)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(interface="lo", capture_filter="icmp", timeout=60.0, sudo=False)
    request = ExecutionRequest(label="capture", route=route, adapter=adapter, spec=spec)
    starter = BatchRunner(remote_base_dir=remote_base_dir)
    handle = starter.start((request,))
    entry = handle.entries[0]
    result = None

    try:
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")
        ssh_lab.generate_loopback_traffic_on("targetcap")

        forged_payload = json.loads(json.dumps(handle.to_resume_dict(include_secrets=True)))
        forged_payload["entries"][0]["serialized_request"]["spec"]["interface"] = "eth0"
        forged_handle = BatchHandle.from_dict(forged_payload)
        forged_failures = BatchRunner(remote_base_dir=remote_base_dir).stop(forged_handle)

        restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
        result = BatchRunner(remote_base_dir=remote_base_dir).stop_and_collect(
            restored,
            local_base_dir=tmp_path / "collect",
            timeout=30.0,
        )
    finally:
        if result is None or result.failures:
            with RemoteSession(RouteConnector(route).connect()) as session:
                runner = JobRunner(session, remote_base_dir=remote_base_dir)
                try:
                    runner.stop(entry.job_handle, spec=spec)
                except Exception:
                    pass
                session.exec(f"rm -rf -- {shlex.quote(remote_base_dir)}")

    assert "capture" in forged_failures
    assert "remote payload" in forged_failures["capture"]
    assert result.failures == {}
    capture_files = result.results["capture"].downloaded_artifacts["capture"]
    assert capture_files
    assert capture_files[0].exists()
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_capture
def test_restored_batch_tcpdump_collect_uses_harvest_state_base_dir(
    ssh_lab,
    tmp_path,
) -> None:
    route = ssh_lab.route_to_target(hardened_sudo=True, hop_count=3)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_duration_seconds=1,
        output_filename="RESTORED-%Y%m%d-%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )
    request = ExecutionRequest(label="capture", route=route, adapter=adapter, spec=spec)
    starter = BatchRunner(remote_base_dir=remote_base_dir)
    with RemoteSession(RouteConnector(route).connect()) as session:
        assert session.exec("sudo -n true").exit_code != 0
        assert session.exec("sudo -n -- tcpdump --version").exit_code == 0
    handle = starter.start((request,))
    entry = handle.entries[0]
    harvest_base_dir = tmp_path / "harvest"
    final_base_dir = tmp_path / "final"
    pending_slice_name = "RESTORED-20260615-130000.pcap"
    final_slice_name = "RESTORED-20260615-130100.pcap"
    pending_remote_slice = f"{entry.job_handle.remote_workdir}/{pending_slice_name}"
    final_remote_slice = f"{entry.job_handle.remote_workdir}/{final_slice_name}"
    entry_harvest_dir = harvest_base_dir / entry.local_dir_name
    pending_local_slice = entry_harvest_dir / pending_slice_name
    result = None

    try:
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")
            ssh_lab.generate_loopback_traffic_on("targethardened")
            session.exec(f"printf 'pending-slice' > {shlex.quote(pending_remote_slice)}", check=True)
            session.exec(f"printf 'final-slice' > {shlex.quote(final_remote_slice)}", check=True)
        pending_local_slice.parent.mkdir(parents=True)
        pending_local_slice.write_bytes(b"pending-slice")
        adapter._store_pending_harvest_removals(
            entry_harvest_dir,
            handle=entry.job_handle,
            pending_removals={pending_remote_slice: pending_local_slice},
        )

        restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
        stop_failures = starter.stop(restored)
        assert stop_failures == {}
        result = BatchRunner(remote_base_dir=remote_base_dir).collect(
            restored,
            local_base_dir=final_base_dir,
            harvest_state_base_dir=harvest_base_dir,
        )
    finally:
        if result is None or result.failures:
            with RemoteSession(RouteConnector(route).connect()) as session:
                runner = JobRunner(session, remote_base_dir=remote_base_dir)
                try:
                    runner.stop(entry.job_handle, spec=spec)
                except Exception:
                    pass
                session.exec(f"rm -rf -- {shlex.quote(remote_base_dir)}")

    assert result.failures == {}
    capture_files = result.results["capture"].downloaded_artifacts["capture"]
    capture_names = {Path(path).name for path in capture_files}
    assert final_slice_name in capture_names
    assert pending_slice_name not in capture_names
    assert pending_local_slice.exists()
    with RemoteSession(RouteConnector(route).connect()) as session:
        assert session.exec(f"test ! -e {shlex.quote(entry.job_handle.remote_workdir)}").exit_code == 0


@pytest.mark.integration
@pytest.mark.integration_capture
def test_restored_batch_tcpdump_harvest_downloads_slices_after_restart(
    ssh_lab,
    tmp_path,
) -> None:
    route = ssh_lab.route_to_target(hardened_sudo=True, hop_count=3)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_duration_seconds=1,
        output_filename="RESTORED-HARVEST-%Y%m%d-%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )
    request = ExecutionRequest(label="capture", route=route, adapter=adapter, spec=spec)
    starter = BatchRunner(remote_base_dir=remote_base_dir)
    handle = starter.start((request,))
    entry = handle.entries[0]
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    fresh_runner = BatchRunner(remote_base_dir=remote_base_dir)
    result = None

    try:
        with RemoteSession(RouteConnector(route).connect()) as session:
            assert session.exec("sudo -n true").exit_code != 0
            assert session.exec("sudo -n -- tcpdump --version").exit_code == 0
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")

        harvested = harvest_until_rotated_slices(
            fresh_runner,
            restored,
            tmp_path / "harvest",
            lambda: ssh_lab.generate_loopback_traffic_on("targethardened"),
        )
        harvested_files = [path for paths in harvested.values() for path in paths]
        assert harvested_files, f"no slices harvested after restore (failures={fresh_runner.last_harvest_failures})"
        assert fresh_runner.last_harvest_failures == {}
        for path in harvested_files:
            assert path.exists() and path.stat().st_size > 0

        with RemoteSession(RouteConnector(route).connect()) as session:
            for path in harvested_files:
                remote_slice = f"{entry.job_handle.remote_workdir}/{path.name}"
                assert session.exec(f"test ! -e {shlex.quote(remote_slice)}").exit_code == 0

        result = fresh_runner.stop_and_collect(
            restored,
            local_base_dir=tmp_path / "final",
            timeout=30.0,
        )
    finally:
        if result is None or result.failures:
            with RemoteSession(RouteConnector(route).connect()) as session:
                runner = JobRunner(session, remote_base_dir=remote_base_dir)
                try:
                    runner.stop(entry.job_handle, spec=spec)
                except Exception:
                    pass
                session.exec(f"rm -rf -- {shlex.quote(remote_base_dir)}")

    assert not result.failures
    job_result = result.results["capture"]
    assert job_result.exit_code == 0
    collected_names = {Path(path).name for path in job_result.downloaded_artifacts.get("capture", ())}
    assert {path.name for path in harvested_files}.isdisjoint(collected_names)


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_hardened_sudoers_least_privilege_capture_and_harvest(ssh_lab, tmp_path) -> None:
    # §11.1 + §11.4: on a host whose sudoers grants ONLY `sudo tcpdump`, a rotating capture must run
    # least-privilege - command-scoped sudo plus tcpdump -Z to drop to the SSH user - with no generic
    # `sudo -n true`, no `sudo sh`, and no root-owned /tmp staging. A capture that starts, rotates,
    # harvests mid-run, and collects against that policy is itself the proof (any of those forbidden
    # operations would be denied by the scoped sudoers).
    route = ssh_lab.route_to_target(hardened_sudo=True, hop_count=3)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_duration_seconds=1,
        output_filename="hardened-%Y%m%d-%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )
    request = ExecutionRequest(label="hardened-cap", route=route, adapter=adapter, spec=spec)
    batch = BatchRunner(remote_base_dir="/tmp/wirestride")

    with RemoteSession(RouteConnector(route).connect()) as session:
        assert session.exec("sudo -n true").exit_code != 0
        assert session.exec("sudo -n -- tcpdump --version").exit_code == 0

    # start() runs preflight against the tcpdump-only sudoers; it must NOT be rejected.
    handle = batch.start((request,))
    entry = handle.entries[0]
    harvested: dict = {}
    try:
        # Wait until tcpdump is actually capturing before generating traffic, otherwise the first
        # bursts can fire before it binds `lo` and no early slice has packets.
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir="/tmp/wirestride")
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")
        # Incremental harvest pulls completed slices to the controller and removes them from the
        # sensor, leaving the slice tcpdump is still writing in place.
        harvested = harvest_until_rotated_slices(
            batch,
            handle,
            tmp_path / "harvest",
            lambda: ssh_lab.generate_loopback_traffic_on("targethardened"),
        )
    finally:
        result = batch.stop_and_collect(handle, local_base_dir=tmp_path / "final", timeout=30.0)

    harvested_files = [path for paths in harvested.values() for path in paths]
    assert harvested_files, f"no slices harvested mid-capture (failures={batch.last_harvest_failures})"
    for path in harvested_files:
        assert path.exists() and path.stat().st_size > 0

    assert not result.failures
    job_result = result.results["hardened-cap"]
    assert job_result.exit_code == 0
    # Harvested slices were removed from the sensor, so the final collection never re-downloads them.
    collected_names = {Path(path).name for path in job_result.downloaded_artifacts.get("capture", ())}
    assert {path.name for path in harvested_files}.isdisjoint(collected_names)


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_busybox_host_records_without_gnu_stat(ssh_lab, tmp_path) -> None:
    # §11.2: a host with a BusyBox-style `stat` (no GNU `stat -c`) still records via the
    # least-privilege path, which never provisions the root-owned /tmp staging dir whose
    # `stat -c %u` ownership check used to fail on BusyBox. Detached runner PID/start-time
    # verification must remain portable on the same host as well.
    # The combined lab node also enforces tcpdump-only sudoers.
    route = ssh_lab.route_to_target(hardened_sudo=True, busybox=True, hop_count=3)

    with RemoteSession(RouteConnector(route).connect()) as session:
        assert session.exec("sudo -n true").exit_code != 0
        assert session.exec("sudo -n -- tcpdump --version").exit_code == 0
        # Sanity: GNU `stat -c` is genuinely unavailable here (the old staging path would die on it).
        assert session.exec("stat -c %u /tmp").exit_code != 0

    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        timeout=60.0,
        rotation_file_duration_seconds=1,
        output_filename="busybox-%Y%m%d-%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
        privilege_drop_user="hopper",
    )
    request = ExecutionRequest(label="busybox-cap", route=route, adapter=adapter, spec=spec)
    batch = BatchRunner(remote_base_dir="/tmp/wirestride")

    handle = batch.start((request,))
    entry = handle.entries[0]
    harvested: dict = {}
    try:
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir="/tmp/wirestride")
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")
        harvested = harvest_until_rotated_slices(
            batch,
            handle,
            tmp_path / "harvest",
            lambda: ssh_lab.generate_loopback_traffic_on("targethardenedbusybox"),
        )
    finally:
        result = batch.stop_and_collect(handle, local_base_dir=tmp_path / "final", timeout=30.0)

    harvested_files = [path for paths in harvested.values() for path in paths]
    assert harvested_files, f"no slices harvested mid-capture (failures={batch.last_harvest_failures})"
    for path in harvested_files:
        assert path.exists() and path.stat().st_size > 0

    assert not result.failures
    job_result = result.results["busybox-cap"]
    assert job_result.exit_code == 0
    captures = job_result.downloaded_artifacts.get("capture", ())
    assert captures
    assert all(path.name.startswith("busybox-") for path in captures)
    assert sum(path.stat().st_size for path in captures) > 0
    assert {path.name for path in harvested_files}.isdisjoint({Path(path).name for path in captures})


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_job_captures_with_common_capture_options(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        timeout=60.0,
        direction="inout",
        buffer_size_kib=4096,
        timestamp_precision="micro",
        immediate_mode=True,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec)
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "listening on")
        ssh_lab.generate_loopback_traffic()
        result = runner.stop_and_collect(handle, local_dir=tmp_path, timeout=30.0, adapter=adapter, spec=spec)

    capture_files = result.downloaded_artifacts["capture"]
    assert capture_files
    assert capture_files[0].exists()
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_job_captures_with_nano_timestamp_precision(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        timeout=60.0,
        timestamp_precision="nano",
    )

    try:
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session)
            handle = runner.start_tool(adapter, spec)
            wait_for_running(runner, handle)
            wait_for_capture_ready(session, runner, handle, "listening on")
            ssh_lab.generate_loopback_traffic()
            result = runner.stop_and_collect(handle, local_dir=tmp_path, timeout=30.0, adapter=adapter, spec=spec)
    except (AssertionError, RemoteCommandError) as exc:
        skip_if_tcpdump_timestamp_precision_unsupported(exc, "nano")
        raise

    capture_files = result.downloaded_artifacts["capture"]
    assert capture_files
    assert capture_files[0].exists()
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_timed_rotation_sudo_lifecycle_stages_archive(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_duration_seconds=1,
        rotation_file_count=3,
        output_filename="ROT-%Y%m%d-%H%M%S.pcap",
        timeout=10.0,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec, job_id="timed-rotation")
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "listening on")
        session.exec(
            "ping -i 0.2 -c 20 127.0.0.1 >/dev/null 2>&1 &",
            check=True,
        )
        status = runner.wait(handle, timeout=15.0)
        assert status.exit_code == 0
        result = runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)
        privileged_dir = managed_tcpdump_capture_dir(handle)
        assert session.exec("test ! -e " + shlex.quote(privileged_dir)).exit_code == 0
        assert session.exec("test ! -e " + shlex.quote(managed_tcpdump_job_dir(handle))).exit_code == 0

    archive = result.downloaded_artifacts["capture"][0]
    assert archive.name == "capture.tar.gz"
    assert archive.stat().st_size > 0
    with tarfile.open(archive, "r:gz") as tar:
        pcap_members = [member for member in tar.getmembers() if member.name.endswith(".pcap")]

    assert len(pcap_members) >= 2
    assert all(member.name.rsplit("/", 1)[-1].startswith("ROT-") for member in pcap_members)
    assert all(member.size > 0 for member in pcap_members)


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_timed_rotation_without_file_count_collects_archive(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_duration_seconds=1,
        output_filename="SOLO-%Y%m%d-%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec, job_id="timed-rotation-solo")
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "listening on")
        session.exec(
            "ping -i 0.2 -c 20 127.0.0.1 >/dev/null 2>&1 &",
            check=True,
        )
        time.sleep(3.0)
        result = runner.stop_and_collect(handle, local_dir=tmp_path, timeout=30.0, adapter=adapter, spec=spec)
        privileged_dir = managed_tcpdump_capture_dir(handle)
        assert session.exec("test ! -e " + shlex.quote(privileged_dir)).exit_code == 0

    archive = result.downloaded_artifacts["capture"][0]
    assert archive.name == "capture.tar.gz"
    assert archive.stat().st_size > 0
    with tarfile.open(archive, "r:gz") as tar:
        pcap_members = [member for member in tar.getmembers() if member.name.endswith(".pcap")]

    assert len(pcap_members) >= 2
    assert all(member.name.rsplit("/", 1)[-1].startswith("SOLO-") for member in pcap_members)
    assert all(member.size > 0 for member in pcap_members)


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_timed_rotation_without_sudo_downloads_direct_files(ssh_lab, tmp_path) -> None:
    exit_code, output = ssh_lab.nodes["targetcap"].container.exec_run(
        ["sudo", "-n", "true"],
        user="hopper",
    )
    assert exit_code != 0, output.decode("utf-8", errors="replace")

    route = ssh_lab.route_to_target(hop_count=3, file_cap_tcpdump=True)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_duration_seconds=1,
        rotation_file_count=3,
        output_filename="USER-%Y%m%d-%H%M%S.pcap",
        timeout=10.0,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.NONE,
        ),
        sudo=False,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec, job_id="user-timed-rotation")
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "listening on")
        session.exec(
            "ping -i 0.2 -c 20 127.0.0.1 >/dev/null 2>&1 &",
            check=True,
        )
        status = runner.wait(handle, timeout=15.0)
        assert status.exit_code == 0
        result = runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)

    capture_files = result.downloaded_artifacts["capture"]
    assert len(capture_files) >= 2
    assert all(path.name.startswith("USER-") for path in capture_files)
    assert all(path.suffix == ".pcap" for path in capture_files)
    assert all(path.stat().st_size > 0 for path in capture_files)
    assert not (tmp_path / "capture.tar.gz").exists()


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_size_rotation_without_sudo_downloads_direct_files(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3, file_cap_tcpdump=True)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_size_mb=1,
        rotation_file_count=4,
        output_filename="capture.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.NONE,
        ),
        sudo=False,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec, job_id="user-size-rotation")
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "listening on")
        exit_code, output = ssh_lab.nodes["targetcap"].container.exec_run(
            ["ping", "-i", "0.02", "-s", "60000", "-c", "30", "127.0.0.1"],
        )
        assert exit_code == 0, output.decode("utf-8", errors="replace")
        result = runner.stop_and_collect(handle, local_dir=tmp_path, timeout=30.0, adapter=adapter, spec=spec)

    capture_files = result.downloaded_artifacts["capture"]
    assert len(capture_files) >= 2
    assert all(path.name.startswith("capture.pcap") for path in capture_files)
    assert all(path.stat().st_size > 0 for path in capture_files)
    assert not (tmp_path / "capture.tar.gz").exists()


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_timed_rotation_with_password_backed_sudo_stages_archive(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3, password_sudo=True)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_duration_seconds=1,
        rotation_file_count=3,
        output_filename="PW-%Y%m%d-%H%M%S.pcap",
        timeout=10.0,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
        sudo_password=ssh_lab.sudo_password,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec, job_id="password-timed-rotation")
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "listening on")
        session.exec(
            "ping -i 0.2 -c 20 127.0.0.1 >/dev/null 2>&1 &",
            check=True,
        )
        status = runner.wait(handle, timeout=15.0)
        assert status.exit_code == 0
        result = runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)
        privileged_dir = managed_tcpdump_capture_dir(handle)
        assert session.exec("test ! -e " + shlex.quote(privileged_dir)).exit_code == 0

    archive = result.downloaded_artifacts["capture"][0]
    assert archive.name == "capture.tar.gz"
    assert archive.stat().st_size > 0
    with tarfile.open(archive, "r:gz") as tar:
        pcap_members = [member for member in tar.getmembers() if member.name.endswith(".pcap")]

    assert len(pcap_members) >= 2
    assert all(member.name.rsplit("/", 1)[-1].startswith("PW-") for member in pcap_members)
    assert all(member.size > 0 for member in pcap_members)


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_timed_rotation_with_password_backed_su_stages_archive(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_duration_seconds=1,
        rotation_file_count=3,
        output_filename="SU-%Y%m%d-%H%M%S.pcap",
        timeout=10.0,
        sudo=False,
        su_user="root",
        su_password=ssh_lab.sudo_password,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec, job_id="su-timed-rotation")
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "listening on")
        session.exec(
            "ping -i 0.2 -c 20 127.0.0.1 >/dev/null 2>&1 &",
            check=True,
        )
        status = runner.wait(handle, timeout=15.0)
        assert status.exit_code == 0
        result = runner.collect(handle, local_dir=tmp_path, adapter=adapter, spec=spec)
        privileged_dir = managed_tcpdump_capture_dir(handle)
        assert session.exec("test ! -e " + shlex.quote(privileged_dir)).exit_code == 0

    archive = result.downloaded_artifacts["capture"][0]
    assert archive.name == "capture.tar.gz"
    assert archive.stat().st_size > 0
    with tarfile.open(archive, "r:gz") as tar:
        pcap_members = [member for member in tar.getmembers() if member.name.endswith(".pcap")]

    assert len(pcap_members) >= 2
    assert all(member.name.rsplit("/", 1)[-1].startswith("SU-") for member in pcap_members)
    assert all(member.size > 0 for member in pcap_members)


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_size_rotation_sudo_lifecycle_stages_archive(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_size_mb=1,
        rotation_file_count=4,
        output_filename="SIZE.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec, job_id="size-rotation")
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "listening on")
        exit_code, output = ssh_lab.nodes["target"].container.exec_run(
            ["ping", "-i", "0.02", "-s", "60000", "-c", "30", "127.0.0.1"],
        )
        assert exit_code == 0, output.decode("utf-8", errors="replace")
        result = runner.stop_and_collect(handle, local_dir=tmp_path, timeout=30.0, adapter=adapter, spec=spec)
        privileged_dir = managed_tcpdump_capture_dir(handle)
        assert session.exec("test ! -e " + shlex.quote(privileged_dir)).exit_code == 0

    archive = result.downloaded_artifacts["capture"][0]
    assert archive.name == "capture.tar.gz"
    assert archive.stat().st_size > 0
    with tarfile.open(archive, "r:gz") as tar:
        pcap_members = [
            member for member in tar.getmembers() if member.name.rsplit("/", 1)[-1].startswith("SIZE.pcap")
        ]

    assert len(pcap_members) >= 2
    assert all(member.size > 0 for member in pcap_members)


@pytest.mark.integration
@pytest.mark.integration_capture
def test_attached_tcpdump_sudo_command_only_stops_with_ctrl_c(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        timeout=60.0,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = AttachedRunner(session, transfer_limits=TransferLimits(max_bytes_per_second=1_000_000))
        handle = runner.start_tool(adapter, spec)
        wait_for_attached_capture_ready(handle, "listening on")
        ssh_lab.generate_loopback_traffic()
        result = runner.stop_and_collect(handle, local_dir=tmp_path, timeout=30.0, adapter=adapter, spec=spec)

    capture_files = result.downloaded_artifacts["capture"]
    assert capture_files
    assert capture_files[0].exists()
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_capture
def test_attached_tcpdump_timed_rotation_sudo_lifecycle_stages_archive(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        rotation_file_duration_seconds=1,
        rotation_file_count=5,
        output_filename="ATT-%Y%m%d-%H%M%S.pcap",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = AttachedRunner(session)
        handle = runner.start_tool(adapter, spec)
        wait_for_attached_capture_ready(handle, "listening on")
        session.exec(
            "ping -i 0.2 -c 20 127.0.0.1 >/dev/null 2>&1 &",
            check=True,
        )
        time.sleep(3.0)
        result = runner.stop_and_collect(handle, local_dir=tmp_path, timeout=30.0, adapter=adapter, spec=spec)
        privileged_dir = managed_tcpdump_capture_dir(handle)
        assert session.exec("test ! -e " + shlex.quote(privileged_dir)).exit_code == 0

    archive = result.downloaded_artifacts["capture"][0]
    assert archive.name == "capture.tar.gz"
    assert archive.stat().st_size > 0
    with tarfile.open(archive, "r:gz") as tar:
        pcap_members = [member for member in tar.getmembers() if member.name.endswith(".pcap")]

    assert len(pcap_members) >= 2
    assert all(member.name.rsplit("/", 1)[-1].startswith("ATT-") for member in pcap_members)
    assert all(member.size > 0 for member in pcap_members)


@pytest.mark.integration
@pytest.mark.integration_capture
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="supervision v1 is Linux-only")
def test_supervised_tcpdump_passwordless_sudo_registers_watchdog_and_collects(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    request = ExecutionRequest(
        label="supervised-capture",
        route=route,
        adapter=TcpdumpAdapter(),
        spec=TcpdumpSpec(
            interface="lo",
            capture_filter="icmp",
            timeout=60.0,
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.DETACHED,
                privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
            ),
            sudo=True,
        ),
    )
    batch = BatchRunner()
    guardian_state_dir = tmp_path / "guardian"
    policy = SupervisionPolicy(enabled=True, state_dir=guardian_state_dir)

    try:
        handle = batch.start(
            (request,),
            supervision=policy,
            recovery_targets={
                "supervised-capture": RecoveryTarget(
                    label="supervised-capture",
                    local_dir=tmp_path / "final",
                )
            },
        )
        entry = handle.entries[0]
        from wirestride.supervision import GuardianJournal, RemoteWatchdog

        journal = GuardianJournal(guardian_state_dir)
        registry = journal.get_job(
            handle.batch_id,
            "supervised-capture",
        ).remote_registry
        registration_id = registry["registration_id"]
        retired_marker_name = RemoteWatchdog._retired_marker_name(
            job_id=entry.job_handle.job_id,
            registration_id=registration_id,
        )
        active_registry_path = RemoteWatchdog._registry_paths(registry)["job_file"]
        retired_registry_path = "/tmp/wirestride/.wirestride-watchdog/retired/" + retired_marker_name
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session)
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")
            status = session.exec("test -f " + shlex.quote(active_registry_path))
            assert status.exit_code == 0
            matching_deadline = time.monotonic() + 3.0
            active_registry = ""
            while time.monotonic() < matching_deadline:
                registry = journal.get_job(
                    handle.batch_id,
                    "supervised-capture",
                ).remote_registry
                active_registry = session.read_text(active_registry_path)
                active_fields = dict(
                    line.split("=", 1) for line in active_registry.splitlines()
                )
                if int(active_fields["LEASE_UNTIL"]) == registry.get("sensor_lease_until"):
                    break
                time.sleep(0.05)
            assert registry["lease_protocol_version"] == 2
            assert registry["remote_publish_confirmed"] is True
            assert registry["controller_lease_clock_id"].startswith("linux-boottime-v1:")
            assert registry["controller_lease_deadline_monotonic"] > 0.0
            assert "lease_until" not in registry
            assert "LEASE_PROTOCOL" not in active_fields
            assert int(active_fields["LEASE_UNTIL"]) == registry["sensor_lease_until"]
            assert "LEASE_SECONDS" not in active_fields
        ssh_lab.generate_loopback_traffic()
        result = batch.stop_and_collect(handle, local_base_dir=tmp_path / "collect", timeout=30.0)
        assert result.failures == {}
        with RemoteSession(RouteConnector(route).connect()) as session:
            assert session.exec("test ! -e " + shlex.quote(active_registry_path)).exit_code == 0
            terminal_registry = session.read_text(retired_registry_path)
    finally:
        from wirestride.guardian import main as guardian_main

        guardian_main(["stop", "--state-dir", str(guardian_state_dir)])

    capture_files = result.results["supervised-capture"].downloaded_artifacts["capture"]
    assert capture_files
    assert capture_files[0].exists()
    assert capture_files[0].stat().st_size > 0
    marker_fields = dict(line.split("=", 1) for line in terminal_registry.splitlines())
    assert set(marker_fields) == {"JOB_ID", "REGISTRATION_ID", "STATUS", "RETIRED_AT"}
    assert marker_fields["JOB_ID"] == entry.job_handle.job_id
    assert marker_fields["REGISTRATION_ID"] == registration_id
    assert marker_fields["STATUS"] == "remote_stopped"
    assert marker_fields["RETIRED_AT"].isdigit()
    assert "STOP_COMMAND" not in terminal_registry


@pytest.mark.integration
@pytest.mark.integration_capture
@pytest.mark.integration_ssh
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="supervision v1 is Linux-only")
def test_supervision_recovers_planned_start_lost_before_confirmation(ssh_lab, tmp_path) -> None:
    from wirestride.supervision import GuardianJournal, LocalGuardianService, SupervisionState

    route = ssh_lab.route_to_target(hop_count=1)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    job_id = f"planned-{uuid4().hex[:8]}"
    remote_workdir = f"{remote_base_dir}/{job_id}"
    label = "planned-capture"
    batch_id = f"batch-{uuid4().hex[:8]}"
    state_dir = tmp_path / "guardian"
    journal = GuardianJournal(state_dir)
    request = ExecutionRequest(
        label=label,
        route=route,
        adapter=CommandAdapter(),
        spec=CommandSpec(argv=("true",)),
    )
    handle = JobHandle(
        job_id=job_id,
        route=route,
        tool="command",
        remote_workdir=remote_workdir,
        pid_path=f"{remote_workdir}/.wirestride-private/job.pid",
        child_pid_path=f"{remote_workdir}/.wirestride-private/child.pid",
        exit_path=f"{remote_workdir}/.wirestride-private/job.exit",
        stdout_path=f"{remote_workdir}/.wirestride-private/stdout.log",
        stderr_path=f"{remote_workdir}/.wirestride-private/stderr.log",
        identity_path=f"{remote_workdir}/.wirestride-private/job.identity",
        payload_path=f"{remote_workdir}/payload.sh",
        stop_signal=StopSignal.TERM,
        artifact_manifest=(),
        job_token=f"{job_id}-token",
    )
    journal.record_pending(
        batch_id=batch_id,
        label=label,
        request=request,
        recovery_target=RecoveryTarget(label=label, local_dir=tmp_path / "final"),
        owner_pid=os.getpid(),
        owner_start_time=0.0,
    )
    journal.record_running(
        batch_id=batch_id,
        entry=ExecutionHandle(label=label, job_handle=handle, local_dir_name=label),
        remote_registry={
            "job_id": job_id,
            "remote_base_dir": remote_base_dir,
            "remote_workdir": remote_workdir,
            "status": "running",
            "start_confirmed": False,
            "remote_watchdog_enabled": False,
            "remote_unregister_required": False,
        },
    )
    journal.transition(batch_id, label, SupervisionState.OWNER_LOST)

    failures = LocalGuardianService(state_dir, owner_timeout=0.1).recover_once()
    record = journal.get_job(batch_id, label)

    assert failures == {}
    assert record.state is SupervisionState.COLLECTED
    assert record.remote_registry["status"] == "collected"
    with RemoteSession(RouteConnector(route).connect()) as session:
        assert session.exec("test ! -e " + shlex.quote(remote_workdir)).exit_code == 0


@pytest.mark.integration
@pytest.mark.integration_capture
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="supervision v1 is Linux-only")
def test_supervised_tcpdump_owner_sigkill_guardian_collects(ssh_lab, tmp_path) -> None:
    from wirestride.supervision import SupervisionState

    route = ssh_lab.route_to_target(hop_count=3)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    process = None
    state_dir = tmp_path / "guardian"
    try:
        process, handle, state_dir, final_dir = start_supervised_tcpdump_owner_process(
            route=route,
            tmp_path=tmp_path,
            remote_base_dir=remote_base_dir,
            remote_lease=30.0,
            owner_timeout=1.0,
            transfer_limit_bps=1_000_000,
        )
        entry = handle.entries[0]
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")
        ssh_lab.generate_loopback_traffic()

        process.kill()
        process.wait(timeout=10.0)

        wait_for_guardian_state(
            state_dir,
            handle.batch_id,
            entry.label,
            (SupervisionState.COLLECTED,),
            timeout=45.0,
        )
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=10.0)
        stop_guardian(state_dir)

    capture_files = tuple(final_dir.glob("*.pcap"))
    assert capture_files
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_capture
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="supervision v1 is Linux-only")
def test_supervised_tcpdump_owner_sigkill_guardian_enforces_artifact_file_limit(
    ssh_lab, tmp_path
) -> None:
    from wirestride.supervision import GuardianJournal, SupervisionState

    route = ssh_lab.route_to_target(hop_count=3)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    process = None
    entry = None
    process_identity = None
    state_dir = tmp_path / "guardian"
    cleanup_failures: list[str] = []
    try:
        process, handle, state_dir, final_dir = start_supervised_tcpdump_owner_process(
            route=route,
            tmp_path=tmp_path,
            remote_base_dir=remote_base_dir,
            remote_lease=30.0,
            owner_timeout=1.0,
            artifact_max_file_bytes=1,
        )
        entry = handle.entries[0]
        pre_kill_record = GuardianJournal(state_dir).get_job(handle.batch_id, entry.label)
        assert pre_kill_record.remote_registry["artifact_limits"]["max_file_bytes"] == 1
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")
        process_identity = capture_remote_job_group_identity(
            ssh_lab,
            target_node="target",
            handle=entry.job_handle,
        )
        assert process_identity is not None
        ssh_lab.generate_loopback_traffic()

        process.kill()
        process.wait(timeout=10.0)

        record = wait_for_guardian_state(
            state_dir,
            handle.batch_id,
            entry.label,
            (SupervisionState.RECOVERY_FAILED,),
            timeout=45.0,
        )
        assert record.remote_registry.get("terminal_group_verified") is True
        status = wait_for_remote_exit(
            route,
            entry.job_handle,
            remote_base_dir=remote_base_dir,
            timeout=30.0,
        )
        assert status.state == JobState.EXITED
        assert record.error is not None
        assert "remote artifact" in record.error
        assert "max_file_bytes=1" in record.error
        assert "artifacts_moved" not in record.remote_registry
        assert not final_dir.exists() or not any(final_dir.iterdir())
    finally:
        if process is not None and process.poll() is None:
            try:
                process.kill()
                process.wait(timeout=10.0)
            except Exception as exc:
                cleanup_failures.append(f"owner process cleanup failed: {exc}")
        try:
            stop_guardian(state_dir)
        except Exception as exc:
            cleanup_failures.append(f"guardian stop failed: {exc}")
        if entry is not None:
            cleanup_exit_code = force_cleanup_remote_job_group(
                ssh_lab,
                target_node="target",
                handle=entry.job_handle,
                process_identity=process_identity,
            )
            if cleanup_exit_code != 0:
                cleanup_failures.append(
                    f"root process-group cleanup exited with {cleanup_exit_code}"
                )
        try:
            with RemoteSession(RouteConnector(route).connect()) as session:
                session.exec("rm -rf -- " + shlex.quote(remote_base_dir), check=True)
        except Exception as exc:
            cleanup_failures.append(f"remote workdir cleanup failed: {exc}")
    assert not cleanup_failures, "; ".join(cleanup_failures)


@pytest.mark.integration
@pytest.mark.integration_capture
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="supervision v1 is Linux-only")
def test_supervised_rotated_tcpdump_owner_sigkill_guardian_collects_archive(ssh_lab, tmp_path) -> None:
    from wirestride.supervision import SupervisionState

    route = ssh_lab.route_to_target(hop_count=3)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    process = None
    state_dir = tmp_path / "guardian"
    try:
        process, handle, state_dir, final_dir = start_supervised_tcpdump_owner_process(
            route=route,
            tmp_path=tmp_path,
            remote_base_dir=remote_base_dir,
            remote_lease=30.0,
            owner_timeout=1.0,
            rotated=True,
        )
        entry = handle.entries[0]
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")
            session.exec(
                "ping -i 0.2 -c 20 127.0.0.1 >/dev/null 2>&1 &",
                check=True,
            )
        time.sleep(3.0)

        process.kill()
        process.wait(timeout=10.0)

        wait_for_guardian_state(
            state_dir,
            handle.batch_id,
            entry.label,
            (SupervisionState.COLLECTED,),
            timeout=45.0,
        )
        with RemoteSession(RouteConnector(route).connect()) as session:
            privileged_dir = managed_tcpdump_capture_dir(entry.job_handle)
            assert session.exec("test ! -e " + shlex.quote(privileged_dir)).exit_code == 0
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=10.0)
        stop_guardian(state_dir)

    archive = final_dir / "capture.tar.gz"
    assert archive.exists()
    assert archive.stat().st_size > 0
    with tarfile.open(archive, "r:gz") as tar:
        pcap_members = [member for member in tar.getmembers() if member.name.endswith(".pcap")]

    assert len(pcap_members) >= 2
    assert all(member.name.rsplit("/", 1)[-1].startswith("crash-") for member in pcap_members)
    assert all(member.size > 0 for member in pcap_members)


@pytest.mark.integration
@pytest.mark.integration_capture
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="supervision v1 is Linux-only")
def test_supervised_least_privilege_rotated_owner_sigkill_guardian_collects_slices(ssh_lab, tmp_path) -> None:
    # §11.3: a supervised, least-privilege (SUDO_COMMAND_ONLY + tcpdump -Z) rotating capture
    # survives the controller (owner) being SIGKILLed. The guardian reconnects and collects the
    # user-owned slices with no generic root and no privileged /tmp staging. Unlike the
    # SUDO_LIFECYCLE path, collection yields individual slices, not a privileged capture.tar.gz.
    # Runs against the hardened node (sudoers grants only `sudo tcpdump`) so the no-generic-root
    # claim is policy-enforced, not merely structural.
    from wirestride.supervision import SupervisionState

    route = ssh_lab.route_to_target(hardened_sudo=True, hop_count=3)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    process = None
    state_dir = tmp_path / "guardian"
    try:
        process, handle, state_dir, final_dir = start_supervised_tcpdump_owner_process(
            route=route,
            tmp_path=tmp_path,
            remote_base_dir=remote_base_dir,
            remote_lease=30.0,
            owner_timeout=1.0,
            rotated=True,
            least_privilege=True,
        )
        entry = handle.entries[0]
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            wait_for_running(runner, entry.job_handle)
            # This readiness wait is intentionally confined to the owner (pre-kill) phase: we only
            # gate traffic injection on tcpdump being live. Do NOT add an analogous wait inside the
            # guardian-recovery window after process.kill(); a readiness probe there competes with
            # the guardian's own reconnect/stop and flipped the containerized variant to
            # CLEANUP_FAILED (see revert 7266bc9). The guardian state poll below is the only sync
            # point recovery is allowed to depend on.
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")
            session.exec("ping -i 0.2 -c 20 127.0.0.1 >/dev/null 2>&1 &", check=True)
        time.sleep(3.0)

        process.kill()
        process.wait(timeout=10.0)

        wait_for_guardian_state(
            state_dir,
            handle.batch_id,
            entry.label,
            (SupervisionState.COLLECTED,),
            timeout=45.0,
        )
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=10.0)
        stop_guardian(state_dir)

    slices = sorted(final_dir.glob("crash-*.pcap"))
    assert slices
    assert all(path.stat().st_size > 0 for path in slices)


@pytest.mark.integration
@pytest.mark.integration_capture
def test_supervised_least_privilege_recovery_in_linux_container() -> None:
    # §11.3 executed anywhere Docker runs (incl. non-Linux controllers): a single Linux container is
    # both controller (guardian + owner) and sensor (sshd on localhost, sudoers granting only
    # `sudo tcpdump`). The scenario starts a supervised SUDO_COMMAND_ONLY + tcpdump -Z rotating
    # capture, harvests a completed slice, SIGKILLs the owner, and asserts the guardian moves the
    # harvested local slice plus final collected slices into the RecoveryTarget.
    docker = pytest.importorskip("docker")
    assets_dir = Path(__file__).parent / "assets" / "supervision-node"
    repo_root = Path(__file__).resolve().parents[2]
    client = docker.from_env()
    tag = f"wirestride-supervision-node:{uuid4().hex[:12]}"
    container = None
    try:
        build_docker_image(client, path=assets_dir, tag=tag)
        container = client.containers.run(
            tag,
            detach=True,
            init=True,
            cap_add=["NET_ADMIN", "NET_RAW"],
            volumes={str(repo_root): {"bind": "/opt/wirestride", "mode": "ro"}},
        )
        try:
            result = container.wait(timeout=180)
        except Exception as exc:
            # A hang would otherwise surface as an opaque docker/requests timeout; print the
            # in-container scenario logs so the failure is debuggable.
            logs = container.logs().decode("utf-8", errors="replace")
            pytest.fail(f"supervision scenario did not finish ({exc}):\n{logs}")
        logs = container.logs().decode("utf-8", errors="replace")
        assert result.get("StatusCode") == 0, f"supervision scenario failed:\n{logs}"
        assert "OK: collected" in logs
    finally:
        if container is not None:
            try:
                container.remove(force=True)
            except Exception:
                pass
        try:
            client.images.remove(tag, force=True)
        except Exception:
            pass
        client.close()


@pytest.mark.integration
@pytest.mark.integration_capture
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="supervision v1 is Linux-only")
def test_remote_watchdog_stops_after_lease_expiry_and_recovery_collects_later(ssh_lab, tmp_path) -> None:
    from wirestride.supervision import LocalGuardianService, SupervisionState

    route = ssh_lab.route_to_target(hop_count=3)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    process = None
    state_dir = tmp_path / "guardian"
    try:
        process, handle, state_dir, final_dir = start_supervised_tcpdump_owner_process(
            route=route,
            tmp_path=tmp_path,
            remote_base_dir=remote_base_dir,
            remote_lease=2.0,
            owner_timeout=30.0,
            remote_scan_interval=0.2,
        )
        entry = handle.entries[0]
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")

        stop_guardian(state_dir)
        ssh_lab.generate_loopback_traffic()
        status = wait_for_remote_exit(route, entry.job_handle, remote_base_dir=remote_base_dir, timeout=30.0)
        assert status.state == JobState.EXITED

        remote_artifact = entry.job_handle.artifact_manifest[0].remote_path
        assert remote_artifact is not None
        with RemoteSession(RouteConnector(route).connect()) as session:
            assert session.exec(f"test -s {shlex.quote(remote_artifact)}").exit_code == 0

        process.kill()
        process.wait(timeout=10.0)
        deadline = time.monotonic() + 45.0
        last_failures = {}
        while time.monotonic() < deadline:
            last_failures = LocalGuardianService(state_dir, owner_timeout=0.1).recover_once()
            try:
                record = wait_for_guardian_state(
                    state_dir,
                    handle.batch_id,
                    entry.label,
                    (SupervisionState.COLLECTED,),
                    timeout=0.2,
                )
            except AssertionError:
                time.sleep(0.2)
                continue
            assert record.state is SupervisionState.COLLECTED
            break
        else:
            raise AssertionError(f"recovery did not collect remote artifact; failures={last_failures}")
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            process.wait(timeout=10.0)
        stop_guardian(state_dir)

    capture_files = tuple(final_dir.glob("*.pcap"))
    assert capture_files
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_ssh
@pytest.mark.integration_capture
@pytest.mark.parametrize(
    ("privilege", "sudo"),
    [
        (PrivilegeStrategy.NONE, False),
        (PrivilegeStrategy.SUDO_LIFECYCLE, True),
    ],
)
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="supervision v1 is Linux-only")
def test_remote_watchdog_escalates_ignored_signal_and_verifies_process_tree_exit(
    ssh_lab,
    tmp_path,
    privilege: PrivilegeStrategy,
    sudo: bool,
) -> None:
    from wirestride.supervision import (
        GuardianJournal,
        LocalGuardianService,
        RemoteWatchdog,
        SupervisionState,
    )

    route = ssh_lab.route_to_target(hop_count=1)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    state_dir = tmp_path / f"guardian-{privilege.value}"
    final_dir = tmp_path / f"recovered-{privilege.value}"
    fake_bin = f"/tmp/wirestride-watchdog-fake-{uuid4().hex}"
    fake_tcpdump = f"{fake_bin}/tcpdump"
    fake_tcpdump_script = (
        "#!/bin/sh\n"
        "set -eu\n"
        "output=\n"
        "while [ \"$#\" -gt 0 ]; do\n"
        "  case \"$1\" in\n"
        "    -w) output=${2:?missing output}; shift 2 ;;\n"
        "    *) shift ;;\n"
        "  esac\n"
        "done\n"
        "[ -n \"$output\" ]\n"
        "if [ \"$output\" = \"-\" ]; then\n"
        "  printf 'retained after watchdog stop\\n'\n"
        "else\n"
        "  printf 'retained after watchdog stop\\n' >\"$output\"\n"
        "  chmod 0644 \"$output\"\n"
        "fi\n"
        "trap '' TERM INT HUP\n"
        "while :; do sleep 1; done\n"
    )
    request = ExecutionRequest(
        label=f"ignored-{privilege.value}",
        route=route,
        adapter=TcpdumpAdapter(),
        spec=TcpdumpSpec(
            interface="lo",
            output_filename="retained.pcap",
            allow_unbounded_capture=True,
            env={"PATH": f"{fake_bin}:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"},
            sudo=sudo,
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.DETACHED,
                privilege=privilege,
            ),
        ),
    )
    batch = BatchRunner(remote_base_dir=remote_base_dir)
    handle = None
    entry = None
    process_identity: tuple[str, tuple[tuple[str, str], ...]] | None = None
    cleanup_failures: list[str] = []

    try:
        with RemoteSession(RouteConnector(route).connect()) as session:
            session.exec(
                f"mkdir -p -- {shlex.quote(fake_bin)}; chmod 0700 {shlex.quote(fake_bin)}",
                check=True,
            )
            session.upload_text(fake_tcpdump, fake_tcpdump_script, mode=0o700)
        handle = batch.start(
            (request,),
            supervision=SupervisionPolicy(
                enabled=True,
                state_dir=state_dir,
                heartbeat_interval=0.2,
                owner_timeout=30.0,
                remote_lease=2.0,
                remote_scan_interval=0.2,
            ),
            recovery_targets={
                request.label: RecoveryTarget(label=request.label, local_dir=final_dir),
            },
        )
        entry = handle.entries[0]
        process_identity = capture_remote_job_group_identity(
            ssh_lab,
            target_node="target",
            handle=entry.job_handle,
        )
        assert process_identity is not None
        record = GuardianJournal(state_dir).get_job(handle.batch_id, entry.label)
        registration_id = record.remote_registry["registration_id"]
        retired_name = RemoteWatchdog._retired_marker_name(
            job_id=entry.job_handle.job_id,
            registration_id=registration_id,
        )
        retired_path = f"{remote_base_dir}/.wirestride-watchdog/retired/{retired_name}"
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            wait_for_running(runner, entry.job_handle)
            child_deadline = time.monotonic() + 5.0
            child_text = ""
            while time.monotonic() < child_deadline:
                child_text = session.read_text(entry.job_handle.child_pid_path).strip()
                if child_text:
                    break
                time.sleep(0.05)
            assert child_text
            wrapper_pid = int(session.read_text(entry.job_handle.pid_path).strip())
            child_pid = int(child_text)

        stopped_guardian_at = time.monotonic()
        stop_guardian(state_dir)
        deadline = stopped_guardian_at + 30.0
        last_probe = None
        while time.monotonic() < deadline:
            with RemoteSession(RouteConnector(route).connect()) as session:
                last_probe = session.exec(
                    "set -eu; "
                    "is_live() { "
                    'state=$(ps -o stat= -p "$1" 2>/dev/null | tr -d " " || true); '
                    '[ -n "$state" ] && [ "${state#Z}" = "$state" ]; '
                    "}; "
                    f"! is_live {wrapper_pid}; ! is_live {child_pid}; "
                    f"test -f {shlex.quote(retired_path)}"
                )
            if last_probe.exit_code == 0:
                break
            time.sleep(0.2)
        else:
            raise AssertionError(f"watchdog did not verify process-tree exit: {last_probe}")

        assert time.monotonic() - stopped_guardian_at >= 4.5
        assert batch.forget(handle.batch_id)
        deadline = time.monotonic() + 45.0
        last_failures = {}
        while time.monotonic() < deadline:
            last_failures = LocalGuardianService(state_dir, owner_timeout=0.1).recover_once()
            record = GuardianJournal(state_dir).get_job(handle.batch_id, entry.label)
            if record.state is SupervisionState.COLLECTED:
                break
            time.sleep(0.2)
        else:
            raise AssertionError(
                f"recovery did not collect hard-stopped job; failures={last_failures}, state={record.state}"
            )
        assert (final_dir / "retained.pcap").read_text(encoding="utf-8") == (
            "retained after watchdog stop\n"
        )
    finally:
        try:
            stop_guardian(state_dir)
        except Exception as exc:
            cleanup_failures.append(f"guardian stop failed: {exc}")
        if entry is not None:
            cleanup_exit_code = force_cleanup_remote_job_group(
                ssh_lab,
                target_node="target",
                handle=entry.job_handle,
                process_identity=process_identity,
            )
            if cleanup_exit_code != 0:
                cleanup_failures.append(
                    f"root process-group cleanup exited with {cleanup_exit_code}"
                )
        if handle is not None:
            try:
                batch.forget(handle.batch_id)
            except Exception as exc:
                cleanup_failures.append(f"batch forget failed: {exc}")
        try:
            with RemoteSession(RouteConnector(route).connect()) as session:
                watchdog_root = RemoteWatchdog.watchdog_dir(remote_base_dir)
                watchdog_script = f"{watchdog_root}/watchdog.sh"
                session.exec(
                    "set -eu; "
                    f"if [ -f {shlex.quote(watchdog_script)} ]; then "
                    f"sh {shlex.quote(watchdog_script)} stop {shlex.quote(watchdog_root)}; "
                    "fi; "
                    f"rm -rf -- {shlex.quote(remote_base_dir)} {shlex.quote(fake_bin)}",
                    check=True,
                )
        except Exception as exc:
            cleanup_failures.append(f"remote watchdog cleanup failed: {exc}")
    assert not cleanup_failures, "; ".join(cleanup_failures)


@pytest.mark.integration
@pytest.mark.integration_capture
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="supervision v1 is Linux-only")
def test_supervision_best_effort_remote_watchdog_unavailable_runs_local_only(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    with RemoteSession(RouteConnector(route).connect()) as session:
        session.exec(
            "set -eu; "
            f"rm -rf -- {shlex.quote(remote_base_dir)}; "
            f"mkdir -p -- {shlex.quote(remote_base_dir)}; "
            f": > {shlex.quote(remote_base_dir + '/.wirestride-watchdog')}",
            check=True,
        )

    request = ExecutionRequest(
        label="local-only-capture",
        route=route,
        adapter=TcpdumpAdapter(),
        spec=TcpdumpSpec(
            interface="lo",
            capture_filter="icmp",
            timeout=60.0,
            output_filename="local-only.pcap",
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.DETACHED,
                privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
            ),
            sudo=True,
        ),
    )
    batch = BatchRunner(remote_base_dir=remote_base_dir)
    guardian_state_dir = tmp_path / "guardian"

    try:
        handle = batch.start(
            (request,),
            supervision=SupervisionPolicy(
                enabled=True,
                mode="best_effort",
                state_dir=guardian_state_dir,
                heartbeat_interval=0.2,
                owner_timeout=1.0,
                remote_lease=30.0,
                remote_scan_interval=0.2,
            ),
            recovery_targets={
                "local-only-capture": RecoveryTarget(
                    label="local-only-capture",
                    local_dir=tmp_path / "final",
                )
            },
        )
        status = batch.last_supervision_status
        assert status is not None
        assert status.active is True
        assert status.local_guardian is True
        assert status.remote_watchdog is False
        assert any("remote watchdog disabled for local-only-capture" in warning for warning in status.warnings)
        entry = handle.entries[0]
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")
        ssh_lab.generate_loopback_traffic()
        result = batch.stop_and_collect(handle, local_base_dir=tmp_path / "collect", timeout=30.0)
    finally:
        stop_guardian(guardian_state_dir)
        with RemoteSession(RouteConnector(route).connect()) as session:
            session.exec(f"rm -rf -- {shlex.quote(remote_base_dir)}")

    assert result.failures == {}
    capture_files = result.results["local-only-capture"].downloaded_artifacts["capture"]
    assert capture_files
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_capture
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="supervision v1 is Linux-only")
def test_supervision_best_effort_guardian_unavailable_still_runs_without_watchdog(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    request = ExecutionRequest(
        label="unsupervised-fallback-capture",
        route=route,
        adapter=TcpdumpAdapter(),
        spec=TcpdumpSpec(
            interface="lo",
            capture_filter="icmp",
            timeout=60.0,
            output_filename="unsupervised-fallback.pcap",
            strategy=ExecutionStrategy(
                lifecycle=ExecutionLifecycle.DETACHED,
                privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
            ),
            sudo=True,
        ),
    )
    batch = BatchRunner(remote_base_dir=remote_base_dir)
    handle = batch.start(
        (request,),
        supervision=SupervisionPolicy(
            enabled=True,
            mode="best_effort",
            state_dir=tmp_path / "guardian",
            auto_start_guardian=False,
            heartbeat_interval=0.2,
            owner_timeout=1.0,
            remote_lease=30.0,
            remote_scan_interval=0.2,
        ),
    )
    status = batch.last_supervision_status
    assert status is not None
    assert status.requested is True
    assert status.active is False
    assert status.local_guardian is False
    assert status.remote_watchdog is False
    assert any("local guardian auto-start is disabled" in warning for warning in status.warnings)

    entry = handle.entries[0]
    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session, remote_base_dir=remote_base_dir)
        wait_for_running(runner, entry.job_handle)
        wait_for_capture_ready(session, runner, entry.job_handle, "listening on")
        # No current registration exists from which to derive a generation path;
        # retain the historical-path assertion as explicit legacy residue coverage.
        legacy_watchdog_job = (
            f"{remote_base_dir}/.wirestride-watchdog/jobs/{entry.job_handle.job_id}.job"
        )
        assert session.exec(f"test ! -e {shlex.quote(legacy_watchdog_job)}").exit_code == 0
        watchdog_jobs_dir = f"{remote_base_dir}/.wirestride-watchdog/jobs"
        no_active_rows = (
            f"[ ! -d {shlex.quote(watchdog_jobs_dir)} ] || "
            f"[ -z \"$(find {shlex.quote(watchdog_jobs_dir)} -maxdepth 1 "
            "-name '*.job' -print -quit)\" ]"
        )
        assert session.exec(no_active_rows).exit_code == 0
    ssh_lab.generate_loopback_traffic()
    result = batch.stop_and_collect(handle, local_base_dir=tmp_path / "collect", timeout=30.0)

    assert result.failures == {}
    capture_files = result.results["unsupervised-fallback-capture"].downloaded_artifacts["capture"]
    assert capture_files
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_job_captures_loopback_traffic_with_password_backed_sudo(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3, password_sudo=True)
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        timeout=60.0,
        sudo=True,
        sudo_password=ssh_lab.sudo_password,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(TcpdumpAdapter(), spec)
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "listening on")
        ssh_lab.generate_loopback_traffic(password_sudo=True)
        result = runner.stop_and_collect(
            handle,
            local_dir=tmp_path,
            timeout=30.0,
            adapter=TcpdumpAdapter(),
            spec=spec,
        )

    capture_files = result.downloaded_artifacts["capture"]
    assert capture_files
    assert capture_files[0].exists()
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_capture
def test_tcpdump_job_captures_loopback_traffic_with_password_backed_su(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = TcpdumpAdapter()
    spec = TcpdumpSpec(
        interface="lo",
        capture_filter="icmp",
        timeout=60.0,
        sudo=False,
        su_user="root",
        su_password=ssh_lab.sudo_password,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec)
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "listening on")
        ssh_lab.generate_loopback_traffic()
        result = runner.stop_and_collect(
            handle,
            local_dir=tmp_path,
            timeout=30.0,
            adapter=adapter,
            spec=spec,
        )

    capture_files = result.downloaded_artifacts["capture"]
    assert capture_files
    assert capture_files[0].exists()
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_capture
@pytest.mark.parametrize("ring", (False, True), ids=("single-file", "ring"))
def test_dumpcap_job_captures_loopback_traffic_with_password_backed_sudo(ssh_lab, tmp_path, ring) -> None:
    route = ssh_lab.route_to_target(hop_count=3, password_sudo=True)
    adapter = DumpcapAdapter()
    spec = DumpcapSpec(
        interfaces=("lo",),
        capture_filter="icmp",
        timeout=60.0,
        rotation_file_size_mb=1 if ring else None,
        rotation_file_count=2 if ring else None,
        sudo=True,
        sudo_password=ssh_lab.sudo_password,
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec)
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "Capturing on", "File:")
        if ring:
            exit_code, output = ssh_lab.nodes["targetpw"].container.exec_run(
                ["ping", "-i", "0.05", "-s", "60000", "-c", "40", "127.0.0.1"],
            )
            assert exit_code == 0, output.decode("utf-8", errors="replace")
        else:
            ssh_lab.generate_loopback_traffic(password_sudo=True)
        result = runner.stop_and_collect(
            handle,
            local_dir=tmp_path,
            timeout=30.0,
            adapter=adapter,
            spec=spec,
        )

    capture_files = result.downloaded_artifacts["capture"]
    (path,) = capture_files
    header = bytes.fromhex("0a0d0d0a")
    if ring:
        assert path.name == "capture.tar.gz"
        with tarfile.open(path, "r:gz") as archive:
            members = archive.getmembers()
            assert len(members) == 2
            for member in members:
                assert member.isfile() and Path(member.name).match("capture_*_*.pcapng")
                captured = archive.extractfile(member)
                assert captured is not None
                with captured:
                    assert captured.read(4) == header
    else:
        with path.open("rb") as capture:
            assert capture.read(4) == header


@pytest.mark.integration
@pytest.mark.integration_capture
def test_restored_dumpcap_verifies_remote_payload_before_collect(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=3)
    adapter = DumpcapAdapter()
    spec = DumpcapSpec(
        interfaces=("lo",),
        capture_filter="icmp",
        packet_count=1,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )
    forged_spec = DumpcapSpec(
        interfaces=("lo",),
        capture_filter="tcp",
        packet_count=1,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )

    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = runner.start_tool(adapter, spec, job_id="restored-dumpcap")
        wait_for_running(runner, handle)
        wait_for_capture_ready(session, runner, handle, "Capturing on", "File:")
        ssh_lab.generate_loopback_traffic()
        status = runner.wait(handle, timeout=30.0)
        assert status.exit_code == 0
        resumed = JobHandle.from_dict(handle.to_resume_dict(include_secrets=True))
        restored_runner = JobRunner(session)

        with pytest.raises(ResumeContextError, match="remote payload"):
            restored_runner.collect(
                resumed,
                local_dir=tmp_path / "forged",
                adapter=adapter,
                spec=forged_spec,
                cleanup_on_success=False,
            )

        result = restored_runner.collect(
            resumed,
            local_dir=tmp_path / "collect",
            adapter=adapter,
            spec=spec,
        )

    capture_files = result.downloaded_artifacts["capture"]
    assert capture_files
    assert capture_files[0].exists()
    assert capture_files[0].stat().st_size > 0


@pytest.mark.integration
@pytest.mark.integration_capture
def test_capture_plan_starts_prefix_capture_jobs_and_collects_in_reverse(ssh_lab, tmp_path) -> None:
    route = ssh_lab.route_to_target(hop_count=1)
    requests = CapturePlan(route).tcpdump_on_hops(
        hops="all",
        interface="lo",
        timeout=15.0,
        sudo=True,
    )
    batch = BatchRunner(transfer_limits=TransferLimits(max_bytes_per_second=1_000_000))

    handle = batch.start(requests)
    for entry in handle.entries:
        with RemoteSession(RouteConnector(entry.job_handle.route).connect()) as session:
            runner = JobRunner(session)
            wait_for_running(runner, entry.job_handle)
            wait_for_capture_ready(session, runner, entry.job_handle, "listening on")

    for node_name in ("jump1", "target"):
        ssh_lab.generate_loopback_traffic_on(node_name)
    result = batch.stop_and_collect(
        handle,
        local_base_dir=tmp_path,
        timeout=30.0,
        entry_order="reverse",
    )

    assert result.failures == {}
    assert tuple(result.results) == tuple(reversed([request.label for request in requests]))
    for job_result in result.results.values():
        capture_files = job_result.downloaded_artifacts["capture"]
        assert capture_files
        assert all(path.exists() for path in capture_files)
        assert all(path.stat().st_size > 24 for path in capture_files)


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_batch_runner_handles_shared_and_distinct_routes(ssh_lab, tmp_path) -> None:
    batch = BatchRunner()
    requests = (
        ExecutionRequest(
            label="direct-jump",
            route=ssh_lab.route_to_jump1(),
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=("sh", "-c", "printf 'jump'")),
        ),
        ExecutionRequest(
            label="one-hop-target",
            route=ssh_lab.route_to_target(hop_count=1),
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=("sh", "-c", "printf 'target'")),
        ),
        ExecutionRequest(
            label="script-target",
            route=ssh_lab.route_to_target(hop_count=3),
            adapter=ScriptAdapter(),
            spec=ScriptSpec(
                content="#!/bin/sh\nprintf 'batch-script' > \"$WIRESTRIDE_WORKDIR/batch.txt\"\n",
                expected_artifacts=(ArtifactSpec(name="batch", remote_path="batch.txt"),),
            ),
        ),
    )

    handle = batch.start(requests)
    result = batch.stop_and_collect(handle, local_base_dir=tmp_path, timeout=30.0)

    assert result.failures == {}
    assert set(result.results) == {"direct-jump", "one-hop-target", "script-target"}
    batch_artifact = result.results["script-target"].downloaded_artifacts["batch"][0]
    assert batch_artifact.read_text(encoding="utf-8") == "batch-script"


@pytest.mark.integration
@pytest.mark.integration_ssh
def test_batch_observer_restored_running_command_preserves_liveness(ssh_lab, tmp_path) -> None:
    class CountingRouteConnector(RouteConnector):
        connect_calls = 0

        def connect(self) -> ConnectedRoute:
            self.__class__.connect_calls += 1
            return super().connect()

    route = ssh_lab.route_to_target(passphrase=True, hop_count=3)
    remote_base_dir = f"/tmp/wirestride-it-{uuid4().hex}"
    request = ExecutionRequest(
        label="long-running-command",
        route=route,
        adapter=CommandAdapter(),
        spec=CommandSpec(argv=("sh", "-c", "while :; do sleep 1; done")),
    )
    starter = BatchRunner(remote_base_dir=remote_base_dir)
    handle = starter.start((request,))
    entry = handle.entries[0]
    restored = BatchHandle.from_dict(handle.to_resume_dict(include_secrets=True))
    fresh_runner = BatchRunner(
        remote_base_dir=remote_base_dir,
        connector_cls=CountingRouteConnector,
    )
    result = None

    try:
        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            wait_for_running(runner, entry.job_handle)

        one_shot = fresh_runner.observe(restored, timeout=10.0)
        one_shot_observation = one_shot.jobs[entry.label]
        assert one_shot_observation.outcome is ObservationOutcome.OBSERVED
        assert one_shot_observation.status is not None
        assert one_shot_observation.status.state is JobState.RUNNING

        with fresh_runner.observer(restored) as observer:
            first_snapshot = observer.observe(timeout=10.0)
            second_snapshot = observer.observe(timeout=10.0)

        for snapshot in (first_snapshot, second_snapshot):
            observation = snapshot.jobs[entry.label]
            assert observation.outcome is ObservationOutcome.OBSERVED
            assert observation.status is not None
            assert observation.status.state is JobState.RUNNING
        assert second_snapshot.started_at >= first_snapshot.started_at
        assert CountingRouteConnector.connect_calls == 2

        with RemoteSession(RouteConnector(route).connect()) as session:
            runner = JobRunner(session, remote_base_dir=remote_base_dir)
            assert runner.status(restored.entries[0].job_handle).state is JobState.RUNNING

        result = fresh_runner.stop_and_collect(
            restored,
            local_base_dir=tmp_path / "collect",
            timeout=10.0,
        )
        assert result.failures == {}
    finally:
        if result is None or result.failures:
            with RemoteSession(RouteConnector(route).connect()) as session:
                runner = JobRunner(session, remote_base_dir=remote_base_dir)
                try:
                    runner.stop(entry.job_handle)
                    runner.wait(entry.job_handle, timeout=10.0)
                    runner.collect(
                        entry.job_handle,
                        local_dir=tmp_path / "fallback-collect",
                        adapter=request.adapter,
                        spec=request.spec,
                    )
                except Exception:
                    try:
                        runner.stop(entry.job_handle, force=True)
                    except Exception:
                        pass
                session.exec(f"rm -rf -- {shlex.quote(remote_base_dir)}")
