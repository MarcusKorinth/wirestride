from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
import types
from io import StringIO
from pathlib import Path

import pytest

from wirestride import SupervisionPolicy, UnsupportedSupervisionError, guardian, supervision


def publish_identity(monkeypatch, state_dir: Path, *, start_time: float = 99.0):
    monkeypatch.setattr(guardian, "current_process_start_time", lambda: start_time)
    guardian._write_guardian_identity(state_dir)
    snapshot = guardian._read_guardian_snapshot(state_dir)
    assert snapshot is not None
    return snapshot


def fake_stop_process(monkeypatch, tmp_path: Path):
    snapshot = publish_identity(monkeypatch, tmp_path)
    signals: list[tuple[int, int]] = []
    closed: list[int] = []
    monkeypatch.setattr(guardian, "_is_linux", lambda: True)
    monkeypatch.setattr(
        guardian, "os", types.SimpleNamespace(**{
            **vars(os), "pidfd_open": lambda pid, flags: 73, "close": closed.append,
            "kill": lambda *args: pytest.fail("must never signal a numeric PID"),
        }),
    )
    monkeypatch.setattr(guardian, "signal", types.SimpleNamespace(
        SIGTERM=signal.SIGTERM,
        pidfd_send_signal=lambda descriptor, sig, info, flags: signals.append((descriptor, sig)),
    ))
    monkeypatch.setattr(
        guardian.LocalGuardianService, "_process_matches",
        staticmethod(lambda pid, start: (pid, start) == snapshot.process_identity),
    )
    monkeypatch.setattr(guardian, "_pidfd_exited", lambda fd, timeout=0.0: bool(signals))
    monkeypatch.setattr(guardian, "_acquire_guardian_lock", lambda state_dir: StringIO())
    return snapshot, signals, closed


@pytest.mark.parametrize("state_value", (None, "relative", "foreign", ""))
def test_guardian_rejects_missing_relative_or_foreign_state_binding(
    monkeypatch, tmp_path: Path, state_value,
) -> None:
    publish_identity(monkeypatch, tmp_path)
    path = guardian._identity_path(tmp_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["state_dir"] = str(tmp_path / "foreign") if state_value == "foreign" else state_value
    path.write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(
        guardian.LocalGuardianService, "_process_matches",
        staticmethod(lambda *args: pytest.fail("unbound identity must not be evaluated")),
    )
    assert guardian._read_guardian_snapshot(tmp_path) is None
    assert not guardian._guardian_is_running(tmp_path)


def test_copied_live_identity_cannot_protect_another_directory(monkeypatch, tmp_path: Path) -> None:
    source = tmp_path / "source"
    target = tmp_path / "target"
    source.mkdir()
    target.mkdir()
    publish_identity(monkeypatch, source)
    guardian._identity_path(target).write_bytes(guardian._identity_path(source).read_bytes())
    monkeypatch.setattr(guardian, "_is_linux", lambda: True)
    monkeypatch.setattr(guardian.LocalGuardianService, "_process_matches", staticmethod(lambda *args: True))

    result = guardian.ensure_guardian_running(
        SupervisionPolicy(enabled=True, state_dir=target, auto_start_guardian=False),
        verify_timeout=0,
    )

    assert not result.running
    assert guardian._guardian_is_running(source)


def test_guardian_accepts_normalized_absolute_state_binding(monkeypatch, tmp_path: Path) -> None:
    expected = publish_identity(monkeypatch, tmp_path)
    path = guardian._identity_path(tmp_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    payload["state_dir"] = str(tmp_path / "unused" / "..")
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert guardian._read_guardian_snapshot(tmp_path) == expected


def test_guardian_identity_publication_is_atomic_and_private(monkeypatch, tmp_path: Path) -> None:
    previous = publish_identity(monkeypatch, tmp_path)
    observed = []

    def replace(source, destination):
        if destination == guardian._identity_path(tmp_path):
            observed.append(guardian._read_guardian_snapshot(tmp_path))
            replacement = json.loads(Path(source).read_text(encoding="utf-8"))
            assert replacement["start_time"] == 100.0
        os.replace(source, destination)

    monkeypatch.setattr(guardian, "os", types.SimpleNamespace(**{**vars(os), "replace": replace}))
    current = publish_identity(monkeypatch, tmp_path, start_time=100.0)
    assert observed == [previous]
    assert current.start_time == 100.0
    assert not list(tmp_path.glob("*.tmp-*"))
    if os.name == "posix":
        assert guardian._identity_path(tmp_path).stat().st_mode & 0o777 == 0o600


def test_failed_identity_publication_preserves_complete_previous_snapshot(monkeypatch, tmp_path: Path) -> None:
    previous = publish_identity(monkeypatch, tmp_path)

    def replace(source, destination):
        if destination == guardian._identity_path(tmp_path):
            raise OSError("replace unavailable")
        os.replace(source, destination)

    monkeypatch.setattr(guardian, "os", types.SimpleNamespace(**{**vars(os), "replace": replace}))
    with pytest.raises(OSError):
        publish_identity(monkeypatch, tmp_path, start_time=100.0)
    assert guardian._read_guardian_snapshot(tmp_path) == previous
    assert not list(tmp_path.glob("*.tmp-*"))


def test_guardian_cleanup_preserves_successor_identity(monkeypatch, tmp_path: Path) -> None:
    previous = publish_identity(monkeypatch, tmp_path)
    successor = publish_identity(monkeypatch, tmp_path, start_time=100.0)
    guardian._cleanup_guardian_identity(tmp_path, expected_snapshot=previous)
    assert guardian._read_guardian_snapshot(tmp_path) == successor
    assert guardian._pid_path(tmp_path).exists()


def test_stop_signals_pidfd_then_waits_for_exit_and_lock(monkeypatch, tmp_path: Path) -> None:
    snapshot, signals, closed = fake_stop_process(monkeypatch, tmp_path)
    lock_calls = []
    lock_file = StringIO()

    def acquire(state_dir):
        assert signals == [(73, signal.SIGTERM)]
        lock_calls.append(state_dir)
        assert guardian._read_guardian_snapshot(state_dir) == snapshot
        return lock_file if len(lock_calls) == 2 else None

    monkeypatch.setattr(guardian, "_acquire_guardian_lock", acquire)
    assert guardian.main(["stop", "--state-dir", str(tmp_path), "--timeout", "1"]) == 0
    assert len(lock_calls) == 2
    assert closed == [73]
    assert lock_file.closed
    assert guardian._read_guardian_snapshot(tmp_path) is None
    assert not guardian._pid_path(tmp_path).exists()


def test_stop_refuses_pid_reuse_after_opening_pidfd(monkeypatch, tmp_path: Path) -> None:
    snapshot, signals, closed = fake_stop_process(monkeypatch, tmp_path)
    monkeypatch.setattr(guardian.LocalGuardianService, "_process_matches", staticmethod(lambda *args: False))
    assert guardian._stop_guardian(tmp_path, timeout=0.1) == 1
    assert signals == []
    assert closed == [73]
    assert guardian._read_guardian_snapshot(tmp_path) == snapshot


def test_stop_cleans_process_that_exits_during_identity_check(monkeypatch, tmp_path: Path) -> None:
    _, signals, closed = fake_stop_process(monkeypatch, tmp_path)
    polls = iter((False, True))
    monkeypatch.setattr(guardian, "_pidfd_exited", lambda *args: next(polls))
    monkeypatch.setattr(guardian.LocalGuardianService, "_process_matches", staticmethod(lambda *args: False))

    assert guardian._stop_guardian(tmp_path, timeout=0.1) == 0
    assert signals == []
    assert closed == [73]
    assert guardian._read_guardian_snapshot(tmp_path) is None
    assert not guardian._pid_path(tmp_path).exists()


def test_stop_refuses_identity_handoff_before_signal(monkeypatch, tmp_path: Path) -> None:
    previous, signals, closed = fake_stop_process(monkeypatch, tmp_path)
    polls = iter((False, True))
    poll_calls = []

    def exited(fd, timeout=0.0):
        poll_calls.append((fd, timeout))
        return next(polls)

    def opened(pid, flags):
        assert pid == previous.pid
        publish_identity(monkeypatch, tmp_path, start_time=100.0)
        return 73

    monkeypatch.setattr(guardian.os, "pidfd_open", opened)
    monkeypatch.setattr(guardian, "_pidfd_exited", exited)
    assert guardian._stop_guardian(tmp_path, timeout=0.1) == 1
    assert signals == []
    assert poll_calls == [(73, 0.0)]
    assert closed == [73]
    assert guardian._read_guardian_snapshot(tmp_path).start_time == 100.0


def test_stop_cannot_delete_successor_published_after_signal(monkeypatch, tmp_path: Path) -> None:
    _, signals, closed = fake_stop_process(monkeypatch, tmp_path)

    def signalled(fd, sig, info, flags):
        assert fd == 73
        signals.append((fd, sig))
        publish_identity(monkeypatch, tmp_path, start_time=100.0)

    monkeypatch.setattr(guardian.signal, "pidfd_send_signal", signalled)
    assert guardian._stop_guardian(tmp_path, timeout=0.1) == 0
    assert signals == [(73, signal.SIGTERM)]
    assert closed == [73]
    assert guardian._read_guardian_snapshot(tmp_path).start_time == 100.0


@pytest.mark.parametrize("failure", ("signal", "termination", "lock", "unsupported", "open", "overflow"))
def test_stop_failure_retains_identity_and_never_uses_pid_signal(
    monkeypatch, tmp_path: Path, failure: str,
) -> None:
    snapshot, signals, closed = fake_stop_process(monkeypatch, tmp_path)
    if failure == "signal":
        monkeypatch.setattr(guardian.signal, "pidfd_send_signal", lambda *args: (_ for _ in ()).throw(OSError()))
    elif failure == "termination":
        monkeypatch.setattr(guardian, "_pidfd_exited", lambda *args: False)
    elif failure == "lock":
        monkeypatch.setattr(guardian, "_acquire_guardian_lock", lambda state_dir: None)
    elif failure == "unsupported":
        monkeypatch.setattr(guardian.os, "pidfd_open", None)
    elif failure == "overflow":
        monkeypatch.setattr(guardian.os, "pidfd_open", lambda *args: (_ for _ in ()).throw(OverflowError()))
    else:
        monkeypatch.setattr(guardian.os, "pidfd_open", lambda *args: (_ for _ in ()).throw(OSError()))

    assert guardian._stop_guardian(tmp_path, timeout=0.01) == 1
    assert guardian._read_guardian_snapshot(tmp_path) == snapshot
    assert closed == ([] if failure in {"unsupported", "open", "overflow"} else [73])
    assert signals == ([(73, signal.SIGTERM)] if failure in {"termination", "lock"} else [])


def test_stop_does_not_delete_incomplete_publication_while_lock_is_held(monkeypatch, tmp_path: Path) -> None:
    path = guardian._identity_path(tmp_path)
    path.write_text('{"pid":', encoding="utf-8")
    monkeypatch.setattr(guardian, "_is_linux", lambda: True)
    monkeypatch.setattr(guardian, "_acquire_guardian_lock", lambda state_dir: None)
    assert guardian._stop_guardian(tmp_path, timeout=0.01) == 1
    assert path.read_text(encoding="utf-8") == '{"pid":'


@pytest.mark.parametrize("invalid_identity", ("malformed", "foreign"))
def test_stop_rejects_present_unverifiable_identity_with_available_lock(
    monkeypatch,
    tmp_path: Path,
    invalid_identity: str,
) -> None:
    path = guardian._identity_path(tmp_path)
    contents = '{"pid":'
    if invalid_identity == "foreign":
        publish_identity(monkeypatch, tmp_path)
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["state_dir"] = str(tmp_path / "foreign")
        contents = json.dumps(payload)
    path.write_text(contents, encoding="utf-8")
    guardian._pid_path(tmp_path).write_text("4321", encoding="utf-8")
    monkeypatch.setattr(guardian, "_is_linux", lambda: True)
    monkeypatch.setattr(guardian, "_acquire_guardian_lock", lambda state_dir: StringIO())

    assert guardian._stop_guardian(tmp_path, timeout=0.1) == 1
    assert path.read_text(encoding="utf-8") == contents
    assert guardian._pid_path(tmp_path).read_text(encoding="utf-8") == "4321"


def test_stop_rejects_unreadable_identity_content_with_available_lock(
    monkeypatch,
    tmp_path: Path,
) -> None:
    identity_path = guardian._identity_path(tmp_path)
    identity_contents = b'{"pid": 4321}'
    pid_path = guardian._pid_path(tmp_path)
    pid_contents = b"4321\n"
    identity_path.write_bytes(identity_contents)
    pid_path.write_bytes(pid_contents)

    class UnreadableIdentityPath:
        def read_text(self, **kwargs):
            raise PermissionError("identity is unreadable")

        def lstat(self):
            return identity_path.lstat()

    monkeypatch.setattr(guardian, "_is_linux", lambda: True)
    monkeypatch.setattr(
        guardian,
        "_identity_path",
        lambda state_dir: UnreadableIdentityPath(),
    )
    monkeypatch.setattr(guardian, "_acquire_guardian_lock", lambda state_dir: StringIO())

    assert guardian._stop_guardian(tmp_path, timeout=0.1) == 1
    assert identity_path.read_bytes() == identity_contents
    assert pid_path.read_bytes() == pid_contents


def test_stop_rejects_uninspectable_identity_path_with_available_lock(
    monkeypatch,
    tmp_path: Path,
) -> None:
    identity_path = guardian._identity_path(tmp_path)
    identity_contents = b'{"pid":'
    pid_path = guardian._pid_path(tmp_path)
    pid_contents = b"4321\n"
    identity_path.write_bytes(identity_contents)
    pid_path.write_bytes(pid_contents)

    class UninspectableIdentityPath:
        def read_text(self, **kwargs):
            return identity_path.read_text(**kwargs)

        def lstat(self):
            raise OSError("identity path cannot be inspected")

    monkeypatch.setattr(guardian, "_is_linux", lambda: True)
    monkeypatch.setattr(
        guardian,
        "_identity_path",
        lambda state_dir: UninspectableIdentityPath(),
    )
    monkeypatch.setattr(guardian, "_acquire_guardian_lock", lambda state_dir: StringIO())

    assert guardian._stop_guardian(tmp_path, timeout=0.1) == 1
    assert identity_path.read_bytes() == identity_contents
    assert pid_path.read_bytes() == pid_contents


@pytest.mark.parametrize("pid_residue", (False, True))
def test_stop_accepts_absent_identity_and_cleans_pid_residue(
    monkeypatch,
    tmp_path: Path,
    pid_residue: bool,
) -> None:
    if pid_residue:
        guardian._pid_path(tmp_path).write_text("4321", encoding="utf-8")
    lock_file = StringIO()
    monkeypatch.setattr(guardian, "_is_linux", lambda: True)
    monkeypatch.setattr(guardian, "_acquire_guardian_lock", lambda state_dir: lock_file)

    assert guardian._stop_guardian(tmp_path, timeout=0.1) == 0
    assert not guardian._identity_path(tmp_path).exists()
    assert not guardian._pid_path(tmp_path).exists()
    assert lock_file.closed


@pytest.mark.parametrize("identity_present", (False, True))
def test_non_linux_stop_distinguishes_absent_and_invalid_identity(
    monkeypatch,
    tmp_path: Path,
    identity_present: bool,
) -> None:
    contents = '{"pid":'
    if identity_present:
        guardian._identity_path(tmp_path).write_text(contents, encoding="utf-8")
    guardian._pid_path(tmp_path).write_text("4321", encoding="utf-8")
    monkeypatch.setattr(guardian, "_is_linux", lambda: False)

    expected_status = 1 if identity_present else 0
    assert guardian._stop_guardian(tmp_path, timeout=0.1) == expected_status
    assert guardian._identity_path(tmp_path).exists() is identity_present
    if identity_present:
        assert guardian._identity_path(tmp_path).read_text(encoding="utf-8") == contents
        assert guardian._pid_path(tmp_path).read_text(encoding="utf-8") == "4321"
    else:
        assert guardian._pid_path(tmp_path).read_text(encoding="utf-8") == "4321"


def test_stop_preserves_identity_published_while_waiting_for_lock(monkeypatch, tmp_path: Path) -> None:
    lock_attempts = 0
    published_snapshot = None
    clock = 0.0

    def sleep(interval: float) -> None:
        nonlocal clock
        clock += interval

    def acquire(state_dir: Path):
        nonlocal lock_attempts, published_snapshot
        lock_attempts += 1
        if lock_attempts == 1:
            published_snapshot = publish_identity(monkeypatch, state_dir)
            return None
        return StringIO()

    monkeypatch.setattr(guardian, "_is_linux", lambda: True)
    monkeypatch.setattr(guardian, "_acquire_guardian_lock", acquire)
    monkeypatch.setattr(
        guardian,
        "time",
        types.SimpleNamespace(monotonic=lambda: clock, sleep=sleep),
    )

    assert guardian._stop_guardian(tmp_path, timeout=0.1) == 1
    assert lock_attempts == 2
    assert guardian._read_guardian_snapshot(tmp_path) == published_snapshot


def test_stop_cleans_exited_snapshot_without_signalling_reused_pid(monkeypatch, tmp_path: Path) -> None:
    _, signals, closed = fake_stop_process(monkeypatch, tmp_path)
    monkeypatch.setattr(guardian.os, "pidfd_open", lambda *args: (_ for _ in ()).throw(ProcessLookupError()))
    assert guardian._stop_guardian(tmp_path, timeout=0.1) == 0
    assert signals == [] and closed == []
    assert guardian._read_guardian_snapshot(tmp_path) is None


def test_linux_unknown_start_identity_returns_zero_and_rejects_ownership(monkeypatch) -> None:
    class UnreadableProc:
        def __init__(self, value):
            pass

        def exists(self):
            return True

        def read_text(self, **kwargs):
            raise PermissionError("proc temporarily unreadable")

    monkeypatch.setattr(supervision, "Path", UnreadableProc)
    monkeypatch.setattr(supervision, "os", types.SimpleNamespace(name="posix"))
    monkeypatch.setattr(supervision, "is_linux_platform", lambda: True)
    assert supervision.current_process_start_time() == 0.0
    with pytest.raises(UnsupportedSupervisionError, match="process start identity is unavailable"):
        supervision._require_current_process_start_time()


def test_missing_linux_boot_time_never_falls_back_to_pid_only_liveness(monkeypatch) -> None:
    class ProcWithoutBootTime:
        def __init__(self, value):
            self.value = value

        def read_text(self, **kwargs):
            if self.value == "/proc/stat":
                return "cpu 0 0 0\n"
            return "123 (guardian) S " + "0 " * 18 + "100"

    monkeypatch.setattr(supervision, "Path", ProcWithoutBootTime)
    monkeypatch.setattr(supervision, "is_linux_platform", lambda: True)
    monkeypatch.setattr(supervision, "os", types.SimpleNamespace(
        name="posix", sysconf_names={"SC_CLK_TCK": 2}, sysconf=lambda key: 100,
        kill=lambda *args: pytest.fail("missing Linux start identity cannot use PID liveness"),
    ))
    assert supervision.LocalGuardianService._process_matches(123, 1000.0) is False


@pytest.mark.parametrize("owner", ("coordinator", "recovery", "daemon"))
def test_unknown_start_identity_cannot_publish_supervision_ownership(monkeypatch, tmp_path: Path, owner: str) -> None:
    monkeypatch.setattr(supervision, "current_process_start_time", lambda: 0.0)
    monkeypatch.setattr(guardian, "current_process_start_time", lambda: 0.0)
    monkeypatch.setattr(
        supervision, "GuardianJournal",
        lambda *args, **kwargs: pytest.fail("unknown ownership must be rejected before opening the journal"),
    )
    with pytest.raises((UnsupportedSupervisionError, RuntimeError), match="process start identity is unavailable"):
        if owner == "coordinator":
            supervision.SupervisionCoordinator(
                policy=SupervisionPolicy(enabled=True, state_dir=tmp_path),
                batch_id="unknown-owner", remote_base_dir="/tmp/wirestride",
            )
        elif owner == "recovery":
            supervision.LocalGuardianService(tmp_path, _strict_clock=False, _lease_renewal_enabled=False)
        else:
            guardian._write_guardian_identity(tmp_path)
    assert not guardian._identity_path(tmp_path).exists()
    assert not guardian._pid_path(tmp_path).exists()


def _reject_guardian_state_creation(monkeypatch) -> None:
    monkeypatch.setattr(
        guardian,
        "GuardianJournal",
        lambda *args, **kwargs: pytest.fail("unknown ownership must be rejected before opening the journal"),
    )
    monkeypatch.setattr(
        guardian,
        "_acquire_guardian_lock",
        lambda *args, **kwargs: pytest.fail("unknown ownership must be rejected before acquiring the lock"),
    )
    monkeypatch.setattr(
        guardian,
        "subprocess",
        types.SimpleNamespace(
            **{
                **vars(subprocess),
                "Popen": lambda *args, **kwargs: pytest.fail(
                    "unknown ownership must be rejected before spawning"
                ),
            }
        ),
    )


def _assert_no_guardian_artifacts(state_dir: Path) -> None:
    assert not state_dir.exists()
    assert not (state_dir / "guardian.sqlite3").exists()
    assert not guardian._identity_path(state_dir).exists()
    assert not guardian._pid_path(state_dir).exists()


def test_ensure_guardian_rejects_unknown_identity_before_state_creation(
    monkeypatch,
    tmp_path: Path,
) -> None:
    state_dir = tmp_path / "guardian"
    monkeypatch.setattr(guardian, "_is_linux", lambda: True)
    monkeypatch.setattr(supervision, "current_process_start_time", lambda: 0.0)
    _reject_guardian_state_creation(monkeypatch)

    result = guardian.ensure_guardian_running(
        SupervisionPolicy(enabled=True, state_dir=state_dir, auto_start_guardian=True),
    )

    assert result == guardian.GuardianStartResult(
        running=False,
        warnings=(
            "local guardian cannot establish ownership because Linux process start identity is unavailable",
        ),
    )
    _assert_no_guardian_artifacts(state_dir)


@pytest.mark.parametrize("daemonize", (False, True))
def test_guardian_start_rejects_unknown_identity_before_state_creation(
    monkeypatch,
    tmp_path: Path,
    capsys,
    daemonize: bool,
) -> None:
    state_dir = tmp_path / "guardian"
    monkeypatch.setattr(guardian, "_is_linux", lambda: True)
    monkeypatch.setattr(supervision, "current_process_start_time", lambda: 0.0)
    _reject_guardian_state_creation(monkeypatch)
    args = ["start", "--state-dir", str(state_dir)]
    if daemonize:
        args.append("--daemonize")

    assert guardian.main(args) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "wirestride guardian start requires a verified Linux process start identity\n"
    _assert_no_guardian_artifacts(state_dir)


def test_guardian_recover_rejects_unknown_identity_before_state_creation(
    monkeypatch,
    tmp_path: Path,
    capsys,
) -> None:
    state_dir = tmp_path / "guardian"
    monkeypatch.setattr(guardian, "_is_linux", lambda: True)
    monkeypatch.setattr(supervision, "current_process_start_time", lambda: 0.0)
    _reject_guardian_state_creation(monkeypatch)

    assert guardian.main(["recover", "--state-dir", str(state_dir)]) == 1

    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == "wirestride guardian recovery failed (Exception)\n"
    _assert_no_guardian_artifacts(state_dir)


def wait_for_identity(state_dir: Path, process: subprocess.Popen):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        assert process.poll() is None, "guardian exited before publishing its identity"
        snapshot = guardian._read_guardian_snapshot(state_dir)
        if snapshot is not None and snapshot.pid == process.pid:
            return snapshot
        time.sleep(0.01)
    pytest.fail("guardian identity did not become reachable")


@pytest.mark.skipif(sys.platform != "linux", reason="real Linux pidfd/flock lifecycle")
def test_real_guardian_stop_returns_after_exit_and_allows_immediate_restart(tmp_path: Path) -> None:
    identities = []
    for _ in range(2):
        with subprocess.Popen([
            sys.executable, "-m", "wirestride.guardian", "start",
            "--state-dir", str(tmp_path), "--interval", "0.05",
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as process:
            try:
                identities.append(wait_for_identity(tmp_path, process))
                assert guardian.main(["stop", "--state-dir", str(tmp_path), "--timeout", "3"]) == 0
                assert process.wait(timeout=1) == -signal.SIGTERM
                assert guardian._read_guardian_snapshot(tmp_path) is None
                lock = guardian._acquire_guardian_lock(tmp_path)
                assert lock is not None
                lock.close()
            finally:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=5)
    assert identities[0].process_identity != identities[1].process_identity


@pytest.mark.skipif(sys.platform != "linux", reason="real Linux pidfd/flock lifecycle")
def test_real_guardian_stop_reports_ignored_termination_without_removing_identity(tmp_path: Path) -> None:
    script = (
        "import signal, sys; from pathlib import Path; from wirestride import guardian; "
        "state=Path(sys.argv[1]); lock=guardian._acquire_guardian_lock(state); "
        "signal.signal(signal.SIGTERM, signal.SIG_IGN); guardian._write_guardian_identity(state); "
        "signal.pause()"
    )
    with subprocess.Popen([sys.executable, "-c", script, str(tmp_path)]) as process:
        try:
            identity = wait_for_identity(tmp_path, process)
            assert guardian.main(["stop", "--state-dir", str(tmp_path), "--timeout", "0.05"]) == 1
            assert process.poll() is None
            assert guardian._read_guardian_snapshot(tmp_path) == identity
        finally:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)


@pytest.mark.skipif(sys.platform != "linux", reason="real Linux pidfd/flock lifecycle")
def test_real_stop_handoff_preserves_new_guardian_identity(monkeypatch, tmp_path: Path) -> None:
    processes = []
    original_finish = guardian._finish_guardian_stop

    def start():
        process = subprocess.Popen([
            sys.executable, "-m", "wirestride.guardian", "start", "--state-dir", str(tmp_path),
        ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        processes.append(process)
        return wait_for_identity(tmp_path, process)

    def finish_after_handoff(state_dir, snapshot, deadline):
        assert processes[0].wait(timeout=1) == -signal.SIGTERM
        successor = start()
        assert successor != snapshot
        return original_finish(state_dir, snapshot, time.monotonic() + 0.05)

    try:
        original = start()
        monkeypatch.setattr(guardian, "_finish_guardian_stop", finish_after_handoff)
        assert guardian._stop_guardian(tmp_path, timeout=3.0) == 1
        successor = guardian._read_guardian_snapshot(tmp_path)
        assert successor is not None and successor != original
        assert processes[1].poll() is None
    finally:
        for process in processes:
            if process.poll() is None:
                process.kill()
            process.wait(timeout=5)
            if process.stderr is not None:
                process.stderr.close()
