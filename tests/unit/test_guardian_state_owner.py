from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

import wirestride.guardian as guardian_module
from wirestride import SupervisionPolicy
from wirestride.supervision import GuardianJournal, LocalGuardianService, parse_proc_stat_fields


def _mock_owner(monkeypatch, path: Path, *, uid: int) -> None:
    original_lstat = Path.lstat

    def lstat(candidate: Path, *args, **kwargs):
        status = original_lstat(candidate, *args, **kwargs)
        return SimpleNamespace(
            st_mode=status.st_mode & ~0o022,
            st_uid=uid if candidate.absolute() == path.absolute() else 0,
            st_nlink=status.st_nlink,
        )

    monkeypatch.setattr(Path, "lstat", lstat)
    monkeypatch.setattr(GuardianJournal, "_effective_uid", staticmethod(lambda: 0))


@pytest.mark.parametrize("location", ["state", "parent", "identity", "database", "lock", "wal"])
def test_guardian_rejects_foreign_owner_before_any_state_mutation(monkeypatch, tmp_path, location) -> None:
    parent = tmp_path / "parent"
    state_dir = parent / "state"
    state_dir.mkdir(parents=True)
    filenames = {
        "identity": "guardian.identity.json",
        "database": "guardian.sqlite3",
        "lock": "guardian.lock",
        "wal": "guardian.sqlite3-wal",
    }
    foreign_path = state_dir if location == "state" else parent
    if location in filenames:
        foreign_path = state_dir / filenames[location]
        foreign_path.write_text("retained", encoding="utf-8")
    _mock_owner(monkeypatch, foreign_path, uid=12345)
    monkeypatch.setattr(os, "chmod", lambda *args: pytest.fail("must reject before chmod"))
    monkeypatch.setattr(GuardianJournal, "_initialize", lambda self: pytest.fail("must reject before SQLite"))

    with pytest.raises(PermissionError, match="untrusted owner"):
        GuardianJournal(state_dir)


def test_guardian_rejects_foreign_parent_before_creating_missing_state(monkeypatch, tmp_path) -> None:
    _mock_owner(monkeypatch, tmp_path, uid=12345)
    state_dir = tmp_path / "new" / "nested"

    with pytest.raises(PermissionError, match="untrusted owner"):
        GuardianJournal(state_dir)

    assert not (tmp_path / "new").exists()


@pytest.mark.parametrize("command", ["start", "stop", "status", "recover", "ensure"])
def test_guardian_entry_points_validate_owner_before_access(monkeypatch, tmp_path, command) -> None:
    _mock_owner(monkeypatch, tmp_path, uid=12345)
    monkeypatch.setattr(guardian_module, "_is_linux", lambda: True)
    monkeypatch.setattr(guardian_module, "_require_current_process_start_time", lambda: 123.0)
    monkeypatch.setattr(GuardianJournal, "_initialize", lambda self: pytest.fail("must not open SQLite"))
    monkeypatch.setattr(guardian_module, "_read_guardian_snapshot", lambda *args: pytest.fail("must not read identity"))
    monkeypatch.setattr(guardian_module, "_acquire_guardian_lock", lambda *args: pytest.fail("must not open lock"))
    monkeypatch.setattr(guardian_module, "_stop_guardian", lambda *args, **kwargs: pytest.fail("must not signal"))
    if command == "ensure":
        result = guardian_module.ensure_guardian_running(SupervisionPolicy(enabled=True, state_dir=tmp_path))
        assert result.running is False
        assert "untrusted owner" in result.warnings[0]
    elif command == "recover":
        assert guardian_module.main([command, "--state-dir", str(tmp_path)]) == 1
    else:
        with pytest.raises(PermissionError, match="untrusted owner"):
            guardian_module.main([command, "--state-dir", str(tmp_path)])


@pytest.mark.skipif(os.name == "nt", reason="POSIX filesystem permission semantics")
@pytest.mark.parametrize("location", ["state", "parent", "identity"])
def test_guardian_rejects_other_writable_state_without_tightening_it(tmp_path, location) -> None:
    parent = tmp_path / "parent"
    state_dir = parent / "state"
    state_dir.mkdir(parents=True)
    unsafe_path = state_dir if location == "state" else parent
    if location == "identity":
        unsafe_path = state_dir / "guardian.identity.json"
        unsafe_path.write_text("retained", encoding="utf-8")
    unsafe_path.chmod(0o777 if unsafe_path.is_dir() else 0o666)
    before = unsafe_path.stat().st_mode

    with pytest.raises(PermissionError, match="writable by another user"):
        GuardianJournal(state_dir)

    assert unsafe_path.stat().st_mode == before
    assert not (state_dir / "guardian.sqlite3").exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX filesystem permission semantics")
def test_guardian_accepts_trusted_sticky_parent_and_creates_private_nested_state(tmp_path) -> None:
    tmp_path.chmod(0o1777)
    state_dir = tmp_path / "nested" / "state"
    previous_umask = os.umask(0)
    try:
        journal = GuardianJournal(state_dir)
    finally:
        os.umask(previous_umask)

    assert stat.S_IMODE(state_dir.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(state_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(journal.db_path.stat().st_mode) == 0o600
    GuardianJournal(state_dir)


@pytest.mark.skipif(os.name == "nt", reason="POSIX filesystem link semantics")
@pytest.mark.parametrize("kind", ["symlink", "hardlink", "directory"])
def test_guardian_rejects_unsafe_control_file_before_chmod_or_sqlite(tmp_path, kind) -> None:
    state_dir = tmp_path / "state"
    state_dir.mkdir(mode=0o755)
    identity_path = state_dir / "guardian.identity.json"
    target = tmp_path / "retained"
    target.write_text("retained", encoding="utf-8")
    if kind == "symlink":
        identity_path.symlink_to(target)
    elif kind == "hardlink":
        os.link(target, identity_path)
    else:
        identity_path.mkdir()
    before_mode = state_dir.stat().st_mode
    with pytest.raises(PermissionError):
        GuardianJournal(state_dir)

    assert state_dir.stat().st_mode == before_mode
    assert target.read_text(encoding="utf-8") == "retained"
    assert not (state_dir / "guardian.sqlite3").exists()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux guardian locks")
@pytest.mark.parametrize("umask", [0o000, 0o002])
def test_guardian_lock_is_private_with_permissive_umask(tmp_path, umask) -> None:
    GuardianJournal(tmp_path)
    previous_umask = os.umask(umask)
    lock = None
    try:
        lock = guardian_module._acquire_guardian_lock(tmp_path)
        assert lock is not None
        GuardianJournal(tmp_path)
        assert stat.S_IMODE((tmp_path / "guardian.lock").stat().st_mode) == 0o600
    finally:
        os.umask(previous_umask)
        if lock is not None:
            lock.close()


@pytest.mark.root_watchdog
@pytest.mark.parametrize("location", ["state", "parent", "identity"])
def test_root_guardian_rejects_foreign_state_without_signaling_sentinel(tmp_path, location) -> None:
    parent = tmp_path / "parent"
    state_dir = parent / "state"
    state_dir.mkdir(parents=True)
    sentinel = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        fields = parse_proc_stat_fields(Path(f"/proc/{sentinel.pid}/stat").read_text(encoding="utf-8"))
        boot_time = next(
            float(line.split()[1])
            for line in Path("/proc/stat").read_text(encoding="utf-8").splitlines()
            if line.startswith("btime ")
        )
        start_time = boot_time + int(fields[19]) / float(os.sysconf("SC_CLK_TCK"))
        identity_path = state_dir / "guardian.identity.json"
        forged_identity = json.dumps({
            "pid": sentinel.pid,
            "start_time": start_time,
            "state_dir": str(state_dir.resolve()),
        })
        identity_path.write_text(forged_identity, encoding="utf-8")
        assert guardian_module._read_guardian_identity(state_dir) == (sentinel.pid, start_time)
        assert LocalGuardianService._process_matches(sentinel.pid, start_time)
        foreign_path = {"state": state_dir, "parent": parent, "identity": identity_path}[location]
        os.chown(foreign_path, 12345, 12345)
        watched_paths = (parent, state_dir, identity_path)
        before = {
            path: (path.stat().st_mode, path.stat().st_uid, path.stat().st_gid, path.stat().st_mtime_ns)
            for path in watched_paths
        }

        with pytest.raises(PermissionError, match="untrusted owner"):
            guardian_module.main(["stop", "--state-dir", str(state_dir), "--timeout", "0.1"])

        assert sentinel.poll() is None
        assert LocalGuardianService._process_matches(sentinel.pid, start_time)
        assert identity_path.read_text(encoding="utf-8") == forged_identity
        assert set(state_dir.iterdir()) == {identity_path}
        assert {
            path: (path.stat().st_mode, path.stat().st_uid, path.stat().st_gid, path.stat().st_mtime_ns)
            for path in watched_paths
        } == before
    finally:
        sentinel.terminate()
        sentinel.wait(timeout=5)
