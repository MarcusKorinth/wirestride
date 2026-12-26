import errno
import os
import stat
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest

import wirestride.session as session_module
from wirestride import (
    ArtifactLimits,
    ArtifactSpec,
    AuthSpec,
    HopSpec,
    InteractionSpec,
    InteractionStep,
    InteractiveLaunchError,
    RemoteCommandError,
    RemoteSession,
    ResourceLimitError,
    ResumeContextError,
    RouteSpec,
    TransferLimits,
)


class FakeExecChannel:
    def __init__(self, *, stdout_chunks: list[bytes], stderr_chunks: list[bytes], exit_code: int) -> None:
        self.stdout_chunks = list(stdout_chunks)
        self.stderr_chunks = list(stderr_chunks)
        self.exit_code = exit_code
        self.closed = False
        self.never_exit = False

    def recv_ready(self) -> bool:
        return bool(self.stdout_chunks)

    def recv_stderr_ready(self) -> bool:
        return bool(self.stderr_chunks)

    def recv(self, size: int) -> bytes:
        del size
        return self.stdout_chunks.pop(0)

    def recv_stderr(self, size: int) -> bytes:
        del size
        return self.stderr_chunks.pop(0)

    def exit_status_ready(self) -> bool:
        if self.never_exit:
            return False
        return not self.stdout_chunks and not self.stderr_chunks

    def recv_exit_status(self) -> int:
        return self.exit_code

    def close(self) -> None:
        self.closed = True


class FakeExecStream:
    def __init__(self, channel: FakeExecChannel) -> None:
        self.channel = channel

    def read(self) -> bytes:
        raise AssertionError("RemoteSession.exec() should drain the channel directly")


class FakeStdin:
    def __init__(self) -> None:
        self.writes: list[bytes] = []
        self.closed = False
        self.flushed = False

    def write(self, payload: bytes) -> None:
        self.writes.append(payload)

    def flush(self) -> None:
        self.flushed = True

    def close(self) -> None:
        self.closed = True


class FakeExecClient:
    def __init__(self, channel: FakeExecChannel) -> None:
        self.channel = channel
        self.stdin = FakeStdin()

    def exec_command(self, command: str, timeout=None, get_pty: bool = False, environment=None):
        del command, timeout, get_pty, environment
        return self.stdin, FakeExecStream(self.channel), FakeExecStream(self.channel)


class FakeInteractiveChannel:
    def __init__(
        self,
        *,
        initial_stdout: list[bytes] | None = None,
        initial_stderr: list[bytes] | None = None,
        after_send: list[tuple[list[bytes], list[bytes]]] | None = None,
        after_shutdown: tuple[list[bytes], list[bytes]] | None = None,
        exit_code: int = 0,
        never_exit: bool = False,
    ) -> None:
        self.stdout_chunks = list(initial_stdout or [])
        self.stderr_chunks = list(initial_stderr or [])
        self.after_send = list(after_send or [])
        self.after_shutdown = after_shutdown
        self.exit_code = exit_code
        self.never_exit = never_exit
        self.closed = False
        self.stdin_closed = False
        self.sent_payloads: list[bytes] = []
        self.command = None
        self.pty_requested = False
        self.exit_ready = not self.after_send and not self.never_exit

    def get_pty(self) -> None:
        self.pty_requested = True

    def exec_command(self, command: str) -> None:
        self.command = command

    def recv_ready(self) -> bool:
        return bool(self.stdout_chunks)

    def recv_stderr_ready(self) -> bool:
        return bool(self.stderr_chunks)

    def recv(self, size: int) -> bytes:
        del size
        return self.stdout_chunks.pop(0)

    def recv_stderr(self, size: int) -> bytes:
        del size
        return self.stderr_chunks.pop(0)

    def sendall(self, payload) -> None:
        if isinstance(payload, str):
            payload = payload.encode("utf-8")
        self.sent_payloads.append(payload)
        if self.after_send:
            stdout_chunks, stderr_chunks = self.after_send.pop(0)
            self.stdout_chunks.extend(stdout_chunks)
            self.stderr_chunks.extend(stderr_chunks)
        if not self.after_send and not self.never_exit:
            self.exit_ready = True

    def shutdown_write(self) -> None:
        self.stdin_closed = True
        if self.after_shutdown is not None:
            stdout_chunks, stderr_chunks = self.after_shutdown
            self.stdout_chunks.extend(stdout_chunks)
            self.stderr_chunks.extend(stderr_chunks)
            self.after_shutdown = None
            self.never_exit = False
            self.exit_ready = True

    def exit_status_ready(self) -> bool:
        if self.never_exit:
            return False
        return self.exit_ready and not self.stdout_chunks and not self.stderr_chunks

    def recv_exit_status(self) -> int:
        return self.exit_code

    def close(self) -> None:
        self.closed = True


class FakeInteractiveTransport:
    def __init__(self, channel: FakeInteractiveChannel) -> None:
        self.channel = channel

    def open_session(self) -> FakeInteractiveChannel:
        return self.channel


class FailingInteractiveTransport:
    def __init__(self, exc: Exception) -> None:
        self.exc = exc

    def open_session(self):
        raise self.exc


class FakeInteractiveClient:
    def __init__(self, channel_or_transport) -> None:
        if hasattr(channel_or_transport, "open_session"):
            self.transport = channel_or_transport
        else:
            self.transport = FakeInteractiveTransport(channel_or_transport)

    def get_transport(self):
        return self.transport


class DisconnectedInteractiveClient:
    def get_transport(self):
        return None


class FakeSftpChannel:
    def __init__(self) -> None:
        self.timeout = None

    def settimeout(self, timeout) -> None:
        self.timeout = timeout


class FakeRemoteFile:
    def __init__(self, files: dict[str, bytes], path: str, mode: str, events: list[tuple]) -> None:
        self.files = files
        self.path = path
        self.mode = mode
        self.events = events
        self.writes: list[bytes] = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        if "w" in self.mode:
            self.files[self.path] = b"".join(self.writes)

    def read(self, size: int | None = None) -> bytes:
        offset = getattr(self, "offset", 0)
        payload = self.files[self.path][offset:]
        if size is None:
            self.offset = offset + len(payload)
            return payload
        chunk = payload[:size]
        self.offset = offset + len(chunk)
        return chunk

    def seek(self, offset: int) -> None:
        self.events.append(("seek", self.path, offset))
        self.offset = offset

    def write(self, payload: bytes) -> None:
        self.events.append(("write", self.path, payload))
        self.writes.append(payload)


class FakeSftp:
    def __init__(self, files: dict[str, bytes]) -> None:
        self.files = files
        self.stat_sizes: dict[str, int] = {}
        self.symlinks: set[str] = set()
        self.channel = FakeSftpChannel()
        self.chmods: list[tuple[str, int]] = []
        self.events: list[tuple] = []
        self.gets: list[tuple[str, str]] = []
        self.on_get = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        return None

    def get_channel(self) -> FakeSftpChannel:
        return self.channel

    def file(self, path: str, mode: str) -> FakeRemoteFile:
        return FakeRemoteFile(self.files, path, mode, self.events)

    def chmod(self, path: str, mode: int) -> None:
        self.events.append(("chmod", path, mode))
        self.chmods.append((path, mode))

    def stat(self, path: str):
        return SimpleNamespace(st_size=self.stat_sizes.get(path, len(self.files[path])))

    def lstat(self, path: str):
        mode = stat.S_IFLNK | 0o777 if path in self.symlinks else stat.S_IFREG | 0o600
        return SimpleNamespace(st_mode=mode, st_size=self.stat_sizes.get(path, len(self.files[path])))

    def get(self, remote_path: str, local_path: str) -> None:
        self.gets.append((remote_path, local_path))
        Path(local_path).write_bytes(self.files[remote_path])
        if self.on_get is not None:
            self.on_get(remote_path, Path(local_path))


class FakeSftpClient:
    def __init__(self) -> None:
        self.files = {"/remote/read.txt": b"hello"}
        self.sftp = FakeSftp(self.files)

    def open_sftp(self) -> FakeSftp:
        return self.sftp


class FakeSessionConnectedRoute:
    def __init__(self, client) -> None:
        self.route = RouteSpec(hops=(HopSpec(host="target", user="hopper", auth=AuthSpec()),))
        self.target_client = client
        self.closed = False

    def close(self) -> None:
        self.closed = True


def fake_artifact_download(size: int = 1):
    def download(remote_path: str, local_path: Path) -> Path:
        del remote_path
        local_path.write_bytes(b"x" * size)
        return local_path

    return download


def test_remote_session_mkdir_uses_private_umask_and_quotes_path(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    session = RemoteSession(FakeSessionConnectedRoute(object()))
    observed_calls: list[tuple[str, dict[str, object]]] = []

    def fake_exec(command: str, **kwargs: object) -> None:
        observed_calls.append((command, kwargs))

    monkeypatch.setattr(session, "exec", fake_exec)

    session.mkdir("/tmp/new base", timeout=7.0)

    assert observed_calls == [
        (
            "umask 077; mkdir -p -- '/tmp/new base'",
            {"check": True, "timeout": 7.0},
        )
    ]


def test_remote_session_sftp_helpers_apply_limits_and_timeouts(tmp_path: Path) -> None:
    client = FakeSftpClient()
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, transfer_idle_timeout=7.0)

    assert session.target_user == "hopper"
    assert session.read_text("/remote/read.txt") == "hello"
    with pytest.raises(ResourceLimitError):
        session.read_text("/remote/read.txt", max_bytes=4)

    session.upload_text("/remote/write.txt", "payload", mode=0o600)
    downloaded = session.download("/remote/read.txt", tmp_path / "read.txt")
    session.close()

    assert client.files["/remote/write.txt"] == b"payload"
    assert client.sftp.chmods == [("/remote/write.txt", 0o600)]
    assert client.sftp.events[:2] == [
        ("chmod", "/remote/write.txt", 0o600),
        ("write", "/remote/write.txt", b"payload"),
    ]
    assert len(client.sftp.gets) == 1
    remote_path, staged_path = client.sftp.gets[0]
    assert remote_path == "/remote/read.txt"
    assert Path(staged_path).parent == tmp_path
    assert Path(staged_path).name.startswith(".wirestride-download-")
    assert not Path(staged_path).exists()
    assert (tmp_path / "read.txt").read_bytes() == b"hello"
    assert client.sftp.channel.timeout == 7.0
    assert downloaded == tmp_path / "read.txt"
    assert connected.closed is True


def test_download_replaces_long_destination_through_short_private_stage(tmp_path: Path) -> None:
    client = FakeSftpClient()
    session = RemoteSession(FakeSessionConnectedRoute(client))
    destination = tmp_path / ("c" * 225 + ".pcap")
    destination.write_bytes(b"previous")

    def observe_stage(remote_path: str, staged_path: Path) -> None:
        assert staged_path.parent == destination.parent
        assert len(staged_path.name) < len(destination.name)
        assert destination.read_bytes() == b"previous"
        if os.name == "posix":
            assert stat.S_IMODE(staged_path.stat().st_mode) & 0o077 == 0

    client.sftp.on_get = observe_stage
    assert session.download("/remote/read.txt", destination) == destination
    assert destination.read_bytes() == b"hello"
    assert list(tmp_path.iterdir()) == [destination]


def test_download_stage_collision_preserves_existing_file_and_target_name(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    session = RemoteSession(FakeSessionConnectedRoute(client))
    destination = tmp_path / ".wirestride-download-second.tmp"
    collision = tmp_path / ".wirestride-download-first.part"
    collision.write_bytes(b"unrelated")
    monkeypatch.setattr(tempfile, "_get_candidate_names", lambda: iter(("first", "second")))

    def observe_stage(remote_path: str, staged_path: Path) -> None:
        assert staged_path == tmp_path / ".wirestride-download-second.part"
        assert not destination.exists()

    client.sftp.on_get = observe_stage
    assert session.download("/remote/read.txt", destination) == destination
    assert collision.read_bytes() == b"unrelated"
    assert destination.read_bytes() == b"hello"
    assert set(tmp_path.iterdir()) == {destination, collision}


def test_download_enforces_session_artifact_file_limit(tmp_path: Path) -> None:
    client = FakeSftpClient()
    client.files["/remote/big.bin"] = b"123456"
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, artifact_limits=ArtifactLimits(max_file_bytes=5))

    with pytest.raises(ResourceLimitError, match="max_bytes=5"):
        session.download("/remote/big.bin", tmp_path / "big.bin")


def test_download_throttles_sftp_reads_with_fake_clock(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    client.files["/remote/slow.bin"] = b"abcdefghijkl"
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, transfer_idle_timeout=7.0)
    clock = {"now": 0.0}
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock["now"] += seconds

    monkeypatch.setattr(session_module, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(session_module, "sleep", fake_sleep)

    downloaded = session.download(
        "/remote/slow.bin",
        tmp_path / "slow.bin",
        transfer_limits=TransferLimits(max_bytes_per_second=4),
    )

    assert downloaded == tmp_path / "slow.bin"
    assert downloaded.read_bytes() == b"abcdefghijkl"
    assert client.sftp.gets == []
    assert client.sftp.channel.timeout == 7.0
    assert sleeps == pytest.approx([1.0, 1.0, 1.0])
    assert clock["now"] == pytest.approx(3.0)


def test_download_skips_pacing_sleep_when_link_slower_than_cap(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    # On a link slower than the configured cap each read already takes longer
    # than its pacing budget, so ``delay`` is non-positive and the throttle
    # sleep is skipped -- the transfer proceeds at the link's own rate. This is
    # the pacing feature's primary production case; assert the download still
    # completes with correct bytes and that no sleep is issued.
    client = FakeSftpClient()
    client.files["/remote/slow-link.bin"] = b"abcdefghijkl"
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, transfer_idle_timeout=7.0)
    clock = {"now": 0.0}
    sleeps: list[float] = []

    class SlowLinkRemoteFile(FakeRemoteFile):
        def read(self, size: int | None = None) -> bytes:
            # Each 4-byte read costs 2.0s while the pacing budget is only 1.0s.
            clock["now"] += 2.0
            return super().read(size)

    class SlowLinkSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            return SlowLinkRemoteFile(self.files, path, mode, self.events)

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock["now"] += seconds

    client.sftp = SlowLinkSftp(client.files)
    monkeypatch.setattr(session_module, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(session_module, "sleep", fake_sleep)

    downloaded = session.download(
        "/remote/slow-link.bin",
        tmp_path / "slow-link.bin",
        transfer_limits=TransferLimits(max_bytes_per_second=4),
    )

    assert downloaded.read_bytes() == b"abcdefghijkl"
    assert client.sftp.gets == []
    assert sleeps == []


def test_download_does_not_bank_unbounded_pacing_credit_after_stall(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    client.files["/remote/stalled-link.bin"] = b"abcdefghijkl"
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    clock = {"now": 0.0}
    sleeps: list[float] = []
    read_started_at: list[float] = []

    class StalledThenFastRemoteFile(FakeRemoteFile):
        def read(self, size: int | None = None) -> bytes:
            read_started_at.append(clock["now"])
            chunk = super().read(size)
            if len(read_started_at) == 1:
                clock["now"] += 20.0
            return chunk

    class StalledThenFastSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            return StalledThenFastRemoteFile(self.files, path, mode, self.events)

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock["now"] += seconds

    client.sftp = StalledThenFastSftp(client.files)
    monkeypatch.setattr(session_module, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(session_module, "sleep", fake_sleep)

    downloaded = session.download(
        "/remote/stalled-link.bin",
        tmp_path / "stalled-link.bin",
        transfer_limits=TransferLimits(max_bytes_per_second=4),
    )

    assert downloaded.read_bytes() == b"abcdefghijkl"
    assert sleeps == pytest.approx([1.0, 1.0])
    assert read_started_at[:3] == pytest.approx([0.0, 20.0, 21.0])


def test_download_does_not_bank_pacing_credit_after_local_write_stall(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    files = {"/remote/write-stall.bin": b"abcdefghijkl"}
    sftp = FakeSftp(files)
    clock = {"now": 0.0}
    sleeps: list[float] = []

    class StalledThenFastWriter:
        def __init__(self) -> None:
            self.chunks: list[bytes] = []

        def write(self, chunk: bytes) -> None:
            self.chunks.append(chunk)
            if len(self.chunks) == 1:
                clock["now"] += 20.0

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock["now"] += seconds

    writer = StalledThenFastWriter()
    monkeypatch.setattr(session_module, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(session_module, "sleep", fake_sleep)

    RemoteSession._download_file_throttled(
        sftp,
        "/remote/write-stall.bin",
        writer,
        max_bytes=None,
        expected_size=len(files["/remote/write-stall.bin"]),
        transfer_limits=TransferLimits(max_bytes_per_second=4),
    )

    assert b"".join(writer.chunks) == b"abcdefghijkl"
    assert sleeps == pytest.approx([1.0, 1.0])
    assert clock["now"] == pytest.approx(22.0)


def test_download_uses_session_transfer_limits_by_default(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    client.files["/remote/session-slow.bin"] = b"abcdefgh"
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(
        connected,
        transfer_limits=TransferLimits(max_bytes_per_second=4),
    )
    clock = {"now": 0.0}
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock["now"] += seconds

    monkeypatch.setattr(session_module, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(session_module, "sleep", fake_sleep)

    downloaded = session.download("/remote/session-slow.bin", tmp_path / "session-slow.bin")

    assert downloaded.read_bytes() == b"abcdefgh"
    assert client.sftp.gets == []
    assert sleeps == pytest.approx([1.0, 1.0])


def test_download_uses_larger_sequential_chunks_for_high_bandwidth_caps(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    client.files["/remote/high-cap.bin"] = b"x" * (session_module._DEFAULT_DOWNLOAD_CHUNK_BYTES + 1)
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    clock = {"now": 0.0}
    read_sizes: list[int | None] = []

    class RecordingRemoteFile(FakeRemoteFile):
        def read(self, size: int | None = None) -> bytes:
            read_sizes.append(size)
            return super().read(size)

        def readv(
            self,
            chunks: list[tuple[int, int]],
            max_concurrent_prefetch_requests: int | None = None,
        ):
            del chunks, max_concurrent_prefetch_requests
            raise AssertionError("paced downloads must not prefetch mutable files")

    class RecordingSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            return RecordingRemoteFile(self.files, path, mode, self.events)

    def fake_sleep(seconds: float) -> None:
        clock["now"] += seconds

    client.sftp = RecordingSftp(client.files)
    monkeypatch.setattr(session_module, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(session_module, "sleep", fake_sleep)

    session.download(
        "/remote/high-cap.bin",
        tmp_path / "high-cap.bin",
        transfer_limits=TransferLimits(max_bytes_per_second=session_module._DEFAULT_DOWNLOAD_CHUNK_BYTES * 4),
    )

    assert read_sizes == [
        session_module._DEFAULT_DOWNLOAD_CHUNK_BYTES,
        1,
        session_module._DEFAULT_DOWNLOAD_CHUNK_BYTES,
    ]


def test_throttled_download_stops_at_observed_eof_when_file_shrinks_after_stat(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    remote_path = "/remote/shrunk.bin"
    actual_payload = b"x" * (100 * 1024)
    client.files[remote_path] = actual_payload
    read_sizes: list[int | None] = []

    class ShrunkRemoteFile(FakeRemoteFile):
        def read(self, size: int | None = None) -> bytes:
            read_sizes.append(size)
            return super().read(size)

        def readv(
            self,
            chunks: list[tuple[int, int]],
            max_concurrent_prefetch_requests: int | None = None,
        ):
            del chunks, max_concurrent_prefetch_requests
            raise AssertionError("stale stat sizes must not enter Paramiko readv prefetch")

    class ShrunkSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            return ShrunkRemoteFile(self.files, path, mode, self.events)

    client.sftp = ShrunkSftp(client.files)
    client.sftp.stat_sizes[remote_path] = session_module._DEFAULT_DOWNLOAD_CHUNK_BYTES * 2
    session = RemoteSession(FakeSessionConnectedRoute(client))
    monkeypatch.setattr(session_module, "sleep", lambda seconds: None)

    downloaded = session.download(
        remote_path,
        tmp_path / "shrunk.bin",
        transfer_limits=TransferLimits(
            max_bytes_per_second=session_module._DEFAULT_DOWNLOAD_CHUNK_BYTES,
        ),
    )

    assert downloaded.read_bytes() == actual_payload
    assert read_sizes == [
        session_module._DEFAULT_DOWNLOAD_CHUNK_BYTES,
        session_module._DEFAULT_DOWNLOAD_CHUNK_BYTES,
    ]


def test_throttled_sequential_read_rejects_growth_past_file_limit_and_removes_temp(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    client.files["/remote/growing-readv.bin"] = b"1234567890"
    read_sizes: list[int | None] = []

    class RecordingRemoteFile(FakeRemoteFile):
        def read(self, size: int | None = None) -> bytes:
            read_sizes.append(size)
            return super().read(size)

    class RecordingSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            return RecordingRemoteFile(self.files, path, mode, self.events)

    client.sftp = RecordingSftp(client.files)
    client.sftp.stat_sizes["/remote/growing-readv.bin"] = 8
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, artifact_limits=ArtifactLimits(max_file_bytes=9))
    destination = tmp_path / "growing-readv.bin"
    destination.write_bytes(b"existing")
    monkeypatch.setattr(session_module, "sleep", lambda seconds: None)

    with pytest.raises(ResourceLimitError, match="max_bytes=9"):
        session.download(
            "/remote/growing-readv.bin",
            destination,
            transfer_limits=TransferLimits(max_bytes_per_second=4),
        )

    assert destination.read_bytes() == b"existing"
    assert not tuple(tmp_path.glob(".*wirestride-download-*"))
    assert read_sizes == [4, 4, 2]


def test_throttled_sequential_read_accepts_file_exactly_at_file_limit(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    client.files["/remote/exact-readv.bin"] = b"123456"
    read_sizes: list[int | None] = []

    class RecordingRemoteFile(FakeRemoteFile):
        def read(self, size: int | None = None) -> bytes:
            read_sizes.append(size)
            return super().read(size)

    class RecordingSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            return RecordingRemoteFile(self.files, path, mode, self.events)

    client.sftp = RecordingSftp(client.files)
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, artifact_limits=ArtifactLimits(max_file_bytes=6))
    clock = {"now": 0.0}

    def fake_sleep(seconds: float) -> None:
        clock["now"] += seconds

    monkeypatch.setattr(session_module, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(session_module, "sleep", fake_sleep)

    destination = tmp_path / "exact-readv.bin"
    downloaded = session.download(
        "/remote/exact-readv.bin",
        destination,
        transfer_limits=TransferLimits(max_bytes_per_second=4),
    )

    assert downloaded == destination
    assert destination.read_bytes() == b"123456"
    assert not tuple(tmp_path.glob(".*wirestride-download-*"))
    assert read_sizes == [4, 2, 1]


def test_download_explicit_unlimited_transfer_limits_preserves_fast_path(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    client.files["/remote/fast.bin"] = b"abcdefgh"
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(
        connected,
        transfer_limits=TransferLimits(max_bytes_per_second=4),
    )

    def fail_sleep(seconds: float) -> None:
        raise AssertionError(f"unlimited transfer should not sleep for {seconds}")

    monkeypatch.setattr(session_module, "sleep", fail_sleep)

    downloaded = session.download(
        "/remote/fast.bin",
        tmp_path / "fast.bin",
        transfer_limits=TransferLimits(),
    )

    assert downloaded.read_bytes() == b"abcdefgh"
    assert len(client.sftp.gets) == 1


def test_read_text_tail_reads_only_file_suffix() -> None:
    client = FakeSftpClient()
    client.files["/remote/verbose.log"] = b"banner-" * 1000 + b"tcpdump: listening on lo\n"
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, transfer_idle_timeout=7.0)

    text = session.read_text_tail("/remote/verbose.log", max_bytes=64)

    assert text.endswith("tcpdump: listening on lo\n")
    assert ("seek", "/remote/verbose.log", len(client.files["/remote/verbose.log"]) - 64) in client.sftp.events
    assert client.sftp.channel.timeout == 7.0


def test_read_text_tail_reads_small_file_from_start() -> None:
    client = FakeSftpClient()
    client.files["/remote/small.log"] = b"tcpdump: listening on lo\n"
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)

    text = session.read_text_tail("/remote/small.log", max_bytes=4096)

    assert text == "tcpdump: listening on lo\n"
    assert ("seek", "/remote/small.log", 0) in client.sftp.events


def test_remote_session_normalizes_none_artifact_limits_to_defaults() -> None:
    client = FakeSftpClient()
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, artifact_limits=None)

    assert session.artifact_limits is session_module.DEFAULT_ARTIFACT_LIMITS


def test_download_enforces_file_limit_after_transfer_when_remote_grows(tmp_path: Path) -> None:
    client = FakeSftpClient()
    client.files["/remote/growing.bin"] = b"123456"
    client.sftp.stat_sizes["/remote/growing.bin"] = 4
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, artifact_limits=ArtifactLimits(max_file_bytes=5))

    local_path = tmp_path / "growing.bin"
    with pytest.raises(ResourceLimitError, match="max_bytes=5"):
        session.download("/remote/growing.bin", local_path)

    assert not local_path.exists()
    assert not tuple(tmp_path.glob(".*wirestride-download-*"))


def test_throttled_download_enforces_file_limit_after_transfer_when_remote_grows(tmp_path: Path) -> None:
    client = FakeSftpClient()
    client.files["/remote/growing.bin"] = b"123456"
    client.sftp.stat_sizes["/remote/growing.bin"] = 4
    read_sizes: list[int | None] = []

    class ReadRecordingRemoteFile(FakeRemoteFile):
        def read(self, size: int | None = None) -> bytes:
            read_sizes.append(size)
            return super().read(size)

    class ReadRecordingSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            return ReadRecordingRemoteFile(self.files, path, mode, self.events)

    client.sftp = ReadRecordingSftp(client.files)
    client.sftp.stat_sizes["/remote/growing.bin"] = 4
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, artifact_limits=ArtifactLimits(max_file_bytes=5))

    local_path = tmp_path / "growing.bin"
    with pytest.raises(ResourceLimitError, match="max_bytes=5"):
        session.download(
            "/remote/growing.bin",
            local_path,
            transfer_limits=TransferLimits(max_bytes_per_second=128),
        )

    assert not local_path.exists()
    assert not tuple(tmp_path.glob(".*wirestride-download-*"))
    assert read_sizes == [4, 2]


def test_throttled_download_accepts_file_exactly_at_file_limit(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    client.files["/remote/exact.bin"] = b"123456"
    read_sizes: list[int | None] = []

    class ReadRecordingRemoteFile(FakeRemoteFile):
        def read(self, size: int | None = None) -> bytes:
            read_sizes.append(size)
            return super().read(size)

    class ReadRecordingSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            return ReadRecordingRemoteFile(self.files, path, mode, self.events)

    client.sftp = ReadRecordingSftp(client.files)
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, artifact_limits=ArtifactLimits(max_file_bytes=6))
    clock = {"now": 0.0}
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock["now"] += seconds

    monkeypatch.setattr(session_module, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(session_module, "sleep", fake_sleep)

    local_path = tmp_path / "exact.bin"
    downloaded = session.download(
        "/remote/exact.bin",
        local_path,
        transfer_limits=TransferLimits(max_bytes_per_second=4),
    )

    assert downloaded == local_path
    assert local_path.read_bytes() == b"123456"
    assert not tuple(tmp_path.glob(".*wirestride-download-*"))
    # The known-size final window stops at the stat result, then a one-byte probe distinguishes an
    # exact-size file from post-stat growth without prefetching beyond EOF.
    assert read_sizes == [4, 2, 1]
    assert sleeps == pytest.approx([1.0, 0.5])


def test_throttled_download_transfers_without_a_file_limit(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    client.files["/remote/uncapped.bin"] = b"abcdefghijkl"
    read_sizes: list[int | None] = []

    class ReadRecordingRemoteFile(FakeRemoteFile):
        def read(self, size: int | None = None) -> bytes:
            read_sizes.append(size)
            return super().read(size)

    class ReadRecordingSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            return ReadRecordingRemoteFile(self.files, path, mode, self.events)

        def stat(self, path: str):
            raise AssertionError(f"uncapped paced download must not stat {path}")

    client.sftp = ReadRecordingSftp(client.files)
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected, artifact_limits=ArtifactLimits(max_file_bytes=None))
    clock = {"now": 0.0}
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock["now"] += seconds

    monkeypatch.setattr(session_module, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(session_module, "sleep", fake_sleep)

    local_path = tmp_path / "uncapped.bin"
    downloaded = session.download(
        "/remote/uncapped.bin",
        local_path,
        transfer_limits=TransferLimits(max_bytes_per_second=4),
    )

    assert downloaded == local_path
    assert local_path.read_bytes() == b"abcdefghijkl"
    # An unlimited per-file cap leaves every read at the pacing chunk size and skips the overflow
    # check, while still pacing the transfer at the configured rate.
    assert read_sizes == [4, 4, 4, 4]
    assert sleeps == pytest.approx([1.0, 1.0, 1.0])
    assert clock["now"] == pytest.approx(3.0)


def test_throttled_download_rejects_remote_artifact_symlink_before_transfer(tmp_path: Path) -> None:
    client = FakeSftpClient()
    client.sftp.symlinks.add("/remote/read.txt")
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)

    with pytest.raises(PermissionError, match="symlinked remote artifact"):
        session.download(
            "/remote/read.txt",
            tmp_path / "read.txt",
            transfer_limits=TransferLimits(max_bytes_per_second=128),
        )

    assert client.sftp.gets == []
    assert not (tmp_path / "read.txt").exists()


def test_throttled_download_rechecks_symlink_destination_after_transfer(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    destination = tmp_path / "read.txt"
    destination_became_symlink = False
    original_is_symlink = Path.is_symlink

    class DestinationRaceRemoteFile(FakeRemoteFile):
        def read(self, size: int | None = None) -> bytes:
            nonlocal destination_became_symlink
            chunk = super().read(size)
            if chunk:
                destination_became_symlink = True
            return chunk

    class DestinationRaceSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            return DestinationRaceRemoteFile(self.files, path, mode, self.events)

    def fake_is_symlink(self: Path) -> bool:
        if self == destination and destination_became_symlink:
            return True
        return original_is_symlink(self)

    client.sftp = DestinationRaceSftp(client.files)
    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(PermissionError, match="symlinked destination"):
        session.download(
            "/remote/read.txt",
            destination,
            transfer_limits=TransferLimits(max_bytes_per_second=128),
        )

    assert client.sftp.gets == []
    assert not destination.exists()
    assert not tuple(tmp_path.glob(".*wirestride-download-*"))


def test_throttled_download_writes_temp_until_atomic_replace(tmp_path: Path) -> None:
    client = FakeSftpClient()
    client.files["/remote/atomic.bin"] = b"abcdef"
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    destination = tmp_path / "atomic.bin"
    read_observations: list[tuple[bool, tuple[Path, ...]]] = []

    class ObservingRemoteFile(FakeRemoteFile):
        def read(self, size: int | None = None) -> bytes:
            chunk = super().read(size)
            if chunk:
                read_observations.append(
                    (
                        destination.exists(),
                        tuple(tmp_path.glob(".wirestride-download-*.tmp")),
                    )
                )
            return chunk

    class ObservingSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            return ObservingRemoteFile(self.files, path, mode, self.events)

    client.sftp = ObservingSftp(client.files)

    downloaded = session.download(
        "/remote/atomic.bin",
        destination,
        transfer_limits=TransferLimits(max_bytes_per_second=3),
    )

    assert downloaded == destination
    assert destination.read_bytes() == b"abcdef"
    assert read_observations
    assert all(destination_exists is False for destination_exists, _temp_paths in read_observations)
    assert all(temp_paths for _destination_exists, temp_paths in read_observations)
    assert not tuple(tmp_path.glob(".*wirestride-download-*"))


def test_throttled_download_removes_temp_file_when_pacing_is_interrupted(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    destination = tmp_path / "interrupted.bin"
    observed_temp_paths: list[tuple[Path, ...]] = []

    def interrupt_sleep(seconds: float) -> None:
        assert seconds > 0
        observed_temp_paths.append(tuple(tmp_path.glob(".wirestride-download-*.tmp")))
        raise KeyboardInterrupt

    monkeypatch.setattr(session_module, "sleep", interrupt_sleep)

    with pytest.raises(KeyboardInterrupt):
        session.download(
            "/remote/read.txt",
            destination,
            transfer_limits=TransferLimits(max_bytes_per_second=1),
        )

    assert observed_temp_paths and observed_temp_paths[0]
    assert not destination.exists()
    assert not tuple(tmp_path.glob(".*wirestride-download-*"))


def test_throttled_download_rechecks_parent_symlink_after_opening_staged_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    parent_became_symlink = False
    destination_parent = tmp_path / "collect"
    destination = destination_parent / "read.txt"
    original_is_symlink = Path.is_symlink
    original_tempfile = session_module.NamedTemporaryFile

    class ParentRaceSftp(FakeSftp):
        def file(self, path: str, mode: str) -> FakeRemoteFile:
            raise AssertionError("remote read should not start after parent symlink race")

    def fake_is_symlink(self: Path) -> bool:
        if self == destination_parent and parent_became_symlink:
            return True
        return original_is_symlink(self)

    def create_staged_file(*args, **kwargs):
        nonlocal parent_became_symlink
        opened = original_tempfile(*args, **kwargs)
        assert Path(opened.name).parent == destination_parent
        parent_became_symlink = True
        return opened

    client.sftp = ParentRaceSftp(client.files)
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
    monkeypatch.setattr(session_module, "NamedTemporaryFile", create_staged_file)

    with pytest.raises(PermissionError, match="symlinked destination"):
        session.download(
            "/remote/read.txt",
            destination,
            transfer_limits=TransferLimits(max_bytes_per_second=128),
        )

    assert not destination.exists()
    assert not tuple(destination_parent.glob(".*wirestride-download-*"))


def test_download_rejects_symlink_destination_before_transfer(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    client = FakeSftpClient()
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    destination = tmp_path / "read.txt"
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == destination:
            return True
        return original_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(PermissionError, match="symlinked destination"):
        session.download("/remote/read.txt", destination)

    assert client.sftp.gets == []
    assert not destination.exists()


def test_download_rejects_symlink_destination_parent_before_transfer(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    destination_parent = tmp_path / "collect"
    destination = destination_parent / "read.txt"
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == destination_parent:
            return True
        return original_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(PermissionError, match="symlinked destination"):
        session.download("/remote/read.txt", destination)

    assert client.sftp.gets == []
    assert not destination.exists()


def test_download_rejects_remote_artifact_symlink_before_transfer(tmp_path: Path) -> None:
    client = FakeSftpClient()
    client.sftp.symlinks.add("/remote/read.txt")
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)

    with pytest.raises(PermissionError, match="symlinked remote artifact"):
        session.download("/remote/read.txt", tmp_path / "read.txt")

    assert client.sftp.gets == []
    assert not (tmp_path / "read.txt").exists()


def test_download_rechecks_symlink_destination_after_transfer(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    destination = tmp_path / "read.txt"
    destination_became_symlink = False
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == destination and destination_became_symlink:
            return True
        return original_is_symlink(self)

    def mark_destination_symlink(remote_path: str, local_path: Path) -> None:
        nonlocal destination_became_symlink
        del remote_path
        assert local_path.parent == tmp_path
        destination_became_symlink = True

    client.sftp.on_get = mark_destination_symlink
    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(PermissionError, match="symlinked destination"):
        session.download("/remote/read.txt", destination)

    assert len(client.sftp.gets) == 1
    assert not destination.exists()
    assert not tuple(tmp_path.glob(".*wirestride-download-*"))


def test_download_rejects_parent_symlink_race_before_staged_write(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    outside_dir = tmp_path / "outside"
    outside_dir.mkdir()
    outside_writes: list[Path] = []
    parent_became_symlink = False

    class ParentRaceSftp(FakeSftp):
        def get(self, remote_path: str, local_path: str) -> None:
            nonlocal parent_became_symlink
            parent_became_symlink = True
            self.gets.append((remote_path, local_path))
            outside_path = outside_dir / Path(local_path).name
            outside_path.write_bytes(self.files[remote_path])
            outside_writes.append(outside_path)
            Path(local_path).write_bytes(self.files[remote_path])

        def getfo(self, remote_path: str, local_file) -> None:
            nonlocal parent_became_symlink
            parent_became_symlink = True
            self.gets.append((remote_path, str(Path(local_file.name))))
            local_file.write(self.files[remote_path])

    client.sftp = ParentRaceSftp(client.files)
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    destination_parent = tmp_path / "collect"
    destination = destination_parent / "read.txt"
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == destination_parent and parent_became_symlink:
            return True
        return original_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(PermissionError, match="symlinked destination"):
        session.download("/remote/read.txt", destination)

    assert outside_writes == []
    assert not destination.exists()
    assert not tuple(destination_parent.glob(".*wirestride-download-*"))


def test_download_rechecks_destination_parent_after_opening_staged_file(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    getfo_calls = 0
    parent_became_symlink = False

    class ParentRaceSftp(FakeSftp):
        def getfo(self, remote_path: str, local_file) -> None:
            nonlocal getfo_calls
            getfo_calls += 1
            local_file.write(self.files[remote_path])

    client.sftp = ParentRaceSftp(client.files)
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    destination_parent = tmp_path / "collect"
    destination = destination_parent / "read.txt"
    original_is_symlink = Path.is_symlink
    original_tempfile = session_module.NamedTemporaryFile

    def fake_is_symlink(self: Path) -> bool:
        if self == destination_parent and parent_became_symlink:
            return True
        return original_is_symlink(self)

    def create_staged_file(*args, **kwargs):
        nonlocal parent_became_symlink
        opened = original_tempfile(*args, **kwargs)
        assert Path(opened.name).parent == destination_parent
        parent_became_symlink = True
        return opened

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
    monkeypatch.setattr(session_module, "NamedTemporaryFile", create_staged_file)

    with pytest.raises(PermissionError, match="symlinked destination"):
        session.download("/remote/read.txt", destination)

    assert getfo_calls == 0
    assert not destination.exists()
    assert not tuple(destination_parent.glob(".*wirestride-download-*"))


def test_optional_timeout_fallback_does_not_mask_internal_type_errors() -> None:
    calls = []

    def method(*, timeout=None):
        calls.append(timeout)
        raise TypeError("timeout must be positive")

    with pytest.raises(TypeError, match="timeout must be positive"):
        RemoteSession._call_with_optional_timeout(method, timeout=7.0)

    assert calls == [7.0]


def test_download_artifacts_skips_missing_optional_remote_path(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: False  # type: ignore[attr-defined]
    session.download = lambda remote_path, local_path: local_path  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="optional", remote_path="/tmp/missing.txt", required=False),),
        tmp_path,
    )

    assert downloads == {"optional": ()}


def test_download_artifacts_forwards_transfer_limits(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    transfer_limits = TransferLimits(max_bytes_per_second=4096)
    observed_kwargs = []
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]

    def download(remote_path: str, local_path: Path, **kwargs) -> Path:
        del remote_path
        observed_kwargs.append(kwargs)
        local_path.write_bytes(b"x")
        return local_path

    session.download = download  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="artifact", remote_path="/tmp/artifact.bin"),),
        tmp_path,
        transfer_limits=transfer_limits,
    )

    assert downloads == {"artifact": (tmp_path / "artifact.bin",)}
    assert observed_kwargs == [{"max_bytes": 536870912, "timeout": None, "transfer_limits": transfer_limits}]


def test_download_artifacts_forwards_explicit_unlimited_transfer_limits(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.transfer_limits = TransferLimits(max_bytes_per_second=1024)
    transfer_limits = TransferLimits()
    observed_kwargs = []
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]

    def download(remote_path: str, local_path: Path, **kwargs) -> Path:
        del remote_path
        observed_kwargs.append(kwargs)
        local_path.write_bytes(b"x")
        return local_path

    session.download = download  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="artifact", remote_path="/tmp/artifact.bin"),),
        tmp_path,
        transfer_limits=transfer_limits,
    )

    assert downloads == {"artifact": (tmp_path / "artifact.bin",)}
    assert observed_kwargs == [{"max_bytes": 536870912, "timeout": None, "transfer_limits": transfer_limits}]


def test_download_artifacts_preserves_legacy_download_signature_with_transfer_limits(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    transfer_limits = TransferLimits(max_bytes_per_second=4096)
    observed_calls: list[tuple[str, Path, int | None, float | None]] = []
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]

    def download(
        remote_path: str,
        local_path: Path,
        *,
        max_bytes: int | None,
        timeout: float | None,
    ) -> Path:
        observed_calls.append((remote_path, local_path, max_bytes, timeout))
        local_path.write_bytes(b"x")
        return local_path

    session.download = download  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="artifact", remote_path="/tmp/artifact.bin"),),
        tmp_path,
        transfer_limits=transfer_limits,
    )

    assert downloads == {"artifact": (tmp_path / "artifact.bin",)}
    assert observed_calls == [
        ("/tmp/artifact.bin", tmp_path / "artifact.bin", 536870912, None),
    ]


def test_download_artifacts_omits_transfer_limits_when_unset_for_custom_download(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    observed_kwargs = []
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]

    def download(remote_path: str, local_path: Path, **kwargs) -> Path:
        del remote_path
        observed_kwargs.append(kwargs)
        local_path.write_bytes(b"x")
        return local_path

    session.download = download  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="artifact", remote_path="/tmp/artifact.bin"),),
        tmp_path,
    )

    assert downloads == {"artifact": (tmp_path / "artifact.bin",)}
    assert observed_kwargs == [{"max_bytes": 536870912, "timeout": None}]


def test_download_artifacts_uses_session_transfer_limits_by_default(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    client.files["/remote/session-artifact.bin"] = b"abcdefgh"
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(
        connected,
        transfer_limits=TransferLimits(max_bytes_per_second=4),
    )
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 8  # type: ignore[attr-defined]
    clock = {"now": 0.0}
    sleeps: list[float] = []

    def fake_sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock["now"] += seconds

    monkeypatch.setattr(session_module, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(session_module, "sleep", fake_sleep)

    downloads = session.download_artifacts(
        (ArtifactSpec(name="artifact", remote_path="/remote/session-artifact.bin"),),
        tmp_path,
    )

    assert downloads == {"artifact": (tmp_path / "session-artifact.bin",)}
    assert (tmp_path / "session-artifact.bin").read_bytes() == b"abcdefgh"
    assert client.sftp.gets == []
    assert sleeps == pytest.approx([1.0, 1.0])


def test_download_artifacts_skips_optional_when_remote_stat_reports_missing(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]

    def raise_missing(remote_path: str) -> int:
        raise FileNotFoundError(f"missing {remote_path}")

    def unexpected_download(remote_path: str, local_path: Path) -> Path:
        raise AssertionError(f"unexpected download for {remote_path}")

    session.stat_file_size = raise_missing  # type: ignore[attr-defined]
    session.download = unexpected_download  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="optional", remote_path="/tmp/rotated.pcap", required=False),),
        tmp_path,
    )

    assert downloads == {"optional": ()}


def test_download_artifacts_required_stat_failure_raises(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]

    def raise_missing(remote_path: str) -> int:
        raise OSError(f"missing {remote_path}")

    session.stat_file_size = raise_missing  # type: ignore[attr-defined]
    session.download = lambda remote_path, local_path: local_path  # type: ignore[attr-defined]

    with pytest.raises(OSError, match="missing /tmp/required.txt"):
        session.download_artifacts(
            (ArtifactSpec(name="required", remote_path="/tmp/required.txt"),),
            tmp_path,
        )


def test_download_artifacts_optional_download_failure_does_not_consume_limits(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    paths = {
        "optional": ("/tmp/optional.txt",),
        "required": ("/tmp/required.txt",),
    }
    session.resolve_artifact_paths = lambda artifact: paths[artifact.name]  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    sizes = {paths["optional"][0]: 6, paths["required"][0]: 6}

    def stat_file_size(remote_path: str) -> int:
        if remote_path not in sizes:
            raise FileNotFoundError(remote_path)
        return sizes[remote_path]

    session.stat_file_size = stat_file_size  # type: ignore[attr-defined]

    def fake_download(remote_path: str, local_path: Path) -> Path:
        if remote_path == "/tmp/optional.txt":
            del sizes[remote_path]
            raise FileNotFoundError("optional vanished during download")
        local_path.write_bytes(b"x" * 6)
        return local_path

    session.download = fake_download  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (
            ArtifactSpec(name="optional", remote_path="/tmp/optional.txt", required=False),
            ArtifactSpec(name="required", remote_path="/tmp/required.txt"),
        ),
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=10),
    )

    assert downloads == {
        "optional": (),
        "required": (tmp_path / "required.txt",),
    }


@pytest.mark.parametrize(
    "publish_error",
    [OSError(errno.ENOSPC, "disk full"), FileNotFoundError(errno.ENOENT, "local staging file missing")],
)
def test_optional_artifact_propagates_local_publish_failure_and_can_retry(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    publish_error: OSError,
) -> None:
    client = FakeSftpClient()
    session = RemoteSession(FakeSessionConnectedRoute(client))
    monkeypatch.setattr(session, "exists", lambda remote_path: True)
    artifact = ArtifactSpec(name="capture", remote_path="/remote/read.txt", required=False)

    def fail_publish(source: Path, destination: Path) -> Path:
        assert source.read_bytes() == b"hello"
        assert destination == tmp_path / "read.txt"
        raise publish_error

    with monkeypatch.context() as patch:
        patch.setattr(Path, "replace", fail_publish)
        with pytest.raises(OSError) as exc_info:
            session.download_artifacts((artifact,), tmp_path)
    assert exc_info.value is publish_error
    assert not list(tmp_path.iterdir())
    assert session.download_artifacts((artifact,), tmp_path) == {"capture": (tmp_path / "read.txt",)}
    assert (tmp_path / "read.txt").read_bytes() == b"hello"


def test_optional_artifact_propagates_remote_stat_timeout(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    session = RemoteSession(FakeSessionConnectedRoute(FakeSftpClient()))
    monkeypatch.setattr(session, "exists", lambda remote_path: True)

    def timed_out(remote_path: str) -> int:
        raise TimeoutError("SFTP stat timed out")

    monkeypatch.setattr(session, "stat_file_size", timed_out)
    artifact = ArtifactSpec(name="capture", remote_path="/remote/read.txt", required=False)
    with pytest.raises(TimeoutError, match="SFTP stat timed out"):
        session.download_artifacts((artifact,), tmp_path)


def test_download_artifacts_raises_for_missing_required_remote_path(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: False  # type: ignore[attr-defined]
    session.download = lambda remote_path, local_path: local_path  # type: ignore[attr-defined]

    with pytest.raises(RemoteCommandError):
        session.download_artifacts(
            (ArtifactSpec(name="required", remote_path="/tmp/missing.txt"),),
            tmp_path,
        )


def test_exec_drains_stdout_and_stderr_without_stream_read_deadlock() -> None:
    channel = FakeExecChannel(stdout_chunks=[], stderr_chunks=[b"boom\n"], exit_code=1)
    session = object.__new__(RemoteSession)
    session.client = FakeExecClient(channel)  # type: ignore[attr-defined]

    result = session.exec("false")

    assert result.exit_code == 1
    assert result.stdout == ""
    assert result.stderr == "boom\n"


def test_exec_argv_quotes_arguments_and_check_raises() -> None:
    channel = FakeExecChannel(stdout_chunks=[], stderr_chunks=[b"boom\n"], exit_code=2)
    session = object.__new__(RemoteSession)
    session.client = FakeExecClient(channel)  # type: ignore[attr-defined]

    with pytest.raises(RemoteCommandError, match="remote command failed"):
        session.exec_argv(["sh", "-c", "exit 2"], check=True)


def test_exec_writes_stdin_data_and_closes_stdin() -> None:
    channel = FakeExecChannel(stdout_chunks=[b"ok\n"], stderr_chunks=[], exit_code=0)
    session = object.__new__(RemoteSession)
    client = FakeExecClient(channel)
    session.client = client  # type: ignore[attr-defined]

    result = session.exec("cat", stdin_data="secret\n")

    assert result.exit_code == 0
    assert client.stdin.writes == [b"secret\n"]
    assert client.stdin.flushed is True
    assert client.stdin.closed is True


def test_exec_enforces_output_limit_and_closes_channel() -> None:
    channel = FakeExecChannel(stdout_chunks=[b"abcdef"], stderr_chunks=[], exit_code=0)
    session = object.__new__(RemoteSession)
    session.client = FakeExecClient(channel)  # type: ignore[attr-defined]

    with pytest.raises(ResourceLimitError, match="max_output_bytes=5"):
        session.exec("cat", max_output_bytes=5)

    assert channel.closed is True


def test_exec_honors_timeout_while_waiting_for_exit_status(monkeypatch: pytest.MonkeyPatch) -> None:
    channel = FakeExecChannel(stdout_chunks=[], stderr_chunks=[], exit_code=0)
    channel.never_exit = True
    session = object.__new__(RemoteSession)
    session.client = FakeExecClient(channel)  # type: ignore[attr-defined]
    monkeypatch.setattr(session_module, "sleep", lambda seconds: None)

    with pytest.raises(TimeoutError):
        session.exec("sleep 600", timeout=0.01)

    assert channel.closed is True


@pytest.mark.parametrize("interactive", [False, True])
@pytest.mark.parametrize("stream", ["stdout", "stderr"])
def test_continuous_output_cannot_overrun_command_deadline(monkeypatch, interactive, stream) -> None:
    if interactive:
        channel = FakeInteractiveChannel()
        client = FakeInteractiveClient(channel)
    else:
        channel = FakeExecChannel(stdout_chunks=[], stderr_chunks=[], exit_code=0)
        client = FakeExecClient(channel)
    chunks = channel.stdout_chunks if stream == "stdout" else channel.stderr_chunks
    chunks.extend([b"line\n"] * 10)
    # Each read consumes 25 ms, with another chunk ready immediately.
    monkeypatch.setattr(session_module, "monotonic", lambda: (10 - len(chunks)) * 0.025)
    session = RemoteSession(FakeSessionConnectedRoute(client))
    execute = session.exec_interactive if interactive else session.exec

    with pytest.raises(TimeoutError):
        execute("stream", timeout=0.05)

    assert channel.closed
    assert len(chunks) == 8


@pytest.mark.parametrize("interactive", [False, True])
@pytest.mark.parametrize("immediate", [False, True])
def test_command_deadline_applies_to_the_final_read(monkeypatch, interactive, immediate) -> None:
    if interactive:
        channel = FakeInteractiveChannel(initial_stdout=[b"done"])
        client = FakeInteractiveClient(channel)
    else:
        channel = FakeExecChannel(stdout_chunks=[b"done"], stderr_chunks=[], exit_code=0)
        client = FakeExecClient(channel)
    monkeypatch.setattr(session_module, "monotonic", lambda: 0.0 if channel.stdout_chunks else 0.2)
    session = RemoteSession(FakeSessionConnectedRoute(client))
    execute = session.exec_interactive if interactive else session.exec
    if immediate:
        assert execute("once", timeout=0).stdout == "done"
    else:
        with pytest.raises(TimeoutError):
            execute("once", timeout=0.1)
        assert channel.closed


@pytest.mark.parametrize("waiting_for_prompt", [False, True])
def test_continuous_output_respects_interactive_step_and_completion_deadlines(
    monkeypatch, waiting_for_prompt,
) -> None:
    channel = FakeInteractiveChannel(initial_stdout=[b"line\n"] * 10)
    monkeypatch.setattr(session_module, "monotonic", lambda: (10 - len(channel.stdout_chunks)) * 0.025)
    session = RemoteSession(FakeSessionConnectedRoute(FakeInteractiveClient(channel)))
    interaction = InteractionSpec(
        steps=(InteractionStep(input_text="ok", wait_for="Ready?"),) if waiting_for_prompt else (),
        step_timeout=0.05,
        completion_timeout=0.05,
    )

    with pytest.raises(TimeoutError, match="waiting for prompt" if waiting_for_prompt else "completion_timeout"):
        session.exec_interactive("stream", interaction=interaction, timeout=1)

    assert channel.closed
    assert channel.stdout_chunks
    assert channel.sent_payloads == []


@pytest.mark.parametrize("prompt_stream", ["stdout", "stderr"])
def test_interactive_prompt_is_answered_during_continuous_output(monkeypatch, prompt_stream) -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"line\n"] * 10,
        after_send=[([], [])],
    )
    if prompt_stream == "stdout":
        channel.stdout_chunks[0] = b"Ready?"
    else:
        channel.stderr_chunks.append(b"Ready?")
    monkeypatch.setattr(session_module, "monotonic", lambda: (10 - len(channel.stdout_chunks)) * 0.025)
    session = RemoteSession(FakeSessionConnectedRoute(FakeInteractiveClient(channel)))
    result = session.exec_interactive(
        "stream",
        interaction=InteractionSpec(
            steps=(InteractionStep(input_text="ok", wait_for="Ready?"),),
            step_timeout=0.05,
        ),
        timeout=1,
    )

    assert channel.sent_payloads == [b"ok\n"]
    assert result.transcript.count("line") == (9 if prompt_stream == "stdout" else 10)


@pytest.mark.parametrize("prompt_stream", ["stdout", "stderr"])
def test_interactive_split_prompt_with_interleaved_output(prompt_stream: str) -> None:
    prompt = [b"Rea", b"dy?"]
    notice = [b"note\n"]
    channel = FakeInteractiveChannel(
        initial_stdout=prompt if prompt_stream == "stdout" else notice,
        initial_stderr=prompt if prompt_stream == "stderr" else notice,
        after_send=[([b"sec", b"ret"], [b"log\n"])],
    )
    session = RemoteSession(FakeSessionConnectedRoute(FakeInteractiveClient(channel)))
    result = session.exec_interactive(
        "stream",
        interaction=InteractionSpec(
            steps=(InteractionStep(input_text="secret", wait_for="Ready?", sensitive=True),),
            step_timeout=0.1,
        ),
    )
    assert channel.sent_payloads == [b"secret\n"]
    assert "Ready?" in result.transcript
    assert "[REDACTED]" in result.transcript
    assert "sec" not in result.transcript
    assert "ret" not in result.transcript


@pytest.mark.parametrize("first", [[b"Ready?"], [b"Rea", b"dy?"]])
def test_interactive_preserves_a_buffered_second_prompt_during_delay(monkeypatch, first) -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=first, initial_stderr=[b"Next?"], after_send=[([], []), ([], [])],
    )
    now = 0.0

    def advance(delay):
        nonlocal now
        now += delay

    monkeypatch.setattr(session_module, "monotonic", lambda: now)
    monkeypatch.setattr(session_module, "sleep", advance)
    session = RemoteSession(FakeSessionConnectedRoute(FakeInteractiveClient(channel)))
    session.exec_interactive(
        "wizard",
        interaction=InteractionSpec(
            steps=(
                InteractionStep(input_text="one", wait_for="Ready?", delay_seconds=0.01),
                InteractionStep(input_text="two", wait_for="Next?"),
            ),
            step_timeout=0.1,
        ),
    )
    assert channel.sent_payloads == [b"one\n", b"two\n"]


def test_interactive_next_prompt_cannot_split_a_sensitive_echo() -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Ready?"], after_send=[([b"AAA", b"BBB"], [b"Next?"]), ([], [])],
    )
    session = RemoteSession(FakeSessionConnectedRoute(FakeInteractiveClient(channel)))
    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec(steps=(
            InteractionStep(input_text="AAABBB", wait_for="Ready?", sensitive=True),
            InteractionStep(input_text="ok", wait_for="Next?"),
        )),
    )
    assert result.sent_step_count == 2
    assert result.transcript == "Ready?[REDACTED]Next?"


def test_interactive_interrupted_echo_stays_redacted_between_bursts(monkeypatch) -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Ready?"], after_send=[([b"AAA"], [b"log\n"])], never_exit=True,
    )
    session = RemoteSession(FakeSessionConnectedRoute(FakeInteractiveClient(channel)))

    def finish(_delay):
        channel.stdout_chunks.append(b"BBB")
        channel.never_exit = False
        channel.exit_ready = True

    monkeypatch.setattr(session_module, "sleep", finish)
    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec(steps=(InteractionStep(input_text="AAABBB", wait_for="Ready?", sensitive=True),)),
    )
    assert "[REDACTED]" in result.transcript and "log" in result.transcript
    assert "AAA" not in result.transcript and "BBB" not in result.transcript


def test_interactive_unrelated_streams_cannot_form_a_prompt() -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Rea", b"lly"], initial_stderr=[b"dy?"], after_send=[([], [])],
    )
    session = RemoteSession(FakeSessionConnectedRoute(FakeInteractiveClient(channel)))
    with pytest.raises(TimeoutError, match="waiting for prompt"):
        session.exec_interactive(
            "wizard",
            interaction=InteractionSpec(
                steps=(InteractionStep(input_text="ok", wait_for="Ready?"),), step_timeout=0.05,
            ),
        )
    assert channel.sent_payloads == []


@pytest.mark.parametrize("interactive", [False, True])
def test_zero_command_timeout_drains_an_already_buffered_reply(interactive: bool) -> None:
    chunks = [b"a", b"b"]
    if interactive:
        client = FakeInteractiveClient(FakeInteractiveChannel(initial_stdout=chunks))
    else:
        client = FakeExecClient(FakeExecChannel(stdout_chunks=chunks, stderr_chunks=[], exit_code=0))
    session = RemoteSession(FakeSessionConnectedRoute(client))
    execute = session.exec_interactive if interactive else session.exec
    assert execute("once", timeout=0).stdout == "ab"


@pytest.mark.parametrize("interactive", [False, True])
def test_zero_command_timeout_caps_continuous_output(interactive: bool) -> None:
    chunks = [b"a"] * 1000
    if interactive:
        channel = FakeInteractiveChannel(initial_stdout=chunks)
        client = FakeInteractiveClient(channel)
    else:
        channel = FakeExecChannel(stdout_chunks=chunks, stderr_chunks=[], exit_code=0)
        client = FakeExecClient(channel)
    session = RemoteSession(FakeSessionConnectedRoute(client))
    execute = session.exec_interactive if interactive else session.exec
    with pytest.raises(TimeoutError):
        execute("stream", timeout=0)
    assert channel.closed and channel.stdout_chunks


def test_interactive_zero_timeouts_allow_an_already_ready_step_and_exit() -> None:
    channel = FakeInteractiveChannel(initial_stdout=[b"Rea", b"dy?"], after_send=[([b"do", b"ne"], [])])
    session = RemoteSession(FakeSessionConnectedRoute(FakeInteractiveClient(channel)))
    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec(
            steps=(InteractionStep(input_text="ok", wait_for="Ready?"),),
            step_timeout=0,
            completion_timeout=0,
        ),
    )
    assert channel.sent_payloads == [b"ok\n"]
    assert result.stdout == "Ready?done"


@pytest.mark.parametrize("first_prompt", [None, "Banner"])
def test_interactive_prebuffered_output_cannot_trigger_a_second_blind_input(monkeypatch, first_prompt) -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Banner\n", b"Enter name: "], after_send=[([], [])], never_exit=True,
    )
    session = RemoteSession(FakeSessionConnectedRoute(FakeInteractiveClient(channel)))
    now = 0.0

    def advance(delay):
        nonlocal now
        now += delay

    monkeypatch.setattr(session_module, "monotonic", lambda: now)
    monkeypatch.setattr(session_module, "sleep", advance)
    with pytest.raises(TimeoutError, match="next input opportunity"):
        interaction = InteractionSpec(
            steps=(InteractionStep(input_text="first", wait_for=first_prompt), InteractionStep(input_text="second")),
            step_timeout=0.1,
        )
        session.exec_interactive("wizard", interaction=interaction)
    assert channel.sent_payloads == [b"first\n"]


def test_exec_interactive_waits_for_prompts_and_sends_steps() -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Name: "],
        after_send=[
            ([b"Password: "], []),
            ([b"done\n"], []),
        ],
        exit_code=0,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec(
            steps=(
                InteractionStep(input_text="alice", wait_for="Name:"),
                InteractionStep(input_text="secret", wait_for="Password:", sensitive=True),
            ),
        ),
    )

    assert channel.pty_requested is True
    assert channel.command == "wizard"
    assert channel.sent_payloads == [b"alice\n", b"secret\n"]
    assert result.exit_code == 0
    assert result.sent_step_count == 2
    assert result.transcript == "Name: Password: done\n"


def test_exec_interactive_redacts_sensitive_echoed_output() -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Password: "],
        after_send=[([b"secret\r\ndone\n"], [])],
        exit_code=0,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec(
            steps=(InteractionStep(input_text="secret", wait_for="Password:", sensitive=True),),
        ),
    )

    assert channel.sent_payloads == [b"secret\n"]
    assert "secret" not in result.stdout
    assert "secret" not in result.transcript
    assert "[REDACTED]" in result.transcript


def test_exec_interactive_redacts_overlapping_sensitive_values_longest_first() -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"First: "],
        after_send=[
            ([b"Second: "], []),
            ([b"abcdef abc\n"], [b"abcdef\n"]),
        ],
        exit_code=0,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec(
            steps=(
                InteractionStep(input_text="abc", wait_for="First:", sensitive=True),
                InteractionStep(input_text="abcdef", wait_for="Second:", sensitive=True),
            ),
        ),
    )

    assert channel.sent_payloads == [b"abc\n", b"abcdef\n"]
    assert result.stdout.endswith("[REDACTED] [REDACTED]\n")
    assert result.stderr == "[REDACTED]\n"
    assert "abcdef" not in result.transcript
    assert "[REDACTED]def" not in result.transcript


def test_exec_interactive_check_raises_remote_command_error() -> None:
    channel = FakeInteractiveChannel(initial_stderr=[b"denied\n"], exit_code=1)
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    with pytest.raises(RemoteCommandError, match="denied"):
        session.exec_interactive("wizard", check=True)


def test_exec_interactive_enforces_transcript_limit_and_closes_channel() -> None:
    channel = FakeInteractiveChannel(initial_stdout=[b"abcdef"], exit_code=0)
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    with pytest.raises(ResourceLimitError, match="max_transcript_bytes=5"):
        session.exec_interactive("wizard", max_transcript_bytes=5)

    assert channel.closed is True


def test_exec_interactive_matches_non_ascii_prompt_split_across_chunks() -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[
            "Grü".encode()[:3],
            "Grü".encode()[3:] + "ß: ".encode(),
        ],
        after_send=[([b"done\n"], [])],
        exit_code=0,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec(
            steps=(InteractionStep(input_text="ja", wait_for="Grüß:"),),
        ),
    )

    assert channel.sent_payloads == [b"ja\n"]
    assert result.exit_code == 0
    assert "Grüß:" in result.transcript


def test_exec_interactive_preserves_buffered_prompt_text_for_next_step() -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Name: Password: "],
        after_send=[
            ([], []),
            ([b"done\n"], []),
        ],
        exit_code=0,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec(
            steps=(
                InteractionStep(input_text="alice", wait_for="Name:"),
                InteractionStep(input_text="secret", wait_for="Password:", sensitive=True),
            ),
        ),
    )

    assert channel.sent_payloads == [b"alice\n", b"secret\n"]
    assert result.exit_code == 0
    assert result.sent_step_count == 2
    assert result.transcript == "Name: Password: done\n"


def test_exec_interactive_honors_overall_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"tick\n"],
        never_exit=True,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]
    ticks = iter([0.0, 0.0, 0.02, 0.02])
    monkeypatch.setattr(session_module, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(session_module, "sleep", lambda seconds: None)

    with pytest.raises(TimeoutError, match="timed out before completion"):
        session.exec_interactive(
            "wizard",
            interaction=InteractionSpec(steps=(), idle_timeout=None),
            timeout=0.01,
        )

    assert channel.closed is True


def test_exec_interactive_without_interaction_does_not_inherit_idle_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"tick\n"],
        never_exit=True,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]
    ticks = iter([0.0, 0.0, 29.9, 29.9, 30.1, 30.1])
    monkeypatch.setattr(session_module, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(session_module, "sleep", lambda seconds: None)

    with pytest.raises(TimeoutError, match="timed out before completion"):
        session.exec_interactive("wizard", interaction=None, timeout=30.0)

    assert channel.closed is True


def test_exec_interactive_wraps_prelaunch_failures() -> None:
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(FailingInteractiveTransport(RuntimeError("pty broke")))  # type: ignore[attr-defined]

    with pytest.raises(InteractiveLaunchError, match="failed to launch interactive command"):
        session.exec_interactive("wizard", interaction=InteractionSpec.from_inputs(["alpha"]))


def test_exec_interactive_wraps_disconnected_transport_as_launch_failure() -> None:
    session = object.__new__(RemoteSession)
    session.client = DisconnectedInteractiveClient()  # type: ignore[attr-defined]

    with pytest.raises(InteractiveLaunchError, match="failed to launch interactive command"):
        session.exec_interactive("wizard", interaction=InteractionSpec.from_inputs(["alpha"]))


def test_exec_interactive_advances_simple_input_sequences_on_fresh_output() -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Name: "],
        after_send=[
            ([b"Password: "], []),
            ([b"done\n"], []),
        ],
        exit_code=0,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec.from_inputs(["alice", "secret"]),
    )

    assert channel.sent_payloads == [b"alice\n", b"secret\n"]
    assert result.exit_code == 0
    assert result.sent_step_count == 2
    assert result.transcript == "Name: Password: done\n"


def test_exec_interactive_waits_for_fresh_output_before_next_simple_input_step(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Name: "],
        after_send=[([], [])],
        never_exit=True,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]
    ticks = iter([0.0, 0.0, 0.0, 0.005, 0.005, 0.011, 0.011])
    monkeypatch.setattr(session_module, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(session_module, "sleep", lambda seconds: None)

    with pytest.raises(TimeoutError, match="next input opportunity"):
        session.exec_interactive(
            "wizard",
            interaction=InteractionSpec.from_inputs(
                ["alice", "secret"],
                step_timeout=0.01,
                idle_timeout=None,
            ),
        )

    assert channel.sent_payloads == [b"alice\n"]


def test_exec_interactive_closes_stdin_after_final_scripted_step() -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Input: "],
        after_send=[([], [])],
        after_shutdown=([b"done\n"], []),
        never_exit=True,
        exit_code=0,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec.from_inputs(["payload"], idle_timeout=None),
    )

    assert channel.sent_payloads == [b"payload\n"]
    assert channel.stdin_closed is True
    assert result.exit_code == 0
    assert result.transcript == "Input: done\n"


def test_exec_interactive_closes_stdin_without_configured_steps() -> None:
    channel = FakeInteractiveChannel(
        after_shutdown=([b"done\n"], []),
        never_exit=True,
        exit_code=0,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    result = session.exec_interactive(
        "wizard",
        interaction=None,
    )

    assert channel.sent_payloads == []
    assert channel.stdin_closed is True
    assert result.exit_code == 0
    assert result.transcript == "done\n"


def test_exec_interactive_applies_completion_timeout_without_scripted_steps(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    channel = FakeInteractiveChannel(
        never_exit=True,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]
    ticks = iter([0.0, 0.0, 0.02, 0.02])
    monkeypatch.setattr(session_module, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(session_module, "sleep", lambda seconds: None)

    with pytest.raises(TimeoutError, match="completion_timeout"):
        session.exec_interactive(
            "wizard",
            interaction=InteractionSpec(
                steps=(),
                idle_timeout=None,
                completion_timeout=0.01,
            ),
        )

    assert channel.stdin_closed is True
    assert channel.closed is True


def test_exec_interactive_does_not_match_wait_for_against_stale_banner_text(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Banner Password: not-a-prompt\nName: "],
        after_send=[([b"processing\n"], [])],
        never_exit=True,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]
    ticks = iter([0.0, 0.0, 0.0, 0.005, 0.005, 0.011, 0.011])
    monkeypatch.setattr(session_module, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(session_module, "sleep", lambda seconds: None)

    with pytest.raises(TimeoutError, match="waiting for prompt"):
        session.exec_interactive(
            "wizard",
            interaction=InteractionSpec(
                steps=(
                    InteractionStep(input_text="alice"),
                    InteractionStep(input_text="secret", wait_for="Password:", sensitive=True),
                ),
                step_timeout=0.01,
                idle_timeout=None,
            ),
        )

    assert channel.sent_payloads == [b"alice\n"]


def test_exec_interactive_does_not_treat_split_expected_prompt_as_unmatched(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Password:"],
        after_send=[([b"done\n"], [])],
        exit_code=0,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    injected = {"done": False}

    def fake_sleep(seconds: float) -> None:
        del seconds
        if not injected["done"]:
            channel.stdout_chunks.append(b" ")
            injected["done"] = True

    monkeypatch.setattr(session_module, "sleep", fake_sleep)

    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec(
            steps=(InteractionStep(input_text="secret", wait_for="Password: ", sensitive=True),),
            stop_on_unmatched_prompt=True,
            idle_timeout=None,
        ),
    )

    assert channel.sent_payloads == [b"secret\n"]
    assert result.exit_code == 0
    assert result.transcript == "Password: done\n"


def test_exec_interactive_supports_immediate_first_step_with_delay(monkeypatch: pytest.MonkeyPatch) -> None:
    channel = FakeInteractiveChannel(
        after_send=[([b"ready\n"], [])],
        exit_code=0,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]
    ticks = iter([0.0, 0.0, 0.2, 0.6, 0.6, 0.7, 0.7])
    monkeypatch.setattr(session_module, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(session_module, "sleep", lambda seconds: None)

    result = session.exec_interactive(
        "wizard",
        interaction=InteractionSpec(
            steps=(InteractionStep(input_text="go", delay_seconds=0.5),),
            first_step_mode="immediate",
            idle_timeout=1.0,
        ),
    )

    assert channel.sent_payloads == [b"go\n"]
    assert result.stdout == "ready\n"


def test_exec_interactive_times_out_while_waiting_for_prompt(monkeypatch: pytest.MonkeyPatch) -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Username: "],
        never_exit=True,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]
    ticks = iter([0.0, 0.0, 0.0, 0.02, 0.02])
    monkeypatch.setattr(session_module, "monotonic", lambda: next(ticks))
    monkeypatch.setattr(session_module, "sleep", lambda seconds: None)

    with pytest.raises(TimeoutError, match="waiting for prompt"):
        session.exec_interactive(
            "wizard",
            interaction=InteractionSpec(
                steps=(InteractionStep(input_text="secret", wait_for="Password:"),),
                step_timeout=0.01,
            ),
        )

    assert channel.closed is True


def test_exec_interactive_rejects_unmatched_prompt_when_enabled() -> None:
    channel = FakeInteractiveChannel(
        initial_stdout=[b"Username: "],
        never_exit=True,
    )
    session = object.__new__(RemoteSession)
    session.client = FakeInteractiveClient(channel)  # type: ignore[attr-defined]

    with pytest.raises(TimeoutError, match="unexpected prompt"):
        session.exec_interactive(
            "wizard",
            interaction=InteractionSpec(
                steps=(InteractionStep(input_text="secret", wait_for="Password:"),),
                stop_on_unmatched_prompt=True,
            ),
        )


def test_download_artifacts_disambiguates_colliding_glob_filenames(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/a/capture.pcap", "/tmp/b/capture.pcap")  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download()  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="captures", remote_glob="/tmp/*/capture.pcap"),),
        tmp_path,
    )

    first, second = downloads["captures"]
    assert first.name == "capture.pcap"
    assert second.name == "capture-tmp_b_capture.pcap"


def test_download_artifacts_bounds_combined_glob_names(tmp_path: Path) -> None:
    client = FakeSftpClient()
    session = RemoteSession(FakeSessionConnectedRoute(client))
    paths = tuple(f"/tmp/{'a' * 180}{i}.pcap" for i in range(2))
    session.resolve_artifact_paths = lambda artifact: paths
    session.exists = lambda path: True
    for path in paths:
        client.files[path] = path.encode()
    artifact = ArtifactSpec(name="capture", remote_glob="/tmp/*.pcap", local_name="x" * 100 + ".pcap")
    copies = session.download_artifacts((artifact,), tmp_path)["capture"]
    assert [path.read_bytes() for path in copies] == [path.encode() for path in paths]
    assert all(len(path.name.encode("utf-8")) <= 255 and path.suffix == ".pcap" for path in copies)


def test_download_artifacts_disambiguates_existing_local_filename(tmp_path: Path) -> None:
    (tmp_path / "capture.pcap").write_bytes(b"already harvested")
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/final/capture.pcap",)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download()  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="capture", remote_path="/tmp/final/capture.pcap"),),
        tmp_path,
    )

    assert downloads["capture"] == (tmp_path / "capture-tmp_final_capture.pcap",)
    assert (tmp_path / "capture.pcap").read_bytes() == b"already harvested"
    assert (tmp_path / "capture-tmp_final_capture.pcap").exists()


@pytest.mark.parametrize(
    "leaf,explicit",
    [
        pytest.param("a" * 130 + ".pcap", False, id="implicit"),
        pytest.param("a" * 248 + ".tar.gz", True, id="explicit"),
        pytest.param("測" * 83 + ".pcap", False, id="multibyte"),
    ],
)
def test_download_artifacts_retries_long_names_without_overwriting_copies(
    tmp_path: Path, leaf: str, explicit: bool,
) -> None:
    client = FakeSftpClient()
    session = RemoteSession(FakeSessionConnectedRoute(client))
    session.exists = lambda path: True
    remote_path = f"/tmp/run/{leaf}"
    artifact = ArtifactSpec(name="capture", remote_path=remote_path, local_name=leaf if explicit else None)
    copies = []
    for data in (b"original", b"second", b"third"):
        client.files[remote_path] = data
        path, = session.download_artifacts((artifact,), tmp_path)["capture"]
        copies.append(path)

    assert copies[0].name == leaf
    assert [path.read_bytes() for path in copies] == [b"original", b"second", b"third"]
    assert all(len(path.name.encode("utf-8")) <= 255 for path in copies)
    assert all(path.name.endswith(".tar.gz" if explicit else ".pcap") for path in copies)
    assert set(tmp_path.iterdir()) == set(copies)


def test_download_artifacts_disambiguates_case_insensitive_local_collisions(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/a/Capture.pcap", "/tmp/b/capture.pcap")  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download()  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="captures", remote_glob="/tmp/*/capture.pcap"),),
        tmp_path,
    )

    first, second = downloads["captures"]
    assert first.name == "Capture.pcap"
    assert second.name == "capture-tmp_b_capture.pcap"


@pytest.mark.parametrize(
    ("local_name", "expected_name"),
    (
        ("CON.", "CON_"),
        ("CONIN$", "CONIN$_"),
        ("CONOUT$", "CONOUT$_"),
        ("PRN", "PRN_"),
        ("AUX.txt", "AUX.txt__"),
        ("nul ", "nul_"),
        ("COM1.log", "COM1.log__"),
        ("LPT9", "LPT9_"),
        ("bad<name>?*|.pcap", "bad_name____.pcap"),
        ("colon:name.txt", "colon_name.txt"),
        ("trail. ", "trail"),
    ),
)
def test_download_artifacts_normalizes_reserved_local_artifact_names(
    tmp_path: Path,
    local_name: str,
    expected_name: str,
) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download()  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="capture", remote_path=f"/tmp/{local_name}", local_name=local_name),),
        tmp_path,
    )

    assert downloads["capture"] == (tmp_path / expected_name,)


def test_download_artifacts_uses_deterministic_suffix_for_explicit_local_name_collisions(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    paths = {
        "glob": ("/tmp/output/result.tar.gz",),
        "archive": ("/tmp/job/.script_archives-random/0_results/result.tar.gz",),
    }
    session.resolve_artifact_paths = lambda artifact: paths[artifact.name]  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download()  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (
            ArtifactSpec(name="glob", remote_glob="/tmp/output/*.tar.gz"),
            ArtifactSpec(
                name="archive",
                remote_path="/tmp/job/.script_archives-random/0_results/result.tar.gz",
                local_name="result.tar.gz",
            ),
        ),
        tmp_path,
    )

    assert downloads["glob"] == (tmp_path / "result.tar.gz",)
    assert downloads["archive"] == (tmp_path / "result.tar-2.tar.gz",)


def test_download_artifacts_keeps_all_entries_for_duplicate_artifact_names(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    remote_paths = {
        "/tmp/first.txt": ("/tmp/first.txt",),
        "/tmp/second.txt": ("/tmp/second.txt",),
    }
    session.resolve_artifact_paths = lambda artifact: remote_paths[artifact.remote_path]  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download()  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (
            ArtifactSpec(name="shared", remote_path="/tmp/first.txt"),
            ArtifactSpec(name="shared", remote_path="/tmp/second.txt"),
        ),
        tmp_path,
    )

    assert downloads["shared"] == (tmp_path / "first.txt", tmp_path / "second.txt")


def test_download_artifacts_constrains_local_name_to_local_dir(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: (artifact.remote_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    captured_paths = []

    def fake_download(remote_path, local_path):
        del remote_path
        captured_paths.append(local_path)
        local_path.write_bytes(b"x")
        return local_path

    session.download = fake_download  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="capture", remote_path="/tmp/remote.txt", local_name="../secrets.txt"),),
        tmp_path,
    )

    assert captured_paths == [tmp_path / "secrets.txt"]
    assert downloads["capture"] == (tmp_path / "secrets.txt",)


def test_download_artifacts_rejects_symlink_destination_before_transfer(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    destination = tmp_path / "read.txt"
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == destination:
            return True
        return original_is_symlink(self)

    session.exists = lambda remote_path: True  # type: ignore[method-assign]
    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(PermissionError, match="symlinked destination"):
        session.download_artifacts(
            (ArtifactSpec(name="capture", remote_path="/remote/read.txt"),),
            tmp_path,
        )

    assert client.sftp.gets == []
    assert not destination.exists()


def test_download_artifacts_rejects_remote_symlink_path_before_transfer(tmp_path: Path) -> None:
    client = FakeSftpClient()
    client.sftp.symlinks.add("/remote/read.txt")
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    session.exists = lambda remote_path: True  # type: ignore[method-assign]

    with pytest.raises(PermissionError, match="symlinked remote artifact"):
        session.download_artifacts(
            (ArtifactSpec(name="capture", remote_path="/remote/read.txt"),),
            tmp_path,
        )

    assert client.sftp.gets == []
    assert not (tmp_path / "read.txt").exists()


def test_download_artifacts_rejects_optional_remote_symlink_path_before_transfer(tmp_path: Path) -> None:
    client = FakeSftpClient()
    client.sftp.symlinks.add("/remote/read.txt")
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    session.exists = lambda remote_path: True  # type: ignore[method-assign]

    with pytest.raises(PermissionError, match="symlinked remote artifact"):
        session.download_artifacts(
            (ArtifactSpec(name="capture", remote_path="/remote/read.txt", required=False),),
            tmp_path,
        )

    assert client.sftp.gets == []
    assert not (tmp_path / "read.txt").exists()


def test_download_artifacts_rejects_remote_symlink_glob_before_transfer(tmp_path: Path) -> None:
    client = FakeSftpClient()
    client.files["/remote/captures/read.pcap"] = b"capture"
    client.sftp.symlinks.add("/remote/captures/read.pcap")
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    session.resolve_artifact_paths = lambda artifact: ("/remote/captures/read.pcap",)  # type: ignore[method-assign]

    with pytest.raises(PermissionError, match="symlinked remote artifact"):
        session.download_artifacts(
            (ArtifactSpec(name="capture", remote_glob="/remote/captures/*.pcap"),),
            tmp_path,
        )

    assert client.sftp.gets == []
    assert not (tmp_path / "read.pcap").exists()


def test_download_artifacts_rechecks_symlink_destination_after_transfer(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    client = FakeSftpClient()
    connected = FakeSessionConnectedRoute(client)
    session = RemoteSession(connected)
    session.exists = lambda remote_path: True  # type: ignore[method-assign]
    destination = tmp_path / "read.txt"
    destination_became_symlink = False
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == destination and destination_became_symlink:
            return True
        return original_is_symlink(self)

    def mark_destination_symlink(remote_path: str, local_path: Path) -> None:
        nonlocal destination_became_symlink
        del remote_path
        assert local_path.parent == tmp_path
        destination_became_symlink = True

    client.sftp.on_get = mark_destination_symlink
    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(PermissionError, match="symlinked destination"):
        session.download_artifacts(
            (ArtifactSpec(name="capture", remote_path="/remote/read.txt"),),
            tmp_path,
        )

    assert len(client.sftp.gets) == 1
    assert not destination.exists()
    assert not tuple(tmp_path.glob(".*wirestride-download-*"))


def test_download_artifacts_enforces_file_count_limit(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/a.txt", "/tmp/b.txt")  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download()  # type: ignore[attr-defined]

    with pytest.raises(ResourceLimitError, match="max_files=1"):
        session.download_artifacts(
            (ArtifactSpec(name="captures", remote_glob="/tmp/*.txt"),),
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=None, max_total_bytes=None),
        )


def test_download_artifacts_counts_existing_local_files_against_file_limit(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/new.txt",)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download(size=1)  # type: ignore[attr-defined]
    (tmp_path / "harvested.txt").write_bytes(b"old")

    with pytest.raises(ResourceLimitError, match="max_files=1"):
        session.download_artifacts(
            (ArtifactSpec(name="captures", remote_path="/tmp/new.txt"),),
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=None, max_total_bytes=None),
        )

    assert not (tmp_path / "new.txt").exists()


def test_download_artifacts_skips_paths_before_file_limit(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/old.txt",)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download(size=1)  # type: ignore[attr-defined]
    (tmp_path / "old.txt").write_bytes(b"old")

    downloads = session.download_artifacts(
        (ArtifactSpec(name="captures", remote_glob="/tmp/*.txt"),),
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=None, max_total_bytes=None),
        skip_remote_path=lambda remote_path: remote_path == "/tmp/old.txt",
    )

    assert downloads == {"captures": ()}


def test_download_artifacts_skips_only_matching_remote_paths(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/old.txt", "/tmp/new.txt")  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    statted: list[str] = []
    downloaded: list[str] = []

    def stat_file_size(remote_path: str) -> int:
        statted.append(remote_path)
        if remote_path == "/tmp/old.txt":
            raise AssertionError("skipped remote path must not be statted")
        return 1

    def download(remote_path: str, local_path: Path) -> Path:
        downloaded.append(remote_path)
        local_path.write_bytes(b"x")
        return local_path

    session.stat_file_size = stat_file_size  # type: ignore[attr-defined]
    session.download = download  # type: ignore[attr-defined]
    (tmp_path / "old.txt").write_bytes(b"old")

    downloads = session.download_artifacts(
        (ArtifactSpec(name="captures", remote_glob="/tmp/*.txt"),),
        tmp_path,
        artifact_limits=ArtifactLimits(max_files=2, max_file_bytes=None, max_total_bytes=None),
        skip_remote_path=lambda remote_path: remote_path == "/tmp/old.txt",
    )

    assert statted == ["/tmp/new.txt"]
    assert downloaded == ["/tmp/new.txt"]
    assert downloads == {"captures": (tmp_path / "new.txt",)}


def test_download_artifacts_skip_satisfies_missing_required_remote_path(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/old.txt",)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: False  # type: ignore[attr-defined]

    def stat_file_size(remote_path: str) -> int:
        raise AssertionError(f"skipped remote path must not be statted: {remote_path}")

    def download(remote_path: str, local_path: Path) -> Path:
        raise AssertionError(f"skipped remote path must not be downloaded: {remote_path}")

    session.stat_file_size = stat_file_size  # type: ignore[attr-defined]
    session.download = download  # type: ignore[attr-defined]

    downloads = session.download_artifacts(
        (ArtifactSpec(name="capture", remote_path="/tmp/old.txt", required=True),),
        tmp_path,
        skip_remote_path=lambda remote_path: remote_path == "/tmp/old.txt",
    )

    assert downloads == {"capture": ()}


def test_download_artifacts_skip_satisfies_empty_required_glob(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ()  # type: ignore[attr-defined]

    def stat_file_size(remote_path: str) -> int:
        raise AssertionError(f"skipped remote path must not be statted: {remote_path}")

    def download(remote_path: str, local_path: Path) -> Path:
        raise AssertionError(f"skipped remote path must not be downloaded: {remote_path}")

    class PendingSkip:
        def __init__(self) -> None:
            self.artifacts: list[ArtifactSpec] = []

        def __call__(self, remote_path: str) -> bool:
            return remote_path == "/tmp/job/capture-20260615-130000.pcap"

        def satisfies_missing_required_artifact(self, artifact: ArtifactSpec) -> bool:
            self.artifacts.append(artifact)
            return self("/tmp/job/capture-20260615-130000.pcap")

    session.stat_file_size = stat_file_size  # type: ignore[attr-defined]
    session.download = download  # type: ignore[attr-defined]
    artifact = ArtifactSpec(name="capture", remote_glob="/tmp/job/capture-*.pcap", required=True)
    skip_remote_path = PendingSkip()

    downloads = session.download_artifacts(
        (artifact,),
        tmp_path,
        skip_remote_path=skip_remote_path,
    )

    assert downloads == {"capture": ()}
    assert skip_remote_path.artifacts == [artifact]


def test_download_artifacts_rejects_over_file_limit_before_skipping_paths(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/old.txt",)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download(size=1)  # type: ignore[attr-defined]
    (tmp_path / "old-a.txt").write_bytes(b"old")
    (tmp_path / "old-b.txt").write_bytes(b"old")

    with pytest.raises(ResourceLimitError, match="max_files=1"):
        session.download_artifacts(
            (ArtifactSpec(name="captures", remote_glob="/tmp/*.txt"),),
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=None, max_total_bytes=None),
            skip_remote_path=lambda remote_path: True,
        )


def test_download_artifacts_rejects_over_total_limit_before_skipping_paths(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/old.txt",)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download(size=1)  # type: ignore[attr-defined]
    (tmp_path / "old-a.txt").write_bytes(b"1234")
    (tmp_path / "old-b.txt").write_bytes(b"1234")

    with pytest.raises(ResourceLimitError, match="max_total_bytes=5"):
        session.download_artifacts(
            (ArtifactSpec(name="captures", remote_glob="/tmp/*.txt"),),
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=5),
            skip_remote_path=lambda remote_path: True,
        )


def test_download_artifacts_rejects_symlink_local_directory_inventory(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: (_ for _ in ()).throw(  # type: ignore[attr-defined]
        AssertionError("remote resolution must not run")
    )
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == tmp_path:
            return True
        return original_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(ResourceLimitError, match="local artifact directory .* is a symlink"):
        session.download_artifacts(
            (ArtifactSpec(name="captures", remote_path="/tmp/new.txt"),),
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=1, max_file_bytes=None, max_total_bytes=None),
        )


def test_download_artifacts_rejects_symlink_existing_local_artifact_inventory(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: (_ for _ in ()).throw(  # type: ignore[attr-defined]
        AssertionError("remote resolution must not run")
    )
    existing = tmp_path / "existing.txt"
    existing.write_bytes(b"old")
    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == existing:
            return True
        return original_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(ResourceLimitError, match="local artifact .* is a symlink"):
        session.download_artifacts(
            (ArtifactSpec(name="captures", remote_path="/tmp/new.txt"),),
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=2, max_file_bytes=None, max_total_bytes=None),
        )


def test_download_artifacts_enforces_per_file_size_limit(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/large.txt",)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 10  # type: ignore[attr-defined]
    session.download = lambda remote_path, local_path: local_path  # type: ignore[attr-defined]

    with pytest.raises(ResourceLimitError, match="max_file_bytes=5"):
        session.download_artifacts(
            (ArtifactSpec(name="large", remote_path="/tmp/large.txt"),),
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=5, max_total_bytes=None),
        )


def test_download_artifacts_enforces_total_size_limit(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/a.txt", "/tmp/b.txt")  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 6  # type: ignore[attr-defined]
    session.download = fake_artifact_download(size=6)  # type: ignore[attr-defined]

    with pytest.raises(ResourceLimitError, match="max_total_bytes=10"):
        session.download_artifacts(
            (ArtifactSpec(name="captures", remote_glob="/tmp/*.txt"),),
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=10),
        )


def test_download_artifacts_counts_existing_local_files_against_total_limit(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/new.txt",)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 2  # type: ignore[attr-defined]
    session.download = fake_artifact_download(size=2)  # type: ignore[attr-defined]
    (tmp_path / "harvested.txt").write_bytes(b"x" * 9)

    with pytest.raises(ResourceLimitError, match="max_total_bytes=10"):
        session.download_artifacts(
            (ArtifactSpec(name="captures", remote_path="/tmp/new.txt"),),
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=10),
        )

    assert not (tmp_path / "new.txt").exists()


def test_download_artifacts_enforces_actual_transferred_file_size(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/growing.txt",)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 4  # type: ignore[attr-defined]
    session.download = fake_artifact_download(size=6)  # type: ignore[attr-defined]

    with pytest.raises(ResourceLimitError, match="max_file_bytes=5"):
        session.download_artifacts(
            (ArtifactSpec(name="growing", remote_path="/tmp/growing.txt"),),
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=5, max_total_bytes=None),
        )

    assert not (tmp_path / "growing.txt").exists()


def test_download_artifacts_enforces_actual_transferred_total_size(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/a.txt", "/tmp/b.txt")  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 4  # type: ignore[attr-defined]
    session.download = fake_artifact_download(size=6)  # type: ignore[attr-defined]

    with pytest.raises(ResourceLimitError, match="max_total_bytes=10"):
        session.download_artifacts(
            (ArtifactSpec(name="captures", remote_glob="/tmp/*.txt"),),
            tmp_path,
            artifact_limits=ArtifactLimits(max_files=None, max_file_bytes=None, max_total_bytes=10),
        )

    assert (tmp_path / "a.txt").exists()
    assert not (tmp_path / "b.txt").exists()


def test_download_artifacts_rejects_forbidden_resolved_path_before_transfer(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    session.resolve_artifact_paths = lambda artifact: ("/tmp/wirestride/job/payload.sh",)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]
    session.stat_file_size = lambda remote_path: 1  # type: ignore[attr-defined]
    session.download = fake_artifact_download(size=1)  # type: ignore[attr-defined]

    with pytest.raises(ResumeContextError, match="not allowed in this runner context"):
        session.download_artifacts(
            (ArtifactSpec(name="capture", remote_glob="/tmp/wirestride/job/[p]ayload.sh"),),
            tmp_path,
            forbidden_remote_path=lambda path: path.endswith("/payload.sh"),
        )

    assert not (tmp_path / "payload.sh").exists()


def test_download_artifacts_forbidden_path_takes_priority_over_skip(tmp_path: Path) -> None:
    session = object.__new__(RemoteSession)
    forbidden_path = "/tmp/wirestride/job/payload.sh"
    statted: list[str] = []
    downloaded: list[str] = []

    session.resolve_artifact_paths = lambda artifact: (forbidden_path,)  # type: ignore[attr-defined]
    session.exists = lambda remote_path: True  # type: ignore[attr-defined]

    def stat_file_size(remote_path: str) -> int:
        statted.append(remote_path)
        return 1

    def download(remote_path: str, local_path: Path) -> Path:
        downloaded.append(remote_path)
        local_path.write_bytes(b"x")
        return local_path

    session.stat_file_size = stat_file_size  # type: ignore[attr-defined]
    session.download = download  # type: ignore[attr-defined]

    with pytest.raises(ResumeContextError, match="not allowed in this runner context"):
        session.download_artifacts(
            (ArtifactSpec(name="capture", remote_glob="/tmp/wirestride/job/[p]ayload.sh"),),
            tmp_path,
            forbidden_remote_path=lambda path: path == forbidden_path,
            skip_remote_path=lambda path: path == forbidden_path,
        )

    assert statted == []
    assert downloaded == []
    assert not (tmp_path / "payload.sh").exists()


@pytest.mark.parametrize(
    ("artifact", "missing_status"),
    (
        (ArtifactSpec(name="capture", remote_path="/tmp/one.pcap", required=False), 1),
        (ArtifactSpec(name="capture", remote_glob="/tmp/*.pcap", required=False), 0),
    ),
)
def test_optional_artifact_resolution_requires_a_remote_exit_status(tmp_path, artifact, missing_status) -> None:
    channel = FakeExecChannel(stdout_chunks=[], stderr_chunks=[], exit_code=missing_status)
    session = RemoteSession(FakeSessionConnectedRoute(FakeExecClient(channel)))
    assert session.download_artifacts((artifact,), tmp_path) == {"capture": ()}

    channel.exit_code = -1
    with pytest.raises(RemoteCommandError) as error:
        session.download_artifacts((artifact,), tmp_path)
    assert error.value.exit_code == -1


def test_resolve_artifact_paths_quotes_glob_before_shell_expansion() -> None:
    session = object.__new__(RemoteSession)
    captured = {}

    def fake_exec(command: str):
        captured["command"] = command
        return session_module.CommandResult(command=command, exit_code=0, stdout="", stderr="")

    session.exec = fake_exec  # type: ignore[attr-defined]

    session.resolve_artifact_paths(
        ArtifactSpec(name="captures", remote_glob="$(touch /tmp/pwn)/capture*.pcap")
    )

    command = captured["command"]
    assert "set -- $(touch /tmp/pwn)/capture*.pcap" not in command
    assert "gh_glob_pattern='$(touch /tmp/pwn)/capture*.pcap'" in command
    assert "set -- $gh_glob_pattern" in command
    assert "printf '%s\\000' \"$path\"" in command


def test_resolve_artifact_paths_rejects_control_characters_from_glob_output() -> None:
    session = object.__new__(RemoteSession)

    def fake_exec(command: str):
        return session_module.CommandResult(
            command=command,
            exit_code=0,
            stdout="/tmp/good.pcap\0/tmp/bad\n/etc/passwd\0",
            stderr="",
        )

    session.exec = fake_exec  # type: ignore[attr-defined]

    with pytest.raises(RemoteCommandError, match="control characters"):
        session.resolve_artifact_paths(ArtifactSpec(name="captures", remote_glob="/tmp/*.pcap"))
