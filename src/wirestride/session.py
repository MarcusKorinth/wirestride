"""Remote session helpers wrapping a connected Paramiko route."""

from __future__ import annotations

import codecs
import stat
from collections.abc import Callable
from pathlib import Path, PurePosixPath
from tempfile import NamedTemporaryFile
from time import monotonic, sleep

from wirestride._artifact_limits import (
    check_artifact_count,
    check_artifact_file_size,
    check_artifact_total_size,
    local_artifact_inventory,
)
from wirestride.errors import InteractiveLaunchError, RemoteCommandError, ResourceLimitError, ResumeContextError
from wirestride.models import (
    ArtifactLimits,
    ArtifactSpec,
    CommandResult,
    InteractionSpec,
    InteractiveResult,
    TransferLimits,
)
from wirestride.route import ConnectedRoute
from wirestride.utils import (
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_MAX_TRANSCRIPT_BYTES,
    DEFAULT_OPERATION_TIMEOUT,
    DEFAULT_TRANSFER_IDLE_TIMEOUT,
    bounded_artifact_name,
    call_with_optional_kwargs,
    local_basename,
    normalize_local_artifact_name,
    safe_name,
    shell_expand_glob,
    shell_join,
)

DEFAULT_ARTIFACT_LIMITS = ArtifactLimits()
DEFAULT_TRANSFER_LIMITS = TransferLimits()
_DEFAULT_DOWNLOAD_MAX_BYTES = object()
_DEFAULT_DOWNLOAD_CHUNK_BYTES = 1024 * 1024
# A zero timeout polls immediately available data without waiting. Bound that
# poll as well, even if a channel never stops advertising more output.
_MAX_IMMEDIATE_READS = 64


class RemoteSession:
    """Convenience wrapper around the target client of a connected route."""

    def __init__(
        self,
        connected_route: ConnectedRoute,
        *,
        default_timeout: float | None = DEFAULT_OPERATION_TIMEOUT,
        transfer_idle_timeout: float | None = DEFAULT_TRANSFER_IDLE_TIMEOUT,
        max_output_bytes: int | None = DEFAULT_MAX_OUTPUT_BYTES,
        max_transcript_bytes: int | None = DEFAULT_MAX_TRANSCRIPT_BYTES,
        artifact_limits: ArtifactLimits | None = DEFAULT_ARTIFACT_LIMITS,
        transfer_limits: TransferLimits | None = None,
    ) -> None:
        self.connected_route = connected_route
        self.client = connected_route.target_client
        self.default_timeout = default_timeout
        self.transfer_idle_timeout = transfer_idle_timeout
        self.max_output_bytes = max_output_bytes
        self.max_transcript_bytes = max_transcript_bytes
        self.artifact_limits = DEFAULT_ARTIFACT_LIMITS if artifact_limits is None else artifact_limits
        self.transfer_limits = DEFAULT_TRANSFER_LIMITS if transfer_limits is None else transfer_limits

    @property
    def target_user(self) -> str:
        return self.connected_route.route.target.user

    def exec(
        self,
        command: str,
        *,
        timeout: float | None = None,
        get_pty: bool = False,
        environment: dict[str, str] | None = None,
        stdin_data: str | bytes | None = None,
        check: bool = False,
        max_output_bytes: int | None = None,
    ) -> CommandResult:
        effective_timeout = self._effective_default_timeout(timeout)
        stdin, stdout, stderr = self.client.exec_command(
            command,
            timeout=effective_timeout,
            get_pty=get_pty,
            environment=environment,
        )
        if stdin_data is not None:
            payload = stdin_data.encode("utf-8") if isinstance(stdin_data, str) else stdin_data
            stdin.write(payload)
            flush = getattr(stdin, "flush", None)
            if callable(flush):
                flush()
        close = getattr(stdin, "close", None)
        if callable(close):
            close()
        output_limit = self._effective_max_output_bytes(max_output_bytes)
        stdout_text, stderr_text, exit_code = self._drain_exec_streams(
            stdout,
            stderr,
            timeout=effective_timeout,
            max_output_bytes=output_limit,
        )
        result = CommandResult(
            command=command,
            exit_code=exit_code,
            stdout=stdout_text,
            stderr=stderr_text,
        )
        if check and exit_code != 0:
            raise RemoteCommandError(command, exit_code, stderr_text)
        return result

    def exec_argv(
        self,
        argv: tuple[str, ...] | list[str],
        *,
        timeout: float | None = None,
        get_pty: bool = False,
        environment: dict[str, str] | None = None,
        stdin_data: str | bytes | None = None,
        check: bool = False,
        max_output_bytes: int | None = None,
    ) -> CommandResult:
        return self.exec(
            shell_join(list(argv)),
            timeout=timeout,
            get_pty=get_pty,
            environment=environment,
            stdin_data=stdin_data,
            check=check,
            max_output_bytes=max_output_bytes,
        )

    def exec_interactive(
        self,
        command: str,
        *,
        interaction: InteractionSpec | None = None,
        timeout: float | None = None,
        check: bool = False,
        max_output_bytes: int | None = None,
        max_transcript_bytes: int | None = None,
    ) -> InteractiveResult:
        effective_timeout = self._effective_default_timeout(timeout)
        transport = self.client.get_transport()
        if transport is None:
            raise InteractiveLaunchError(f"failed to launch interactive command: {command}")
        channel = None
        try:
            channel = transport.open_session()
            channel.get_pty()
            channel.exec_command(command)
        except Exception as exc:
            if channel is not None:
                close = getattr(channel, "close", None)
                if callable(close):
                    close()
            raise InteractiveLaunchError(f"failed to launch interactive command: {command}") from exc
        try:
            output_limit = self._effective_max_output_bytes(max_output_bytes)
            transcript_limit = self._effective_max_transcript_bytes(max_transcript_bytes)
            stdout_text, stderr_text, transcript_parts, sent_step_count, exit_code = self._drive_interactive_channel(
                channel,
                interaction=interaction,
                timeout=effective_timeout,
                max_output_bytes=output_limit,
                max_transcript_bytes=transcript_limit,
            )
        finally:
            close = getattr(channel, "close", None)
            if callable(close):
                close()
        if interaction is not None and interaction.redact_sensitive_output:
            stdout_text, stderr_text, transcript_text = self._redact_sensitive_interactive_output(
                interaction,
                stdout_text=stdout_text,
                stderr_text=stderr_text,
                transcript_parts=transcript_parts,
            )
        else:
            transcript_text = "".join(transcript_parts)
        result = InteractiveResult(
            command=command,
            exit_code=exit_code,
            transcript=transcript_text,
            stdout=stdout_text,
            stderr=stderr_text,
            sent_step_count=sent_step_count,
        )
        if check and exit_code != 0:
            raise RemoteCommandError(command, exit_code, stderr_text or transcript_text)
        return result

    def mkdir(self, remote_path: str, *, timeout: float | None = None) -> None:
        self.exec(
            f"umask 077; mkdir -p -- {shell_join([remote_path])}",
            check=True,
            timeout=timeout,
        )

    def exists(self, remote_path: str, *, timeout: float | None = None) -> bool:
        result = self.exec(f"test -e {shell_join([remote_path])}", timeout=timeout)
        if result.exit_code not in (0, 1):
            raise RemoteCommandError(result.command, result.exit_code, result.stderr)
        return result.exit_code == 0

    def remove_tree(self, remote_path: str, *, timeout: float | None = None) -> None:
        self.exec(f"rm -rf -- {shell_join([remote_path])}", check=True, timeout=timeout)

    def read_text(
        self,
        remote_path: str,
        *,
        max_bytes: int | None = None,
        timeout: float | None = None,
    ) -> str:
        effective_timeout = self._effective_transfer_timeout(timeout)
        with self.client.open_sftp() as sftp:
            self._set_sftp_timeout(sftp, effective_timeout)
            with sftp.file(remote_path, "r") as remote_file:
                if max_bytes is None:
                    payload = remote_file.read()
                else:
                    payload = remote_file.read(max_bytes + 1)
                    if len(payload) > max_bytes:
                        raise ResourceLimitError(
                            f"remote file {remote_path} exceeded max_bytes={max_bytes}"
                        )
                return payload.decode("utf-8", errors="replace")

    def read_text_tail(
        self,
        remote_path: str,
        *,
        max_bytes: int,
        timeout: float | None = None,
    ) -> str:
        if max_bytes < 0:
            raise ResourceLimitError(f"remote file {remote_path} exceeded max_bytes={max_bytes}")
        effective_timeout = self._effective_transfer_timeout(timeout)
        with self.client.open_sftp() as sftp:
            self._set_sftp_timeout(sftp, effective_timeout)
            file_size = self._sftp_file_size(sftp, remote_path)
            offset = max(0, file_size - max_bytes)
            with sftp.file(remote_path, "r") as remote_file:
                remote_file.seek(offset)
                payload = remote_file.read(max_bytes)
                return payload.decode("utf-8", errors="replace")

    def upload_text(
        self,
        remote_path: str,
        content: str,
        *,
        mode: int | None = None,
        timeout: float | None = None,
    ) -> None:
        effective_timeout = self._effective_transfer_timeout(timeout)
        with self.client.open_sftp() as sftp:
            self._set_sftp_timeout(sftp, effective_timeout)
            with sftp.file(remote_path, "w") as remote_file:
                if mode is not None:
                    sftp.chmod(remote_path, mode)
                remote_file.write(content.encode("utf-8"))

    def download(
        self,
        remote_path: str,
        local_path: Path,
        *,
        timeout: float | None = None,
        max_bytes=_DEFAULT_DOWNLOAD_MAX_BYTES,
        transfer_limits: TransferLimits | None = None,
    ) -> Path:
        effective_timeout = self._effective_transfer_timeout(timeout)
        effective_max_bytes = (
            self._effective_artifact_limits(None).max_file_bytes
            if max_bytes is _DEFAULT_DOWNLOAD_MAX_BYTES
            else max_bytes
        )
        effective_transfer_limits = self._effective_transfer_limits(transfer_limits)
        self._reject_existing_local_download_symlink_components(local_path.parent)
        local_path.parent.mkdir(parents=True, exist_ok=True)
        self._reject_existing_local_download_symlink_components(local_path.parent)
        self._reject_local_download_symlink(local_path)
        temp_path: Path | None = None
        with self.client.open_sftp() as sftp:
            try:
                self._set_sftp_timeout(sftp, effective_timeout)
                self._reject_remote_artifact_symlink(sftp, remote_path)
                file_size: int | None = None
                if effective_max_bytes is not None:
                    file_size = self._sftp_file_size(sftp, remote_path)
                if effective_max_bytes is not None:
                    assert file_size is not None
                    if file_size > effective_max_bytes:
                        raise ResourceLimitError(
                            f"remote artifact {remote_path} exceeded max_bytes={effective_max_bytes}"
                        )
                self._reject_remote_artifact_symlink(sftp, remote_path)
                # Keep the stage distinct even if the caller requests a temporary-looking filename.
                suffix = ".part" if local_path.name.rstrip(" .").casefold().endswith(".tmp") else ".tmp"
                with NamedTemporaryFile(
                    mode="wb", prefix=".wirestride-download-", suffix=suffix, dir=local_path.parent, delete=False,
                ) as local_file:
                    temp_path = Path(local_file.name)
                    self._reject_existing_local_download_symlink_components(local_path.parent)
                    self._reject_local_download_symlink(local_path)
                    if effective_transfer_limits.max_bytes_per_second is not None:
                        self._download_file_throttled(
                            sftp,
                            remote_path,
                            local_file,
                            max_bytes=effective_max_bytes,
                            expected_size=file_size,
                            transfer_limits=effective_transfer_limits,
                        )
                    else:
                        getfo = getattr(sftp, "getfo", None)
                        if callable(getfo):
                            getfo(remote_path, local_file)
                        else:
                            local_file.close()
                            sftp.get(remote_path, str(temp_path))
                if effective_max_bytes is not None:
                    transferred_size = temp_path.stat().st_size
                    if transferred_size > effective_max_bytes:
                        raise ResourceLimitError(
                            f"downloaded artifact {remote_path} exceeded max_bytes={effective_max_bytes}"
                        )
                self._reject_existing_local_download_symlink_components(local_path.parent)
                self._reject_local_download_symlink(local_path)
                temp_path.replace(local_path)
            except BaseException:
                if temp_path is not None:
                    self._remove_local_file_best_effort(temp_path)
                raise
        return local_path

    @staticmethod
    def _reject_local_download_symlink(local_path: Path) -> None:
        if local_path.is_symlink():
            raise PermissionError(f"refusing to download artifact through symlinked destination: {local_path}")

    @classmethod
    def _reject_existing_local_download_symlink_components(cls, path: Path) -> None:
        current = path.anchor
        components = path.parts[1:] if path.anchor else path.parts
        candidate = Path(current) if current else Path()
        for component in components:
            candidate = candidate / component
            if candidate.exists() or candidate.is_symlink():
                cls._reject_local_download_symlink(candidate)
            else:
                break

    @staticmethod
    def _reject_remote_artifact_symlink(sftp, remote_path: str) -> None:
        lstat = getattr(sftp, "lstat", None)
        if not callable(lstat):
            return
        attrs = lstat(remote_path)
        mode = getattr(attrs, "st_mode", None)
        if mode is not None and stat.S_ISLNK(mode):
            raise PermissionError(f"refusing to download symlinked remote artifact: {remote_path}")

    def resolve_artifact_paths(self, artifact: ArtifactSpec, *, timeout: float | None = None) -> tuple[str, ...]:
        if artifact.remote_path is not None:
            self._validate_resolved_artifact_path(artifact, artifact.remote_path)
            return (artifact.remote_path,)

        assert artifact.remote_glob is not None
        result = self._call_with_optional_timeout(
            self.exec,
            "\n".join(
                (
                    shell_expand_glob(artifact.remote_glob),
                    'for path in "$@"; do',
                    "  if [ -e \"$path\" ]; then printf '%s\\000' \"$path\" || exit 1; fi",
                    "done",
                )
            ),
            timeout=timeout,
        )
        if result.exit_code != 0:
            raise RemoteCommandError(result.command, result.exit_code, result.stderr)
        paths = tuple(path for path in result.stdout.split("\0") if path)
        for path in paths:
            self._validate_resolved_artifact_path(artifact, path)
        return paths

    def download_artifacts(
        self,
        artifacts: tuple[ArtifactSpec, ...],
        local_dir: Path,
        *,
        timeout: float | None = None,
        artifact_limits: ArtifactLimits | None = None,
        transfer_limits: TransferLimits | None = None,
        forbidden_remote_path: Callable[[str], bool] | None = None,
        skip_remote_path: Callable[[str], bool] | None = None,
    ) -> dict[str, tuple[Path, ...]]:
        downloads: dict[str, tuple[Path, ...]] = {}
        reserved_names: set[str] = set()
        limits = self._effective_artifact_limits(artifact_limits)
        resolved_file_count, total_download_bytes = self._local_artifact_inventory(local_dir, limits)
        check_artifact_count(count=resolved_file_count, limits=limits)
        check_artifact_total_size(total_size=total_download_bytes, limits=limits)
        for artifact in artifacts:
            resolved = self._call_with_optional_timeout(
                self.resolve_artifact_paths,
                artifact,
                timeout=timeout,
            )
            if not resolved:
                if (
                    artifact.required
                    and skip_remote_path is not None
                    and self._missing_required_artifact_satisfied(artifact, skip_remote_path)
                ):
                    downloads.setdefault(artifact.name, ())
                    continue
                if artifact.required:
                    raise RemoteCommandError(
                        f"resolve artifact {artifact.name}",
                        1,
                        f"artifact not found for {artifact.name}",
                    )
                downloads.setdefault(artifact.name, ())
                continue

            existing_remote_paths = resolved
            if forbidden_remote_path is not None:
                for remote_path in existing_remote_paths:
                    if forbidden_remote_path(remote_path):
                        raise ResumeContextError(
                            f"resolved artifact path {remote_path!r} is not allowed in this runner context"
                        )
            if skip_remote_path is not None:
                existing_remote_paths = tuple(
                    remote_path for remote_path in existing_remote_paths if not skip_remote_path(remote_path)
                )
                if not existing_remote_paths:
                    downloads.setdefault(artifact.name, ())
                    continue
            if artifact.remote_path is not None and not self._call_with_optional_timeout(
                self.exists,
                artifact.remote_path,
                timeout=timeout,
            ):
                if artifact.required:
                    raise RemoteCommandError(
                        f"resolve artifact {artifact.name}",
                        1,
                        f"artifact not found for {artifact.name}",
                    )
                downloads.setdefault(artifact.name, ())
                continue

            local_paths = []
            normalized_local_name = None
            if artifact.local_name is not None:
                normalized_local_name = normalize_local_artifact_name(
                    artifact.local_name,
                    fallback=artifact.name,
                )
            for remote_path in existing_remote_paths:
                filename = normalized_local_name or local_basename(remote_path)
                if len(existing_remote_paths) > 1 and normalized_local_name is not None:
                    filename = bounded_artifact_name(
                        f"{Path(normalized_local_name).stem}-{local_basename(remote_path)}"
                    )
                filename = normalize_local_artifact_name(filename, fallback=artifact.name)
                filename = self._reserve_local_artifact_name(
                    filename,
                    remote_path,
                    reserved_names,
                    local_dir=local_dir,
                    deterministic_suffix=normalized_local_name is not None,
                )
                try:
                    file_size = self._call_with_optional_timeout(
                        self.stat_file_size,
                        remote_path,
                        timeout=timeout,
                    )
                except FileNotFoundError:
                    if artifact.required:
                        raise
                    continue
                check_artifact_count(count=resolved_file_count + 1, limits=limits)
                check_artifact_file_size(remote_path=remote_path, size=file_size, limits=limits)
                next_total_download_bytes = total_download_bytes + file_size
                check_artifact_total_size(total_size=next_total_download_bytes, limits=limits)
                download_kwargs: dict[str, object] = {
                    "max_bytes": limits.max_file_bytes,
                    "timeout": timeout,
                }
                if transfer_limits is not None:
                    download_kwargs["transfer_limits"] = transfer_limits
                try:
                    local_path = call_with_optional_kwargs(
                        self.download,
                        remote_path,
                        local_dir / filename,
                        optional_kwargs=download_kwargs,
                    )
                except FileNotFoundError:
                    if artifact.required:
                        raise
                    # A missing local staging path can raise the same error.
                    try:
                        self._call_with_optional_timeout(self.stat_file_size, remote_path, timeout=timeout)
                    except FileNotFoundError:
                        continue
                    raise
                try:
                    transferred_size = local_path.stat().st_size
                    check_artifact_file_size(remote_path=remote_path, size=transferred_size, limits=limits)
                    next_total_download_bytes = total_download_bytes + transferred_size
                    check_artifact_total_size(total_size=next_total_download_bytes, limits=limits)
                except ResourceLimitError:
                    self._remove_local_file_best_effort(local_path)
                    raise
                resolved_file_count += 1
                total_download_bytes = next_total_download_bytes
                local_paths.append(local_path)
            downloads[artifact.name] = downloads.get(artifact.name, ()) + tuple(local_paths)
        return downloads

    @staticmethod
    def _missing_required_artifact_satisfied(
        artifact: ArtifactSpec,
        skip_remote_path: Callable[[str], bool],
    ) -> bool:
        satisfies_missing = getattr(
            skip_remote_path,
            "satisfies_missing_required_artifact",
            None,
        )
        if not callable(satisfies_missing):
            return False
        return bool(satisfies_missing(artifact))

    def stat_file_size(self, remote_path: str, *, timeout: float | None = None) -> int:
        effective_timeout = self._effective_transfer_timeout(timeout)
        with self.client.open_sftp() as sftp:
            self._set_sftp_timeout(sftp, effective_timeout)
            return self._sftp_file_size(sftp, remote_path)

    def _effective_default_timeout(self, timeout: float | None) -> float | None:
        if timeout is not None:
            return timeout
        return getattr(self, "default_timeout", DEFAULT_OPERATION_TIMEOUT)

    def _effective_transfer_timeout(self, timeout: float | None) -> float | None:
        if timeout is not None:
            return timeout
        return getattr(self, "transfer_idle_timeout", DEFAULT_TRANSFER_IDLE_TIMEOUT)

    def _effective_max_output_bytes(self, max_output_bytes: int | None) -> int | None:
        if max_output_bytes is not None:
            return max_output_bytes
        return getattr(self, "max_output_bytes", DEFAULT_MAX_OUTPUT_BYTES)

    def _effective_max_transcript_bytes(self, max_transcript_bytes: int | None) -> int | None:
        if max_transcript_bytes is not None:
            return max_transcript_bytes
        return getattr(self, "max_transcript_bytes", DEFAULT_MAX_TRANSCRIPT_BYTES)

    def _effective_artifact_limits(self, artifact_limits: ArtifactLimits | None) -> ArtifactLimits:
        if artifact_limits is not None:
            return artifact_limits
        return getattr(self, "artifact_limits", DEFAULT_ARTIFACT_LIMITS)

    def _effective_transfer_limits(self, transfer_limits: TransferLimits | None) -> TransferLimits:
        if transfer_limits is not None:
            return transfer_limits
        return getattr(self, "transfer_limits", DEFAULT_TRANSFER_LIMITS)

    @staticmethod
    def _download_file_throttled(
        sftp,
        remote_path: str,
        local_file,
        *,
        max_bytes: int | None,
        expected_size: int | None,
        transfer_limits: TransferLimits,
    ) -> None:
        max_bytes_per_second = transfer_limits.max_bytes_per_second
        if max_bytes_per_second is None:
            raise ValueError("throttled download requires max_bytes_per_second")
        chunk_size = min(_DEFAULT_DOWNLOAD_CHUNK_BYTES, max_bytes_per_second)
        transferred = 0
        with sftp.file(remote_path, "rb") as remote_file:
            while True:
                chunk_started_at = monotonic()
                read_size = chunk_size
                if max_bytes is not None:
                    read_size = min(read_size, max_bytes - transferred + 1)
                expected_remaining = None if expected_size is None else expected_size - transferred
                if expected_remaining is not None and 0 < expected_remaining <= chunk_size:
                    read_size = min(read_size, expected_remaining)
                chunk = remote_file.read(read_size)
                if not chunk:
                    break
                next_transferred = transferred + len(chunk)
                if max_bytes is not None and next_transferred > max_bytes:
                    raise ResourceLimitError(
                        f"downloaded artifact {remote_path} exceeded max_bytes={max_bytes}"
                    )
                local_file.write(chunk)
                transferred = next_transferred
                chunk_budget = len(chunk) / max_bytes_per_second
                delay = chunk_budget - (monotonic() - chunk_started_at)
                if delay > 0:
                    sleep(delay)

    @staticmethod
    def _local_artifact_inventory(local_dir: Path, limits: ArtifactLimits) -> tuple[int, int]:
        if limits.max_files is None and limits.max_total_bytes is None:
            return 0, 0
        return local_artifact_inventory(local_dir)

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
    def _set_sftp_timeout(sftp, timeout: float | None) -> None:
        if timeout is None:
            return
        get_channel = getattr(sftp, "get_channel", None)
        if not callable(get_channel):
            return
        channel = get_channel()
        settimeout = getattr(channel, "settimeout", None)
        if callable(settimeout):
            settimeout(timeout)

    @staticmethod
    def _remove_local_file_best_effort(path: Path) -> None:
        try:
            path.unlink()
        except OSError:
            return

    @staticmethod
    def _validate_resolved_artifact_path(artifact: ArtifactSpec, remote_path: str) -> None:
        if not remote_path or any(ord(char) < 32 or ord(char) == 127 for char in remote_path):
            raise RemoteCommandError(
                f"resolve artifact {artifact.name}",
                1,
                "resolved artifact path contains control characters",
            )

    @staticmethod
    def _sftp_file_size(sftp, remote_path: str) -> int:
        RemoteSession._reject_remote_artifact_symlink(sftp, remote_path)
        stat = getattr(sftp, "stat", None)
        if not callable(stat):
            return 0
        attrs = stat(remote_path)
        size = getattr(attrs, "st_size", None)
        if size is None:
            return 0
        return int(size)

    @staticmethod
    def _redact_sensitive_interactive_output(
        interaction: InteractionSpec,
        *,
        stdout_text: str,
        stderr_text: str,
        transcript_parts: list[str],
    ) -> tuple[str, str, str]:
        sensitive_values = sorted(
            dict.fromkeys(
                step.input_text for step in interaction.steps if step.sensitive and step.input_text
            ),
            key=len,
            reverse=True,
        )

        def redact(text: str) -> str:
            for value in sensitive_values:
                text = text.replace(value, "[REDACTED]")
            return text

        stdout_text, stderr_text = redact(stdout_text), redact(stderr_text)
        if sensitive_values and stdout_text and stderr_text:
            # An echo can span two bursts separated by the other stream.
            # Use the fully redacted streams if rendering individual bursts
            # would expose any part of the echo.
            if (
                "".join(map(redact, transcript_parts[::2])) != stdout_text
                or "".join(map(redact, transcript_parts[1::2])) != stderr_text
            ):
                return stdout_text, stderr_text, redact(stdout_text + stderr_text)
        return stdout_text, stderr_text, redact("".join(transcript_parts))

    def _drain_exec_streams(
        self,
        stdout,
        stderr,
        *,
        timeout: float | None,
        max_output_bytes: int | None,
    ) -> tuple[str, str, int]:
        channel = stdout.channel
        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        output_bytes = 0
        deadline = None if timeout is None else monotonic() + timeout
        reads = 0

        def append_chunk(target: list[bytes], chunk: bytes) -> None:
            nonlocal output_bytes
            output_bytes += len(chunk)
            if max_output_bytes is not None and output_bytes > max_output_bytes:
                close = getattr(channel, "close", None)
                if callable(close):
                    close()
                raise ResourceLimitError(
                    f"remote command output exceeded max_output_bytes={max_output_bytes}"
                )
            target.append(chunk)

        while True:
            made_progress = False

            # Give both streams and the deadline a turn even under continuous output.
            if channel.recv_ready():
                append_chunk(stdout_chunks, channel.recv(32768))
                made_progress = True

            if channel.recv_stderr_ready():
                append_chunk(stderr_chunks, channel.recv_stderr(32768))
                made_progress = True

            reads += 1
            exited = channel.exit_status_ready()
            buffered = channel.recv_ready() or channel.recv_stderr_ready()
            if timeout == 0 and buffered and made_progress and reads < _MAX_IMMEDIATE_READS:
                continue
            finished = exited and not buffered
            if deadline is not None and monotonic() >= deadline and not (finished and timeout == 0):
                close = getattr(channel, "close", None)
                if callable(close):
                    close()
                raise TimeoutError("remote command timed out while waiting for completion")

            if finished:
                break

            if not made_progress:
                sleep(0.01)

        return (
            b"".join(stdout_chunks).decode("utf-8", errors="replace"),
            b"".join(stderr_chunks).decode("utf-8", errors="replace"),
            channel.recv_exit_status(),
        )

    def _drive_interactive_channel(
        self,
        channel,
        *,
        interaction: InteractionSpec | None,
        timeout: float | None,
        max_output_bytes: int | None,
        max_transcript_bytes: int | None,
    ) -> tuple[str, str, list[str], int, int]:
        if interaction is None:
            interaction = InteractionSpec(steps=(), idle_timeout=None)
        stdout_text = ""
        stderr_text = ""
        transcript_parts: list[str] = []
        burst_stdout = burst_stderr = 0
        output_bytes = 0
        transcript_bytes = 0
        stdout_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        stderr_decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        output_events = 0
        sent_step_count = 0
        current_step_index = 0
        step_ready_at = None
        started_at = monotonic()
        last_output_at = started_at
        completion_started_at = started_at
        step_started_at = last_output_at
        step_output_base = 0
        step_search_start = (0, 0)
        reads = 0
        stdin_closed = False
        overall_deadline = None if timeout is None else started_at + timeout

        def close_stdin() -> None:
            nonlocal stdin_closed
            if stdin_closed:
                return
            shutdown_write = getattr(channel, "shutdown_write", None)
            if callable(shutdown_write):
                shutdown_write()
                stdin_closed = True
                return
            shutdown = getattr(channel, "shutdown", None)
            if callable(shutdown):
                shutdown(1)
                stdin_closed = True

        def step_timeout_error(prompt: str | None) -> TimeoutError:
            if prompt is not None:
                return TimeoutError(f"interactive command timed out waiting for prompt {prompt!r}")
            return TimeoutError("interactive command timed out while waiting for the next input opportunity")

        def check_limits(text: str) -> None:
            nonlocal output_bytes, transcript_bytes
            encoded_length = len(text.encode("utf-8", errors="replace"))
            output_bytes += encoded_length
            transcript_bytes += encoded_length
            if max_output_bytes is not None and output_bytes > max_output_bytes:
                close = getattr(channel, "close", None)
                if callable(close):
                    close()
                raise ResourceLimitError(
                    f"interactive command output exceeded max_output_bytes={max_output_bytes}"
                )
            if max_transcript_bytes is not None and transcript_bytes > max_transcript_bytes:
                close = getattr(channel, "close", None)
                if callable(close):
                    close()
                raise ResourceLimitError(
                    f"interactive transcript exceeded max_transcript_bytes={max_transcript_bytes}"
                )

        while True:
            made_progress = False
            before_stderr = burst_stderr

            if channel.recv_ready():
                chunk = channel.recv(32768)
                if chunk:
                    text = stdout_decoder.decode(chunk)
                    check_limits(text)
                    stdout_text += text
                    made_progress = True

            if channel.recv_stderr_ready():
                chunk = channel.recv_stderr(32768)
                if chunk:
                    text = stderr_decoder.decode(chunk)
                    check_limits(text)
                    stderr_text += text
                    made_progress = True

            exited = channel.exit_status_ready()
            buffered = channel.recv_ready() or channel.recv_stderr_ready()
            finished = exited and not buffered
            now = monotonic()
            if made_progress:
                output_events += 1
                reads += 1
                last_output_at = now
            waiting = current_step_index < len(interaction.steps)
            phase_timeout = interaction.step_timeout if waiting else interaction.completion_timeout
            if buffered and made_progress and reads < _MAX_IMMEDIATE_READS:
                if timeout == 0 or (phase_timeout == 0 and (overall_deadline is None or now < overall_deadline)):
                    continue
            if overall_deadline is not None and now >= overall_deadline and not (finished and timeout == 0):
                raise TimeoutError("interactive command timed out before completion")
            if waiting:
                if (interaction.step_timeout > 0 or (exited and buffered)) and (
                    now - step_started_at >= interaction.step_timeout
                ):
                    raise step_timeout_error(interaction.steps[current_step_index].wait_for)
            elif (
                interaction.completion_timeout is not None
                and now - completion_started_at >= interaction.completion_timeout
                and not (finished and interaction.completion_timeout == 0)
            ):
                raise TimeoutError("interactive command did not complete before completion_timeout expired")

            # Preserve stdout-then-stderr order within each burst so that a
            # split prompt or sensitive echo stays contiguous in the transcript.
            if not buffered and (burst_stdout < len(stdout_text) or burst_stderr < len(stderr_text)):
                transcript_parts.extend((stdout_text[burst_stdout:], stderr_text[burst_stderr:]))
                burst_stdout, burst_stderr = len(stdout_text), len(stderr_text)
            if exited:
                if finished:
                    break
                continue

            if waiting:
                step = interaction.steps[current_step_index]
                # Only a matched prompt can justify sending input mid-burst.
                # Drain a buffered banner before arming an unprompted response.
                if buffered and (
                    step.wait_for is None
                    or (
                        current_step_index + 1 < len(interaction.steps)
                        and interaction.steps[current_step_index + 1].wait_for is None
                    )
                ):
                    if interaction.step_timeout == 0:
                        raise step_timeout_error(step.wait_for)
                    continue
                if step.wait_for is not None and step_ready_at is None:
                    # A prompt must be contiguous on one stream. Keep only the
                    # suffix after that match, even if sending is delayed.
                    out_start, err_start = step_search_start
                    out_match = stdout_text.find(step.wait_for, out_start)
                    err_match = stderr_text.find(step.wait_for, err_start)
                    if out_match != -1 or err_match != -1:
                        step_ready_at = now
                        if out_match != -1:
                            step_search_start = (out_match + len(step.wait_for), max(err_start, before_stderr))
                        else:
                            step_search_start = (len(stdout_text), err_match + len(step.wait_for))
                    elif (
                        not buffered
                        and interaction.stop_on_unmatched_prompt
                        and any(
                            self._looks_like_prompt(view)
                            and not self._may_extend_to_expected_prompt(view, step.wait_for)
                            for view in (stdout_text[out_start:], stderr_text[err_start:])
                        )
                    ):
                        close = getattr(channel, "close", None)
                        if callable(close):
                            close()
                        raise TimeoutError(
                            f"interactive command encountered an unexpected prompt while waiting for {step.wait_for!r}"
                        )
                elif step.wait_for is None:
                    step_search_start = (len(stdout_text), len(stderr_text))
                    immediate_first = current_step_index == 0 and interaction.first_step_mode == "immediate"
                    if immediate_first and sent_step_count == 0:
                        step_ready_at = step_started_at
                    elif output_events > step_output_base and step_ready_at is None:
                        step_ready_at = now

                if step_ready_at is not None:
                    delay_seconds = step.delay_seconds or 0.0
                    if now >= step_ready_at + delay_seconds:
                        payload = step.input_text
                        if step.append_newline:
                            payload += "\n"
                        channel.sendall(payload.encode("utf-8"))
                        reads = 0
                        sent_step_count += 1
                        current_step_index += 1
                        if current_step_index < len(interaction.steps):
                            step_ready_at = None
                            step_started_at = now
                            step_output_base = output_events
                        else:
                            completion_started_at = now
                            close_stdin()
                        continue
                if interaction.step_timeout == 0:
                    raise step_timeout_error(step.wait_for)
            else:
                close_stdin()
                if interaction.idle_timeout is not None and now - last_output_at >= interaction.idle_timeout:
                    close = getattr(channel, "close", None)
                    if callable(close):
                        close()
                    raise TimeoutError("interactive command became idle before it completed")

            if not made_progress:
                sleep(0.01)

        stdout_tail = stdout_decoder.decode(b"", final=True)
        stderr_tail = stderr_decoder.decode(b"", final=True)
        if stdout_tail:
            check_limits(stdout_tail)
        if stderr_tail:
            check_limits(stderr_tail)
        transcript_parts.extend((stdout_tail, stderr_tail))

        return (
            stdout_text + stdout_tail,
            stderr_text + stderr_tail,
            transcript_parts,
            sent_step_count,
            channel.recv_exit_status(),
        )

    @staticmethod
    def _looks_like_prompt(text: str) -> bool:
        stripped = text.rstrip()
        if not stripped:
            return False
        last_line = stripped.splitlines()[-1].strip()
        if not last_line:
            return False
        lowered = last_line.lower()
        return (
            last_line.endswith((": ", ":", "?", ">"))
            or lowered.endswith("password")
            or lowered.endswith("password:")
        )

    @staticmethod
    def _may_extend_to_expected_prompt(text: str, wait_for: str) -> bool:
        max_suffix_length = min(len(text), max(0, len(wait_for) - 1))
        for suffix_length in range(max_suffix_length, 0, -1):
            if wait_for.startswith(text[-suffix_length:]):
                return True
        return False

    def _reserve_local_artifact_name(
        self,
        filename: str,
        remote_path: str,
        reserved_names: set[str],
        *,
        local_dir: Path,
        deterministic_suffix: bool = False,
    ) -> str:
        candidate = filename
        candidate_key = self._local_artifact_reservation_key(candidate)
        self._reject_local_download_symlink(local_dir / candidate)
        if candidate_key not in reserved_names and not self._local_artifact_path_reserved(local_dir / candidate):
            reserved_names.add(candidate_key)
            return candidate

        base = Path(filename)
        stem = base.stem or base.name
        extension = "".join(base.suffixes)
        counter = 2
        if not deterministic_suffix:
            remote_marker = PurePosixPath(remote_path)
            suffix_source = safe_name(
                str(remote_marker.parent / remote_marker.stem).strip("/"),
                fallback="artifact",
            )
            stem = f"{stem}-{suffix_source}"
            counter = 1

        while True:
            suffix = "" if counter == 1 else f"-{counter}"
            candidate = bounded_artifact_name(f"{stem}{suffix}{extension}")
            candidate_key = self._local_artifact_reservation_key(candidate)
            self._reject_local_download_symlink(local_dir / candidate)
            if candidate_key not in reserved_names and not self._local_artifact_path_reserved(local_dir / candidate):
                reserved_names.add(candidate_key)
                return candidate
            counter += 1

    @staticmethod
    def _local_artifact_path_reserved(path: Path) -> bool:
        return path.exists() or path.is_symlink()

    @staticmethod
    def _local_artifact_reservation_key(filename: str) -> str:
        return filename.rstrip(" .").casefold()

    def close(self) -> None:
        self.connected_route.close()

    def __enter__(self) -> RemoteSession:
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            self.close()
        except BaseException:
            if exc is None:
                raise
