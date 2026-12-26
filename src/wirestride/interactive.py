"""Synchronous interactive remote execution."""

from __future__ import annotations

from pathlib import Path

from wirestride.errors import InteractiveLaunchError, RemoteCommandError, RemoteStateError, RouteValidationError
from wirestride.models import CommandSpec, InteractiveResult, ScriptSpec, TransferLimits
from wirestride.session import DEFAULT_TRANSFER_LIMITS
from wirestride.tools._capture_staging import stage_sudo_artifact_manifest
from wirestride.tools.base import CommandAdapter, ToolAdapter
from wirestride.tools.script import ScriptAdapter
from wirestride.utils import (
    DEFAULT_OPERATION_TIMEOUT,
    DEFAULT_TRANSFER_IDLE_TIMEOUT,
    build_job_id,
    call_with_optional_kwargs,
    env_assignment_argv,
    env_exports,
    shell_join,
    validate_remote_base_dir,
    validate_remote_leaf_name,
)


class InteractiveRunner:
    """Run interactive remote commands and scripts in a synchronous SSH session."""

    _RESERVED_REMOTE_NAMES = frozenset({"interactive.sh", "askpass.sh", "sudo.password"})

    def __init__(
        self,
        session,
        *,
        remote_base_dir: str = "/tmp/wirestride",
        operation_timeout: float | None = DEFAULT_OPERATION_TIMEOUT,
        transfer_idle_timeout: float | None = DEFAULT_TRANSFER_IDLE_TIMEOUT,
        transfer_limits: TransferLimits | None = None,
    ) -> None:
        self.session = session
        self.remote_base_dir = validate_remote_base_dir(remote_base_dir)
        self.operation_timeout = operation_timeout
        self.transfer_idle_timeout = transfer_idle_timeout
        self._transfer_limits_omitted = transfer_limits is None
        self.transfer_limits: TransferLimits = (
            DEFAULT_TRANSFER_LIMITS if transfer_limits is None else transfer_limits
        )

    def run_command(
        self,
        spec: CommandSpec,
        *,
        job_id: str | None = None,
        local_dir: Path | None = None,
        cleanup_on_success: bool = True,
    ) -> InteractiveResult:
        return self.run_tool(
            CommandAdapter(),
            spec,
            job_id=job_id,
            local_dir=local_dir,
            cleanup_on_success=cleanup_on_success,
        )

    def run_tool(
        self,
        adapter: ToolAdapter,
        spec,
        *,
        job_id: str | None = None,
        local_dir: Path | None = None,
        cleanup_on_success: bool = True,
    ) -> InteractiveResult:
        if not isinstance(adapter, (CommandAdapter, ScriptAdapter)):
            raise RouteValidationError("interactive runner only supports CommandAdapter and ScriptAdapter")

        adapter.preflight(self.session, spec)
        raw_job_id = job_id or build_job_id()
        try:
            resolved_job_id = validate_remote_leaf_name(raw_job_id, field_name="job_id")
        except ValueError as exc:
            raise RouteValidationError(str(exc)) from exc

        remote_workdir = f"{self.remote_base_dir}/{resolved_job_id}"
        self._validate_reserved_remote_names(adapter, spec)
        self._mkdir(self.remote_base_dir)
        reservation_command = f"umask 077; {shell_join(['mkdir', '--', remote_workdir])}"
        reservation_result = self._exec(reservation_command)
        if reservation_result.exit_code != 0:
            raise RemoteStateError(
                f"refusing to run job {resolved_job_id}: remote workdir already exists or cannot be reserved"
            )
        payload_path = f"{remote_workdir}/interactive.sh"
        try:
            command = adapter.build_command(spec, remote_workdir)
        except Exception:
            self._cleanup_best_effort(remote_workdir)
            raise
        if isinstance(adapter, ScriptAdapter) and isinstance(spec, ScriptSpec) and spec.archive_artifacts:
            self._cleanup_best_effort(remote_workdir)
            raise RouteValidationError("interactive script archive_artifacts require JobRunner")
        if command.su_user is not None:
            self._cleanup_best_effort(remote_workdir)
            raise RouteValidationError(
                "InteractiveRunner does not yet support su; use detached jobs or sudo instead"
            )
        if command.expected_artifacts and local_dir is None:
            self._cleanup_best_effort(remote_workdir)
            raise RouteValidationError("interactive runs with expected_artifacts require local_dir")

        try:
            adapter.prepare_remote_assets(self.session, spec, remote_workdir)
            askpass_path = None
            password_path = None
            if command.sudo and command.sudo_password is not None:
                askpass_path = f"{remote_workdir}/askpass.sh"
                password_path = f"{remote_workdir}/sudo.password"
                self._upload_text(password_path, command.sudo_password, mode=0o600)
                self._upload_text(
                    askpass_path,
                    self._render_askpass_script(password_path),
                    mode=0o700,
                )

            self._upload_text(
                payload_path,
                self._render_payload_script(
                    command,
                    askpass_path=askpass_path,
                    password_path=password_path,
                ),
                mode=0o700,
            )

            command_line = shell_join(["sh", payload_path])
        except Exception:
            self._cleanup_best_effort(remote_workdir)
            raise

        try:
            result = self.session.exec_interactive(
                command_line,
                interaction=command.interaction,
                timeout=command.timeout,
            )
        except InteractiveLaunchError:
            self._cleanup_best_effort(remote_workdir)
            raise
        except Exception:
            self._cleanup_secret_files_best_effort(askpass_path, password_path)
            raise

        downloaded_artifacts: dict[str, tuple[Path, ...]] = {}
        artifact_manifest = command.expected_artifacts
        if local_dir is not None:
            if command.sudo and artifact_manifest:
                try:
                    artifact_manifest = stage_sudo_artifact_manifest(
                        self.session,
                        remote_workdir=remote_workdir,
                        artifact_manifest=artifact_manifest,
                        sudo_password=command.sudo_password,
                    )
                except (RemoteCommandError, OSError):
                    if result.exit_code == 0:
                        raise
                    artifact_manifest = ()
            try:
                downloaded_artifacts = self._download_artifacts(tuple(artifact_manifest), local_dir)
            except (RemoteCommandError, OSError):
                if result.exit_code == 0:
                    raise
                downloaded_artifacts = {}

        final_result = InteractiveResult(
            command=result.command,
            exit_code=result.exit_code,
            transcript=result.transcript,
            stdout=result.stdout,
            stderr=result.stderr,
            downloaded_artifacts=downloaded_artifacts,
            sent_step_count=result.sent_step_count,
        )
        if cleanup_on_success and final_result.exit_code == 0:
            self.cleanup(remote_workdir)
        return final_result

    def cleanup(self, remote_workdir: str) -> None:
        self._remove_tree(remote_workdir)

    def _cleanup_best_effort(self, remote_workdir: str) -> None:
        try:
            self.cleanup(remote_workdir)
        except Exception:
            return None
        return None

    def _cleanup_secret_files_best_effort(self, *remote_paths: str | None) -> None:
        paths = [path for path in remote_paths if path]
        if not paths:
            return
        try:
            self._exec(shell_join(["rm", "-f", "--", *paths]))
        except Exception:
            return

    def _exec(self, command: str, **kwargs):
        if kwargs.get("timeout") is None:
            kwargs["timeout"] = self.operation_timeout
        return self.session.exec(command, **kwargs)

    def _mkdir(self, remote_path: str) -> None:
        self._call_with_optional_timeout(self.session.mkdir, remote_path, timeout=self.operation_timeout)

    def _upload_text(self, remote_path: str, content: str, *, mode: int | None = None) -> None:
        self._call_with_optional_timeout(
            self.session.upload_text,
            remote_path,
            content,
            mode=mode,
            timeout=self.transfer_idle_timeout,
        )

    def _download_artifacts(self, artifacts: tuple, local_dir: Path):
        optional_kwargs: dict[str, object] = {}
        if self.transfer_idle_timeout is not None:
            optional_kwargs["timeout"] = self.transfer_idle_timeout
        if not self._transfer_limits_omitted:
            optional_kwargs["transfer_limits"] = self.transfer_limits
        return call_with_optional_kwargs(
            self.session.download_artifacts,
            artifacts,
            local_dir,
            optional_kwargs=optional_kwargs,
        )

    def _remove_tree(self, remote_path: str) -> None:
        self._call_with_optional_timeout(self.session.remove_tree, remote_path, timeout=self.operation_timeout)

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

    def _validate_reserved_remote_names(self, adapter: ToolAdapter, spec) -> None:
        if not isinstance(adapter, ScriptAdapter):
            return
        if spec.remote_name in self._RESERVED_REMOTE_NAMES:
            raise RouteValidationError(
                f"script remote_name {spec.remote_name!r} is reserved for interactive runner assets"
            )

    @staticmethod
    def _render_askpass_script(password_path: str) -> str:
        return "\n".join(
            (
                "#!/bin/sh",
                "set -eu",
                f"cat -- {shell_join([password_path])}",
                "",
            )
        )

    @staticmethod
    def _render_payload_script(
        spec: CommandSpec,
        *,
        askpass_path: str | None,
        password_path: str | None,
    ) -> str:
        env_lines = env_exports(spec.env)
        if spec.sudo:
            env_lines = ""
        cwd_line = f"cd {shell_join([spec.cwd])}" if spec.cwd else ""
        cleanup_lines: list[str] = []
        if askpass_path is not None:
            cleanup_lines.append(f"rm -f -- {shell_join([askpass_path])}")
        if password_path is not None:
            cleanup_lines.append(f"rm -f -- {shell_join([password_path])}")

        command_argv = list(spec.argv)
        if spec.sudo and spec.env:
            command_argv = ["env", *env_assignment_argv(spec.env), *command_argv]
        command_line = shell_join(command_argv)
        if spec.sudo:
            if askpass_path is not None:
                command_line = (
                    f"SUDO_ASKPASS={shell_join([askpass_path])} "
                    f"sudo -A -k -- {command_line}"
                )
            else:
                command_line = f"sudo -n -- {command_line}"

        parts = [
            "#!/bin/sh",
            "set -eu",
            "",
            "cleanup() {",
        ]
        if cleanup_lines:
            parts.extend(f"  {line}" for line in cleanup_lines)
        parts.extend(
            [
                "  return 0",
                "}",
                "trap cleanup EXIT",
                "",
            ]
        )
        if env_lines:
            parts.extend((env_lines, ""))
        if cwd_line:
            parts.extend((cwd_line, ""))
        parts.extend(
            [
                "set +e",
                command_line,
                "status=$?",
                "set -e",
                "exit \"$status\"",
                "",
            ]
        )
        return "\n".join(parts)
