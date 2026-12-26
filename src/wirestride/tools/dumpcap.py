"""dumpcap adapter implementation."""

from __future__ import annotations

from wirestride.errors import RouteValidationError, ToolPreflightError
from wirestride.models import ArtifactSpec, CommandSpec, DumpcapSpec, ExecutionLifecycle, PrivilegeStrategy, StopSignal
from wirestride.tools._capture_staging import stage_sudo_capture_artifacts
from wirestride.tools._privilege import check_su, check_sudo
from wirestride.tools.base import ToolAdapter
from wirestride.utils import (
    env_assignment_argv,
    privilege_stdin,
    privileged_sh_c,
    shell_join,
    shell_literal_glob_prefix,
    stable_remote_internal_name,
    su_sh_c,
)


class DumpcapAdapter(ToolAdapter[DumpcapSpec]):
    """Build remote dumpcap commands and artifacts."""

    tool_name = "dumpcap"
    _PRIVILEGED_CAPTURE_BASE = "/tmp/wirestride-captures"

    def preflight(self, session, spec: DumpcapSpec) -> None:
        if spec.sudo:
            if self._uses_sudo_command_only(spec):
                result = self._check_sudo_tool(session, spec)
                if result.exit_code != 0:
                    raise ToolPreflightError("dumpcap is not available through passwordless sudo")
                return
            sudo_result = check_sudo(session, sudo_password=spec.sudo_password)
            if sudo_result.exit_code != 0:
                if spec.sudo_password is None:
                    raise ToolPreflightError("sudo -n is required for dumpcap but is not available")
                raise ToolPreflightError("password-backed sudo is required for dumpcap but is not available")
            result = self._check_sudo_tool(session, spec)
            if result.exit_code != 0:
                raise ToolPreflightError("dumpcap is not available through sudo")
            return
        if spec.su_user is not None:
            su_result = check_su(session, su_user=spec.su_user, su_password=spec.su_password)
            if su_result.exit_code != 0:
                raise ToolPreflightError("password-backed su is required for dumpcap but is not available")
            result = session.exec(
                su_sh_c("dumpcap --version >/dev/null 2>&1", user=spec.su_user),
                stdin_data=privilege_stdin(su_password=spec.su_password),
            )
            if result.exit_code != 0:
                raise ToolPreflightError("dumpcap is not available through password-backed su")
            return
        result = session.exec("command -v dumpcap >/dev/null 2>&1")
        if result.exit_code != 0:
            raise ToolPreflightError("dumpcap is not available on the target host")

    def build_command(self, spec: DumpcapSpec, remote_workdir: str) -> CommandSpec:
        output_path = self._output_path(spec, remote_workdir)
        argv = ["dumpcap"]
        privileged_capture = self._uses_privileged_capture(spec)
        privileged_output_dir = self._needs_privileged_output_dir(spec)
        output_target = "-" if privileged_capture and not privileged_output_dir else output_path
        interfaces_and_output = []
        for interface in spec.interfaces:
            interfaces_and_output.extend(["-i", interface])
        interfaces_and_output.extend(["-w", output_target])
        # A scoped option after -i applies only to the last interface. Keep
        # unaffected payloads byte-identical for previously persisted handles.
        use_interface_defaults = len(spec.interfaces) > 1 and (
            bool(spec.capture_filter) or spec.snaplen is not None or not spec.promiscuous
        )
        if not use_interface_defaults:
            argv.extend(interfaces_and_output)
        if spec.capture_filter:
            argv.extend(["-f", spec.capture_filter])
        if spec.snaplen is not None:
            argv.extend(["-s", str(spec.snaplen)])
        if spec.packet_count is not None:
            argv.extend(["-c", str(spec.packet_count)])
        if not spec.promiscuous:
            argv.append("-p")
        if use_interface_defaults:
            argv.extend(interfaces_and_output)
        if spec.rotation_file_size_mb is not None:
            argv.extend(["-b", f"filesize:{spec.rotation_file_size_mb * 1000}"])
        if spec.rotation_file_count is not None:
            argv.extend(["-b", f"files:{spec.rotation_file_count}"])
        argv.extend(spec.extra_args)
        artifacts = self.artifact_manifest(spec, remote_workdir)
        if privileged_capture and privileged_output_dir:
            return CommandSpec(
                argv=tuple(argv),
                env=dict(spec.env),
                timeout=spec.timeout,
                expected_artifacts=artifacts,
                sudo=spec.sudo,
                sudo_password=spec.sudo_password,
                su_user=spec.su_user,
                su_password=spec.su_password,
                umask="022",
            )
        if privileged_capture:
            sudo_argv = tuple(["env", *env_assignment_argv(spec.env), *argv]) if spec.env else tuple(argv)
            return CommandSpec(
                argv=self._privileged_stdout_capture_argv(
                    sudo_argv,
                    output_path,
                    sudo=spec.sudo,
                    sudo_password=spec.sudo_password,
                    su_user=spec.su_user,
                    su_password=spec.su_password,
                ),
                env={},
                timeout=spec.timeout,
                expected_artifacts=artifacts,
                sudo=False,
                sudo_password=spec.sudo_password,
                su_password=spec.su_password,
                _allow_sudo_password_without_sudo=True,
                _allow_su_password_without_su=True,
            )
        return CommandSpec(
            argv=tuple(argv),
            env=dict(spec.env),
            timeout=spec.timeout,
            expected_artifacts=artifacts,
            sudo=spec.sudo,
            sudo_password=spec.sudo_password,
            su_user=spec.su_user,
            su_password=spec.su_password,
            # Command-only privileged captures cannot use a privileged staging step later.
            # The file is user-readable, while prepare_remote_assets keeps the directory private.
            umask="022" if self._needs_user_readable_privileged_capture(spec) else None,
        )

    def artifact_manifest(self, spec: DumpcapSpec, remote_workdir: str) -> tuple[ArtifactSpec, ...]:
        output_path = self._output_path(spec, remote_workdir)
        if self._is_rotated(spec):
            directory, _, filename = output_path.rpartition("/")
            stem, dot, extension = filename.rpartition(".")
            if not dot:
                stem, extension = filename, ""
            # dumpcap inserts its sequence and timestamp before the final suffix.
            tag = "[0-9]" * 5 + "_" + "[0-9]" * 14
            if self._has_compound_compression_suffix(spec):
                # Depending on the sensor's dumpcap build, the preceding extension
                # can occur before or after the tag. This directory holds only ring files.
                stem = stem.rsplit(".", 1)[0]
                tag = "[._]*" + tag + "*"
            else:
                tag = "_" + tag
            if not stem:
                # dumpcap joins an empty stem to the directory before appending
                # the tag, so its output can be a sibling of the job directory.
                raise RouteValidationError("rotated dumpcap output_filename requires a non-empty filename stem")
            prefix = shell_literal_glob_prefix(f"{directory}/{stem}")
            suffix = shell_literal_glob_prefix(dot + extension)
            pattern = prefix + tag + suffix
            return (ArtifactSpec(name="capture", remote_glob=pattern),)
        return (
            ArtifactSpec(
                name="capture",
                remote_path=output_path,
                local_name=spec.output_filename,
            ),
        )

    def stop_signal(self, spec: DumpcapSpec) -> StopSignal:
        del spec
        return StopSignal.INT

    @staticmethod
    def _uses_sudo_command_only(spec: DumpcapSpec) -> bool:
        strategy = spec.strategy
        return strategy is not None and strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY

    @staticmethod
    def _needs_user_readable_privileged_capture(spec: DumpcapSpec) -> bool:
        strategy = spec.strategy
        return strategy is not None and strategy.privilege in (
            PrivilegeStrategy.SUDO_COMMAND_ONLY,
            PrivilegeStrategy.SU_LOGIN_SHELL,
        )

    @staticmethod
    def _check_sudo_tool(session, spec: DumpcapSpec):
        if spec.sudo_password is None:
            return session.exec(
                "sudo -n -- dumpcap --version >/dev/null 2>&1",
                get_pty=DumpcapAdapter._uses_attached_sudo_command_only(spec),
            )
        session.exec("sudo -k >/dev/null 2>&1 || true")
        return session.exec(
            'sudo -S -p "" -- dumpcap --version >/dev/null 2>&1',
            stdin_data=f"{spec.sudo_password}\n",
        )

    def prepare_remote_assets(self, session, spec: DumpcapSpec, remote_workdir: str) -> None:
        if self._needs_privileged_output_dir(spec):
            output_dir = self._privileged_output_dir(remote_workdir)
            session.exec(
                privileged_sh_c(
                    self._prepare_privileged_output_dir_command(output_dir),
                    sudo=spec.su_user is None,
                    sudo_password=spec.sudo_password,
                    su_user=spec.su_user,
                ),
                check=True,
                stdin_data=privilege_stdin(
                    sudo_password=spec.sudo_password,
                    su_password=spec.su_password,
                ),
            )
        elif self._is_rotated(spec):
            session.exec(shell_join(["mkdir", "-m", "0700", "--", f"{remote_workdir}/dumpcap-ring"]), check=True)

    def stage_artifacts(
        self,
        session,
        spec: DumpcapSpec,
        handle,
        *,
        timeout: float | None = None,
    ) -> tuple[ArtifactSpec, ...] | None:
        if self._needs_privileged_output_dir(spec):
            return stage_sudo_capture_artifacts(
                session,
                handle,
                artifact_manifest=self.artifact_manifest(spec, handle.remote_workdir),
                sudo_password=spec.sudo_password,
                su_user=spec.su_user,
                su_password=spec.su_password,
                timeout=timeout,
            )
        del session, handle, timeout
        return None

    def requires_trusted_stage_context(self, spec: DumpcapSpec) -> bool:
        if "stage_artifacts" in getattr(self, "__dict__", {}):
            return True
        if type(self).stage_artifacts is not DumpcapAdapter.stage_artifacts:
            return True
        if self._needs_privileged_output_dir(spec):
            return True
        if self._uses_privileged_capture(spec) or self._needs_user_readable_privileged_capture(spec):
            return False
        return spec.sudo or spec.su_user is not None

    def requires_trusted_cleanup_context(self, spec: DumpcapSpec) -> bool:
        if "cleanup_artifacts" in getattr(self, "__dict__", {}):
            return True
        if type(self) is not DumpcapAdapter:
            return True
        return self._needs_privileged_output_dir(spec)

    def cleanup_artifacts(
        self,
        session,
        spec: DumpcapSpec,
        handle,
        artifact_manifest: tuple[ArtifactSpec, ...],
    ) -> None:
        del artifact_manifest
        if not self._needs_privileged_output_dir(spec):
            return
        output_dir = self._privileged_output_dir(handle.remote_workdir)
        job_dir = output_dir.rsplit("/", 1)[0]
        session.exec(
            privileged_sh_c(
                "\n".join(
                    (
                        shell_join(["rm", "-rf", "--", output_dir]),
                        f"{shell_join(['rmdir', '--', job_dir])} 2>/dev/null || true",
                    )
                ),
                sudo=spec.su_user is None,
                sudo_password=spec.sudo_password,
                su_user=spec.su_user,
            ),
            check=True,
            stdin_data=privilege_stdin(
                sudo_password=spec.sudo_password,
                su_password=spec.su_password,
            ),
        )

    def cleanup_start_failure_artifacts(
        self,
        session,
        spec: DumpcapSpec,
        handle,
        artifact_manifest: tuple[ArtifactSpec, ...],
    ) -> None:
        if self._needs_privileged_output_dir(spec):
            self.cleanup_artifacts(session, spec, handle, artifact_manifest)

    def _output_path(self, spec: DumpcapSpec, remote_workdir: str) -> str:
        if self._needs_privileged_output_dir(spec):
            return f"{self._privileged_output_dir(remote_workdir)}/{spec.output_filename}"
        if self._is_rotated(spec):
            return f"{remote_workdir}/dumpcap-ring/{spec.output_filename}"
        return f"{remote_workdir}/{spec.output_filename}"

    @staticmethod
    def _is_rotated(spec: DumpcapSpec) -> bool:
        return spec.rotation_file_size_mb is not None or spec.rotation_file_count is not None

    @staticmethod
    def _has_compound_compression_suffix(spec: DumpcapSpec) -> bool:
        stem, _, extension = spec.output_filename.rpartition(".")
        return "." in stem and extension.lower() in {"gz", "zst", "lz4"}

    @staticmethod
    def _privileged_stdout_capture_argv(
        tool_argv: tuple[str, ...],
        output_path: str,
        *,
        sudo: bool,
        sudo_password: str | None,
        su_user: str | None,
        su_password: str | None,
    ) -> tuple[str, ...]:
        if sudo:
            if sudo_password is None:
                tool_command = shell_join(["sudo", "-n", "--", *tool_argv])
                password_setup = ""
            else:
                password_setup = "\n".join(
                    (
                        'password_file=${WIRESTRIDE_SUDO_PASSWORD_FILE:?missing sudo password file}',
                        'exec 3< "$password_file"',
                        'rm -f -- "$password_file"',
                    )
                )
                tool_command = shell_join(["sudo", "-S", "-p", "", "--", *tool_argv])
                tool_command = f"{tool_command} <&3"
        else:
            assert su_user is not None
            assert su_password is not None
            password_setup = "\n".join(
                (
                    'password_file=${WIRESTRIDE_SU_PASSWORD_FILE:?missing su password file}',
                    'exec 3< "$password_file"',
                    'rm -f -- "$password_file"',
                )
            )
            tool_command = shell_join(["su", su_user, "-c", shell_join(tool_argv)])
            tool_command = f"{tool_command} <&3"
        script = "\n".join(
            tuple(
                line
                for line in (
                    "set -e",
                    'out=${1:?missing output path}',
                    'if [ -L "$out" ]; then',
                    '  echo "refusing symlink capture output: $out" >&2',
                    "  exit 64",
                    "fi",
                    'rm -f -- "$out"',
                    "umask 022",
                    password_setup,
                    f'exec {tool_command} > "$out"',
                )
                if line
            )
        )
        return ("sh", "-c", script, "sh", output_path)

    def _needs_privileged_output_dir(self, spec: DumpcapSpec) -> bool:
        return self._uses_privileged_capture(spec) and (
            self._uses_attached_su_login_shell(spec)
            or self._is_rotated(spec)
        )

    def _privileged_output_dir(self, remote_workdir: str) -> str:
        job_name = stable_remote_internal_name(
            remote_workdir,
            fallback="job",
            field_name="remote workdir",
        )
        return f"{self._PRIVILEGED_CAPTURE_BASE}/{job_name}/{self.tool_name}"

    def _prepare_privileged_output_dir_command(self, output_dir: str) -> str:
        return "\n".join(
            (
                "set -e",
                f"base={shell_join([self._PRIVILEGED_CAPTURE_BASE])}",
                f"dir={shell_join([output_dir])}",
                'case "$dir" in "$base"/*) ;; *) echo "unexpected privileged capture dir" >&2; exit 64;; esac',
                'ensure_dir() {',
                '  path=$1',
                '  mode=$2',
                '  if [ -L "$path" ]; then',
                '    echo "refusing symlink privileged capture dir: $path" >&2',
                "    exit 64",
                "  fi",
                '  if [ -e "$path" ]; then',
                '    [ -d "$path" ] || { echo "refusing non-directory privileged capture path: $path" >&2; exit 64; }',
                '    owner=$(stat -c %u "$path")',
                '    if [ "$owner" != "0" ]; then',
                '      echo "refusing non-root-owned privileged capture path: $path" >&2',
                "      exit 64",
                "    fi",
                "  else",
                '    mkdir -- "$path"',
                '    chown root:root -- "$path" 2>/dev/null || true',
                "  fi",
                '  chmod "$mode" -- "$path"',
                "}",
                'job=${dir#"$base"/}',
                'job=${job%%/*}',
                'case "$job" in ""|*/*|.|..) echo "invalid privileged capture job dir" >&2; exit 64;; esac',
                'job_dir="$base/$job"',
                'ensure_dir "$base" 0711',
                'ensure_dir "$job_dir" 0700',
                'if [ -L "$dir" ]; then',
                '  echo "refusing symlink privileged capture dir: $dir" >&2',
                "  exit 64",
                "fi",
                'if [ -e "$dir" ]; then',
                '  [ -d "$dir" ] || { echo "refusing non-directory privileged capture path: $dir" >&2; exit 64; }',
                '  owner=$(stat -c %u "$dir")',
                '  if [ "$owner" != "0" ]; then',
                '    echo "refusing non-root-owned privileged capture path: $dir" >&2',
                "    exit 64",
                "  fi",
                '  find "$dir" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} +',
                "else",
                '  mkdir -- "$dir"',
                '  chown root:root -- "$dir" 2>/dev/null || true',
                "fi",
                'chmod 0700 -- "$dir"',
            )
        )

    @staticmethod
    def _uses_privileged_capture(spec: DumpcapSpec) -> bool:
        return spec.sudo or spec.su_user is not None

    @staticmethod
    def _uses_attached_sudo_command_only(spec: DumpcapSpec) -> bool:
        strategy = spec.strategy
        return (
            strategy is not None
            and strategy.lifecycle is ExecutionLifecycle.ATTACHED_PTY
            and strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY
        )

    @staticmethod
    def _uses_attached_su_login_shell(spec: DumpcapSpec) -> bool:
        strategy = spec.strategy
        return (
            strategy is not None
            and strategy.lifecycle is ExecutionLifecycle.ATTACHED_PTY
            and strategy.privilege is PrivilegeStrategy.SU_LOGIN_SHELL
        )
