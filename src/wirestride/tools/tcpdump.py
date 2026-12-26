"""tcpdump adapter implementation."""

import fnmatch
import hashlib
import hmac
import json
import posixpath
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any

import paramiko  # type: ignore[import-untyped,unused-ignore]

from wirestride._artifact_limits import (
    check_artifact_count,
    check_artifact_file_size,
    check_artifact_total_size,
    local_artifact_inventory,
)
from wirestride._identity import build_identity_probe_command
from wirestride.errors import (
    JobIdentityError,
    RemoteCommandError,
    ResourceLimitError,
    RouteValidationError,
    ToolPreflightError,
)
from wirestride.models import (
    ArtifactSpec,
    CommandSpec,
    ExecutionLifecycle,
    PrivilegeStrategy,
    StopSignal,
    TcpdumpSpec,
    TransferLimits,
)
from wirestride.tools._capture_staging import stage_sudo_capture_artifacts
from wirestride.tools._privilege import check_sudo
from wirestride.tools.base import ToolAdapter
from wirestride.utils import (
    bounded_artifact_name,
    call_with_optional_kwargs,
    env_assignment_argv,
    normalize_local_artifact_name,
    privilege_stdin,
    privileged_sh_c,
    shell_expand_glob,
    shell_join,
    shell_literal_glob_prefix,
    stable_remote_internal_name,
    strftime_directive_at,
    su_sh_c,
)

# Transient transport/transfer failures that must skip a single slice rather than abort the whole
# entry's harvest. paramiko transport errors and EOFError are NOT OSError subclasses, so they must
# be named explicitly to honor the best-effort-per-slice contract: one un-downloadable slice (a
# size cap, a flaky SFTP read, a momentary connection blip) cannot head-of-line-block the rest.
_HARVEST_TRANSPORT_ERRORS: tuple[type[BaseException], ...] = (OSError, EOFError, paramiko.SSHException)
_HARVEST_DOWNLOAD_ERRORS: tuple[type[BaseException], ...] = (
    RemoteCommandError,
    ResourceLimitError,
    *_HARVEST_TRANSPORT_ERRORS,
)
_HARVEST_REMOVE_ERRORS: tuple[type[BaseException], ...] = (RemoteCommandError, *_HARVEST_TRANSPORT_ERRORS)


@dataclass(frozen=True)
class _PendingHarvestRemoval:
    local_path: str | None
    size: int | None = None
    sha256: str | None = None
    hmac_sha256: str | None = None


@dataclass
class _FinalCollectSkipRemotePath:
    adapter: Any
    state_dir: Path
    handle: Any
    pending_snapshot: dict[str, _PendingHarvestRemoval]
    observed_pending_paths: set[str] = field(default_factory=set)
    invalid_observed_pending_paths: set[str] = field(default_factory=set)
    skipped_paths: dict[str, _PendingHarvestRemoval] = field(default_factory=dict)

    def __call__(self, remote_path: str) -> bool:
        normalized = posixpath.normpath(remote_path)
        record = self.pending_snapshot.get(normalized)
        if record is None:
            return False
        self.observed_pending_paths.add(normalized)
        if not self._valid_pending_harvest_record(normalized, record):
            self.invalid_observed_pending_paths.add(normalized)
            self.skipped_paths.pop(normalized, None)
            return False
        self.invalid_observed_pending_paths.discard(normalized)
        self.skipped_paths[normalized] = record
        return True

    def satisfies_missing_required_artifact(self, artifact: ArtifactSpec) -> bool:
        matched = False
        for remote_path in tuple(self.pending_snapshot):
            if not self._matches_artifact(artifact, remote_path):
                continue
            matched = True
            if not self(remote_path):
                self.validate_download_failure()
                return False
        return matched

    def validate_skipped_paths(self) -> None:
        for remote_path, record in tuple(self.pending_snapshot.items()):
            if remote_path in self.skipped_paths:
                if not self._valid_pending_harvest_record(remote_path, record):
                    raise ResourceLimitError(
                        f"local harvest copy for skipped remote slice {remote_path!r} is no longer valid"
                    )
                continue
            if remote_path not in self.observed_pending_paths and not self._valid_pending_harvest_record(
                remote_path,
                record,
            ):
                raise ResourceLimitError(
                    f"local harvest copy for pending remote slice {remote_path!r} is no longer valid"
                )

    def validate_download_failure(self) -> None:
        for remote_path in tuple(self.invalid_observed_pending_paths):
            if not self._valid_pending_harvest_record(
                remote_path,
                self.pending_snapshot[remote_path],
            ):
                raise ResourceLimitError(
                    f"local harvest copy for pending remote slice {remote_path!r} is no longer valid"
                )
        self.validate_skipped_paths()

    def _valid_pending_harvest_record(self, remote_path: str, record: _PendingHarvestRemoval) -> bool:
        return self.adapter._valid_pending_harvest_record(
            self.state_dir,
            remote_path,
            record,
            handle=self.handle,
        )

    def _matches_artifact(self, artifact: ArtifactSpec, remote_path: str) -> bool:
        normalized = posixpath.normpath(remote_path)
        if artifact.remote_path is not None:
            return normalized == posixpath.normpath(artifact.remote_path)
        if artifact.remote_glob is not None:
            return self.adapter._matches_harvest_output_glob(normalized, artifact.remote_glob)
        return False


class TcpdumpAdapter(ToolAdapter[TcpdumpSpec]):
    """Build remote tcpdump commands and artifacts."""

    tool_name = "tcpdump"
    _PRIVILEGED_CAPTURE_BASE = "/tmp/wirestride-captures"
    _HARVEST_STATE_DIR = ".wirestride-harvest-state"
    _PENDING_REMOVALS_FILE = "pending-removals.json"

    def preflight(self, session, spec: TcpdumpSpec) -> None:
        self._validate_privilege_drop_user_matches_session(session, spec)
        if spec.sudo:
            if self._uses_lifecycle_privilege(spec) and not self._uses_sudo_command_only(spec):
                sudo_result = check_sudo(session, sudo_password=spec.sudo_password)
                if sudo_result.exit_code != 0:
                    if spec.sudo_password is None:
                        raise ToolPreflightError("passwordless sudo lifecycle is required for tcpdump")
                    raise ToolPreflightError("password-backed sudo lifecycle is required for tcpdump")
            if spec.sudo_password is None:
                result = session.exec(
                    "sudo -n -- tcpdump --version >/dev/null 2>&1",
                    get_pty=self._uses_attached_sudo_command_only(spec),
                )
                if result.exit_code != 0:
                    raise ToolPreflightError("tcpdump is not available through passwordless sudo")
                return

            session.exec("sudo -k >/dev/null 2>&1 || true")
            result = session.exec(
                'sudo -S -p "" -- tcpdump --version >/dev/null 2>&1',
                stdin_data=privilege_stdin(sudo_password=spec.sudo_password),
            )
            if result.exit_code != 0:
                raise ToolPreflightError("tcpdump is not available through password-backed sudo")
            return

        if spec.su_user is not None:
            result = session.exec(
                su_sh_c("tcpdump --version >/dev/null 2>&1", user=spec.su_user),
                stdin_data=privilege_stdin(su_password=spec.su_password),
            )
            if result.exit_code != 0:
                raise ToolPreflightError("tcpdump is not available through password-backed su")
            return

        result = session.exec("tcpdump --version >/dev/null 2>&1")
        if result.exit_code != 0:
            raise ToolPreflightError("tcpdump is not available without privilege escalation")

    def prepare_remote_assets(self, session, spec: TcpdumpSpec, remote_workdir: str) -> None:
        self._validate_privilege_drop_user_matches_session(session, spec)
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
            return
        needs_private_privileged_dir = spec.sudo or spec.su_user is not None
        if spec.remote_output_dir is None:
            if spec.has_rotated_output:
                session.exec(
                    self._clear_unprivileged_rotated_output_command(
                        self._output_path(spec, remote_workdir),
                        remote_workdir=remote_workdir,
                        timed_rotation_seconds=spec.rotation_file_duration_seconds,
                    ),
                    check=True,
                )
            if needs_private_privileged_dir:
                session.exec(shell_join(["chmod", "0700", "--", remote_workdir]), check=True)
            return
        command = self._prepare_remote_output_dir_command(
            spec.remote_output_dir,
            output_filename=spec.output_filename,
            chmod_private=needs_private_privileged_dir,
        )
        session.exec(command, check=True)

    @staticmethod
    def _validate_privilege_drop_user_matches_session(session, spec: TcpdumpSpec) -> None:
        if spec.uses_privilege_drop and spec.privilege_drop_user != session.target_user:
            # The capture drops to privilege_drop_user and the runner/guardian own, stop, and
            # collect the user-owned slices as that account. If it is not the SSH connection user,
            # tcpdump cannot write the workdir, the unprivileged stop signal gets EPERM, and the
            # slices are unreadable -- so reject the mismatch on every start path, including when
            # optional preflight is skipped.
            raise ToolPreflightError(
                f"tcpdump privilege_drop_user {spec.privilege_drop_user!r} must equal the SSH "
                f"connection user {session.target_user!r}"
            )

    def build_command(self, spec: TcpdumpSpec, remote_workdir: str) -> CommandSpec:
        output_path = self._output_path(spec, remote_workdir)
        privileged_capture = self._uses_privileged_capture(spec)
        privileged_output_dir = self._needs_privileged_output_dir(spec)
        workdir_capture = self._uses_least_privilege_workdir_capture(spec)
        # Least-privilege workdir capture and the privileged staging dir both write tcpdump's own
        # rotated/single output files directly. Only the legacy command-only single-file path streams
        # to stdout so an unprivileged shell can own the destination file.
        output_target = (
            "-" if privileged_capture and not (privileged_output_dir or workdir_capture) else output_path
        )
        argv = ["tcpdump", "-i", spec.interface, "-w", output_target]
        if spec.buffer_size_kib is not None:
            argv.extend(["-B", str(spec.buffer_size_kib)])
        if spec.immediate_mode:
            argv.append("--immediate-mode")
        if spec.timestamp_precision is not None:
            argv.append(f"--time-stamp-precision={spec.timestamp_precision}")
        if spec.snaplen is not None:
            argv.extend(["-s", str(spec.snaplen)])
        if spec.packet_count is not None:
            argv.extend(["-c", str(spec.packet_count)])
        if not spec.promiscuous:
            argv.append("-p")
        if spec.direction is not None:
            argv.extend(["-Q", spec.direction])
        if spec.packet_buffered:
            argv.append("-U")
        if spec.rotation_file_size_mb is not None:
            argv.extend(["-C", str(spec.rotation_file_size_mb)])
        if spec.rotation_file_duration_seconds is not None:
            argv.extend(["-G", str(spec.rotation_file_duration_seconds)])
        if spec.rotation_file_count is not None:
            argv.extend(["-W", str(spec.rotation_file_count)])
        if self._must_keep_root_for_managed_rotation(spec):
            argv.extend(["-Z", "root"])
        elif workdir_capture:
            # Drop privileges to the SSH user so the rotated slices are user-owned in the
            # user-owned workdir and the unprivileged runner/guardian can stop tcpdump (no sudo).
            # workdir_capture (uses_privilege_drop) guarantees privilege_drop_user is set; guard with
            # a real raise (not assert, which `python -O` strips) since this builds a privileged argv.
            if spec.privilege_drop_user is None:  # pragma: no cover - unreachable via uses_privilege_drop
                raise RouteValidationError("privilege_drop_user is required for the tcpdump -Z drop path")
            argv.extend(["-Z", spec.privilege_drop_user])
        argv.extend(spec.extra_args)
        if spec.capture_filter:
            argv.extend(["--", spec.capture_filter])
        artifacts = self.artifact_manifest(spec, remote_workdir)
        if privileged_capture and (privileged_output_dir or workdir_capture):
            # The least-privilege path must elevate ONLY the tcpdump binary: tcpdump -Z already makes
            # the slices user-owned, so no umask wrapper is needed. Setting umask here would make the
            # payload run `sudo -n -- sh -c 'umask ...'`, i.e. `sudo sh`, which a hardened sudoers that
            # grants only `sudo tcpdump` rejects. The privileged-staging path keeps umask 022 for
            # world-readable root-owned files.
            return CommandSpec(
                argv=tuple(argv),
                env=dict(spec.env),
                timeout=spec.timeout,
                expected_artifacts=artifacts,
                sudo=spec.sudo,
                sudo_password=spec.sudo_password,
                su_user=spec.su_user,
                su_password=spec.su_password,
                umask=None if workdir_capture else "022",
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

    def artifact_manifest(self, spec: TcpdumpSpec, remote_workdir: str) -> tuple[ArtifactSpec, ...]:
        output_path = self._output_path(spec, remote_workdir)
        if spec.has_rotated_output:
            return (
                ArtifactSpec(
                    name="capture",
                    remote_glob=self._rotated_output_glob(
                        output_path,
                        timed_rotation_seconds=spec.rotation_file_duration_seconds,
                    ),
                ),
            )
        return (
            ArtifactSpec(
                name="capture",
                remote_path=output_path,
                local_name=spec.output_filename,
            ),
        )

    def expected_destination_artifact_name(self, spec: TcpdumpSpec) -> str:
        if spec.has_rotated_output and self._needs_privileged_output_dir(spec):
            return "capture.tar.gz"
        return spec.output_filename

    def stop_signal(self, spec: TcpdumpSpec) -> StopSignal:
        del spec
        return StopSignal.INT

    def _output_path(self, spec: TcpdumpSpec, remote_workdir: str) -> str:
        if self._needs_privileged_output_dir(spec):
            return f"{self._privileged_output_dir(remote_workdir)}/{spec.output_filename}"
        output_dir = spec.remote_output_dir or remote_workdir
        return f"{output_dir}/{spec.output_filename}"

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

    @staticmethod
    def _uses_privileged_capture(spec: TcpdumpSpec) -> bool:
        return spec.sudo or spec.su_user is not None

    @staticmethod
    def _uses_least_privilege_workdir_capture(spec: TcpdumpSpec) -> bool:
        """Capture under command-scoped sudo that drops privileges (-Z) into the user-owned workdir.

        When ``privilege_drop_user`` is set, tcpdump relinquishes root to that user right after
        opening the interface, so the rotated slices land user-owned in the runner workdir and the
        unprivileged runner/guardian can stop and collect them. This deliberately bypasses the
        root-owned ``/tmp`` staging dir (and its GNU-only ``stat -c`` provisioning script).

        Keyed on ``TcpdumpSpec.uses_privilege_drop`` so the adapter, supervision, and stop paths
        share one definition (sudo + SUDO_COMMAND_ONLY + privilege_drop_user).
        """

        return spec.uses_privilege_drop

    def can_harvest_rotated_slices(self, spec: TcpdumpSpec) -> bool:
        return spec.has_rotated_output and self._uses_least_privilege_workdir_capture(spec)

    def validate_harvest_rotated_slices(self, spec: TcpdumpSpec, *, keep_open_slice: bool = True) -> None:
        failure = self._incremental_harvest_preflight_failure(spec, keep_open_slice=keep_open_slice)
        if failure is not None:
            raise ResourceLimitError(failure)

    def _needs_privileged_output_dir(self, spec: TcpdumpSpec) -> bool:
        if self._uses_least_privilege_workdir_capture(spec):
            return False
        return self._uses_privileged_capture(spec) and (
            self._uses_attached_su_login_shell(spec)
            or spec.has_rotated_output
        )

    def _must_keep_root_for_managed_rotation(self, spec: TcpdumpSpec) -> bool:
        return (
            self._needs_privileged_output_dir(spec)
            and spec.has_rotated_output
            and (spec.su_user is None or spec.su_user == "root")
        )

    @classmethod
    def _rotated_output_glob(cls, output_path: str, *, timed_rotation_seconds: int | None) -> str:
        if timed_rotation_seconds is None or "%" not in output_path:
            return f"{shell_literal_glob_prefix(output_path)}*"
        path = PurePosixPath(output_path)
        return f"{shell_literal_glob_prefix(str(path.parent))}/{cls._strftime_filename_glob(path.name)}"

    @classmethod
    def _strftime_filename_glob(cls, filename: str) -> str:
        glob_parts: list[str] = []
        literal_parts: list[str] = []
        index = 0
        while index < len(filename):
            if filename[index] != "%":
                literal_parts.append(filename[index])
                index += 1
                continue
            directive = strftime_directive_at(filename, index)
            if directive is None:
                literal_parts.append("%")
                index += 2 if index + 1 < len(filename) and filename[index + 1] == "%" else 1
                continue
            if literal_parts:
                glob_parts.append(shell_literal_glob_prefix("".join(literal_parts)))
                literal_parts = []
            if not glob_parts or glob_parts[-1] != "*":
                glob_parts.append("*")
            directive_end, _ = directive
            index = directive_end
        if literal_parts:
            glob_parts.append(shell_literal_glob_prefix("".join(literal_parts)))
        return "".join(glob_parts)

    @classmethod
    def _clear_unprivileged_rotated_output_command(
        cls,
        output_path: str,
        *,
        remote_workdir: str,
        timed_rotation_seconds: int | None,
    ) -> str:
        output_glob = cls._rotated_output_glob(output_path, timed_rotation_seconds=timed_rotation_seconds)
        return "\n".join(
            (
                shell_expand_glob(output_glob),
                f"workdir={shell_join([remote_workdir])}",
                'for path in "$@"; do',
                '  [ -e "$path" ] || continue',
                '  case "$path" in',
                '    "$workdir"/*) rm -f -- "$path" ;;',
                '    *) echo "refusing to remove rotated output outside workdir: $path" >&2; exit 64 ;;',
                "  esac",
                "done",
            )
        )

    def _privileged_output_dir(self, remote_workdir: str) -> str:
        job_name = stable_remote_internal_name(
            remote_workdir,
            fallback="job",
            field_name="remote workdir",
        )
        return f"{self._PRIVILEGED_CAPTURE_BASE}/{job_name}/{self.tool_name}"

    def _privileged_output_artifact_manifest(self, spec: TcpdumpSpec, handle) -> tuple[ArtifactSpec, ...]:
        return self.artifact_manifest(spec, handle.remote_workdir)

    def _privileged_output_cleanup_dir(self, spec: TcpdumpSpec, handle) -> str:
        del spec
        return self._privileged_output_dir(handle.remote_workdir)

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
    def _uses_attached_su_login_shell(spec: TcpdumpSpec) -> bool:
        strategy = spec.strategy
        return (
            strategy is not None
            and strategy.lifecycle is ExecutionLifecycle.ATTACHED_PTY
            and strategy.privilege is PrivilegeStrategy.SU_LOGIN_SHELL
        )

    @staticmethod
    def _prepare_remote_output_dir_command(
        remote_output_dir: str,
        *,
        output_filename: str,
        chmod_private: bool,
    ) -> str:
        parts = [
            "set -e",
            f"dir={shell_join([remote_output_dir])}",
            f"leaf={shell_join([output_filename])}",
            'case "$dir" in /*) ;; *) echo "remote output dir must be absolute" >&2; exit 64;; esac',
            "check_remote_output_dir_components() {",
            "  current=",
            '  remaining="${dir#/}"',
            '  while [ -n "$remaining" ]; do',
            '    part=${remaining%%/*}',
            '    if [ "$part" = "$remaining" ]; then',
            "      remaining=",
            "    else",
            '      remaining=${remaining#*/}',
            "    fi",
            '    [ -n "$part" ] || continue',
            '    current="$current/$part"',
            '    if [ -L "$current" ]; then',
            '      echo "refusing symlink in remote output path: $current" >&2',
            "      exit 64",
            "    fi",
            "  done",
            "}",
            "check_remote_output_dir_components",
            'mkdir -p -- "$dir"',
            "check_remote_output_dir_components",
            'if [ -L "$dir" ]; then',
            '  echo "refusing symlink remote output dir: $dir" >&2',
            "  exit 64",
            "fi",
            'output="$dir/$leaf"',
            'if [ -L "$output" ]; then',
            '  echo "refusing symlink remote output file: $output" >&2',
            "  exit 64",
            "fi",
        ]
        if chmod_private:
            parts.append('chmod 0700 -- "$dir"')
        return "\n".join(parts)

    def stage_artifacts(
        self,
        session,
        spec: TcpdumpSpec,
        handle,
        *,
        timeout: float | None = None,
    ) -> tuple[ArtifactSpec, ...] | None:
        if self._needs_privileged_output_dir(spec):
            return stage_sudo_capture_artifacts(
                session,
                handle,
                artifact_manifest=self._privileged_output_artifact_manifest(spec, handle),
                sudo_password=spec.sudo_password,
                su_user=spec.su_user,
                su_password=spec.su_password,
                timeout=timeout,
            )
        del session, handle, timeout
        return None

    @staticmethod
    def _collision_free_local_slice_path(local_dir: Path, leaf: str) -> Path:
        # Timestamp-templated rotation is only unique when the caller's template changes for every
        # completed slice over the capture window. Any leaf-name reuse must not clobber an earlier
        # generation already harvested off the (bounded) sensor -- count-based rotation (-W) cycles
        # a fixed set of numeric names on wrap, and coarse templates or sub-second rotation can repeat
        # names -- so on collision suffix instead. The scheme also gap-fills (reuses .1 if .1 was
        # removed but .2 remains), which is fine: it only ever picks a name that does not currently
        # exist on disk.
        candidate = local_dir / leaf
        index = 1
        while candidate.exists():
            candidate = local_dir / bounded_artifact_name(f"{leaf}.{index}")
            index += 1
        return candidate

    @staticmethod
    def _report_or_raise_harvest_failure(
        failure_recorder,
        message: str,
        *,
        exc: BaseException | None = None,
    ) -> None:
        if callable(failure_recorder):
            failure_recorder(message)
            return
        if exc is not None:
            raise exc
        raise RuntimeError(message)

    def _verify_harvest_identity(
        self,
        session,
        handle,
        *,
        timeout: float | None,
        failure_recorder,
    ) -> bool:
        token = str(handle.job_token or "")
        if not token:
            failure = JobIdentityError(
                f"refusing to use job handle {handle.job_id}: identity token is required"
            )
            self._report_or_raise_harvest_failure(failure_recorder, str(failure), exc=failure)
            return False
        identity_path = str(handle.identity_path or f"{handle.remote_workdir}/job.identity")
        payload_path = str(handle.payload_path or f"{handle.remote_workdir}/payload.sh")
        command = build_identity_probe_command(
            identity_path=identity_path,
            job_token=token,
            payload_path=payload_path,
        )
        try:
            result = call_with_optional_kwargs(
                session.exec,
                command,
                required_kwargs={"check": True},
                optional_kwargs={"timeout": timeout, "max_output_bytes": 4096},
            )
        except _HARVEST_REMOVE_ERRORS:
            failure = JobIdentityError(
                f"refusing to use job handle {handle.job_id}: remote process identity could not be verified"
            )
            self._report_or_raise_harvest_failure(failure_recorder, str(failure), exc=failure)
            return False
        if result.exit_code != 0:
            failure = JobIdentityError(
                f"refusing to use job handle {handle.job_id}: remote process identity could not be verified"
            )
            self._report_or_raise_harvest_failure(failure_recorder, str(failure), exc=failure)
            return False
        return True

    @staticmethod
    def _discard_unrecorded_local_slice(local_path: Path, failure_recorder) -> None:
        try:
            local_path.unlink()
        except FileNotFoundError:
            return
        except OSError as exc:
            if callable(failure_recorder):
                failure_recorder(f"{local_path}: local cleanup after harvest record failure failed: {exc}")

    def _remove_harvested_slice(
        self,
        session,
        remote_path: str,
        *,
        local_dir: Path,
        handle,
        pending_removals: dict[str, _PendingHarvestRemoval],
        local_path: Path | str | None = None,
        timeout: float | None,
        failure_recorder,
    ) -> bool:
        if local_path is not None:
            if not self._valid_pending_harvest_local_copy(local_dir, str(local_path)):
                # Validate the raw path supplied by the download path before recording its canonical
                # form. A recorder or local race that turns the path into a symlink must not let the
                # resolved target stand in for the harvested slice.
                pending_removals.setdefault(
                    remote_path,
                    self._pending_harvest_removal_record(
                        local_dir,
                        remote_path,
                        None,
                        handle=handle,
                    ),
                )
                self._store_pending_harvest_removals(
                    local_dir, handle=handle, pending_removals=pending_removals
                )
                if callable(failure_recorder):
                    failure_recorder(
                        f"{remote_path}: local harvest copy disappeared before remote remove"
                    )
                return False
            local_path_record = self._pending_harvest_local_path_record(local_path)
            if not self._valid_pending_harvest_local_copy(local_dir, local_path_record):
                # Re-verify the local copy at the single point that deletes the sensor slice.
                # Callers validate earlier, but durable-state writes separate that check from this
                # removal, so a copy that disappeared or became unsafe in between must keep the
                # remote slice pending rather than delete a slice we can no longer reproduce.
                pending_removals[remote_path] = self._pending_harvest_removal_record(
                    local_dir,
                    remote_path,
                    local_path_record,
                    handle=handle,
                )
                self._store_pending_harvest_removals(
                    local_dir, handle=handle, pending_removals=pending_removals
                )
                if callable(failure_recorder):
                    failure_recorder(
                        f"{remote_path}: local harvest copy disappeared before remote remove"
                    )
                return False
            pending_record = self._coerce_pending_harvest_removal_record(
                local_dir,
                remote_path,
                pending_removals.get(remote_path, local_path_record),
                handle=handle,
            )
            pending_removals[remote_path] = pending_record
            if not self._valid_pending_harvest_record(
                local_dir,
                remote_path,
                pending_record,
                handle=handle,
            ):
                self._store_pending_harvest_removals(
                    local_dir, handle=handle, pending_removals=pending_removals
                )
                if callable(failure_recorder):
                    failure_recorder(f"{remote_path}: local harvest copy changed before remote remove")
                return False
        try:
            call_with_optional_kwargs(
                session.exec,
                shell_join(["rm", "-f", "--", remote_path]),
                required_kwargs={"check": True},
                optional_kwargs={"timeout": timeout},
            )
        except _HARVEST_REMOVE_ERRORS as exc:
            pending_removals[remote_path] = self._pending_harvest_removal_record(
                local_dir,
                remote_path,
                local_path,
                handle=handle,
            )
            self._store_pending_harvest_removals(local_dir, handle=handle, pending_removals=pending_removals)
            if callable(failure_recorder):
                failure_recorder(f"{remote_path}: remote remove failed: {exc}")
            return False
        return True

    def _retry_pending_harvest_removals(
        self,
        session,
        harvestable: tuple[str, ...],
        *,
        local_dir: Path,
        handle,
        pending_removals: dict[str, _PendingHarvestRemoval],
        timeout: float | None,
        failure_recorder,
    ) -> tuple[str, ...]:
        pending_snapshot = set(pending_removals)
        harvestable_set = set(harvestable)
        retried_removals: set[str] = set()
        for remote_path in sorted(pending_snapshot):
            record = self._coerce_pending_harvest_removal_record(
                local_dir,
                remote_path,
                pending_removals.get(remote_path),
                handle=handle,
            )
            pending_removals[remote_path] = record
            local_path = record.local_path
            has_recorded_local_copy = local_path is not None
            has_valid_local_copy = self._valid_pending_harvest_record(
                local_dir,
                remote_path,
                record,
                handle=handle,
            )
            if not has_recorded_local_copy:
                pending_removals.pop(remote_path, None)
                self._store_pending_harvest_removals(
                    local_dir,
                    handle=handle,
                    pending_removals=pending_removals,
                )
                continue
            if has_recorded_local_copy and not has_valid_local_copy:
                if remote_path not in harvestable_set:
                    self._report_or_raise_harvest_failure(
                        failure_recorder,
                        f"{remote_path}: local harvest copy for pending remote slice is no longer valid",
                        exc=ResourceLimitError("local harvest copy for pending remote slice is no longer valid"),
                    )
                    continue
                pending_removals.pop(remote_path, None)
                self._store_pending_harvest_removals(
                    local_dir,
                    handle=handle,
                    pending_removals=pending_removals,
                )
                continue
            remove_local_path: Path | str | None = local_path
            if local_path is not None and not Path(local_path).is_absolute():
                remove_local_path = Path(local_dir) / local_path
            retried_removals.add(remote_path)
            removed = self._remove_harvested_slice(
                session,
                remote_path,
                local_dir=local_dir,
                handle=handle,
                pending_removals=pending_removals,
                local_path=remove_local_path,
                timeout=timeout,
                failure_recorder=failure_recorder,
            )
            if not removed:
                continue
            if self._valid_pending_harvest_record(
                local_dir,
                remote_path,
                record,
                handle=handle,
            ):
                pending_removals.pop(remote_path, None)
            self._store_pending_harvest_removals(
                local_dir,
                handle=handle,
                pending_removals=pending_removals,
            )
        return tuple(remote_path for remote_path in harvestable if remote_path not in retried_removals)

    @classmethod
    def _pending_harvest_removals_path(cls, local_dir: Path) -> Path:
        return Path(local_dir) / cls._HARVEST_STATE_DIR / cls._PENDING_REMOVALS_FILE

    @staticmethod
    def _harvest_state_identity(handle) -> dict[str, str]:
        token = str(handle.job_token or "")
        return {
            "job_id": str(handle.job_id),
            "remote_workdir": str(handle.remote_workdir),
            "job_token_sha256": hashlib.sha256(token.encode("utf-8")).hexdigest(),
        }

    @staticmethod
    def _is_reserved_harvest_removal_path(handle, normalized_remote_path: str) -> bool:
        reserved_dir = posixpath.normpath(f"{str(handle.remote_workdir).rstrip('/')}/.wirestride-private")
        reserved_prefix = f"{reserved_dir}/"
        if normalized_remote_path == reserved_dir or normalized_remote_path.startswith(reserved_prefix):
            return True
        reserved_paths = (
            handle.pid_path,
            handle.child_pid_path,
            handle.exit_path,
            handle.stdout_path,
            handle.stderr_path,
            handle.identity_path,
            handle.payload_path,
        )
        return any(
            path is not None and normalized_remote_path == posixpath.normpath(str(path))
            for path in reserved_paths
        )

    @staticmethod
    def _matches_harvest_output_glob(normalized_remote_path: str, output_glob: str) -> bool:
        path_parts = normalized_remote_path.split("/")
        glob_parts = posixpath.normpath(output_glob).split("/")
        if len(path_parts) != len(glob_parts):
            return False
        return all(
            fnmatch.fnmatchcase(path_part, glob_part)
            for path_part, glob_part in zip(path_parts, glob_parts, strict=True)
        )

    @staticmethod
    def _reject_existing_harvest_state_symlink_components(path: Path) -> None:
        current = path.anchor
        components = path.parts[1:] if path.anchor else path.parts
        candidate = Path(current) if current else Path()
        for component in components:
            candidate = candidate / component
            if candidate.exists() or candidate.is_symlink():
                if candidate.is_symlink():
                    raise ResourceLimitError(f"local harvest state path {candidate} is a symlink")
            else:
                break

    @staticmethod
    def _validate_harvest_state_path(local_dir: Path) -> None:
        if local_dir.exists():
            if local_dir.is_symlink():
                raise ResourceLimitError(f"local harvest directory {local_dir} is a symlink")
            if not local_dir.is_dir():
                raise ResourceLimitError(f"local harvest path {local_dir} is not a directory")
        TcpdumpAdapter._reject_existing_harvest_state_symlink_components(
            local_dir / TcpdumpAdapter._HARVEST_STATE_DIR / TcpdumpAdapter._PENDING_REMOVALS_FILE
        )
        state_dir = local_dir / TcpdumpAdapter._HARVEST_STATE_DIR
        if state_dir.exists():
            if state_dir.is_symlink():
                raise ResourceLimitError(f"local harvest state directory {state_dir} is a symlink")
            if not state_dir.is_dir():
                raise ResourceLimitError(f"local harvest state path {state_dir} is not a directory")
        state_file = state_dir / TcpdumpAdapter._PENDING_REMOVALS_FILE
        if state_file.exists():
            if state_file.is_symlink():
                raise ResourceLimitError(f"local harvest state file {state_file} is a symlink")
            if not state_file.is_file():
                raise ResourceLimitError(f"local harvest state path {state_file} is not a file")

    def _load_pending_harvest_removal_records(
        self,
        local_dir: Path,
        *,
        handle,
        output_glob: str,
    ) -> dict[str, _PendingHarvestRemoval]:
        local_dir = Path(local_dir)
        self._validate_harvest_state_path(local_dir)
        state_file = self._pending_harvest_removals_path(local_dir)
        if not state_file.exists():
            return {}
        try:
            payload = json.loads(state_file.read_text(encoding="utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ResourceLimitError(f"local harvest state file {state_file} is invalid") from exc
        if (
            not isinstance(payload, dict)
            or not isinstance(payload.get("job_id"), str)
            or not isinstance(payload.get("remote_workdir"), str)
            or not isinstance(payload.get("paths"), list)
            or any(not isinstance(remote_path, str) for remote_path in payload["paths"])
        ):
            raise ResourceLimitError(f"local harvest state file {state_file} is invalid")
        local_paths = payload.get("local_paths", {})
        if not isinstance(local_paths, dict) or any(
            not isinstance(remote_path, str) or not isinstance(local_path, str)
            for remote_path, local_path in local_paths.items()
        ):
            raise ResourceLimitError(f"local harvest state file {state_file} is invalid")
        local_copy_metadata = payload.get("local_copy_metadata", {})
        if not isinstance(local_copy_metadata, dict):
            raise ResourceLimitError(f"local harvest state file {state_file} is invalid")
        for remote_path, metadata in local_copy_metadata.items():
            if (
                not isinstance(remote_path, str)
                or not isinstance(metadata, dict)
                or not isinstance(metadata.get("size"), int)
                or isinstance(metadata.get("size"), bool)
                or metadata["size"] < 0
                or not isinstance(metadata.get("sha256"), str)
                or not isinstance(metadata.get("hmac_sha256"), str)
            ):
                raise ResourceLimitError(f"local harvest state file {state_file} is invalid")
        job_token_sha256 = payload.get("job_token_sha256")
        if not isinstance(job_token_sha256, str):
            self._store_pending_harvest_removals(local_dir, handle=handle, pending_removals=set())
            return {}
        if {
            "job_id": payload["job_id"],
            "remote_workdir": payload["remote_workdir"],
            "job_token_sha256": job_token_sha256,
        } != self._harvest_state_identity(handle):
            self._store_pending_harvest_removals(local_dir, handle=handle, pending_removals=set())
            return {}
        owned_root = posixpath.normpath(str(handle.remote_workdir).rstrip("/"))
        owned_prefix = f"{owned_root}/"
        pending_removals: dict[str, _PendingHarvestRemoval] = {}
        changed = False
        for remote_path in set(payload["paths"]):
            normalized = posixpath.normpath(remote_path)
            if normalized != owned_root and not normalized.startswith(owned_prefix):
                raise ResourceLimitError(f"local harvest state file {state_file} is invalid")
            if (
                self._is_reserved_harvest_removal_path(handle, normalized)
                or not self._matches_harvest_output_glob(normalized, output_glob)
            ):
                changed = True
                continue
            # Store the recorded local path verbatim and validate it (containment, symlink, and
            # existence) at every point of use via _valid_pending_harvest_local_copy rather than
            # here. This deliberately preserves the "recorded but invalid" vs "not recorded"
            # distinction: an out-of-tree or vanished copy stays recorded so the retry path fails
            # closed on a slice it can no longer reproduce, instead of being silently dropped.
            local_path = local_paths.get(remote_path) or local_paths.get(normalized)
            metadata = local_copy_metadata.get(remote_path) or local_copy_metadata.get(normalized)
            if isinstance(metadata, dict):
                pending_removals[normalized] = _PendingHarvestRemoval(
                    local_path=local_path,
                    size=metadata["size"],
                    sha256=metadata["sha256"],
                    hmac_sha256=metadata["hmac_sha256"],
                )
            else:
                pending_removals[normalized] = _PendingHarvestRemoval(local_path=local_path)
            if normalized != remote_path:
                changed = True
        if changed:
            self._store_pending_harvest_removals(
                local_dir,
                handle=handle,
                pending_removals=pending_removals,
            )
        return pending_removals

    def _load_pending_harvest_removals(self, local_dir: Path, *, handle, output_glob: str) -> set[str]:
        return set(
            self._load_pending_harvest_removal_records(
                local_dir,
                handle=handle,
                output_glob=output_glob,
            )
        )

    def _pending_harvest_removal_records(
        self,
        local_dir: Path,
        *,
        handle,
        pending_removals: Mapping[str, Path | str | _PendingHarvestRemoval | None] | set[str],
    ) -> dict[str, _PendingHarvestRemoval]:
        if isinstance(pending_removals, Mapping):
            return {
                str(remote_path): self._coerce_pending_harvest_removal_record(
                    local_dir,
                    str(remote_path),
                    local_path,
                    handle=handle,
                )
                for remote_path, local_path in pending_removals.items()
            }
        return {str(remote_path): _PendingHarvestRemoval(local_path=None) for remote_path in pending_removals}

    @staticmethod
    def _pending_harvest_local_path_record(local_path: Path | str | None) -> str | None:
        if local_path is None:
            return None
        return str(Path(local_path).resolve(strict=False))

    @classmethod
    def _resolve_pending_harvest_local_copy(cls, local_dir: Path, local_path: str | None) -> Path | None:
        if local_path is None:
            return None
        try:
            state_root = Path(local_dir).resolve(strict=True)
            candidate = Path(local_path)
            if not candidate.is_absolute():
                candidate = Path(local_dir) / candidate
            if candidate.is_symlink():
                return None
            resolved = candidate.resolve(strict=True)
            relative = resolved.relative_to(state_root)
        except (FileNotFoundError, OSError, RuntimeError, ValueError):
            return None
        if relative.parts and relative.parts[0].rstrip(" .").casefold() == cls._HARVEST_STATE_DIR.casefold():
            return None
        if not resolved.is_file():
            return None
        return resolved

    @classmethod
    def _pending_harvest_local_copy_metadata(cls, local_dir: Path, local_path: str | None) -> tuple[int, str] | None:
        resolved = cls._resolve_pending_harvest_local_copy(local_dir, local_path)
        if resolved is None:
            return None
        digest = hashlib.sha256()
        with resolved.open("rb") as file:
            for chunk in iter(lambda: file.read(1024 * 1024), b""):
                digest.update(chunk)
        return resolved.stat().st_size, digest.hexdigest()

    @classmethod
    def _pending_harvest_metadata_hmac(
        cls,
        handle,
        *,
        remote_path: str,
        local_path: str,
        size: int,
        sha256: str,
    ) -> str:
        message = json.dumps(
            {
                "local_path": local_path,
                "remote_path": remote_path,
                "sha256": sha256,
                "size": size,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.new(
            str(handle.job_token or "").encode("utf-8"),
            message,
            hashlib.sha256,
        ).hexdigest()

    def _pending_harvest_removal_record(
        self,
        local_dir: Path,
        remote_path: str,
        local_path: Path | str | _PendingHarvestRemoval | None,
        *,
        handle,
    ) -> _PendingHarvestRemoval:
        if isinstance(local_path, _PendingHarvestRemoval):
            return local_path
        local_path_record = self._pending_harvest_local_path_record(local_path)
        if local_path_record is None:
            return _PendingHarvestRemoval(local_path=None)
        metadata = self._pending_harvest_local_copy_metadata(local_dir, local_path_record)
        if metadata is None:
            return _PendingHarvestRemoval(local_path=local_path_record)
        size, sha256 = metadata
        return _PendingHarvestRemoval(
            local_path=local_path_record,
            size=size,
            sha256=sha256,
            hmac_sha256=self._pending_harvest_metadata_hmac(
                handle,
                remote_path=remote_path,
                local_path=local_path_record,
                size=size,
                sha256=sha256,
            ),
        )

    def _coerce_pending_harvest_removal_record(
        self,
        local_dir: Path,
        remote_path: str,
        local_path: Path | str | _PendingHarvestRemoval | None,
        *,
        handle,
    ) -> _PendingHarvestRemoval:
        return self._pending_harvest_removal_record(
            local_dir,
            remote_path,
            local_path,
            handle=handle,
        )

    def _valid_pending_harvest_record(
        self,
        local_dir: Path,
        remote_path: str,
        record: _PendingHarvestRemoval,
        *,
        handle,
    ) -> bool:
        if record.local_path is None:
            return False
        if record.size is None or record.sha256 is None or record.hmac_sha256 is None:
            return False
        expected_hmac = self._pending_harvest_metadata_hmac(
            handle,
            remote_path=remote_path,
            local_path=record.local_path,
            size=record.size,
            sha256=record.sha256,
        )
        if not hmac.compare_digest(record.hmac_sha256, expected_hmac):
            return False
        current_metadata = self._pending_harvest_local_copy_metadata(local_dir, record.local_path)
        return current_metadata == (record.size, record.sha256)

    def _store_pending_harvest_removals(
        self,
        local_dir: Path,
        *,
        handle,
        pending_removals: Mapping[str, Path | str | _PendingHarvestRemoval | None] | set[str],
    ) -> None:
        local_dir = Path(local_dir)
        self._validate_harvest_state_path(local_dir)
        state_file = self._pending_harvest_removals_path(local_dir)
        pending_records = self._pending_harvest_removal_records(
            local_dir,
            handle=handle,
            pending_removals=pending_removals,
        )
        if not pending_records:
            try:
                state_file.unlink()
            except FileNotFoundError:
                return
            try:
                state_file.parent.rmdir()
            except OSError:
                pass
            return
        state_file.parent.mkdir(parents=True, exist_ok=True)
        tmp_file = state_file.with_name(f"{state_file.name}.tmp-{uuid.uuid4().hex}")
        payload: dict[str, object] = {
            **self._harvest_state_identity(handle),
            "paths": sorted(pending_records),
        }
        local_paths = {
            remote_path: record.local_path
            for remote_path, record in sorted(pending_records.items())
            if record.local_path is not None
        }
        if local_paths:
            payload["local_paths"] = local_paths
        local_copy_metadata = {
            remote_path: {
                "hmac_sha256": record.hmac_sha256,
                "sha256": record.sha256,
                "size": record.size,
            }
            for remote_path, record in sorted(pending_records.items())
            if record.local_path is not None
            and record.size is not None
            and record.sha256 is not None
            and record.hmac_sha256 is not None
        }
        if local_copy_metadata:
            payload["local_copy_metadata"] = local_copy_metadata
        self._validate_harvest_state_path(local_dir)
        tmp_file.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
        tmp_file.chmod(0o600)
        tmp_file.replace(state_file)

    @classmethod
    def _timed_rotation_template_is_unique_for_harvest(cls, spec: TcpdumpSpec) -> bool:
        if spec.rotation_file_duration_seconds is None:
            return True
        directives: set[str] = set()
        filename = spec.output_filename
        index = 0
        while index < len(filename):
            if filename[index] != "%":
                index += 1
                continue
            directive = strftime_directive_at(filename, index)
            if directive is None:
                index += 2 if index + 1 < len(filename) and filename[index + 1] == "%" else 1
                continue
            directive_end, directive_name = directive
            directives.add(directive_name)
            index = directive_end
        has_date = {"Y", "m", "d"}.issubset(directives) or {"Y", "j"}.issubset(directives)
        has_time = {"H", "M", "S"}.issubset(directives)
        return has_date and has_time

    def _incremental_harvest_preflight_failure(
        self,
        spec: TcpdumpSpec,
        *,
        keep_open_slice: bool,
    ) -> str | None:
        if not spec.has_rotated_output or not self._uses_least_privilege_workdir_capture(spec):
            return None
        if keep_open_slice and spec.rotation_file_count is not None and spec.rotation_file_size_mb is not None:
            return "incremental harvest is unsafe for wrapping tcpdump size/count rotation; stop and collect instead"
        if keep_open_slice and not self._timed_rotation_template_is_unique_for_harvest(spec):
            return (
                "incremental harvest is unsafe for timed tcpdump rotation names that can repeat; "
                "use a full date-time template or stop and collect instead"
            )
        return None

    def _limit_harvestable_slices(
        self,
        session,
        harvestable: tuple[str, ...],
        *,
        local_dir: Path,
        artifact_limits=None,
        timeout: float | None = None,
        failure_recorder=None,
    ) -> tuple[str, ...]:
        if artifact_limits is None:
            return harvestable
        limited = harvestable
        max_files = getattr(artifact_limits, "max_files", None)
        existing_file_count = 0
        existing_total_size = 0
        remaining_files: int | None = None
        listing_count_failure: ResourceLimitError | None = None
        if max_files is not None or artifact_limits.max_total_bytes is not None:
            existing_file_count, existing_total_size = self._local_harvested_inventory(local_dir)
        if max_files is not None:
            remaining_files = max(0, int(max_files) - existing_file_count)
            try:
                check_artifact_count(count=existing_file_count + len(limited), limits=artifact_limits)
            except ResourceLimitError as exc:
                if not callable(failure_recorder):
                    raise
                listing_count_failure = exc
                if artifact_limits.max_total_bytes is None and artifact_limits.max_file_bytes is None:
                    failure_recorder(f"harvest listing: {exc}")
                    limited = limited[:remaining_files]
                    listing_count_failure = None
                elif remaining_files <= 0:
                    failure_recorder(f"harvest listing: {exc}")
                    return ()
        if artifact_limits.max_total_bytes is None and artifact_limits.max_file_bytes is None:
            return limited
        stat_file_size = getattr(session, "stat_file_size", None)
        if not callable(stat_file_size):
            if artifact_limits.max_total_bytes is not None:
                failure = ResourceLimitError("artifact collection max_total_bytes requires remote size checks")
                self._report_or_raise_harvest_failure(
                    failure_recorder,
                    f"harvest listing: {failure}",
                    exc=failure,
                )
                return ()
            if listing_count_failure is not None and remaining_files is not None:
                failure_recorder(f"harvest listing: {listing_count_failure}")
                limited = limited[:remaining_files]
            return limited
        accepted: list[str] = []
        accepted_file_count = existing_file_count
        total_size = existing_total_size
        for remote_path in limited:
            try:
                size = call_with_optional_kwargs(
                    stat_file_size,
                    remote_path,
                    optional_kwargs={"timeout": timeout},
                )
                check_artifact_file_size(remote_path=remote_path, size=size, limits=artifact_limits)
                if remaining_files is not None:
                    check_artifact_count(count=accepted_file_count + 1, limits=artifact_limits)
                next_total_size = total_size + size
                check_artifact_total_size(total_size=next_total_size, limits=artifact_limits)
            except ResourceLimitError as exc:
                self._report_or_raise_harvest_failure(
                    failure_recorder,
                    f"{remote_path}: {exc}",
                    exc=exc,
                )
                continue
            except _HARVEST_DOWNLOAD_ERRORS as exc:
                self._report_or_raise_harvest_failure(
                    failure_recorder,
                    f"{remote_path}: {exc}",
                    exc=exc,
                )
                continue
            accepted.append(remote_path)
            accepted_file_count += 1
            total_size = next_total_size
        return tuple(accepted)

    @staticmethod
    def _local_harvested_inventory(local_dir: Path) -> tuple[int, int]:
        return local_artifact_inventory(
            local_dir,
            directory_description="local harvest directory",
            path_description="local harvest path",
            artifact_description="local harvest artifact",
        )

    @classmethod
    def _local_harvest_slice_leaf(cls, remote_leaf: str) -> str:
        local_leaf = normalize_local_artifact_name(
            remote_leaf,
            fallback="slice.pcap",
        )
        if local_leaf.rstrip(" .").casefold() == cls._HARVEST_STATE_DIR.casefold():
            return f"{local_leaf}.slice"
        return local_leaf

    def harvest_rotated_slices(
        self,
        session,
        spec: TcpdumpSpec,
        handle,
        local_dir,
        *,
        keep_open_slice: bool = True,
        artifact_limits=None,
        transfer_limits: TransferLimits | None = None,
        timeout: float | None = None,
        failure_recorder=None,
        post_download_recorder=None,
    ) -> tuple[Path, ...]:
        """Download completed rotated slices and remove them from the sensor.

        Incremental harvesting keeps the controller's final collection small and the sensor disk
        bounded during long captures. Only the least-privilege workdir capture is harvestable this
        way: the slices are owned by the SSH user inside the user-owned workdir, so listing,
        downloading and removing them is fully unprivileged. The slice tcpdump is still writing
        (newest mtime) is never harvested while ``keep_open_slice`` is set.

        Each slice is removed only after a successful download, so a per-slice failure (e.g. a slice
        larger than ``artifact_limits.max_file_bytes``, which is never harvested and keeps occupying
        sensor disk -- ``stop``/``collect`` apply the same cap and do not drain it either unless the
        caller raises the cap) leaves it in place to be retried on the next call rather than losing
        it. Slice names are validated single-segment leaf names (no ``/``, ``.``, ``..`` or control
        characters), and the listing is NUL-delimited, so paths round-trip without delimiter
        ambiguity. Timestamp-templated rotation is safe for incremental harvest only when the chosen
        template produces a distinct leaf name for every completed slice over the whole capture
        window. Coarse templates or sub-second rotation can reuse a leaf name, so callers relying on
        incremental harvest should choose a unique-name rotation template. With size+count rotation
        (``rotation_file_size_mb`` plus ``rotation_file_count``/``-W``), tcpdump reuses a bounded set
        of names while it is still running, so incremental harvest fails closed; stop and collect the
        bounded set terminally, or prefer unique-name rotation when relying on incremental harvest.
        """

        if not spec.has_rotated_output:
            return ()
        if not self._uses_least_privilege_workdir_capture(spec):
            # Privileged staging captures are collected via stage_artifacts; non-rotated captures
            # produce a single file. Neither is an unprivileged incremental harvest target.
            return ()
        failure = self._incremental_harvest_preflight_failure(spec, keep_open_slice=keep_open_slice)
        if failure is not None:
            self._report_or_raise_harvest_failure(
                failure_recorder,
                failure,
                exc=ResourceLimitError(failure),
            )
            return ()
        if not self._verify_harvest_identity(
            session,
            handle,
            timeout=timeout,
            failure_recorder=failure_recorder,
        ):
            return ()
        output_path = self._output_path(spec, handle.remote_workdir)
        output_glob = self._rotated_output_glob(
            output_path,
            timed_rotation_seconds=spec.rotation_file_duration_seconds,
        )
        local_dir = Path(local_dir)
        harvestable = self._list_harvestable_slices(
            session,
            output_glob,
            remote_workdir=handle.remote_workdir,
            keep_open_slice=keep_open_slice,
            timeout=timeout,
        )
        pending_removals = self._load_pending_harvest_removal_records(
            local_dir,
            handle=handle,
            output_glob=output_glob,
        )
        harvestable = self._retry_pending_harvest_removals(
            session,
            harvestable,
            local_dir=local_dir,
            handle=handle,
            pending_removals=pending_removals,
            timeout=timeout,
            failure_recorder=failure_recorder,
        )
        harvestable = self._limit_harvestable_slices(
            session,
            harvestable,
            local_dir=local_dir,
            artifact_limits=artifact_limits,
            timeout=timeout,
            failure_recorder=failure_recorder,
        )
        download_kwargs: dict[str, object] = {"timeout": timeout}
        accepted_total_size: int | None = None
        if artifact_limits is not None:
            download_kwargs["max_bytes"] = getattr(artifact_limits, "max_file_bytes", None)
            if getattr(artifact_limits, "max_total_bytes", None) is not None:
                _, accepted_total_size = self._local_harvested_inventory(local_dir)
        if transfer_limits is not None:
            download_kwargs["transfer_limits"] = transfer_limits
        downloaded: list[Path] = []
        for remote_path in harvestable:
            try:
                local_leaf = self._local_harvest_slice_leaf(PurePosixPath(remote_path).name)
                local_path = Path(
                    call_with_optional_kwargs(
                        session.download,
                        remote_path,
                        self._collision_free_local_slice_path(local_dir, local_leaf),
                        optional_kwargs=download_kwargs,
                    )
                )
            except _HARVEST_DOWNLOAD_ERRORS as exc:
                # Leave this slice on the sensor (re-listable next poll) and keep harvesting the
                # newer slices, so one un-downloadable slice -- a size cap, a flaky SFTP read, or a
                # momentary transport blip -- cannot head-of-line-block disk reclamation for the
                # rest. A dead connection just fails every slice fast this poll and is retried next.
                if callable(failure_recorder):
                    failure_recorder(f"{remote_path}: {exc}")
                continue
            next_total_size: int | None = None
            if artifact_limits is not None:
                try:
                    downloaded_size = local_path.stat().st_size
                    if getattr(artifact_limits, "max_file_bytes", None) is not None:
                        check_artifact_file_size(
                            remote_path=remote_path,
                            size=downloaded_size,
                            limits=artifact_limits,
                        )
                    if accepted_total_size is not None:
                        next_total_size = accepted_total_size + downloaded_size
                        check_artifact_total_size(total_size=next_total_size, limits=artifact_limits)
                except ResourceLimitError as exc:
                    self._discard_unrecorded_local_slice(local_path, failure_recorder)
                    self._report_or_raise_harvest_failure(
                        failure_recorder,
                        f"{remote_path}: {exc}",
                        exc=exc,
                    )
                    continue
            local_path_record = self._pending_harvest_local_path_record(local_path)
            if not self._valid_pending_harvest_local_copy(local_dir, local_path_record):
                self._store_pending_harvest_removals(
                    local_dir,
                    handle=handle,
                    pending_removals=pending_removals,
                )
                self._report_or_raise_harvest_failure(
                    failure_recorder,
                    f"{remote_path}: local harvest copy disappeared before remote remove",
                    exc=ResourceLimitError("local harvest copy disappeared before remote remove"),
                )
                continue
            if callable(post_download_recorder):
                try:
                    post_download_recorder(remote_path, local_path)
                except Exception as exc:
                    self._discard_unrecorded_local_slice(local_path, failure_recorder)
                    self._report_or_raise_harvest_failure(
                        failure_recorder,
                        f"{remote_path}: harvest record failed: {exc}",
                        exc=exc,
                    )
                    continue
            pending_removals[remote_path] = self._pending_harvest_removal_record(
                local_dir,
                remote_path,
                local_path_record,
                handle=handle,
            )
            # Persist the pending-removal record before the remote delete (and again after, inside
            # _remove_harvested_slice). The per-slice state writes are intentional: a crash between
            # download and remote remove must leave a durable record so recovery never loses a slice.
            self._store_pending_harvest_removals(
                local_dir,
                handle=handle,
                pending_removals=pending_removals,
            )
            pending_record = pending_removals[remote_path]
            # Remove the slice only after a successful download and any required durable record, so
            # supervised recovery never loses a slice whose sensor copy has already been removed.
            # A failed removal leaves it for the next poll rather than aborting the harvest.
            removed = self._remove_harvested_slice(
                session,
                remote_path,
                local_dir=local_dir,
                handle=handle,
                pending_removals=pending_removals,
                local_path=local_path,
                timeout=timeout,
                failure_recorder=failure_recorder,
            )
            if not self._valid_pending_harvest_record(
                local_dir,
                remote_path,
                pending_record,
                handle=handle,
            ):
                self._store_pending_harvest_removals(
                    local_dir,
                    handle=handle,
                    pending_removals=pending_removals,
                )
                continue
            if removed:
                pending_removals.pop(remote_path, None)
            self._store_pending_harvest_removals(
                local_dir,
                handle=handle,
                pending_removals=pending_removals,
            )
            if accepted_total_size is not None and next_total_size is not None:
                accepted_total_size = next_total_size
            downloaded.append(local_path)
        return tuple(downloaded)

    def _list_harvestable_slices(
        self,
        session,
        output_glob: str,
        *,
        remote_workdir: str,
        keep_open_slice: bool,
        timeout: float | None = None,
    ) -> tuple[str, ...]:
        keep_open_flag = "1" if keep_open_slice else "0"
        script = "\n".join(
            (
                shell_expand_glob(output_glob),
                f"keep_open={keep_open_flag}",
                '[ "$#" -gt 0 ] || exit 0',
                "newest=",
                'for path in "$@"; do',
                '  [ -f "$path" ] || continue',
                '  if [ -L "$path" ]; then continue; fi',
                '  if [ -z "$newest" ] || [ "$path" -nt "$newest" ]; then newest=$path; fi',
                "done",
                'for path in "$@"; do',
                '  [ -f "$path" ] || continue',
                '  if [ -L "$path" ]; then continue; fi',
                # Only harvest slices STRICTLY older than the most recently modified one. This never
                # harvests the slice tcpdump is still writing, even when sub-second rotation gives
                # several slices the same whole-second mtime: any slice tied with the newest is
                # deferred to the next poll (it is harvested once a newer slice exists).
                '  if [ "$keep_open" = "1" ] && [ ! "$path" -ot "$newest" ]; then continue; fi',
                "  printf '%s\\000' \"$path\"",
                "done",
            )
        )
        result = call_with_optional_kwargs(
            session.exec,
            script,
            required_kwargs={"check": True},
            optional_kwargs={"timeout": timeout},
        )
        owned_root = posixpath.normpath(remote_workdir.rstrip("/"))
        owned_prefix = f"{owned_root}/"
        harvestable: list[str] = []
        for path in result.stdout.split("\0"):
            if not path:
                continue
            # Defense in depth: only harvest regular slices inside the user-owned workdir.
            normalized = posixpath.normpath(path)
            if normalized != owned_root and not normalized.startswith(owned_prefix):
                continue
            harvestable.append(path)
        return tuple(harvestable)

    def requires_trusted_stage_context(self, spec: TcpdumpSpec) -> bool:
        if "stage_artifacts" in getattr(self, "__dict__", {}):
            return True
        if type(self).stage_artifacts is not TcpdumpAdapter.stage_artifacts:
            return True
        if self._needs_privileged_output_dir(spec):
            return True
        if self._uses_privileged_capture(spec) or self._needs_user_readable_privileged_capture(spec):
            return False
        return spec.sudo or spec.su_user is not None

    def cleanup_artifacts(
        self,
        session,
        spec: TcpdumpSpec,
        handle,
        artifact_manifest: tuple[ArtifactSpec, ...],
    ) -> None:
        del artifact_manifest
        if self._needs_privileged_output_dir(spec):
            output_dir = self._privileged_output_cleanup_dir(spec, handle)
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
            return
        if spec.remote_output_dir is None:
            return
        for artifact in self.artifact_manifest(spec, handle.remote_workdir):
            if artifact.remote_path is not None:
                if artifact.remote_path.startswith(f"{handle.remote_workdir}/"):
                    continue
                session.exec(shell_join(["rm", "-f", "--", artifact.remote_path]), check=True)
                continue
            assert artifact.remote_glob is not None
            session.exec(
                "\n".join(
                    (
                        "set -e",
                        shell_expand_glob(artifact.remote_glob),
                        'for path in "$@"; do if [ -e "$path" ]; then rm -f -- "$path"; fi; done',
                    )
                ),
                check=True,
            )

    def cleanup_start_failure_artifacts(
        self,
        session,
        spec: TcpdumpSpec,
        handle,
        artifact_manifest: tuple[ArtifactSpec, ...],
    ) -> None:
        if self._needs_privileged_output_dir(spec):
            self.cleanup_artifacts(session, spec, handle, artifact_manifest)

    def requires_trusted_cleanup_context(self, spec: TcpdumpSpec) -> bool:
        if "cleanup_artifacts" in getattr(self, "__dict__", {}):
            return True
        if type(self).cleanup_artifacts is not TcpdumpAdapter.cleanup_artifacts:
            return True
        if type(self) is not TcpdumpAdapter:
            return True
        if spec.remote_output_dir is None:
            return False
        return not self._uses_sudo_command_only(spec)

    def requires_trusted_harvest_context(self, spec: TcpdumpSpec) -> bool:
        if not self.can_harvest_rotated_slices(spec):
            return True
        # TcpdumpAdapter implements restored incremental harvest safely from runner-owned state.
        # Subclasses or instance-level harvest hooks must explicitly override this predicate after
        # auditing their harvest behavior.
        if "harvest_rotated_slices" in getattr(self, "__dict__", {}):
            return True
        return type(self) is not TcpdumpAdapter

    def requires_trusted_final_collect_context(self, spec: TcpdumpSpec) -> bool:
        del spec
        # TcpdumpAdapter implements final_collect_skip_remote_path safely from runner-owned harvest
        # state, so only the audited built-in class opts back out of the base "needs trusted
        # context" default. Subclasses must explicitly override this predicate after auditing their
        # inherited or customized skip behavior.
        if "final_collect_skip_remote_path" in getattr(self, "__dict__", {}):
            return True
        return type(self) is not TcpdumpAdapter

    def final_collect_skip_remote_path(
        self,
        session,
        spec: TcpdumpSpec,
        handle,
        local_dir,
        *,
        harvest_state_dir=None,
        timeout: float | None = None,
    ):
        if not self.can_harvest_rotated_slices(spec):
            return None
        state_dir = Path(harvest_state_dir) if harvest_state_dir is not None else Path(local_dir)
        output_path = self._output_path(spec, handle.remote_workdir)
        output_glob = self._rotated_output_glob(
            output_path,
            timed_rotation_seconds=spec.rotation_file_duration_seconds,
        )
        pending_removals = self._load_pending_harvest_removal_records(
            state_dir,
            handle=handle,
            output_glob=output_glob,
        )
        if not pending_removals:
            return None
        pending_snapshot = {
            remote_path: record
            for remote_path, record in pending_removals.items()
            if record.local_path is not None
        }
        if len(pending_snapshot) != len(pending_removals):
            self._store_pending_harvest_removals(
                state_dir,
                handle=handle,
                pending_removals=pending_snapshot,
            )
        if not pending_snapshot:
            return None
        return _FinalCollectSkipRemotePath(
            adapter=self,
            state_dir=state_dir,
            handle=handle,
            pending_snapshot=pending_snapshot,
        )

    @staticmethod
    def _valid_pending_harvest_local_copy(local_dir: Path, local_path: str | None) -> bool:
        return TcpdumpAdapter._resolve_pending_harvest_local_copy(local_dir, local_path) is not None

    @staticmethod
    def _uses_sudo_command_only(spec: TcpdumpSpec) -> bool:
        strategy = spec.strategy
        return strategy is not None and strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY

    @staticmethod
    def _needs_user_readable_privileged_capture(spec: TcpdumpSpec) -> bool:
        strategy = spec.strategy
        return strategy is not None and strategy.privilege in (
            PrivilegeStrategy.SUDO_COMMAND_ONLY,
            PrivilegeStrategy.SU_LOGIN_SHELL,
        )

    @staticmethod
    def _uses_lifecycle_privilege(spec: TcpdumpSpec) -> bool:
        strategy = spec.strategy
        if strategy is not None:
            if (
                strategy.lifecycle is ExecutionLifecycle.ATTACHED_PTY
                and strategy.privilege is PrivilegeStrategy.SU_LOGIN_SHELL
            ):
                return False
            return strategy.privilege in (PrivilegeStrategy.SUDO_LIFECYCLE, PrivilegeStrategy.SU_LOGIN_SHELL)
        return spec.sudo or spec.su_user is not None

    @staticmethod
    def _uses_attached_sudo_command_only(spec: TcpdumpSpec) -> bool:
        strategy = spec.strategy
        return (
            strategy is not None
            and strategy.lifecycle is ExecutionLifecycle.ATTACHED_PTY
            and strategy.privilege is PrivilegeStrategy.SUDO_COMMAND_ONLY
        )

    def _exec_cleanup(self, session, spec: TcpdumpSpec, command: str) -> None:
        if not self._uses_lifecycle_privilege(spec):
            session.exec(command, check=True)
            return
        session.exec(
            privileged_sh_c(
                command,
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
