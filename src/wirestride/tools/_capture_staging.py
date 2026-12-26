"""Shared staging helpers for sudo-owned capture artifacts."""

from __future__ import annotations

from pathlib import PurePosixPath
from shlex import quote
from uuid import uuid4

from wirestride.errors import RouteValidationError
from wirestride.models import ArtifactSpec, JobHandle
from wirestride.utils import (
    call_with_optional_kwargs,
    normalize_local_artifact_name,
    privilege_stdin,
    privileged_sh_c,
    safe_remote_internal_name,
    shell_expand_glob,
    shell_join,
    validate_remote_leaf_name,
)


def _su_has_root_privileges(su_user: str | None) -> bool:
    return su_user is None or su_user == "root"


def _needs_shared_su_access(*, owner: str, su_user: str | None) -> bool:
    return su_user is not None and not _su_has_root_privileges(su_user) and su_user != owner


def _stage_postprocess_commands(path: str, *, owner: str, su_user: str | None) -> str:
    commands = []
    if _su_has_root_privileges(su_user):
        commands.append(shell_join(["chown", "--", owner, path]))
    commands.append(shell_join(["chmod", "0600", "--", path]))
    return " && ".join(commands)


def _stage_directory_postprocess_commands(path: str, *, owner: str, su_user: str | None) -> str:
    commands = []
    if _su_has_root_privileges(su_user):
        commands.append(shell_join(["chown", "--", owner, path]))
    commands.append(shell_join(["chmod", "0700", "--", path]))
    return " && ".join(commands)


def _exec_with_timeout(session, command: str, *, timeout: float | None = None, **kwargs):
    return call_with_optional_kwargs(
        session.exec,
        command,
        required_kwargs=kwargs,
        optional_kwargs={"timeout": timeout},
    )


def stage_sudo_artifact_manifest(
    session,
    *,
    remote_workdir: str,
    artifact_manifest: tuple[ArtifactSpec, ...],
    sudo_password: str | None = None,
    su_user: str | None = None,
    su_password: str | None = None,
    timeout: float | None = None,
) -> tuple[ArtifactSpec, ...]:
    """Copy/chown privileged artifacts into a user-readable staging directory."""

    owner = session.target_user
    needs_shared_stage_dir = _needs_shared_su_access(owner=owner, su_user=su_user)
    if needs_shared_stage_dir:
        raise RouteValidationError(
            "non-root su artifact handoff requires ACL or shared-group support; "
            "use root su, the SSH target user, or collect without privileged staging"
        )

    staged: list[ArtifactSpec] = []
    staging_token = safe_remote_internal_name(
        uuid4().hex,
        fallback="collect",
        field_name="staging token",
    )
    for index, artifact in enumerate(artifact_manifest):
        artifact_leaf = safe_remote_internal_name(
            artifact.name,
            fallback=f"artifact-{index}",
            field_name="artifact name",
        )
        artifact_root = f"{remote_workdir}/staged_{staging_token}_{index}_{artifact_leaf}"

        if artifact.remote_path is not None:
            destination_name = normalize_local_artifact_name(
                artifact.local_name or PurePosixPath(artifact.remote_path).name,
                fallback=artifact.name,
            )
            destination_name = validate_remote_leaf_name(
                destination_name,
                field_name="artifact local_name",
            )
            staged_path = f"{artifact_root}/{destination_name}"
            read_command = "\n".join(
                (
                    "set -e",
                    f"src={quote(artifact.remote_path)}",
                    'if [ -L "$src" ]; then',
                    '  echo "refusing symlink capture artifact: $src" >&2',
                    "  exit 64",
                    "fi",
                    'if [ ! -e "$src" ]; then',
                    "  exit 75",
                    "fi",
                    'exec cat -- "$src"',
                )
            )
            privileged_read = privileged_sh_c(
                read_command,
                sudo=su_user is None,
                sudo_password=sudo_password,
                su_user=su_user,
            )
            inner = "\n".join(
                (
                    "set -e",
                    f"src={quote(artifact.remote_path)}",
                    f"dst={quote(staged_path)}",
                    f"artifact_root={quote(artifact_root)}",
                    "tmp=",
                    "created_artifact_root=",
                    (
                        "trap 'if [ -n \"${tmp:-}\" ]; then rm -f -- \"$tmp\"; fi; "
                        "if [ -n \"${created_artifact_root:-}\" ]; then rm -rf -- \"$created_artifact_root\"; fi' EXIT"
                    ),
                    'if [ -e "$artifact_root" ] || [ -L "$artifact_root" ]; then',
                    '  echo "refusing pre-existing staged artifact directory: $artifact_root" >&2',
                    "  exit 64",
                    "fi",
                    'mkdir -- "$artifact_root"',
                    'created_artifact_root="$artifact_root"',
                    'chmod 0700 -- "$artifact_root"',
                    'if [ -L "$dst" ]; then',
                    '  echo "refusing symlink staged artifact destination: $dst" >&2',
                    "  exit 64",
                    "fi",
                    "umask 077",
                    'tmp=$(mktemp "$artifact_root/.staged.XXXXXX")',
                    "status=0",
                    f'{privileged_read} > "$tmp" || status=$?',
                    'if [ "$status" -eq 75 ]; then',
                    '  rm -f -- "$tmp"',
                    "  tmp=",
                    '  if [ "$required" = "1" ]; then',
                    '    echo "required path artifact does not exist: $src" >&2',
                    "    exit 64",
                    "  fi",
                    "  created_artifact_root=",
                    "  exit 0",
                    "fi",
                    'if [ "$status" -ne 0 ]; then',
                    '  exit "$status"',
                    "fi",
                    'if [ -L "$tmp" ]; then',
                    '  rm -f -- "$tmp"',
                    '  echo "refusing symlink staged artifact temp file: $tmp" >&2',
                    "  exit 64",
                    "fi",
                    'mv -f -- "$tmp" "$dst"',
                    "tmp=",
                    'chmod 0700 -- "$artifact_root"',
                    'chmod 0600 -- "$dst"',
                    "created_artifact_root=",
                )
            )
            if not artifact.required:
                inner = f"required=0\n{inner}"
            else:
                inner = f"required=1\n{inner}"
            _exec_with_timeout(
                session,
                inner,
                check=True,
                stdin_data=privilege_stdin(
                    sudo_password=sudo_password,
                    su_password=su_password,
                ),
                timeout=timeout,
            )
            staged.append(
                ArtifactSpec(
                    name=artifact.name,
                    remote_path=staged_path,
                    local_name=destination_name,
                    required=artifact.required,
                )
            )
            continue

        assert artifact.remote_glob is not None
        archive_name = validate_remote_leaf_name(
            normalize_local_artifact_name(f"{artifact_leaf}.tar.gz", fallback=f"artifact-{index}.tar.gz"),
            field_name="artifact name",
        )
        archive_path = f"{artifact_root}/{archive_name}"
        archive_command = "\n".join(
            (
                "set -e",
                shell_expand_glob(
                    artifact.remote_glob,
                    pattern_var=f"gh_glob_pattern_{index}",
                    ifs_var=f"gh_old_ifs_{index}",
                ),
                "unset TAR_OPTIONS GZIP BZIP2 XZ_OPT ZSTD_CLEVEL",
                'PATH="/usr/sbin:/usr/bin:/sbin:/bin"',
                "export PATH",
                "found=0",
                "for path in \"$@\"; do "
                "if [ -L \"$path\" ]; then "
                'echo "refusing symlink archive artifact source: $path" >&2; '
                "exit 64; "
                "fi; "
                "[ -e \"$path\" ] || continue; "
                "found=1; "
                "done",
                "if [ \"$found\" -eq 0 ]; then exit 75; fi",
                'exec tar -czf - -- "$@"',
            )
        )
        privileged_archive = privileged_sh_c(
            archive_command,
            sudo=su_user is None,
            sudo_password=sudo_password,
            su_user=su_user,
        )
        inner = "\n".join(
            (
                "set -e",
                f"archive={quote(archive_path)}",
                f"artifact_root={quote(artifact_root)}",
                "tmp=",
                "created_artifact_root=",
                (
                    "trap 'if [ -n \"${tmp:-}\" ]; then rm -f -- \"$tmp\"; fi; "
                    "if [ -n \"${created_artifact_root:-}\" ]; then rm -rf -- \"$created_artifact_root\"; fi' EXIT"
                ),
                'if [ -e "$artifact_root" ] || [ -L "$artifact_root" ]; then',
                '  echo "refusing pre-existing staged artifact directory: $artifact_root" >&2',
                "  exit 64",
                "fi",
                'mkdir -- "$artifact_root"',
                'created_artifact_root="$artifact_root"',
                'chmod 0700 -- "$artifact_root"',
                'if [ -L "$archive" ]; then',
                '  echo "refusing symlink archive artifact destination: $archive" >&2',
                "  exit 64",
                "fi",
                "umask 077",
                'tmp=$(mktemp "$artifact_root/.archive.XXXXXX")',
                "status=0",
                f'{privileged_archive} > "$tmp" || status=$?',
                'if [ "$status" -eq 75 ]; then',
                '  rm -f -- "$tmp"',
                "  tmp=",
                '  if [ "$required" = "1" ]; then',
                '    echo "required glob artifact matched no files: $archive" >&2',
                "    exit 64",
                "  fi",
                "  created_artifact_root=",
                "  exit 0",
                "fi",
                'if [ "$status" -ne 0 ]; then',
                '  exit "$status"',
                "fi",
                'if [ ! -s "$tmp" ] && [ "$required" = "1" ]; then',
                '  echo "required glob artifact produced an empty archive: $archive" >&2',
                "  exit 64",
                "fi",
                'mv -f -- "$tmp" "$archive"',
                "tmp=",
                'chmod 0700 -- "$artifact_root"',
                'chmod 0600 -- "$archive"',
                "created_artifact_root=",
            )
        )
        if not artifact.required:
            inner = f"required=0\n{inner}"
        else:
            inner = f"required=1\n{inner}"
        _exec_with_timeout(
            session,
            inner,
            check=True,
            stdin_data=privilege_stdin(
                sudo_password=sudo_password,
                su_password=su_password,
            ),
            timeout=timeout,
        )
        staged.append(
            ArtifactSpec(
                name=artifact.name,
                remote_path=archive_path,
                local_name=archive_name,
                required=artifact.required,
            )
        )

    return tuple(staged)


def stage_sudo_capture_artifacts(
    session,
    handle: JobHandle,
    *,
    artifact_manifest: tuple[ArtifactSpec, ...] | None = None,
    sudo_password: str | None = None,
    su_user: str | None = None,
    su_password: str | None = None,
    timeout: float | None = None,
) -> tuple[ArtifactSpec, ...]:
    """Copy/chown capture artifacts into a user-readable staging directory."""
    return stage_sudo_artifact_manifest(
        session,
        remote_workdir=handle.remote_workdir,
        artifact_manifest=handle.artifact_manifest if artifact_manifest is None else artifact_manifest,
        sudo_password=sudo_password,
        su_user=su_user,
        su_password=su_password,
        timeout=timeout,
    )
