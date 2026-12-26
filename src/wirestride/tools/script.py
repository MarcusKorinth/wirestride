"""Script adapter implementation."""

from __future__ import annotations

import posixpath
from collections import Counter
from pathlib import PurePosixPath

from wirestride.errors import RemoteCommandError, RouteValidationError
from wirestride.models import ArchiveArtifactSpec, ArtifactSpec, CommandSpec, ScriptSpec
from wirestride.tools.base import ToolAdapter
from wirestride.utils import (
    WORKDIR_ENV_VAR,
    build_job_id,
    normalize_local_artifact_name,
    privilege_stdin,
    privileged_sh_c,
    safe_remote_internal_name,
    shell_join,
)

_ARCHIVE_MISSING_EXIT = 42


class ScriptAdapter(ToolAdapter[ScriptSpec]):
    """Upload a local script and execute it remotely."""

    tool_name = "script"

    def prepare_remote_assets(self, session, spec: ScriptSpec, remote_workdir: str) -> None:
        remote_script_path = self._remote_script_path(spec, remote_workdir)
        if spec.local_path is not None:
            content = spec.local_path.read_text(encoding="utf-8")
        else:
            assert spec.content is not None
            content = spec.content
        session.upload_text(remote_script_path, content, mode=spec.mode)

    def build_command(self, spec: ScriptSpec, remote_workdir: str) -> CommandSpec:
        remote_script_path = self._remote_script_path(spec, remote_workdir)
        env = dict(spec.env)
        env[WORKDIR_ENV_VAR] = remote_workdir
        return CommandSpec(
            argv=(spec.interpreter, remote_script_path, *spec.args),
            env=env,
            cwd=spec.cwd or remote_workdir,
            timeout=spec.timeout,
            expected_artifacts=self._artifact_manifest(spec, remote_workdir),
            interaction=spec.interaction,
            sudo=spec.sudo,
            sudo_password=spec.sudo_password,
            su_user=spec.su_user,
            su_password=spec.su_password,
        )

    def artifact_manifest(self, spec: ScriptSpec, remote_workdir: str) -> tuple[ArtifactSpec, ...]:
        return self._artifact_manifest(spec, remote_workdir)

    def stage_artifacts(
        self,
        session,
        spec: ScriptSpec,
        handle,
        *,
        timeout: float | None = None,
    ) -> tuple[ArtifactSpec, ...] | None:
        if not spec.archive_artifacts:
            return None

        materialized = list(self._artifact_manifest(spec, handle.remote_workdir))
        reserved_local_names = self._reserved_expected_local_names(materialized)
        materialized.extend(
            self._stage_archive_artifacts(
                session,
                spec,
                handle.remote_workdir,
                reserved_local_names=reserved_local_names,
                timeout=timeout,
            )
        )
        return tuple(materialized)

    def requires_trusted_stage_context(self, spec: ScriptSpec) -> bool:
        return bool(spec.archive_artifacts)

    def _artifact_manifest(self, spec: ScriptSpec, remote_workdir: str) -> tuple[ArtifactSpec, ...]:
        materialized = []
        for artifact in spec.expected_artifacts:
            remote_path = artifact.remote_path
            remote_glob = artifact.remote_glob
            if remote_path is not None and not PurePosixPath(remote_path).is_absolute():
                remote_path = f"{remote_workdir}/{remote_path}"
            if remote_glob is not None and not PurePosixPath(remote_glob).is_absolute():
                remote_glob = f"{remote_workdir}/{remote_glob}"
            materialized.append(
                ArtifactSpec(
                    name=artifact.name,
                    remote_path=remote_path,
                    remote_glob=remote_glob,
                    local_name=artifact.local_name,
                    required=artifact.required,
                )
            )
        return tuple(materialized)

    def _stage_archive_artifacts(
        self,
        session,
        spec: ScriptSpec,
        remote_workdir: str,
        *,
        reserved_local_names: set[str],
        timeout: float | None = None,
    ) -> tuple[ArtifactSpec, ...]:
        archive_root = f"{remote_workdir}/.script_archives-{build_job_id()}"
        session.exec(shell_join(["mkdir", "--", archive_root]), check=True, timeout=timeout)
        if spec.sudo or spec.su_user is not None:
            session.exec(shell_join(["chmod", "0700", "--", archive_root]), check=True, timeout=timeout)
        archive_name_counts = Counter(artifact.archive_name for artifact in spec.archive_artifacts)

        staged: list[ArtifactSpec] = []
        for index, artifact in enumerate(spec.archive_artifacts):
            artifact_leaf = safe_remote_internal_name(
                artifact.name,
                fallback=f"archive-{index}",
                field_name="archive artifact name",
            )
            artifact_root = f"{archive_root}/{index}_{artifact_leaf}"
            session.exec(shell_join(["mkdir", "--", artifact_root]), check=True, timeout=timeout)
            if spec.sudo or spec.su_user is not None:
                session.exec(shell_join(["chmod", "0700", "--", artifact_root]), check=True, timeout=timeout)

            source_path = self._materialize_archive_source(
                artifact,
                remote_workdir,
                archive_root,
                privileged=spec.sudo or spec.su_user is not None,
            )
            assert artifact.archive_name is not None
            archive_path = f"{artifact_root}/{artifact.archive_name}"
            local_name = self._unique_archive_local_name(
                artifact=artifact,
                artifact_leaf=artifact_leaf,
                index=index,
                reserved_local_names=reserved_local_names,
                archive_name_counts=archive_name_counts,
            )
            command = self._archive_command(
                source_path=source_path,
                archive_path=archive_path,
                target_user=session.target_user,
                privileged=spec.sudo or spec.su_user is not None,
                sudo_password=spec.sudo_password,
                su_user=spec.su_user,
            )
            result = session.exec(
                command,
                check=False,
                stdin_data=privilege_stdin(
                    sudo_password=spec.sudo_password,
                    su_password=spec.su_password,
                ),
                timeout=timeout,
            )
            if result.exit_code == _ARCHIVE_MISSING_EXIT:
                session.exec(shell_join(["rm", "-f", "--", f"{archive_path}.tmp"]), check=False)
                if artifact.required:
                    raise RemoteCommandError(command, result.exit_code, f"archive source not found: {source_path}")
                staged.append(
                    ArtifactSpec(
                        name=artifact.name,
                        remote_path=archive_path,
                        local_name=local_name,
                        required=False,
                    )
                )
                continue
            if result.exit_code != 0:
                raise RemoteCommandError(command, result.exit_code, result.stderr)
            staged.append(
                ArtifactSpec(
                    name=artifact.name,
                    remote_path=archive_path,
                    local_name=local_name,
                    required=artifact.required,
                )
            )
        return tuple(staged)

    @staticmethod
    def _reserved_expected_local_names(artifacts: list[ArtifactSpec]) -> set[str]:
        reserved = set()
        for artifact in artifacts:
            if artifact.local_name is not None:
                reserved.add(normalize_local_artifact_name(artifact.local_name, fallback=artifact.name))
            elif artifact.remote_path is not None:
                reserved.add(
                    normalize_local_artifact_name(
                        PurePosixPath(artifact.remote_path).name,
                        fallback=artifact.name,
                    )
                )
        return reserved

    @staticmethod
    def _unique_archive_local_name(
        *,
        artifact: ArchiveArtifactSpec,
        artifact_leaf: str,
        index: int,
        reserved_local_names: set[str],
        archive_name_counts: Counter[str | None],
    ) -> str:
        assert artifact.archive_name is not None
        candidate = artifact.archive_name
        if archive_name_counts[artifact.archive_name] > 1 or candidate in reserved_local_names:
            candidate = f"{index}_{artifact_leaf}-{artifact.archive_name}"
        counter = 2
        while candidate in reserved_local_names:
            candidate = f"{index}_{artifact_leaf}-{counter}-{artifact.archive_name}"
            counter += 1
        reserved_local_names.add(candidate)
        return candidate

    @staticmethod
    def _materialize_archive_source(
        artifact: ArchiveArtifactSpec,
        remote_workdir: str,
        archive_root: str,
        *,
        privileged: bool = False,
    ) -> str:
        normalized_workdir = ScriptAdapter._normalize_posix_path(remote_workdir)
        normalized_archive_root = ScriptAdapter._normalize_posix_path(archive_root)
        source_path = artifact.remote_path
        if not PurePosixPath(source_path).is_absolute():
            source_path = f"{normalized_workdir}/{source_path}"
        source_path = ScriptAdapter._normalize_posix_path(source_path)
        if source_path in ("/", normalized_workdir):
            raise RouteValidationError("archive artifact remote_path must not resolve to the runner workdir")
        if ScriptAdapter._is_same_or_parent(source_path, normalized_workdir):
            raise RouteValidationError("archive artifact remote_path must not include the runner workdir")
        if ScriptAdapter._is_same_or_parent(source_path, normalized_archive_root):
            raise RouteValidationError("archive artifact remote_path must not include archive staging output")
        if ScriptAdapter._is_reserved_archive_namespace(source_path, normalized_workdir):
            raise RouteValidationError("archive artifact remote_path must not target archive staging paths")
        if privileged:
            ScriptAdapter._validate_privileged_archive_source(source_path, normalized_workdir)
        return source_path

    @staticmethod
    def _validate_privileged_archive_source(source_path: str, remote_workdir: str) -> None:
        if not ScriptAdapter._is_same_or_parent(remote_workdir, source_path):
            return
        relative = posixpath.relpath(source_path, remote_workdir)
        if "/" in relative:
            raise RouteValidationError(
                "privileged archive artifact remote_path inside the runner workdir "
                "must target a top-level workdir path"
            )

    @staticmethod
    def _is_same_or_parent(candidate: str, path: str) -> bool:
        candidate = ScriptAdapter._normalize_posix_path(candidate)
        path = ScriptAdapter._normalize_posix_path(path)
        return candidate == path or path.startswith(f"{candidate}/")

    @staticmethod
    def _is_reserved_archive_namespace(source_path: str, remote_workdir: str) -> bool:
        source_path = ScriptAdapter._normalize_posix_path(source_path)
        remote_workdir = ScriptAdapter._normalize_posix_path(remote_workdir)
        try:
            relative = posixpath.relpath(source_path, remote_workdir)
        except ValueError:
            return False
        if relative.startswith("../") or relative == "..":
            return False
        first_part = relative.split("/", 1)[0]
        return first_part.startswith("script_archives") or first_part.startswith(".script_archives")

    @staticmethod
    def _normalize_posix_path(path: str) -> str:
        normalized = posixpath.normpath(path)
        while normalized.startswith("//"):
            normalized = normalized[1:]
        return normalized

    @staticmethod
    def _archive_command(
        *,
        source_path: str,
        archive_path: str,
        target_user: str,
        privileged: bool,
        sudo_password: str | None,
        su_user: str | None,
    ) -> str:
        del target_user
        source = PurePosixPath(source_path)
        parent = str(source.parent)
        leaf = source.name
        if not leaf:
            raise RouteValidationError("archive artifact remote_path must not resolve to the filesystem root")
        tar_to_stdout_parts = [
            f"if [ ! -e {shell_join([source_path])} ]; then exit {_ARCHIVE_MISSING_EXIT}; fi",
        ]
        if privileged:
            tar_to_stdout_parts.append("umask 077")
        tar_to_stdout_parts.append(shell_join(["tar", "-czf", "-", "-C", parent, "--", leaf]))
        tar_to_stdout = " && ".join(
            (
                *tar_to_stdout_parts,
            )
        )
        archive_temp_path = f"{archive_path}.tmp"
        tar_command = (
            privileged_sh_c(
                tar_to_stdout,
                sudo=su_user is None,
                sudo_password=sudo_password,
                su_user=su_user,
            )
            if privileged
            else tar_to_stdout
        )
        return " && ".join(
            (
                shell_join(["rm", "-f", "--", archive_temp_path, archive_path]),
                f"{tar_command} > {shell_join([archive_temp_path])}",
                shell_join(["mv", "--", archive_temp_path, archive_path]),
                shell_join(["chmod", "0600", "--", archive_path]),
            )
        )

    @staticmethod
    def _remote_script_path(spec: ScriptSpec, remote_workdir: str) -> str:
        return f"{remote_workdir}/{spec.remote_name}"
