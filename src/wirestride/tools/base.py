"""Base classes for tool adapters."""

from __future__ import annotations

from abc import ABC
from collections.abc import Callable
from typing import Any, Generic, TypeVar

from wirestride.models import ArtifactSpec, CommandSpec, JobResult, StopSignal
from wirestride.utils import call_with_optional_kwargs

SpecT = TypeVar("SpecT")


class ToolAdapter(ABC, Generic[SpecT]):
    """A command-producing adapter executed by the job runner."""

    tool_name = "tool"

    def preflight(self, session, spec: SpecT) -> None:
        return None

    def prepare_remote_assets(self, session, spec: SpecT, remote_workdir: str) -> None:
        del session, spec, remote_workdir
        return None

    def build_command(self, spec: SpecT, remote_workdir: str) -> CommandSpec:
        raise NotImplementedError

    def artifact_manifest(self, spec: SpecT, remote_workdir: str) -> tuple[ArtifactSpec, ...]:
        return self.build_command(spec, remote_workdir).expected_artifacts

    def stage_artifacts(
        self,
        session,
        spec: SpecT,
        handle: Any,
        *,
        timeout: float | None = None,
    ) -> tuple[ArtifactSpec, ...] | None:
        del session, spec, handle, timeout
        return None

    def requires_trusted_stage_context(self, spec: SpecT) -> bool:
        del spec
        if "stage_artifacts" in getattr(self, "__dict__", {}):
            return True
        return type(self).stage_artifacts is not ToolAdapter.stage_artifacts

    def cleanup_artifacts(
        self,
        session,
        spec: SpecT,
        handle: Any,
        artifact_manifest: tuple[ArtifactSpec, ...],
    ) -> None:
        del session, spec, handle, artifact_manifest
        return None

    def cleanup_start_failure_artifacts(
        self,
        session,
        spec: SpecT,
        handle: Any,
        artifact_manifest: tuple[ArtifactSpec, ...],
    ) -> None:
        del session, spec, handle, artifact_manifest
        return None

    def requires_trusted_cleanup_context(self, spec: SpecT) -> bool:
        del spec
        if "cleanup_artifacts" in getattr(self, "__dict__", {}):
            return True
        return type(self).cleanup_artifacts is not ToolAdapter.cleanup_artifacts

    def requires_trusted_harvest_context(self, spec: SpecT) -> bool:
        del spec
        return callable(getattr(self, "harvest_rotated_slices", None))

    def requires_trusted_final_collect_context(self, spec: SpecT) -> bool:
        del spec
        # Any adapter that overrides final_collect_skip_remote_path is assumed to need trusted live
        # start context, so serialized handles cannot turn caller-provided specs into remote
        # skip/delete authority. An adapter that can safely derive skipped paths from runner-owned
        # state (e.g. TcpdumpAdapter) overrides this predicate to opt back in.
        if "final_collect_skip_remote_path" in getattr(self, "__dict__", {}):
            return True
        return type(self).final_collect_skip_remote_path is not ToolAdapter.final_collect_skip_remote_path

    def final_collect_skip_remote_path(
        self,
        session,
        spec: SpecT,
        handle: Any,
        local_dir: Any,
        *,
        harvest_state_dir: Any | None = None,
        timeout: float | None = None,
    ):
        del session, spec, handle, local_dir, harvest_state_dir, timeout
        return None

    def stop_signal(self, spec: SpecT) -> StopSignal:
        return StopSignal.TERM

    def parse_result(self, spec: SpecT, handle: Any, result: JobResult) -> JobResult:
        return result


class _PreflightSkippedAdapter(ToolAdapter[SpecT]):
    """Adapter proxy that preserves behavior but turns preflight into a no-op."""

    def __init__(self, wrapped: ToolAdapter[SpecT]) -> None:
        self.wrapped = wrapped
        self.tool_name = wrapped.tool_name

    def preflight(self, session, spec: SpecT) -> None:
        del session, spec
        return None

    def prepare_remote_assets(self, session, spec: SpecT, remote_workdir: str) -> None:
        return self.wrapped.prepare_remote_assets(session, spec, remote_workdir)

    def build_command(self, spec: SpecT, remote_workdir: str) -> CommandSpec:
        return self.wrapped.build_command(spec, remote_workdir)

    def artifact_manifest(self, spec: SpecT, remote_workdir: str) -> tuple[ArtifactSpec, ...]:
        return self.wrapped.artifact_manifest(spec, remote_workdir)

    def stage_artifacts(
        self,
        session,
        spec: SpecT,
        handle: Any,
        *,
        timeout: float | None = None,
    ) -> tuple[ArtifactSpec, ...] | None:
        return call_with_optional_kwargs(
            self.wrapped.stage_artifacts,
            session,
            spec,
            handle,
            optional_kwargs={"timeout": timeout},
        )

    def requires_trusted_stage_context(self, spec: SpecT) -> bool:
        return self.wrapped.requires_trusted_stage_context(spec)

    def cleanup_artifacts(
        self,
        session,
        spec: SpecT,
        handle: Any,
        artifact_manifest: tuple[ArtifactSpec, ...],
    ) -> None:
        return self.wrapped.cleanup_artifacts(session, spec, handle, artifact_manifest)

    def cleanup_start_failure_artifacts(
        self,
        session,
        spec: SpecT,
        handle: Any,
        artifact_manifest: tuple[ArtifactSpec, ...],
    ) -> None:
        return self.wrapped.cleanup_start_failure_artifacts(session, spec, handle, artifact_manifest)

    def requires_trusted_cleanup_context(self, spec: SpecT) -> bool:
        return self.wrapped.requires_trusted_cleanup_context(spec)

    def requires_trusted_harvest_context(self, spec: SpecT) -> bool:
        return self.wrapped.requires_trusted_harvest_context(spec)

    def requires_trusted_final_collect_context(self, spec: SpecT) -> bool:
        return self.wrapped.requires_trusted_final_collect_context(spec)

    def final_collect_skip_remote_path(
        self,
        session,
        spec: SpecT,
        handle: Any,
        local_dir: Any,
        *,
        harvest_state_dir: Any | None = None,
        timeout: float | None = None,
    ):
        return call_with_optional_kwargs(
            self.wrapped.final_collect_skip_remote_path,
            session,
            spec,
            handle,
            local_dir,
            optional_kwargs={
                "harvest_state_dir": harvest_state_dir,
                "timeout": timeout,
            },
        )

    def stop_signal(self, spec: SpecT) -> StopSignal:
        return self.wrapped.stop_signal(spec)

    def parse_result(self, spec: SpecT, handle: Any, result: JobResult) -> JobResult:
        return self.wrapped.parse_result(spec, handle, result)


def _skip_adapter_preflight(adapter: ToolAdapter[SpecT]) -> tuple[ToolAdapter[SpecT], Callable[[], None]]:
    """Return an adapter whose preflight is disabled, plus a restore callback."""

    sentinel = object()
    try:
        instance_attrs = adapter.__dict__
    except AttributeError:
        return _PreflightSkippedAdapter(adapter), _noop_restore

    previous = instance_attrs.get("preflight", sentinel)
    instance_attrs["preflight"] = _noop_preflight

    def restore() -> None:
        if previous is sentinel:
            instance_attrs.pop("preflight", None)
            return
        instance_attrs["preflight"] = previous

    return adapter, restore


def _noop_preflight(session: Any, spec: Any) -> None:
    del session, spec
    return None


def _noop_restore() -> None:
    return None


class CommandAdapter(ToolAdapter[CommandSpec]):
    """Adapter for generic remote commands."""

    tool_name = "command"

    def build_command(self, spec: CommandSpec, remote_workdir: str) -> CommandSpec:
        del remote_workdir
        return spec
