"""Internal helpers for enforcing artifact collection budgets."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path

from wirestride.errors import ResourceLimitError
from wirestride.models import ArtifactLimits


def check_artifact_count(*, count: int, limits: ArtifactLimits) -> None:
    """Raise when a resolved artifact set exceeds the configured file count."""

    if limits.max_files is not None and count > limits.max_files:
        raise ResourceLimitError(f"artifact collection exceeded max_files={limits.max_files}")


def check_artifact_file_size(*, remote_path: str, size: int, limits: ArtifactLimits) -> None:
    """Raise when one remote artifact file exceeds the per-file cap."""

    if limits.max_file_bytes is not None and size > limits.max_file_bytes:
        raise ResourceLimitError(
            f"remote artifact {remote_path} exceeded max_file_bytes={limits.max_file_bytes}"
        )


def check_artifact_total_size(*, total_size: int, limits: ArtifactLimits) -> None:
    """Raise when the cumulative artifact transfer budget is exceeded."""

    if limits.max_total_bytes is not None and total_size > limits.max_total_bytes:
        raise ResourceLimitError(f"artifact collection exceeded max_total_bytes={limits.max_total_bytes}")


def local_artifact_inventory(
    local_dir: Path,
    *,
    directory_description: str = "local artifact directory",
    path_description: str = "local artifact path",
    artifact_description: str = "local artifact",
    ignore_file: Callable[[Path], bool] | None = None,
) -> tuple[int, int]:
    """Return local file count and total bytes while rejecting symlinked artifact paths."""

    local_dir = Path(local_dir)
    if not local_dir.exists():
        return 0, 0
    if local_dir.is_symlink():
        raise ResourceLimitError(f"{directory_description} {local_dir} is a symlink")
    if not local_dir.is_dir():
        raise ResourceLimitError(f"{path_description} {local_dir} is not a directory")
    count = 0
    total_size = 0
    for entry in local_dir.iterdir():
        if entry.is_symlink():
            raise ResourceLimitError(f"{artifact_description} {entry} is a symlink")
        if not entry.is_file():
            continue
        if ignore_file is not None and ignore_file(entry):
            continue
        count += 1
        total_size += entry.stat().st_size
    return count, total_size
