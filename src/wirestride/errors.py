"""Custom exceptions raised by wirestride."""

from __future__ import annotations


class WireStrideError(Exception):
    """Base error for all package-specific failures."""


class RouteValidationError(WireStrideError):
    """Raised when an invalid route or artifact specification is supplied."""


class ResumeContextError(WireStrideError):
    """Raised when a serialized handle cannot restore required execution context."""


class JobIdentityError(WireStrideError):
    """Raised when a remote process cannot be verified as the expected job."""


class ResourceLimitError(WireStrideError):
    """Raised when a configured output, transcript, or log limit is exceeded."""


class RemoteStateError(WireStrideError):
    """Raised when remote job state files are missing, malformed, or contradictory."""


class ConnectionHopError(WireStrideError):
    """Raised when a specific hop in a route cannot be connected."""

    def __init__(self, hop_index: int, host: str, message: str) -> None:
        super().__init__(f"hop {hop_index} ({host}): {message}")
        self.hop_index = hop_index
        self.host = host
        self.message = message


class RemoteCommandError(WireStrideError):
    """Raised when a remote command fails."""

    def __init__(self, command: str, exit_code: int, stderr: str = "") -> None:
        snippet = stderr.strip()
        if snippet:
            super().__init__(f"remote command failed with exit {exit_code}: {command}: {snippet}")
        else:
            super().__init__(f"remote command failed with exit {exit_code}: {command}")
        self.command = command
        self.exit_code = exit_code
        self.stderr = stderr


class InteractiveLaunchError(WireStrideError):
    """Raised when an interactive PTY command fails before the payload launches."""


class ToolPreflightError(WireStrideError):
    """Raised when a tool-specific preflight check fails."""


class JobStateError(WireStrideError):
    """Raised when a job is in an unexpected state for the requested operation."""


class UnsupportedSupervisionError(WireStrideError):
    """Raised when crash supervision is requested for an unsupported platform or lifecycle."""
