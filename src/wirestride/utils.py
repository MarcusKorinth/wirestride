"""Utility helpers shared across the package."""

from __future__ import annotations

import hashlib
import math
import posixpath
import re
from collections.abc import Iterable, Mapping
from inspect import Parameter, signature
from pathlib import Path
from shlex import quote
from typing import Any
from uuid import uuid4

_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_UNSUPPORTED_KEYWORD_RE = re.compile(
    r"(?:unexpected keyword(?: argument)?|invalid keyword argument).*['\"]([^'\"]+)['\"]"
    r"|['\"]([^'\"]+)['\"].*invalid keyword argument"
)
SUDO_PASSWORD_ENV_VAR = "WIRESTRIDE_SUDO_PASSWORD"
SUDO_PASSWORD_FILE_ENV_VAR = "WIRESTRIDE_SUDO_PASSWORD_FILE"
SU_PASSWORD_FILE_ENV_VAR = "WIRESTRIDE_SU_PASSWORD_FILE"
WORKDIR_ENV_VAR = "WIRESTRIDE_WORKDIR"
_RESERVED_ENV_NAMES = {SUDO_PASSWORD_ENV_VAR, SUDO_PASSWORD_FILE_ENV_VAR, SU_PASSWORD_FILE_ENV_VAR, WORKDIR_ENV_VAR}
# Never forward former credential fields as ordinary user environment values.
_LEGACY_CREDENTIAL_ENV_NAMES = {"JUMPWIRE_SUDO_PASSWORD", "JUMPWIRE_SUDO_PASSWORD_FILE", "JUMPWIRE_SU_PASSWORD_FILE"}
_WINDOWS_RESERVED_LOCAL_BASENAMES = {
    "CON",
    "CONIN$",
    "CONOUT$",
    "PRN",
    "AUX",
    "NUL",
    *(f"COM{index}" for index in range(1, 10)),
    *(f"LPT{index}" for index in range(1, 10)),
}
_WINDOWS_FORBIDDEN_LOCAL_CHARS = set('<>:"/\\|?*')
DEFAULT_OPERATION_TIMEOUT = 30.0
DEFAULT_TRANSFER_IDLE_TIMEOUT = 300.0
DEFAULT_MAX_OUTPUT_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_TRANSCRIPT_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_LOG_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_ARTIFACT_FILES = 100
DEFAULT_MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_ARTIFACT_TOTAL_BYTES = 1024 * 1024 * 1024
# Reserve 41 bytes below POSIX NAME_MAX for ``.job.tmp-<32 hex>`` watchdog files.
MAX_GENERATED_JOB_ID_BYTES = 214


def call_with_optional_kwargs(
    factory,
    *args,
    required_kwargs: Mapping[str, Any] | None = None,
    optional_kwargs: Mapping[str, Any],
):
    """Call a compatibility target while preserving every supported optional kwarg."""

    supported_optional = supported_optional_kwargs(factory, optional_kwargs)
    required = dict(required_kwargs or {})
    while True:
        try:
            return factory(*args, **required, **supported_optional)
        except TypeError as exc:
            unsupported = unsupported_keyword_arguments(exc, supported_optional)
            if not unsupported:
                raise
            for name in unsupported:
                supported_optional.pop(name)


def supported_optional_kwargs(factory, optional_kwargs: Mapping[str, Any]) -> dict[str, Any]:
    try:
        parameters = signature(factory).parameters
    except (TypeError, ValueError):
        return dict(optional_kwargs)
    if any(parameter.kind is Parameter.VAR_KEYWORD for parameter in parameters.values()):
        return dict(optional_kwargs)
    return {name: value for name, value in optional_kwargs.items() if name in parameters}


def supports_explicit_keyword(factory, name: str) -> bool:
    try:
        parameters = signature(factory).parameters
    except (TypeError, ValueError):
        return False
    parameter = parameters.get(name)
    if parameter is None:
        return False
    return parameter.kind in (Parameter.POSITIONAL_OR_KEYWORD, Parameter.KEYWORD_ONLY)


def supports_keyword(factory, name: str) -> bool:
    try:
        parameters = signature(factory).parameters
    except (TypeError, ValueError):
        return False
    parameter = parameters.get(name)
    if parameter is not None:
        return parameter.kind in (Parameter.POSITIONAL_OR_KEYWORD, Parameter.KEYWORD_ONLY)
    return any(parameter.kind is Parameter.VAR_KEYWORD for parameter in parameters.values())


def unsupported_keyword_arguments(exc: TypeError, candidate_names: Iterable[str]) -> list[str]:
    matches = _UNSUPPORTED_KEYWORD_RE.findall(str(exc))
    names = {name for match in matches for name in match if name}
    return [name for name in candidate_names if name in names]


def shell_join(argv: tuple[str, ...] | list[str]) -> str:
    """Join an argv sequence into a shell-safe command string."""

    return " ".join(quote(part) for part in argv)


def validate_remote_base_dir(remote_base_dir: str, *, field_name: str = "remote_base_dir") -> str:
    """Validate and normalize a runner-owned absolute POSIX base directory."""

    raw = str(remote_base_dir).strip().rstrip("/")
    if not raw:
        raise ValueError(f"{field_name} must not be empty or the root directory")
    if any(ord(char) < 32 or ord(char) == 127 for char in raw):
        raise ValueError(f"{field_name} must not contain control characters")
    if not raw.startswith("/") or raw.startswith("//"):
        raise ValueError(f"{field_name} must be an absolute POSIX path with a single leading slash")
    if any(part == ".." for part in raw.split("/")):
        raise ValueError(f"{field_name} must not contain parent directories")
    if any(char in raw for char in ("*", "?", "[")):
        raise ValueError(f"{field_name} must not contain glob metacharacters")
    normalized = posixpath.normpath(raw)
    if normalized == "/" or not normalized.startswith("/") or normalized.startswith("//"):
        raise ValueError(f"{field_name} must not be empty or the root directory")
    return normalized


def env_exports(env: dict[str, str]) -> str:
    """Render environment exports for a POSIX shell script."""

    lines = [f"export {key}={quote(value)}" for key, value in _validated_env_items(env)]
    return "\n".join(lines)


def env_assignment_argv(env: dict[str, str]) -> tuple[str, ...]:
    """Build validated ``KEY=VALUE`` argv entries for POSIX env injection."""

    return tuple(f"{key}={value}" for key, value in _validated_env_items(env))


def _validated_env_items(env: dict[str, str]) -> tuple[tuple[str, str], ...]:
    """Return env items after validating POSIX-compatible variable names."""

    items: list[tuple[str, str]] = []
    for key, value in env.items():
        if not _ENV_NAME_RE.fullmatch(key):
            raise ValueError(f"invalid environment variable name: {key}")
        items.append((key, value))
    return tuple(items)


def validate_user_env(
    env: dict[str, str],
    *,
    field_name: str = "env",
    reserved_names: set[str] | None = None,
) -> dict[str, str]:
    """Validate user-supplied environment variables.

    Internal ``WIRESTRIDE_*`` variables are reserved so callers cannot
    accidentally override execution metadata or secret transport.
    """

    blocked_names = _RESERVED_ENV_NAMES if reserved_names is None else set(reserved_names)
    for key in env:
        if key in blocked_names or key in _LEGACY_CREDENTIAL_ENV_NAMES:
            raise ValueError(f"{field_name} must not override reserved environment variable {key}")
    return dict(env)


def merge_environment(
    base: dict[str, str] | None,
    extra: dict[str, str] | None,
) -> dict[str, str] | None:
    """Merge two optional environment mappings."""

    if not base and not extra:
        return None
    merged: dict[str, str] = {}
    if base:
        merged.update(base)
    if extra:
        merged.update(extra)
    return merged


def normalize_timeout_seconds(timeout: float | int | str | None) -> float | None:
    """Validate and normalize a timeout value for shell rendering."""

    if timeout is None:
        return None
    try:
        value = float(timeout)
    except (TypeError, ValueError) as exc:
        raise ValueError("timeout must be a finite non-negative number") from exc
    if not math.isfinite(value) or value < 0:
        raise ValueError("timeout must be a finite non-negative number")
    return value


def validate_secret_text(secret: str, *, field_name: str = "secret") -> str:
    """Validate a single-line secret used in shell-fed authentication."""

    if secret == "":
        raise ValueError(f"{field_name} must not be empty")
    if any(char in secret for char in ("\x00", "\n", "\r")):
        raise ValueError(f"{field_name} must not contain NUL or newline characters")
    return secret


def validate_posix_account_name(name: str, *, field_name: str = "account") -> str:
    """Validate a single-line POSIX account name used for privilege escalation."""

    normalized = name.strip()
    if not normalized:
        raise ValueError(f"{field_name} must not be empty")
    if any(char in normalized for char in ("\x00", "\n", "\r")):
        raise ValueError(f"{field_name} must not contain NUL or newline characters")
    if any(char.isspace() for char in normalized):
        raise ValueError(f"{field_name} must not contain whitespace")
    if normalized.startswith("-"):
        raise ValueError(f"{field_name} must not start with '-'")
    return normalized


def validate_remote_leaf_name(name: str, *, field_name: str = "name") -> str:
    """Validate that a remote path fragment stays within a single path segment."""

    if type(name) is not str:
        raise ValueError(f"{field_name} must be a string")
    if not name or name in (".", "..") or "/" in name or "\\" in name:
        raise ValueError(f"{field_name} must be a single path segment")
    if any(ord(char) < 32 or ord(char) == 127 for char in name):
        raise ValueError(f"{field_name} must not contain control characters")
    return name


def safe_remote_internal_name(value: str, *, fallback: str = "item", field_name: str = "name") -> str:
    """Return a safe remote path leaf for internal files derived from user labels."""

    return validate_remote_leaf_name(safe_name(value, fallback=fallback), field_name=field_name)


def stable_remote_internal_name(
    value: str,
    *,
    fallback: str = "item",
    field_name: str = "name",
    max_length: int = 120,
) -> str:
    """Return a safe remote path leaf that avoids collisions after sanitizing."""

    original = str(value)
    display_name = original.strip()
    sanitized = safe_name(display_name, fallback=fallback)
    if max_length < 16:
        raise ValueError("max_length must be at least 16")
    if sanitized == original and len(sanitized) <= max_length:
        return validate_remote_leaf_name(sanitized, field_name=field_name)
    digest = hashlib.sha256(original.encode("utf-8")).hexdigest()[:12]
    prefix_length = max_length - len(digest) - 1
    prefix = sanitized[:prefix_length].rstrip("._-") or safe_name(fallback, fallback="item")
    return validate_remote_leaf_name(f"{prefix}-{digest}", field_name=field_name)


def shell_literal_glob_prefix(value: str) -> str:
    """Escape glob metacharacters in the literal prefix before appending wildcards."""

    return "".join({"*": "[*]", "?": "[?]", "[": "[[]"}.get(char, char) for char in value)


def strftime_directive_at(value: str, start: int) -> tuple[int, str] | None:
    """Return the end offset and directive for a strftime token at ``start``."""

    index = start + 1
    if index >= len(value) or value[index] == "%":
        return None
    while index < len(value) and value[index] in "-_0^#":
        index += 1
    while index < len(value) and value[index].isdigit():
        index += 1
    if index < len(value) and value[index] in "EO":
        index += 1
    if index >= len(value):
        return None
    return index + 1, value[index]


def shell_expand_glob(pattern: str, *, pattern_var: str = "gh_glob_pattern", ifs_var: str = "gh_old_ifs") -> str:
    """Render a shell snippet that safely expands a glob from data.

    The returned snippet assigns the pattern to a variable using shell quoting
    first, then expands it via parameter expansion so command substitutions or
    other shell syntax embedded in the original string are not re-evaluated.
    """

    return "\n".join(
        (
            f"{pattern_var}={quote(pattern)}",
            f"{ifs_var}=$IFS",
            "IFS='",
            "'",
            f"set -- ${pattern_var}",
            f"IFS=${ifs_var}",
            f"unset {ifs_var} {pattern_var}",
        )
    )


def sudo_stdin(sudo_password: str | None) -> str | None:
    """Build stdin data for password-backed sudo."""

    if sudo_password is None:
        return None
    return f"{sudo_password}\n"


def su_stdin(su_password: str | None) -> str | None:
    """Build stdin data for password-backed su."""

    if su_password is None:
        return None
    return f"{su_password}\n"


def privilege_stdin(
    *,
    sudo_password: str | None = None,
    su_password: str | None = None,
) -> str | None:
    """Build stdin data for one privilege escalation mode."""

    if sudo_password is not None and su_password is not None:
        raise ValueError("only one privilege password may be active at a time")
    if sudo_password is not None:
        return sudo_stdin(sudo_password)
    return su_stdin(su_password)


def sudo_sh_c(command: str, *, password_via_stdin: bool = False) -> str:
    """Wrap a shell command for sudo execution.

    When ``password_via_stdin`` is enabled, the caller must provide the sudo
    password on stdin.
    """

    if not password_via_stdin:
        return f"sudo -n sh -c {quote(command)}"
    wrapper = 'exec sudo -S -p "" -- sh -c "$1"'
    return shell_join(["sh", "-c", wrapper, "--", command])


def su_sh_c(command: str, *, user: str) -> str:
    """Wrap a shell command for su execution."""

    wrapper = 'exec su "$1" -c "$2"'
    return shell_join(["sh", "-c", wrapper, "--", user, command])


def privileged_sh_c(
    command: str,
    *,
    sudo: bool = False,
    sudo_password: str | None = None,
    su_user: str | None = None,
) -> str:
    """Wrap a shell command for sudo or su execution."""

    if sudo and su_user is not None:
        raise ValueError("sudo and su_user cannot be combined")
    if su_user is not None:
        return su_sh_c(command, user=su_user)
    return sudo_sh_c(command, password_via_stdin=sudo_password is not None)


def build_job_id() -> str:
    """Create a compact job identifier."""

    return uuid4().hex


def local_basename(remote_path: str) -> str:
    """Return the filename portion of a remote path."""

    return Path(remote_path).name


def normalize_local_artifact_name(name: str, *, fallback: str = "artifact") -> str:
    """Collapse a user-provided artifact filename to a safe local leaf name."""

    candidate = Path(name).name.strip()
    candidate = _normalize_portable_local_leaf(candidate)
    if candidate not in ("", ".", ".."):
        return candidate
    return safe_name(name, fallback=fallback)


def bounded_artifact_name(candidate: str) -> str:
    """Keep generated artifact names within a 255-byte filesystem component."""

    encoded = candidate.encode("utf-8")
    if len(encoded) <= 255:
        return candidate

    # Hash the complete candidate, including the collision counter. Keep common
    # compound extensions even when truncation would otherwise cut them off.
    digest = hashlib.sha256(encoded).hexdigest()[:16]
    extension = ""
    for suffix in reversed(Path(candidate).suffixes):
        if len((suffix + extension).encode("utf-8")) > 32:
            break
        extension = suffix + extension
    tail = f"-{digest}{extension}"
    prefix = encoded[:255 - len(tail.encode("utf-8"))].decode("utf-8", errors="ignore")
    return prefix + tail


def _normalize_portable_local_leaf(name: str) -> str:
    candidate = "".join(
        "_" if char in _WINDOWS_FORBIDDEN_LOCAL_CHARS or ord(char) < 32 else char
        for char in name
    ).rstrip(" .")
    if candidate in ("", ".", ".."):
        return candidate
    reserved_check = candidate.split(".", 1)[0].rstrip(" .").upper()
    if reserved_check in _WINDOWS_RESERVED_LOCAL_BASENAMES:
        candidate = f"{candidate}_"
    return candidate


def safe_name(value: str, *, fallback: str = "item") -> str:
    """Create a filesystem-friendly identifier from arbitrary text."""

    sanitized = "".join(
        char if char.isalnum() or char in ("-", "_", ".") else "_"
        for char in value.strip()
    ).strip("._")
    return sanitized or fallback


def bounded_safe_name(value: str, *, max_bytes: int, fallback: str = "item") -> str:
    """Create a safe name whose UTF-8 representation fits within ``max_bytes``."""

    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 1:
        raise ValueError("max_bytes must be a positive integer")
    candidate = safe_name(value, fallback=fallback)
    encoded = candidate.encode("utf-8")
    if len(encoded) <= max_bytes:
        return candidate
    truncated = encoded[:max_bytes].decode("utf-8", errors="ignore").rstrip("._")
    if truncated:
        return truncated
    raise ValueError("max_bytes is too small for the sanitized name")
