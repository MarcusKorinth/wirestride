"""Shared remote job identity helpers."""

from __future__ import annotations

import hashlib

from wirestride.utils import shell_join


def job_token_digest(job_token: str) -> str:
    return hashlib.sha256(job_token.encode("utf-8")).hexdigest()


def build_identity_probe_command(*, identity_path: str, job_token: str, payload_path: str) -> str:
    token_digest = job_token_digest(job_token)
    script = (
        'identity_file=${1:?missing identity file}; '
        'token_sha256=${2:?missing identity token digest}; '
        "payload=${3:-}; "
        '[ -f "$identity_file" ] || exit 5; '
        'stored_token=$(cat "$identity_file" 2>/dev/null || true); '
        "command -v sha256sum >/dev/null 2>&1 || exit 5; "
        'stored_sha256=$(printf \'%s\' "$stored_token" | sha256sum | awk \'{print $1}\'); '
        '[ "$stored_sha256" = "$token_sha256" ] || exit 5; '
        '[ -z "$payload" ] || [ -e "$payload" ] || exit 5'
    )
    return shell_join(["sh", "-c", script, "sh", identity_path, token_digest, payload_path])
