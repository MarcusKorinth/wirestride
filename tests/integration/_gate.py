from __future__ import annotations

import os
import shutil
import subprocess
import time
from collections.abc import Callable, Iterable, Mapping
from typing import Protocol

INTEGRATION_ENV_VAR = "WIRESTRIDE_RUN_INTEGRATION"
INTEGRATION_SKIP_REASON = "integration tests require WIRESTRIDE_RUN_INTEGRATION=1 and a working docker CLI"
DOCKER_CHECK_TIMEOUT_SECONDS = 10.0
DOCKER_CHECK_ATTEMPTS = 3
DOCKER_CHECK_RETRY_DELAY_SECONDS = 0.25
_sleep = time.sleep


class IntegrationItem(Protocol):
    def get_closest_marker(self, name: str) -> object | None: ...

    def add_marker(self, marker: object) -> None: ...


def docker_available(
    *,
    timeout_seconds: float = DOCKER_CHECK_TIMEOUT_SECONDS,
    attempts: int = DOCKER_CHECK_ATTEMPTS,
    retry_delay_seconds: float = DOCKER_CHECK_RETRY_DELAY_SECONDS,
) -> bool:
    # Keep retry defaults aligned with scripts/pre_pr_check.py and tools/quality_gate.py.
    # Pytest collection owns its subprocess options to avoid importing repo tooling during skips.
    if shutil.which("docker") is None:
        return False
    total_attempts = max(1, attempts)
    for attempt in range(total_attempts):
        try:
            completed = subprocess.run(
                ["docker", "version"],
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout_seconds,
            )
        except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
            if attempt < total_attempts - 1:
                _sleep(retry_delay_seconds)
            continue
        if completed.returncode == 0:
            return True
        if attempt < total_attempts - 1:
            _sleep(retry_delay_seconds)
    return False


def integration_enabled(env: Mapping[str, str] | None = None) -> bool:
    values = os.environ if env is None else env
    return values.get(INTEGRATION_ENV_VAR) == "1"


def should_run_integration_tests(
    *,
    env: Mapping[str, str] | None = None,
    docker_available_fn: Callable[[], bool] = docker_available,
) -> bool:
    return integration_enabled(env) and docker_available_fn()


def mark_integration_items_if_disabled(
    items: Iterable[IntegrationItem],
    skip_marker: object,
    *,
    env: Mapping[str, str] | None = None,
    docker_available_fn: Callable[[], bool] = docker_available,
) -> None:
    if should_run_integration_tests(env=env, docker_available_fn=docker_available_fn):
        return

    for item in items:
        if item.get_closest_marker("integration") is not None:
            item.add_marker(skip_marker)
