from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
INTEGRATION_ENV_VAR = "WIRESTRIDE_RUN_INTEGRATION"
DOCKER_CHECK_TIMEOUT_SECONDS = 10.0
DOCKER_CHECK_ATTEMPTS = 3
DOCKER_CHECK_RETRY_DELAY_SECONDS = 0.25
_sleep = time.sleep


@dataclass(frozen=True)
class CheckResult:
    name: str
    status: str
    detail: str


def run_command(name: str, command: list[str], *, env: dict[str, str] | None = None) -> CheckResult:
    print(f"\n==> {name}")
    print(" ".join(command))
    completed = subprocess.run(command, cwd=REPO_ROOT, env=env)
    status = "passed" if completed.returncode == 0 else "failed"
    return CheckResult(name=name, status=status, detail=f"exit={completed.returncode}")


def docker_available(
    *,
    attempts: int = DOCKER_CHECK_ATTEMPTS,
    timeout_seconds: float = DOCKER_CHECK_TIMEOUT_SECONDS,
    retry_delay_seconds: float = DOCKER_CHECK_RETRY_DELAY_SECONDS,
) -> bool:
    # Keep retry defaults aligned with tools/quality_gate.py and tests/integration/_gate.py.
    # This smoke helper stays standalone, so its subprocess options are intentionally local.
    docker_path = shutil.which("docker")
    if docker_path is None:
        return False
    total_attempts = max(1, attempts)
    for attempt in range(total_attempts):
        try:
            completed = subprocess.run(
                ["docker", "version"],
                cwd=REPO_ROOT,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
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


def without_integration_env() -> dict[str, str]:
    env = dict(os.environ)
    env.pop(INTEGRATION_ENV_VAR, None)
    return env


def with_integration_env() -> dict[str, str]:
    env = dict(os.environ)
    env[INTEGRATION_ENV_VAR] = "1"
    return env


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Run narrow local smoke checks for WireStride. "
            "For the required PR gate, run python tools/quality_gate.py and every check it prints."
        )
    )
    parser.add_argument(
        "--integration",
        action="store_true",
        help="Also run the Docker-backed SSH and capture integration checks when Docker is available.",
    )
    args = parser.parse_args()

    results: list[CheckResult] = []
    results.append(run_command("pytest", [sys.executable, "-m", "pytest"], env=without_integration_env()))
    results.append(
        run_command(
            "compileall",
            [sys.executable, "-m", "compileall", "src", "tests"],
        )
    )

    if args.integration:
        if docker_available():
            integration_env = with_integration_env()
            results.append(
                run_command(
                    "integration_ssh",
                    [
                        sys.executable,
                        "-m",
                        "pytest",
                        "tests/integration/test_end_to_end.py",
                        "-m",
                        "integration_ssh",
                        "-vv",
                    ],
                    env=integration_env,
                )
            )
            results.append(
                run_command(
                    "integration_capture",
                    [
                        sys.executable,
                        "-m",
                        "pytest",
                        "tests/integration/test_end_to_end.py",
                        "-m",
                        "integration_capture",
                        "-vv",
                    ],
                    env=integration_env,
                )
            )
        else:
            results.append(
                CheckResult(
                    name="integration",
                    status="skipped",
                    detail="docker unavailable; mention unit/scaffold-only verification in the PR",
                )
            )

    print("\nSummary:")
    for result in results:
        print(f"- {result.name}: {result.status} ({result.detail})")
    print("\nNote: this smoke helper is not the full PR quality gate; run python tools/quality_gate.py before pushing.")

    failed = [result for result in results if result.status == "failed"]
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
