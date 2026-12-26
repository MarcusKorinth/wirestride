"""Run a finite command/script batch and collect artifacts after both exit."""

from __future__ import annotations

from pathlib import Path

from wirestride import (
    ArtifactSpec,
    AuthSpec,
    BatchRunner,
    CommandAdapter,
    CommandSpec,
    ExecutionRequest,
    HopSpec,
    RouteSpec,
    ScriptAdapter,
    ScriptSpec,
)


def build_shared_auth() -> AuthSpec:
    return AuthSpec(
        key_filename=Path.home() / ".ssh" / "id_ed25519",
        known_hosts_path=Path.home() / ".ssh" / "known_hosts",
        allow_agent=False,
        look_for_keys=False,
    )


def build_route() -> RouteSpec:
    auth = build_shared_auth()
    return RouteSpec(
        hops=(
            HopSpec(host="jump-1.example.net", user="jump", auth=auth),
            HopSpec(host="jump-2.internal", user="jump", auth=auth),
            HopSpec(host="target.internal", user="capture", auth=auth),
        )
    )


def build_requests(route: RouteSpec) -> tuple[ExecutionRequest, ...]:
    return (
        ExecutionRequest(
            label="remote-command",
            route=route,
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=("sh", "-c", "printf 'hello from wirestride'")),
        ),
        ExecutionRequest(
            label="remote-script",
            route=route,
            adapter=ScriptAdapter(),
            spec=ScriptSpec(
                content="#!/bin/sh\nprintf 'script-result' > \"$WIRESTRIDE_WORKDIR/script.txt\"\n",
                expected_artifacts=(
                    ArtifactSpec(name="script", remote_path="script.txt"),
                ),
            ),
        ),
    )


def main() -> None:
    route = build_route()
    requests = build_requests(route)

    runner = BatchRunner()
    handle = runner.start(requests)

    print("Started jobs:")
    for entry in handle.entries:
        print(f"  - {entry.label}: {entry.job_handle.job_id}")

    print("Waiting for finite jobs to exit before collecting artifacts...")
    wait_failures = runner.wait(handle, timeout=90.0)
    if wait_failures:
        print("\nWait failures:")
        for label, message in wait_failures.items():
            print(f"  - {label}: {message}")
        return

    result = runner.collect(
        handle,
        local_base_dir=Path("artifacts"),
    )

    print("\nSuccessful jobs:")
    for label, job_result in result.results.items():
        print(f"  - {label}: exit={job_result.exit_code} artifacts={job_result.downloaded_artifacts}")

    print("\nFailures:")
    for label, message in result.failures.items():
        print(f"  - {label}: {message}")


if __name__ == "__main__":
    main()
