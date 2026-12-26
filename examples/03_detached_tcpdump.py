"""Detached tcpdump on one routed target, stopped and collected in one session."""

from __future__ import annotations

from pathlib import Path

from wirestride import (
    AuthSpec,
    ExecutionLifecycle,
    ExecutionStrategy,
    HopSpec,
    JobRunner,
    PrivilegeStrategy,
    RemoteSession,
    RouteConnector,
    RouteSpec,
    TcpdumpAdapter,
    TcpdumpSpec,
)


def build_route() -> RouteSpec:
    auth = AuthSpec(
        key_filename=Path.home() / ".ssh" / "id_ed25519",
        known_hosts_path=Path.home() / ".ssh" / "known_hosts",
        allow_agent=False,
        look_for_keys=False,
    )
    return RouteSpec.direct(HopSpec(host="device-1.internal", user="capture", auth=auth))


def build_capture_spec() -> TcpdumpSpec:
    return TcpdumpSpec(
        interface="eth0",
        capture_filter="port 443",
        timeout=300.0,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
        sudo=True,
    )


def start_capture(runner: JobRunner):
    adapter = TcpdumpAdapter()
    spec = build_capture_spec()
    return runner.start_tool(adapter, spec)


def stop_and_collect_capture(runner: JobRunner, handle, local_dir: Path):
    adapter = TcpdumpAdapter()
    spec = build_capture_spec()
    return runner.stop_and_collect(handle, local_dir=local_dir, adapter=adapter, spec=spec)


def print_capture_paths(result) -> None:
    capture_files = result.downloaded_artifacts.get("capture", ())
    if not capture_files:
        print(f"no capture artifact downloaded (exit_code={result.exit_code})")
        return
    for path in capture_files:
        print(f"saved {path.resolve()}")


def main() -> None:
    route = build_route()
    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = JobRunner(session)
        handle = start_capture(runner)
        # Generate traffic or wait for the workload here before stopping the capture.
        result = stop_and_collect_capture(runner, handle, Path("captures"))
    print_capture_paths(result)


if __name__ == "__main__":
    main()
