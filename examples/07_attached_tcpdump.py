"""Attached tcpdump stopped through the same live PTY with Ctrl+C semantics."""

from __future__ import annotations

from pathlib import Path

from wirestride import (
    AttachedRunner,
    AuthSpec,
    ExecutionLifecycle,
    ExecutionStrategy,
    HopSpec,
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
            lifecycle=ExecutionLifecycle.ATTACHED_PTY,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
        sudo=True,
    )


def generate_or_wait_for_traffic() -> None:
    input("Generate traffic while tcpdump stays attached, then press Enter to stop capture...")


def run_capture(route: RouteSpec, local_dir: Path):
    adapter = TcpdumpAdapter()
    spec = build_capture_spec()
    with RemoteSession(RouteConnector(route).connect()) as session:
        runner = AttachedRunner(session)
        handle = runner.start_tool(adapter, spec)
        generate_or_wait_for_traffic()
        return runner.stop_and_collect(handle, local_dir=local_dir, adapter=adapter, spec=spec)


def print_capture_paths(result) -> None:
    capture_files = result.downloaded_artifacts.get("capture", ())
    if not capture_files:
        print(f"no capture artifact downloaded (exit_code={result.exit_code})")
        return
    for path in capture_files:
        print(f"saved {path.resolve()}")


def main() -> None:
    result = run_capture(build_route(), Path("attached-captures"))
    print_capture_paths(result)


if __name__ == "__main__":
    main()
