"""Capture on every hop of a route and stop from target back upstream."""

from __future__ import annotations

from pathlib import Path

from wirestride import AuthSpec, BatchRunner, CapturePlan, HopSpec, RouteSpec


def build_route() -> RouteSpec:
    auth = AuthSpec(
        key_filename=Path.home() / ".ssh" / "id_ed25519",
        known_hosts_path=Path.home() / ".ssh" / "known_hosts",
        allow_agent=False,
        look_for_keys=False,
    )
    return RouteSpec.chain(
        HopSpec(host="device-1.internal", user="capture", auth=auth),
        HopSpec(host="device-2.internal", user="capture", auth=auth),
        HopSpec(host="device-3.internal", user="capture", auth=auth),
    )


def build_capture_requests(route: RouteSpec):
    return CapturePlan(route).tcpdump_on_hops(
        hops="all",
        interface="eth0",
        capture_filter="host 10.0.0.10",
        timeout=300.0,
        sudo=True,
    )


def run_capture_batch(route: RouteSpec, local_base_dir: Path):
    runner = BatchRunner()
    handle = runner.start(build_capture_requests(route))
    return runner.stop_and_collect(handle, local_base_dir=local_base_dir, entry_order="reverse")


def main() -> None:
    result = run_capture_batch(build_route(), Path("path-captures"))
    print(result.results)
    print(result.failures)


if __name__ == "__main__":
    main()
