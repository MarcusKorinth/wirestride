"""Supervised detached tcpdump batch with local guardian recovery."""

from __future__ import annotations

from pathlib import Path

from wirestride import (
    AuthSpec,
    BatchRunner,
    ExecutionLifecycle,
    ExecutionRequest,
    ExecutionStrategy,
    HopSpec,
    PrivilegeStrategy,
    RecoveryTarget,
    RouteSpec,
    SupervisionPolicy,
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


def build_tcpdump(interface: str, capture_filter: str) -> TcpdumpSpec:
    # SUDO_LIFECYCLE needs generic passwordless root. For hosts that grant only `sudo tcpdump`,
    # use build_tcpdump_least_privilege() below instead.
    return TcpdumpSpec(
        interface=interface,
        capture_filter=capture_filter,
        output_filename=f"{interface}-%Y%m%d-%H%M%S.pcap",
        rotation_file_duration_seconds=60,
        rotation_file_count=10,
        sudo=True,
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_LIFECYCLE,
        ),
    )


def build_tcpdump_least_privilege(interface: str, capture_filter: str) -> TcpdumpSpec:
    """Hardened-host variant: needs only `sudo tcpdump`.

    Command-scoped sudo plus ``privilege_drop_user`` (must equal the SSH user, "capture" here) makes
    tcpdump drop privileges via ``-Z``, so the supervised rotating capture is stopped, collected and
    recovered with no generic root and no root-owned ``/tmp`` staging. Pair with
    ``BatchRunner.harvest()`` to help bound sensor disk while successful polls run; size artifact
    limits for retained slices because over-budget slices remain on the sensor until limits are
    raised or files are drained.
    """
    return TcpdumpSpec(
        interface=interface,
        capture_filter=capture_filter,
        output_filename=f"{interface}-%Y%m%d-%H%M%S.pcap",
        rotation_file_duration_seconds=60,
        rotation_file_count=10,
        sudo=True,
        privilege_drop_user="capture",
        strategy=ExecutionStrategy(
            lifecycle=ExecutionLifecycle.DETACHED,
            privilege=PrivilegeStrategy.SUDO_COMMAND_ONLY,
        ),
    )


def build_requests(route: RouteSpec) -> tuple[ExecutionRequest, ...]:
    return (
        ExecutionRequest(
            label="tls",
            route=route,
            adapter=TcpdumpAdapter(),
            spec=build_tcpdump_least_privilege("eth0", "port 443"),
        ),
    )


def main() -> None:
    route = build_route()
    requests = build_requests(route)

    runner = BatchRunner()
    handle = runner.start(
        requests,
        supervision=SupervisionPolicy(enabled=True, mode="best_effort"),
        recovery_targets={
            "tls": RecoveryTarget(label="tls", local_dir=Path("captures") / "tls"),
        },
    )
    if runner.last_supervision_status and runner.last_supervision_status.warnings:
        for warning in runner.last_supervision_status.warnings:
            print(f"supervision warning: {warning}")

    # While the capture runs, a least-privilege (build_tcpdump_least_privilege) batch can be
    # harvested periodically to pull completed slices and help bound sensor disk while polls
    # succeed and artifact limits allow drainage; e.g. on a timer:
    #     downloaded = runner.harvest(handle, local_base_dir=Path("captures"))

    result = runner.stop_and_collect(handle, local_base_dir=Path("captures"))
    for label, job_result in result.results.items():
        print(f"{label}: {job_result.downloaded_artifacts}")
    for label, message in result.failures.items():
        print(f"{label}: {message}")


if __name__ == "__main__":
    main()
