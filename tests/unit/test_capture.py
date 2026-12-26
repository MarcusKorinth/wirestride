from itertools import count

import pytest

from wirestride import AuthSpec, CapturePlan, DumpcapSpec, HopSpec, RouteSpec, RouteValidationError, TcpdumpSpec
from wirestride.tools.dumpcap import DumpcapAdapter
from wirestride.tools.tcpdump import TcpdumpAdapter


def build_route() -> RouteSpec:
    auth = AuthSpec()
    return RouteSpec.chain(
        HopSpec(host="jump-1", user="alice", auth=auth),
        HopSpec(host="jump-2", user="bob", auth=auth),
        HopSpec(host="target", user="carol", auth=auth),
    )


def test_capture_plan_selects_all_hops_upstream_to_target() -> None:
    route = build_route()

    requests = CapturePlan(route).tcpdump_on_hops(hops="all", interface="eth0", packet_count=1)

    assert tuple(request.label for request in requests) == (
        "tcpdump-0-jump-1",
        "tcpdump-1-jump-2",
        "tcpdump-2-target",
    )
    assert tuple(request.route for request in requests) == route.prefixes()
    assert all(isinstance(request.adapter, TcpdumpAdapter) for request in requests)
    assert all(isinstance(request.spec, TcpdumpSpec) for request in requests)


def test_capture_plan_selects_target_by_default() -> None:
    route = build_route()

    requests = CapturePlan(route).tcpdump_on_hops(interface="eth0", packet_count=1)

    assert len(requests) == 1
    assert requests[0].label == "tcpdump-2-target"
    assert requests[0].route == route


def test_capture_plan_selects_single_and_explicit_hop_order() -> None:
    route = build_route()

    single = CapturePlan(route).tcpdump_on_hops(hops=1, interface="eth0", packet_count=1)
    explicit = CapturePlan(route).tcpdump_on_hops(hops=(2, 0), interface="eth0", packet_count=1)

    assert tuple(request.label for request in single) == ("tcpdump-1-jump-2",)
    assert tuple(request.label for request in explicit) == ("tcpdump-2-target", "tcpdump-0-jump-1")


def test_capture_plan_rejects_invalid_selectors() -> None:
    route = build_route()
    plan = CapturePlan(route)

    with pytest.raises(RouteValidationError):
        plan.tcpdump_on_hops(hops="middle", interface="eth0", packet_count=1)  # type: ignore[arg-type]
    with pytest.raises(RouteValidationError):
        plan.tcpdump_on_hops(hops=(0, 0), interface="eth0", packet_count=1)
    with pytest.raises(RouteValidationError):
        plan.tcpdump_on_hops(hops=(True,), interface="eth0", packet_count=1)
    with pytest.raises(RouteValidationError):
        plan.tcpdump_on_hops(hops=(len(route.hops),), interface="eth0", packet_count=1)
    with pytest.raises(RouteValidationError):
        plan.tcpdump_on_hops(hops=range(10), interface="eth0", packet_count=1)
    with pytest.raises(RouteValidationError):
        plan.tcpdump_on_hops(hops=count(), interface="eth0", packet_count=1)  # type: ignore[arg-type]


def test_capture_plan_uses_spec_factory_for_per_hop_tcpdump_specs() -> None:
    route = build_route()
    factory_calls = []

    def make_spec(index: int, hop: HopSpec) -> TcpdumpSpec:
        factory_calls.append((index, hop.host))
        return TcpdumpSpec(interface=f"eth{index}", packet_count=index + 1)

    requests = CapturePlan(route).tcpdump_on_hops(hops=(0, 2), spec_factory=make_spec)

    assert factory_calls == [(0, "jump-1"), (2, "target")]
    assert [request.spec.interface for request in requests] == ["eth0", "eth2"]
    assert [request.spec.packet_count for request in requests] == [1, 3]


def test_capture_plan_rejects_spec_kwargs_with_tcpdump_factory() -> None:
    def make_spec(index: int, hop: HopSpec) -> TcpdumpSpec:
        return TcpdumpSpec(interface=hop.host, packet_count=index + 1)

    with pytest.raises(RouteValidationError):
        CapturePlan(build_route()).tcpdump_on_hops(
            hops="target",
            spec_factory=make_spec,
            packet_count=100,
        )


def test_capture_plan_preserves_tcpdump_safe_defaults() -> None:
    with pytest.raises(RouteValidationError):
        CapturePlan(build_route()).tcpdump_on_hops(hops="target", interface="eth0")


def test_capture_plan_supports_dumpcap_symmetrically() -> None:
    route = build_route()

    requests = CapturePlan(route).dumpcap_on_hops(hops=(0, 2), interfaces=("eth0",), packet_count=1)

    assert tuple(request.label for request in requests) == ("dumpcap-0-jump-1", "dumpcap-2-target")
    assert all(isinstance(request.adapter, DumpcapAdapter) for request in requests)
    assert all(isinstance(request.spec, DumpcapSpec) for request in requests)


def test_capture_plan_rejects_spec_kwargs_with_dumpcap_factory() -> None:
    def make_spec(index: int, hop: HopSpec) -> DumpcapSpec:
        del index
        return DumpcapSpec(interfaces=(hop.host,), packet_count=1)

    with pytest.raises(RouteValidationError):
        CapturePlan(build_route()).dumpcap_on_hops(
            hops="target",
            spec_factory=make_spec,
            packet_count=100,
        )
