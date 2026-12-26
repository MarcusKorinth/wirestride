from typing import Any, cast

import pytest

from wirestride import (
    AuthSpec,
    BatchRunner,
    CommandAdapter,
    CommandSpec,
    HopSpec,
    RoutePlan,
    RoutePlanStep,
    RouteSpec,
    RouteValidationError,
)
from wirestride.batch import _ADAPTER_RESUME_BY_KEY


def build_route() -> RouteSpec:
    auth = AuthSpec()
    return RouteSpec.chain(
        HopSpec(host="jump-1", user="alice", auth=auth),
        HopSpec(host="jump-2", user="bob", auth=auth),
        HopSpec(host="target", user="carol", auth=auth),
    )


def test_route_plan_expands_steps_to_prefix_execution_requests() -> None:
    route = build_route()
    adapter = CommandAdapter()
    first = CommandSpec(argv=("hostname",))
    second = CommandSpec(argv=("id",))

    requests = (
        RoutePlan(route)
        .on_hop(0, label="jump-hostname", adapter=adapter, spec=first)
        .on_hop(1, label="middle-id", adapter=adapter, spec=second)
        .to_requests()
    )

    assert tuple(request.label for request in requests) == ("jump-hostname", "middle-id")
    assert requests[0].route == route.prefix_to(0)
    assert requests[0].adapter is adapter
    assert requests[0].spec is first
    assert requests[1].route == route.prefix_to(1)
    assert requests[1].adapter is adapter
    assert requests[1].spec is second


def test_route_plan_on_target_uses_last_hop() -> None:
    route = build_route()
    spec = CommandSpec(argv=("uptime",))

    requests = RoutePlan(route).on_target(label="target-uptime", adapter=CommandAdapter(), spec=spec).to_requests()

    assert len(requests) == 1
    assert requests[0].route == route
    assert requests[0].spec is spec


def test_route_plan_add_step_is_immutable() -> None:
    route = build_route()
    plan = RoutePlan(route)

    updated = plan.add_step(
        label="target",
        hop_index=2,
        adapter=CommandAdapter(),
        spec=CommandSpec(argv=("true",)),
    )

    assert plan.steps == ()
    assert len(updated.steps) == 1


def test_route_plan_normalizes_constructor_steps_to_tuple() -> None:
    route = build_route()
    steps = [
        RoutePlanStep(
            label="target",
            hop_index=2,
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=("true",)),
        )
    ]

    plan = RoutePlan(route, steps=steps)
    steps.append(
        RoutePlanStep(
            label="late-mutation",
            hop_index=0,
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=("false",)),
        )
    )

    assert isinstance(plan.steps, tuple)
    assert len(plan.to_requests()) == 1
    assert plan.to_requests()[0].label == "target"


def test_route_plan_rejects_malformed_constructor_steps() -> None:
    with pytest.raises(RouteValidationError):
        RoutePlan(build_route(), steps=cast(Any, ("not-a-step",)))


def test_route_plan_rejects_duplicate_labels_when_expanding() -> None:
    route = build_route()
    adapter = CommandAdapter()
    spec = CommandSpec(argv=("true",))
    plan = RoutePlan(
        route,
        steps=(
            RoutePlanStep(label="duplicate", hop_index=0, adapter=adapter, spec=spec),
            RoutePlanStep(label="duplicate", hop_index=1, adapter=adapter, spec=spec),
        ),
    )

    with pytest.raises(RouteValidationError):
        plan.to_requests()


def test_route_plan_rejects_invalid_hop_index_when_expanding() -> None:
    route = build_route()
    plan = RoutePlan(route).add_step(
        label="bad-index",
        hop_index=len(route.hops),
        adapter=CommandAdapter(),
        spec=CommandSpec(argv=("true",)),
    )

    with pytest.raises(RouteValidationError):
        plan.to_requests()


@pytest.mark.parametrize("index", [True, False, 0.5, "0"])
def test_route_plan_step_rejects_non_integer_hop_index(index) -> None:
    with pytest.raises(RouteValidationError):
        RoutePlanStep(
            label="bad-index",
            hop_index=index,
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=("true",)),
        )


def test_route_plan_requests_remain_batch_serializable() -> None:
    route = build_route()
    request = (
        RoutePlan(route)
        .on_target(
            label="target-command",
            adapter=CommandAdapter(),
            spec=CommandSpec(argv=("echo", "ok")),
        )
        .to_requests()[0]
    )

    serialized = BatchRunner()._serialize_request(request, include_secrets=True)

    assert serialized is not None
    assert serialized["adapter"] == "command"
    spec_data = serialized["spec"]
    assert isinstance(spec_data, dict)
    restored = _ADAPTER_RESUME_BY_KEY["command"].spec_from_dict(spec_data)
    assert restored == request.spec
