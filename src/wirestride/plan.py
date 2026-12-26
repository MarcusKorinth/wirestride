"""Execution planning helpers that expand topology intent into batch requests."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from wirestride.errors import RouteValidationError
from wirestride.models import ExecutionRequest, RouteSpec


@dataclass(frozen=True)
class RoutePlanStep:
    """One labeled execution step targeting a specific hop in a route."""

    label: str
    hop_index: int
    adapter: Any
    spec: Any

    def __post_init__(self) -> None:
        if not self.label:
            raise RouteValidationError("route plan step label must not be empty")
        if type(self.hop_index) is not int:
            raise RouteValidationError("route plan step hop_index must be an integer")


@dataclass(frozen=True)
class RoutePlan:
    """Immutable request plan for one route."""

    route: RouteSpec
    steps: Sequence[RoutePlanStep] = ()

    def __post_init__(self) -> None:
        normalized_steps = tuple(self.steps)
        if not all(isinstance(step, RoutePlanStep) for step in normalized_steps):
            raise RouteValidationError("route plan steps must be RoutePlanStep instances")
        object.__setattr__(self, "steps", normalized_steps)

    def add_step(self, *, label: str, hop_index: int, adapter: Any, spec: Any) -> RoutePlan:
        """Return a new plan with one additional step."""

        step = RoutePlanStep(label=label, hop_index=hop_index, adapter=adapter, spec=spec)
        return RoutePlan(route=self.route, steps=(*self.steps, step))

    def on_hop(self, index: int, *, label: str, adapter: Any, spec: Any) -> RoutePlan:
        """Return a new plan with one step targeting the given zero-based hop."""

        return self.add_step(label=label, hop_index=index, adapter=adapter, spec=spec)

    def on_target(self, *, label: str, adapter: Any, spec: Any) -> RoutePlan:
        """Return a new plan with one step targeting the route target."""

        return self.add_step(label=label, hop_index=len(self.route.hops) - 1, adapter=adapter, spec=spec)

    def to_requests(self) -> tuple[ExecutionRequest, ...]:
        """Expand the plan into normal batch execution requests."""

        seen_labels: set[str] = set()
        requests: list[ExecutionRequest] = []
        for step in self.steps:
            if step.label in seen_labels:
                raise RouteValidationError(f"duplicate route plan step label: {step.label}")
            seen_labels.add(step.label)
            requests.append(
                ExecutionRequest(
                    label=step.label,
                    route=self.route.prefix_to(step.hop_index),
                    adapter=step.adapter,
                    spec=step.spec,
                )
            )
        return tuple(requests)
