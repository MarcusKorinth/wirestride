"""Capture planning helpers for route-wide packet capture workflows."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from wirestride.errors import RouteValidationError
from wirestride.models import DumpcapSpec, ExecutionRequest, HopSpec, RouteSpec, TcpdumpSpec
from wirestride.plan import RoutePlan
from wirestride.tools.dumpcap import DumpcapAdapter
from wirestride.tools.tcpdump import TcpdumpAdapter
from wirestride.utils import safe_name

HopSelector = Literal["all", "target"] | int | Sequence[int]
TcpdumpSpecFactory = Callable[[int, HopSpec], TcpdumpSpec]
DumpcapSpecFactory = Callable[[int, HopSpec], DumpcapSpec]


@dataclass(frozen=True)
class CapturePlan:
    """Convenience builder for capture requests on one or more route hops."""

    route: RouteSpec

    def tcpdump_on_hops(
        self,
        *,
        hops: HopSelector = "target",
        label_prefix: str = "tcpdump",
        spec_factory: TcpdumpSpecFactory | None = None,
        **spec_kwargs: Any,
    ) -> tuple[ExecutionRequest, ...]:
        """Build tcpdump execution requests for selected route hops."""

        if spec_factory is not None and spec_kwargs:
            raise RouteValidationError("tcpdump spec_kwargs cannot be used together with spec_factory")
        indexes = self._select_hops(hops)
        plan = RoutePlan(self.route)
        for index in indexes:
            hop = self.route.hops[index]
            spec = spec_factory(index, hop) if spec_factory is not None else TcpdumpSpec(**spec_kwargs)
            plan = plan.on_hop(
                index,
                label=self._label(label_prefix, index, hop),
                adapter=TcpdumpAdapter(),
                spec=spec,
            )
        return plan.to_requests()

    def dumpcap_on_hops(
        self,
        *,
        hops: HopSelector = "target",
        label_prefix: str = "dumpcap",
        spec_factory: DumpcapSpecFactory | None = None,
        **spec_kwargs: Any,
    ) -> tuple[ExecutionRequest, ...]:
        """Build dumpcap execution requests for selected route hops."""

        if spec_factory is not None and spec_kwargs:
            raise RouteValidationError("dumpcap spec_kwargs cannot be used together with spec_factory")
        indexes = self._select_hops(hops)
        plan = RoutePlan(self.route)
        for index in indexes:
            hop = self.route.hops[index]
            spec = spec_factory(index, hop) if spec_factory is not None else DumpcapSpec(**spec_kwargs)
            plan = plan.on_hop(
                index,
                label=self._label(label_prefix, index, hop),
                adapter=DumpcapAdapter(),
                spec=spec,
            )
        return plan.to_requests()

    def _select_hops(self, hops: HopSelector) -> tuple[int, ...]:
        if isinstance(hops, str):
            if hops == "all":
                return tuple(range(len(self.route.hops)))
            if hops == "target":
                return (len(self.route.hops) - 1,)
            raise RouteValidationError(f"unsupported capture hop selector: {hops}")
        if isinstance(hops, int):
            if isinstance(hops, bool):
                raise RouteValidationError("capture hop selector indexes must be integers")
            return self._validate_indexes((hops,))
        return self._validate_index_sequence(hops)

    def _validate_index_sequence(self, indexes: Sequence[int]) -> tuple[int, ...]:
        validated: list[int] = []
        max_indexes = len(self.route.hops)
        for index in indexes:
            if len(validated) >= max_indexes:
                raise RouteValidationError("capture hop selector cannot contain more indexes than route hops")
            if type(index) is not int:
                raise RouteValidationError("capture hop selector indexes must be integers")
            validated.append(index)
        return self._validate_indexes(tuple(validated))

    def _validate_indexes(self, indexes: tuple[int, ...]) -> tuple[int, ...]:
        seen: set[int] = set()
        for index in indexes:
            if type(index) is not int:
                raise RouteValidationError("capture hop selector indexes must be integers")
            if index in seen:
                raise RouteValidationError(f"duplicate capture hop index: {index}")
            seen.add(index)
            self.route.prefix_to(index)
        return indexes

    @staticmethod
    def _label(prefix: str, index: int, hop: HopSpec) -> str:
        if not prefix:
            raise RouteValidationError("capture label_prefix must not be empty")
        return f"{safe_name(prefix)}-{index}-{safe_name(hop.host)}"
