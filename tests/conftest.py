from __future__ import annotations

import os
import sys

import pytest

from tools.quality_gate import ROOT_WATCHDOG_MARKER

_ROOT_WATCHDOG_SKIP_REASON = "root_watchdog tests require Linux UID 0"


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    if sys.platform == "linux" and os.geteuid() == 0:
        return

    skip_marker = pytest.mark.skip(reason=_ROOT_WATCHDOG_SKIP_REASON)
    for item in items:
        if item.get_closest_marker(ROOT_WATCHDOG_MARKER) is not None:
            item.add_marker(skip_marker)
