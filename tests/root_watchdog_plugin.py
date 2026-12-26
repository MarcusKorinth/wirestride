from __future__ import annotations

from collections.abc import Generator

import pytest

from tools.quality_gate import ROOT_WATCHDOG_MARKER

_ROOT_SKIP_FAILURE = "root_watchdog tests must not skip during the required UID 0 run"


@pytest.hookimpl(wrapper=True)
def pytest_runtest_makereport(
    item: pytest.Item,
    call: pytest.CallInfo[None],
) -> Generator[None, pytest.TestReport, pytest.TestReport]:
    report = yield
    if report.skipped and item.get_closest_marker(ROOT_WATCHDOG_MARKER) is not None:
        report.outcome = "failed"
        report.longrepr = _ROOT_SKIP_FAILURE
    return report
