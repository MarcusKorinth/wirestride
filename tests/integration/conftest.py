from __future__ import annotations

import os
from pathlib import Path

import pytest

from tests.integration._gate import INTEGRATION_SKIP_REASON, docker_available, mark_integration_items_if_disabled


def pytest_collection_modifyitems(config, items):
    del config
    skip_marker = pytest.mark.skip(reason=INTEGRATION_SKIP_REASON)
    mark_integration_items_if_disabled(items, skip_marker, env=os.environ, docker_available_fn=docker_available)


@pytest.fixture(scope="session")
def integration_assets_dir() -> Path:
    return Path(__file__).parent / "assets" / "ssh-node"
