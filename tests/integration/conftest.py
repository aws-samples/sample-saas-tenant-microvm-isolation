"""Integration tests run against a deployed stack after scripts/demo_bootstrap.py.

They are skipped unless RUN_INTEGRATION=1. They use your AWS credentials for
operator actions and Cognito tokens for API calls.
"""

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "scripts"))


def pytest_collection_modifyitems(config, items):
    if os.environ.get("RUN_INTEGRATION") == "1":
        return
    skip = pytest.mark.skip(reason="set RUN_INTEGRATION=1 to run against a deployed stack")
    for item in items:
        if "integration" in str(item.fspath):
            item.add_marker(skip)


@pytest.fixture(scope="session")
def common():
    import common as c

    c.outputs()
    return c
