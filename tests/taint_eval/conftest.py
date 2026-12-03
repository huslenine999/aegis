"""Evaluation-harness tests are offline: no app stack, no Redis, no held-out data."""

import pytest


@pytest.fixture(scope="session", autouse=True)
def application_lifespan():
    yield


@pytest.fixture(scope="session", autouse=True)
def preserve_checked_in_reports():
    yield


@pytest.fixture(autouse=True)
def mock_rq_and_redis():
    yield
