"""Taint engine tests are pure static analysis: no app stack, no Redis."""

import os
import textwrap
from pathlib import Path

import pytest

from app.taint.callgraph import build_callgraph
from app.taint.loader import load_project

REPOS = Path(os.environ["AEGIS_TAINT_REPOS"]) if os.environ.get("AEGIS_TAINT_REPOS") else None


@pytest.fixture(scope="session", autouse=True)
def application_lifespan():
    yield


@pytest.fixture(scope="session", autouse=True)
def preserve_checked_in_reports():
    yield


@pytest.fixture(autouse=True)
def mock_rq_and_redis():
    yield


@pytest.fixture
def make_project(tmp_path):
    def build(files: dict[str, str], **kwargs):
        for name, source in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(textwrap.dedent(source))
        return build_callgraph(load_project(tmp_path, **kwargs))

    return build


@pytest.fixture
def repo():
    """Pinned checkout from benchmarks/repositories-v1.json under $AEGIS_TAINT_REPOS."""

    def find(name: str) -> Path:
        if REPOS is None or not (REPOS / name).is_dir():
            pytest.skip(f"set AEGIS_TAINT_REPOS to a directory holding the pinned {name} checkout")
        return REPOS / name

    return find
