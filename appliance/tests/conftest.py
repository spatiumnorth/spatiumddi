"""Shared by all appliance tests."""

from __future__ import annotations

from collections.abc import Iterator

import pytest


@pytest.fixture(autouse=True, scope="session")
def _cluster_join_lock(tmp_path_factory: pytest.TempPathFactory) -> Iterator[None]:
    """spatium-cluster-join takes its lock in /run, which only root can write (#6514)."""
    with pytest.MonkeyPatch.context() as patch:
        lock = tmp_path_factory.mktemp("run") / "spatium-cluster-join.lock"
        patch.setenv("SPATIUM_CLUSTER_JOIN_LOCK", str(lock))
        yield
