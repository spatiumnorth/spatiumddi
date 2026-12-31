"""#7191 / #7197 — the shipped Compose files must do what their comments and
``.env.example`` tell the operator to do with them."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.skipif(
    not (REPO / "docker-compose.yml").exists(),
    reason="repo-root files are not in the container image",
)

# The commented lines an operator uncomments to mount the Docker socket.
_SOCKET_LINE = re.compile(
    r"^\s*# (volumes:\s*$|group_add:\s*$|\s*- .*(/var/run/docker\.sock|DOCKER_GID))"
)


class _StrictLoader(yaml.SafeLoader):
    """Refuses a repeated key, as ``docker compose`` does; SafeLoader keeps
    the last one without a word."""


def _strict_mapping(loader: _StrictLoader, node: yaml.MappingNode) -> dict[Any, Any]:
    keys = [k.value for k, _ in node.value if isinstance(k, yaml.ScalarNode)]
    repeated = sorted({k for k in keys if keys.count(k) > 1})
    if repeated:
        raise yaml.constructor.ConstructorError(
            None, None, f"duplicate keys {repeated}", node.start_mark
        )
    return loader.construct_mapping(node, deep=True)


_StrictLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _strict_mapping)


def _load(text: str) -> dict[str, Any]:
    return yaml.load(text, Loader=_StrictLoader)  # noqa: S506 — a SafeLoader subclass


@pytest.mark.parametrize("name", ["docker-compose.yml", "docker-compose.dev.yml"])
def test_docker_socket_lines_can_be_uncommented(name: str) -> None:
    lines = (REPO / name).read_text().splitlines()
    text = "\n".join(
        line.replace("# ", "", 1) if _SOCKET_LINE.match(line) else line for line in lines
    )
    services = _load(text)["services"]
    for service in ("api", "worker"):
        volumes = services[service]["volumes"]
        assert "/var/run/docker.sock:/var/run/docker.sock:ro" in volumes, service
        assert any(v.startswith("spatium_backups:") for v in volumes), service
        assert services[service]["group_add"] == ["${DOCKER_GID:-999}"], service


@pytest.mark.parametrize("name", ["docker-compose.yml", "docker-compose.agent-dhcp.yml"])
def test_every_kea_service_passes_radvd_managed(name: str) -> None:
    services = _load((REPO / name).read_text())["services"]
    kea = {k: v for k, v in services.items() if k.startswith("dhcp-kea")}
    assert set(kea) == {"dhcp-kea", "dhcp-kea-2"}
    for service, spec in kea.items():
        # Empty when unset, which the entrypoint and the agent read as off.
        assert spec["environment"].get("RADVD_MANAGED") == "${RADVD_MANAGED:-}", service


@pytest.mark.parametrize("name", ["docker-compose.yml", "docker-compose.dev.yml"])
def test_the_api_image_services_run_behind_an_init(name: str) -> None:
    """#7072: without one, a health check that times out stays as a zombie."""
    services = _load((REPO / name).read_text())["services"]
    for service in ("api", "worker", "beat"):
        assert services[service].get("init") is True, service
