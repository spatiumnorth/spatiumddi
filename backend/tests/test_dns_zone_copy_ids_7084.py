"""#7084 — the provider's own ids tell whether two servers reach one copy of a zone."""

from __future__ import annotations

import json
from types import SimpleNamespace
from typing import Any

import httpx
import pytest

from app.core.crypto import encrypt_dict
from app.drivers.dns import get_driver
from app.drivers.dns._cloud_base import CloudDNSError

_OTHER = {"digitalocean": {"id": "not_found", "message": "gone"}, "vultr": {"error": "gone"}}


def _body(driver: str) -> dict[str, Any]:
    if driver == "cloudflare":
        zones = [{"id": "z1", "name": "example.test"}, {"id": "z2", "name": "other.test"}]
        return {"success": True, "errors": [], "result": zones, "result_info": {"total_pages": 1}}
    if driver == "linode":
        rows = [{"id": 11, "domain": "example.test"}, {"id": 12, "domain": "other.test"}]
        return {"data": rows, "page": 1, "pages": 1, "results": 2}
    if driver == "hetzner":
        return {"zones": [{"id": 21, "name": "example.test"}, {"id": 22, "name": "other.test"}]}
    key = "domain_records" if driver == "digitalocean" else "records"
    return {key: [{"id": 31, "type": "NS"}, {"id": 32, "type": "A"}]}


def _server(driver: str) -> Any:
    return SimpleNamespace(
        name="s",
        driver=driver,
        credentials_encrypted=encrypt_dict(
            {"api_token": "t", "access_key_id": "a", "secret_access_key": "s"}
        ),
    )


def _answer(monkeypatch: pytest.MonkeyPatch, driver: str, status: int, body: Any) -> list[str]:
    asked: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        asked.append(request.url.path)
        return httpx.Response(status, content=json.dumps(body))

    monkeypatch.setattr(
        type(get_driver(driver)),
        "_client",
        lambda _self, _token: httpx.AsyncClient(
            base_url="http://provider.invalid", transport=httpx.MockTransport(handle)
        ),
    )
    return asked


@pytest.mark.parametrize(
    ("driver", "ids"),
    [
        ("cloudflare", {"z1"}),
        ("linode", {"11"}),
        ("hetzner", {"21"}),
        ("digitalocean", {"31", "32"}),
        ("vultr", {"31", "32"}),
    ],
)
async def test_the_ids_of_the_copy(
    monkeypatch: pytest.MonkeyPatch, driver: str, ids: set[str]
) -> None:
    asked = _answer(monkeypatch, driver, 200, _body(driver))
    assert await get_driver(driver).zone_copy_ids(_server(driver), "Example.test.") == ids
    if driver in _OTHER:
        assert asked == ["/domains/example.test/records"]


@pytest.mark.parametrize("driver", ["digitalocean", "vultr"])
async def test_no_zone_there_is_not_an_error(monkeypatch: pytest.MonkeyPatch, driver: str) -> None:
    _answer(monkeypatch, driver, 404, _OTHER[driver])
    assert await get_driver(driver).zone_copy_ids(_server(driver), "example.test.") == set()


@pytest.mark.parametrize("driver", ["digitalocean", "vultr", "linode", "cloudflare"])
async def test_an_answer_that_says_nothing_is_not_read_as_no_zone(
    monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    _answer(monkeypatch, driver, 401, {"id": "unauthorized"})
    with pytest.raises(CloudDNSError):
        await get_driver(driver).zone_copy_ids(_server(driver), "example.test.")


async def test_route53_zone_ids(monkeypatch: pytest.MonkeyPatch) -> None:
    zones = [
        {"Id": "/hostedzone/Z1", "Name": "example.test."},
        {"Id": "/hostedzone/Z2", "Name": "example.test.", "Config": {"PrivateZone": True}},
        {"Id": "/hostedzone/Z3", "Name": "other.test."},
    ]
    client = SimpleNamespace(list_hosted_zones=lambda **_kw: {"HostedZones": zones})
    monkeypatch.setattr(type(get_driver("route53")), "_client", lambda _self, _creds: client)
    ids = await get_driver("route53").zone_copy_ids(_server("route53"), "example.test.")
    assert ids == {"Z1", "Z2"}


@pytest.mark.parametrize("driver", ["azure_dns", "google_dns", "technitium_api", "windows_dns"])
async def test_the_others_go_by_their_identity(driver: str) -> None:
    assert await get_driver(driver).zone_copy_ids(_server(driver), "example.test.") is None
