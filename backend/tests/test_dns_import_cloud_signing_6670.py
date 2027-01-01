"""#6670 — the cloud drivers say whether the provider signs a zone."""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from app.drivers.dns.azuredns import AzureDNSDriver
from app.drivers.dns.cloudflare import CloudflareDNSDriver
from app.drivers.dns.route53 import Route53DNSDriver

pytestmark = pytest.mark.asyncio


class _Response:
    status_code = 200

    def __init__(self, result: dict[str, Any]) -> None:
        self._result = result

    def json(self) -> dict[str, Any]:
        return {"success": True, "errors": [], "result": self._result}


class _Cloudflare:
    def __init__(self, status: str) -> None:
        self.status = status
        self.paths: list[str] = []

    async def __aenter__(self) -> _Cloudflare:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    async def get(self, path: str) -> _Response:
        self.paths.append(path)
        return _Response({"status": self.status})


@pytest.mark.parametrize(("status", "signed"), [("active", True), ("disabled", False)])
async def test_cloudflare(monkeypatch: pytest.MonkeyPatch, status: str, signed: bool) -> None:
    driver, client = CloudflareDNSDriver(), _Cloudflare(status)
    monkeypatch.setattr(driver, "_load_credentials", lambda server: {"api_token": "t"})
    monkeypatch.setattr(driver, "_client", lambda token: client)
    assert await driver.zone_signed(object(), {"zone_id": "z1"}) is signed
    assert client.paths == ["/zones/z1/dnssec"]


@pytest.mark.parametrize(("serving", "signed"), [("SIGNING", True), ("NOT_SIGNING", False)])
async def test_route53(monkeypatch: pytest.MonkeyPatch, serving: str, signed: bool) -> None:
    class _Client:
        def get_dnssec(self, *, HostedZoneId: str) -> dict[str, Any]:  # noqa: N803
            assert HostedZoneId == "Z1"
            return {"Status": {"ServeSignature": serving}, "KeySigningKeys": []}

    driver = Route53DNSDriver()
    monkeypatch.setattr(driver, "_load_credentials", lambda server: {})
    monkeypatch.setattr(driver, "_client", lambda creds: _Client())
    assert await driver.zone_signed(object(), {"zone_id": "Z1"}) is signed


@pytest.mark.parametrize(("status", "signed"), [(200, True), (404, False), (403, None)])
async def test_azure(monkeypatch: pytest.MonkeyPatch, status: int, signed: bool | None) -> None:
    asked: list[tuple[str, str]] = []

    class _NotFound(Exception):
        pass

    # Other Azure tests leave a stub ``azure`` package in ``sys.modules``.
    exceptions = types.ModuleType("azure.core.exceptions")
    exceptions.ResourceNotFoundError = _NotFound  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "azure.core.exceptions", exceptions)

    class _Resources:
        def get_by_id(self, resource_id: str, *, api_version: str) -> object:
            asked.append((resource_id, api_version))
            if status == 404:
                raise _NotFound
            if status != 200:
                raise RuntimeError("refused")
            return object()

    driver = AzureDNSDriver()
    creds = {"subscription_id": "sub", "resource_group": "rg"}
    monkeypatch.setattr(driver, "_load_credentials", lambda server: creds)
    monkeypatch.setattr(
        driver, "_resource_client", lambda c: types.SimpleNamespace(resources=_Resources())
    )
    asking = driver.zone_signed(object(), {"zone_id": "example.com"})
    if signed is None:
        # The preview reports a failure as "could not tell".
        with pytest.raises(RuntimeError):
            await asking
    else:
        assert await asking is signed
    assert asked[0][0].endswith("/dnsZones/example.com/dnssecConfigs/default")
