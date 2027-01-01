"""#7155 — a zone delete that waits reaches only the account SpatiumDDI had the
zone in, also when the server's credentials are replaced while it waits.

Each token (or access key) of the stand-in belongs to an account, and an
account's zone of the name has an id of its own. Credentials change through the
REST API, as they do for an operator.
"""

from __future__ import annotations

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dns._cloud_base import CloudDNSError
from app.drivers.dns.cloudflare import CloudflareDNSDriver
from tests.test_dns_agentless_server_off_7084 import _CLASSES, Operator, _operator

A, B = "account A", "account B"


class Accounts:
    def __init__(self) -> None:
        # "t" / "a" are the credentials the server starts with.
        self.of: dict[str, str] = {"t": A, "a": A}
        self.zones: dict[str, str] = {A: "zone-a", B: "zone-b"}
        self.revoked: set[str] = set()
        #: The account of every delete that arrived.
        self.deletes: list[str] = []

    def reach(self, driver: str, server: Any) -> str:
        creds = _CLASSES[driver]()._load_credentials(server)
        key = creds["access_key_id" if driver == "route53" else "api_token"]
        if key in self.revoked:
            raise CloudDNSError("unauthorized")
        return self.of[key]


def _accounts(monkeypatch: pytest.MonkeyPatch, driver: str) -> Accounts:
    accounts = Accounts()

    async def zone_copy_ids(_self: Any, server: Any, _name: str) -> frozenset[str]:
        zone = accounts.zones.get(accounts.reach(driver, server))
        return frozenset({zone}) if zone else frozenset()

    async def apply_zone_change(_self: Any, server: Any, _zone: Any, op: str, **_kw: Any) -> bool:
        assert op == "delete"
        account = accounts.reach(driver, server)
        accounts.deletes.append(account)
        return accounts.zones.pop(account, None) is not None

    if driver != "technitium_api":  # gives no ids: its address is all there is
        monkeypatch.setattr(_CLASSES[driver], "zone_copy_ids", zone_copy_ids)
    monkeypatch.setattr(_CLASSES[driver], "apply_zone_change", apply_zone_change)
    return accounts


def _creds(driver: str, key: str) -> dict[str, str]:
    if driver == "route53":
        return {"access_key_id": key, "secret_access_key": "s2"}
    return {"api_token": key}


async def _waiting_delete(
    client: AsyncClient, db: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> tuple[Operator, Accounts]:
    op, _provider = await _operator(client, db, monkeypatch, driver)
    accounts = _accounts(monkeypatch, driver)
    await op.enabled(False)
    await op.delete_zone()
    return op, accounts


async def _replace(op: Operator, driver: str, key: str, **more: Any) -> None:
    body = {"cloud_credentials": _creds(driver, key), **more}
    await op.call("PUT", f"/servers/{op.site.server.id}", 200, json=body)


async def _delete_op(op: Operator) -> Any:
    (row,) = [o for o in await op.site.ops() if o.op == "zone_delete"]
    await op.site.db.refresh(row)
    return row


DRIVERS = ("cloudflare", "digitalocean", "route53")


@pytest.mark.parametrize("driver", DRIVERS)
async def test_a_token_of_another_account_deletes_nothing(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    op, accounts = await _waiting_delete(client, db_session, monkeypatch, driver)
    accounts.of["new"] = B

    await _replace(op, driver, "new")
    await op.enabled(True)
    await op.site.sweep()

    assert accounts.deletes == []
    assert accounts.zones == {A: "zone-a", B: "zone-b"}
    row = await _delete_op(op)
    assert row.state == "superseded"
    assert "nothing was deleted" in row.last_error


@pytest.mark.parametrize("driver", DRIVERS)
@pytest.mark.parametrize("same_request", [False, True])
async def test_a_new_token_of_the_same_account_still_deletes(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    driver: str,
    same_request: bool,
) -> None:
    op, accounts = await _waiting_delete(client, db_session, monkeypatch, driver)
    accounts.of["new"] = A

    if same_request:
        await _replace(op, driver, "new", is_enabled=True)
    else:
        await _replace(op, driver, "new")
        await op.enabled(True)
    await op.site.sweep()

    assert accounts.zones == {B: "zone-b"}
    assert (await _delete_op(op)).state == "applied"


@pytest.mark.parametrize("first", [A, B])
async def test_a_token_that_sees_both_accounts_deletes_nothing(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, first: str
) -> None:
    """Without an account id a delete takes the zone listed first, and a list
    can change its order."""
    op, accounts = await _waiting_delete(client, db_session, monkeypatch, "cloudflare")
    accounts.of["both"] = first

    async def zone_copy_ids(_self: Any, server: Any, _name: str) -> frozenset[str]:
        creds = CloudflareDNSDriver()._load_credentials(server)
        return frozenset({"zone-a", "zone-b"} if creds["api_token"] == "both" else {"zone-a"})

    monkeypatch.setattr(CloudflareDNSDriver, "zone_copy_ids", zone_copy_ids)
    await _replace(op, "cloudflare", "both")
    await op.enabled(True)
    await op.site.sweep()

    assert accounts.deletes == []
    assert (await _delete_op(op)).state == "superseded"


@pytest.mark.parametrize("driver", DRIVERS)
async def test_an_old_token_that_no_longer_works_keeps_the_zone(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    """Nothing tells whose account the new one is."""
    op, accounts = await _waiting_delete(client, db_session, monkeypatch, driver)
    accounts.of["new"] = A
    accounts.revoked = {"t", "a"}

    await _replace(op, driver, "new", is_enabled=True)
    await op.site.sweep()

    assert accounts.deletes == []
    assert (await _delete_op(op)).state == "superseded"


@pytest.mark.parametrize("driver", DRIVERS)
async def test_clearing_the_credentials_first_does_not_open_the_other_account(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch, driver: str
) -> None:
    op, accounts = await _waiting_delete(client, db_session, monkeypatch, driver)
    accounts.of["new"] = B

    await op.call("PUT", f"/servers/{op.site.server.id}", 200, json={"cloud_credentials": {}})
    await _replace(op, driver, "new", is_enabled=True)
    await op.site.sweep()

    assert accounts.deletes == []
    assert accounts.zones[B] == "zone-b"


async def test_a_replaced_technitium_token_at_the_same_address_still_deletes(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, accounts = await _waiting_delete(client, db_session, monkeypatch, "technitium_api")
    accounts.of["new"] = A

    await _replace(op, "technitium_api", "new", is_enabled=True)
    await op.site.sweep()

    assert accounts.deletes == [A]


async def test_another_technitium_address_is_sent_nothing(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    op, accounts = await _waiting_delete(client, db_session, monkeypatch, "technitium_api")

    await op.call(
        "PUT",
        f"/servers/{op.site.server.id}",
        200,
        json={
            "cloud_credentials": {"api_url": "http://other.invalid:5380", "api_token": "t"},
            "is_enabled": True,
        },
    )
    await op.site.sweep()

    assert accounts.deletes == []
    assert (await _delete_op(op)).state == "superseded"
