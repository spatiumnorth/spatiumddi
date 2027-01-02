"""#6987 — options set for a whole Windows DHCP server were never read.

The import made scopes without their DNS servers and domain name, and the check
before a cutover reported "in parity", so the switch took name resolution away
from the clients.
"""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.drivers.dhcp import windows
from app.models.dhcp import DHCPScope, DHCPServer
from app.models.ipam import Subnet
from app.services.ai.operations_writes import (
    CommitDHCPImportArgs,
    _dhcp_import_pull,
    _dhcp_preview_text,
)
from app.services.cutover.parity import compute_dhcp_parity
from app.services.cutover.readiness import _parity_blockers
from app.services.dhcp import pull_leases
from tests.test_dhcp_import import _make_admin, _make_block, _make_group, _make_space

CIDR = "10.87.0.0/24"
SERVER_OPTIONS = {
    "3": ["10.87.0.254"],
    "6": ["10.87.0.53", "10.87.0.54"],
    "15": ["corp.example.com"],
    "242": ["MCIPADD=10.87.0.60"],
    "81": ["0"],
}


def _values(options: dict[str, list[str]]) -> dict[str, Any]:
    return {code: {"name": "", "value": value} for code, value in options.items()}


class _Windows:
    """Answers the cmdlets: ``-ScopeId`` gives the scope's options, neither
    ``-ScopeId`` nor ``-ReservedIP`` the server's."""

    def __init__(self) -> None:
        self.scope_options: dict[str, list[str]] = {"3": ["10.87.0.1"]}
        self.server_options: dict[str, list[str]] = dict(SERVER_OPTIONS)
        self.refused: str | None = None
        self.server_reads = 0

    def run(self, _server: Any, _creds: Any, script: str, **_kw: Any) -> str:
        if "Get-DhcpServerv4Lease" in script:
            return ""
        if "Get-DhcpServerv4Scope" not in script:
            if "Get-DhcpServerv4Failover" in script:
                return json.dumps({"ok": True, "relationships": []})
            assert "Get-DhcpServerv4OptionValue -ErrorAction Stop" in script
            assert "-ScopeId" not in script and "-ReservedIP" not in script
            self.server_reads += 1
            if self.refused:
                return json.dumps({"ok": False, "error": self.refused, "options": {}})
            return json.dumps({"ok": True, "error": None, "options": _values(self.server_options)})
        return json.dumps(
            [
                {
                    "scope_id": "10.87.0.0",
                    "subnet_mask": "255.255.255.0",
                    "name": "s",
                    "state": "Active",
                    "lease_duration_seconds": 86400,
                    "start_range": "10.87.0.10",
                    "end_range": "10.87.0.200",
                    "options": _values(self.scope_options),
                    "reservations": [
                        {
                            "ip_address": "10.87.0.20",
                            "client_id": "00-15-5d-00-69-87",
                            "name": "printer.corp.example.com",
                        }
                    ],
                }
            ]
        )


@pytest.fixture
def win(monkeypatch: pytest.MonkeyPatch) -> _Windows:
    fake = _Windows()
    monkeypatch.setattr(windows, "_run_ps", fake.run)
    monkeypatch.setattr(windows, "_load_credentials", lambda _server: {})
    return fake


async def _world(db: AsyncSession, target_driver: str = "kea") -> dict[str, Any]:
    _, token = await _make_admin(db)
    tag = uuid.uuid4().hex[:6]
    group = await _make_group(db, f"target-{tag}")
    source_group = await _make_group(db, f"source-{tag}")
    space = await _make_space(db, f"space-{tag}")
    block = await _make_block(db, space, "10.87.0.0/16")
    source = DHCPServer(
        name=f"win-{tag}",
        driver="windows_dhcp",
        host="10.87.1.3",
        server_group_id=source_group.id,
        credentials_encrypted=b"x",
    )
    target = DHCPServer(
        name=f"target-{tag}", driver=target_driver, host="10.87.1.2", server_group_id=group.id
    )
    db.add_all([source, target])
    await db.commit()
    return {
        "headers": {"Authorization": f"Bearer {token}"},
        "group": group,
        "space": space,
        "block": block,
        "source": source,
    }


async def _preview(client: AsyncClient, world: dict[str, Any]) -> dict[str, Any]:
    resp = await client.post(
        "/api/v1/dhcp/import/windows/preview",
        json={
            "server_id": str(world["source"].id),
            "target_group_id": str(world["group"].id),
            "ipam_space_id": str(world["space"].id),
        },
        headers=world["headers"],
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


async def _import(client: AsyncClient, world: dict[str, Any]) -> dict[str, Any]:
    plan = await _preview(client, world)
    resp = await client.post(
        "/api/v1/dhcp/import/windows/commit",
        json={
            "target_group_id": str(world["group"].id),
            "ipam_space_id": str(world["space"].id),
            "ipam_block_id": str(world["block"].id),
            "plan": plan,
        },
        headers=world["headers"],
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["total_scopes_failed"] == 0, resp.text
    return resp.json()


async def _scope(db: AsyncSession) -> DHCPScope:
    db.expire_all()
    return (await db.execute(select(DHCPScope))).scalar_one()


def test_the_server_read_fits_the_command_line() -> None:
    script = windows._PS_LIST_SERVER_OPTIONS
    assert windows.encoded_command_len(script) <= windows.MAX_ENCODED_COMMAND


@pytest.mark.asyncio
async def test_the_import_carries_the_server_options(
    db_session: AsyncSession, client: AsyncClient, win: _Windows
) -> None:
    world = await _world(db_session)

    preview = await _preview(client, world)

    scope = preview["scopes"][0]
    # The scope's router wins over the server's; option 81 is not a client option.
    assert scope["options"] == {
        "routers": ["10.87.0.1"],
        "dns-servers": ["10.87.0.53", "10.87.0.54"],
        "domain-name": "corp.example.com",
        "opt-242": ["MCIPADD=10.87.0.60"],
    }
    assert scope["server_options"] == ["dns-servers", "domain-name", "opt-242"]
    assert any("server's own options" in w for w in scope["parse_warnings"])
    assert any("policies" in w for w in preview["warnings"])
    # The domain Windows appends is taken off the reservation name (#6196).
    assert scope["reservations"][0]["hostname"] == "printer"
    assert win.server_reads == 1

    await _import(client, world)
    stored = (await _scope(db_session)).options
    assert stored["dns-servers"] == ["10.87.0.53", "10.87.0.54"]
    assert stored["domain-name"] == "corp.example.com"
    assert stored["routers"] == ["10.87.0.1"]
    assert stored["code:242"] == ["MCIPADD=10.87.0.60"]


@pytest.mark.asyncio
async def test_a_server_without_options_of_its_own(
    db_session: AsyncSession, client: AsyncClient, win: _Windows
) -> None:
    win.server_options = {}
    preview = await _preview(client, await _world(db_session))

    assert preview["scopes"][0]["options"] == {"routers": ["10.87.0.1"]}
    assert preview["scopes"][0]["server_options"] == []
    assert not any("could not be read" in w for w in preview["warnings"])


@pytest.mark.asyncio
async def test_a_refused_read_is_said_on_the_preview(
    db_session: AsyncSession, client: AsyncClient, win: _Windows
) -> None:
    win.refused = "Access is denied."
    preview = await _preview(client, await _world(db_session))

    assert preview["scopes"][0]["options"] == {"routers": ["10.87.0.1"]}
    said = [w for w in preview["warnings"] if "could not be read" in w]
    assert len(said) == 1 and "Access is denied." in said[0]


@pytest.mark.parametrize("answer", ["", "[]", "not json"])
@pytest.mark.asyncio
async def test_no_usable_answer_is_a_failed_read(
    monkeypatch: pytest.MonkeyPatch, answer: str
) -> None:
    monkeypatch.setattr(windows, "_run_ps", lambda *_a, **_kw: answer)
    monkeypatch.setattr(windows, "_load_credentials", lambda _server: {})

    read = await windows.WindowsDHCPReadOnlyDriver().get_server_options(object())

    assert read["ok"] is False and read["error"]


@pytest.mark.asyncio
async def test_a_windows_group_takes_no_copy(
    db_session: AsyncSession, client: AsyncClient, win: _Windows
) -> None:
    world = await _world(db_session, target_driver="windows_dhcp")

    result = await _import(client, world)

    assert (await _scope(db_session)).options == {"routers": ["10.87.0.1"]}
    said = [w for w in result["warnings"] if w.startswith("Not copied to the scopes")]
    assert len(said) == 1 and "dns-servers, domain-name, opt-242" in said[0]


@pytest.mark.asyncio
async def test_the_sync_does_not_store_server_options(
    db_session: AsyncSession, win: _Windows
) -> None:
    world = await _world(db_session)
    db_session.add(
        Subnet(space_id=world["space"].id, block_id=world["block"].id, network=CIDR, name="n")
    )
    await db_session.commit()
    server = world["source"]

    for _ in range(2):
        await db_session.refresh(server)
        result = await pull_leases.pull_leases_from_server(db_session, server, apply=True)
        await db_session.commit()
        assert result.errors == []

    assert (await _scope(db_session)).options == {"routers": ["10.87.0.1"]}
    assert win.server_reads == 0


@pytest.mark.asyncio
async def test_a_server_option_kea_cannot_give_is_said_on_the_preview(
    db_session: AsyncSession, client: AsyncClient, win: _Windows
) -> None:
    win.server_options = {"6": ["10.87.0.53"], "44": ["10.87.0.9"]}
    world = await _world(db_session)
    source_id = world["source"].id

    preview = await _preview(client, world)
    said = [w for w in preview["warnings"] if "opt-44 are not stored" in w]
    assert len(said) == 1, preview["warnings"]

    result = await _import(client, world)
    assert any("dropped raw option(s) opt-44" in w for w in result["warnings"])
    scope = await _scope(db_session)
    assert scope.options == {"routers": ["10.87.0.1"], "dns-servers": ["10.87.0.53"]}
    source = await db_session.get(DHCPServer, source_id)
    assert source is not None
    report = await _parity(db_session, source, scope.id)
    assert list(_option_differences(report)) == ["opt-44"]
    assert not report.is_parity


# ── parity ─────────────────────────────────────────────────────────────


async def _imported(db: AsyncSession, client: AsyncClient) -> tuple[DHCPServer, uuid.UUID]:
    world = await _world(db)
    await _import(client, world)
    source_id = world["source"].id
    scope = await _scope(db)
    source = await db.get(DHCPServer, source_id)
    assert source is not None
    return source, scope.id


async def _parity(db: AsyncSession, source: DHCPServer, scope_id: uuid.UUID) -> Any:
    db.expire_all()
    await db.refresh(source)
    scope = await db.get(DHCPScope, scope_id)
    assert scope is not None
    return await compute_dhcp_parity(
        db, source_server=source, scope=scope, source_scope_id="10.87.0.0"
    )


def _option_differences(report: Any) -> dict[str, str]:
    return {d.name: d.detail for d in report.differences}


@pytest.mark.asyncio
async def test_what_was_imported_is_in_parity(
    db_session: AsyncSession, client: AsyncClient, win: _Windows
) -> None:
    source, scope_id = await _imported(db_session, client)

    report = await _parity(db_session, source, scope_id)

    assert report.differences == []
    assert report.is_parity and report.server_options_compared
    assert any("policies" in w for w in report.warnings)


@pytest.mark.asyncio
async def test_a_server_option_missing_here_is_a_difference(
    db_session: AsyncSession, client: AsyncClient, win: _Windows
) -> None:
    source, scope_id = await _imported(db_session, client)
    scope = await _scope(db_session)
    # What an import before the fix stored.
    scope.options = {"routers": ["10.87.0.1"]}
    await db_session.commit()

    report = await _parity(db_session, source, scope_id)

    found = _option_differences(report)
    assert sorted(found) == ["dns-servers", "domain-name", "opt-242"]
    assert found["dns-servers"] == (
        "Windows hands out server option 'dns-servers'; this scope does not. "
        "Clients stop receiving it at cutover."
    )


@pytest.mark.asyncio
async def test_the_scope_value_wins_in_the_comparison(
    db_session: AsyncSession, client: AsyncClient, win: _Windows
) -> None:
    source, scope_id = await _imported(db_session, client)
    win.scope_options = {"3": ["10.87.0.1"], "6": ["10.87.0.99"]}

    report = await _parity(db_session, source, scope_id)

    assert _option_differences(report) == {
        "dns-servers": "Scope option 'dns-servers' differs between Windows and SpatiumDDI."
    }


@pytest.mark.asyncio
async def test_the_subnet_domain_counts_as_handed_out(
    db_session: AsyncSession, client: AsyncClient, win: _Windows
) -> None:
    source, scope_id = await _imported(db_session, client)
    scope = await _scope(db_session)
    scope.options = {k: v for k, v in scope.options.items() if k != "domain-name"}
    subnet = await db_session.get(Subnet, scope.subnet_id)
    assert subnet is not None
    subnet.domain_name = "corp.example.com"
    await db_session.commit()

    report = await _parity(db_session, source, scope_id)

    assert report.differences == []


@pytest.mark.asyncio
async def test_a_refused_read_is_not_parity(
    db_session: AsyncSession, client: AsyncClient, win: _Windows
) -> None:
    source, scope_id = await _imported(db_session, client)
    win.refused = "Access is denied."

    report = await _parity(db_session, source, scope_id)

    assert report.status == "unverified" and not report.is_parity
    assert "Access is denied." in (report.error or "")
    assert not report.server_options_compared


class _Item:
    def __init__(self, kind: str, stage: str, last_parity: dict[str, Any]) -> None:
        self.kind = kind
        self.stage = stage
        self.last_parity = last_parity
        self.cut_over_at = datetime.now(UTC) if stage == "cut_over" else None


def test_a_stored_report_from_before_is_run_again() -> None:
    old = {"status": "ok", "difference_count": 0, "is_parity": True}

    blockers = _parity_blockers(_Item("dhcp_scope", "parity_checked", old))  # type: ignore[arg-type]

    assert [(b.code, b.severity) for b in blockers] == [("parity_not_verified", "block")]
    new = {**old, "server_options_compared": True}
    for item in (
        _Item("dhcp_scope", "parity_checked", new),
        _Item("dhcp_scope", "cut_over", old),
        _Item("dns_zone", "parity_checked", old),
    ):
        assert _parity_blockers(item) == []  # type: ignore[arg-type]


@pytest.mark.asyncio
async def test_the_assistant_preview_says_a_refused_read(
    db_session: AsyncSession, win: _Windows
) -> None:
    win.refused = "Access is denied."
    world = await _world(db_session)
    args = CommitDHCPImportArgs(
        source="windows_dhcp", server_id=world["source"].id, target_group_id=world["group"].id
    )

    text = _dhcp_preview_text(await _dhcp_import_pull(db_session, args))

    assert "could not be read" in text and "Access is denied." in text
