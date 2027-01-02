"""#7007 — a machine whose power state Azure does not tell is not a stopped one.

The Cloud mirror leaves stopped machines out, so a machine that counts as
stopped loses its rows, with the DNS names and everything else that hangs on
them. Azure tells the power states apart from the machines, and that question
can be refused (429, a role without the right) or be answered without a state.
"""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.cloud import CloudEndpoint
from app.models.ipam import IPAddress
from app.services.cloud.base import CloudInventory
from app.services.cloud.reconcile import ReconcileSummary, reconcile_endpoint
from tests.test_cloud_azure import (
    _COMPUTE,
    _NET,
    _make_connector,
    _StubClientAuthenticationError,
    _StubHttpResponseError,
    _StubNetworkClient,
)
from tests.test_cloud_reconcile import _make_endpoint, _make_space, _patch_connector

BUSY = "(OperationNotAllowed) The server rejected the request because too many requests came in."


class _Azure:
    """A subscription with a machine for each name, at 10.0.1.11, .12 and so on.

    A state of ``None`` is an answer without a power state, as Azure gives it
    "in some rare situations". ``refused`` fails the question for the states,
    for one machine as for all of them.
    """

    def __init__(self, states: dict[str, str | None]) -> None:
        self.states = states
        self.refused: Exception | None = None
        self.not_listed: set[str] = set()
        self.asked: list[str] = []

    def _id(self, name: str) -> str:
        return f"{_COMPUTE}/virtualMachines/{name}"

    def _cards(self) -> list[SimpleNamespace]:
        return [
            SimpleNamespace(
                id=f"{_NET}/networkInterfaces/{name}",
                mac_address=f"00-0D-3A-00-18-{n:02X}",
                ip_configurations=[
                    SimpleNamespace(private_ip_address=f"10.0.1.{n}", public_ip_address=None)
                ],
            )
            for n, name in enumerate(self.states, 11)
        ]

    def _view(self, name: str) -> SimpleNamespace:
        codes = ["ProvisioningState/succeeded"]
        if self.states[name]:
            codes.append(f"PowerState/{self.states[name]}")
        return SimpleNamespace(statuses=[SimpleNamespace(code=code) for code in codes])

    def _state(self, resource_group: str, name: str) -> SimpleNamespace:
        self.asked.append(f"the state of {name} in {resource_group}")
        if self.refused:
            raise self.refused
        return self._view(name)

    def _machines(self, *, status_only: str | None = None) -> list[SimpleNamespace]:
        self.asked.append("the states" if status_only else "the machines")
        if status_only == "true":
            if self.refused:
                raise self.refused
            # Only what this answer is asked for. ARM ids have no fixed case.
            return [
                SimpleNamespace(id=self._id(name).upper(), instance_view=self._view(name))
                for name in self.states
                if name not in self.not_listed
            ]
        return [
            SimpleNamespace(
                id=self._id(name),
                name=name,
                location="eastus",
                instance_view=None,
                network_profile=SimpleNamespace(
                    network_interfaces=[SimpleNamespace(id=f"{_NET}/networkInterfaces/{name}")]
                ),
            )
            for name in self.states
        ]

    def connector(self) -> Any:
        network = _StubNetworkClient()
        network.network_interfaces = SimpleNamespace(list_all=self._cards)
        compute = SimpleNamespace(
            virtual_machines=SimpleNamespace(list_all=self._machines, instance_view=self._state)
        )
        return _make_connector(network_client=network, compute_client=compute)

    async def told(self, *, include_stopped: bool = False) -> CloudInventory:
        self.asked.clear()
        return await self.connector().fetch_inventory(include_stopped=include_stopped)


def _running(inventory: CloudInventory) -> dict[str, bool | None]:
    return {one.name: one.running for one in inventory.instances}


# ── What the connector makes of Azure's answers ───────────────────────


@pytest.mark.parametrize(
    "refusal",
    [
        _StubHttpResponseError(f"{BUSY}\nCode: OperationNotAllowed\nMessage: too many requests"),
        _StubClientAuthenticationError("(AuthorizationFailed) no right to read this"),
        ConnectionResetError("reset by peer"),
        ValueError(),
    ],
    ids=["busy", "no right", "connection", "no text"],
)
async def test_a_refused_question_does_not_make_a_machine_stopped(refusal: Exception) -> None:
    azure = _Azure({"app-1": "running", "app-2": "deallocated"})
    azure.refused = refusal
    inventory = await azure.told()
    assert _running(inventory) == {"app-1": None, "app-2": None}
    # Everything that exists was read: what is gone in Azure still goes here.
    assert inventory.failed_scopes == []
    said = (str(refusal) or "ValueError").splitlines()[0]
    assert len(inventory.warnings) == 1
    assert inventory.warnings[0].startswith("subscription sub-1: ")
    assert inventory.warnings[0].endswith(f"the stopped ones are mirrored too: {said}")
    assert inventory.unanswered == inventory.warnings


async def test_an_answer_without_a_power_state_is_not_a_stopped_machine() -> None:
    azure = _Azure(
        {
            "app-1": "running",
            "app-2": None,
            "app-3": "unknown",
            "app-4": "deallocated",
            "app-5": "stopped",
            "app-6": "running",
        }
    )
    azure.not_listed = {"app-6"}
    inventory = await azure.told()
    assert _running(inventory) == {"app-1": True, "app-2": None, "app-3": None, "app-6": None}
    assert len(inventory.warnings) == 1
    assert "app-2, app-3, app-6" in inventory.warnings[0]
    # A machine or two that Azure has no word on is nothing to act on.
    assert inventory.unanswered == []


async def test_with_stopped_machines_wanted_nothing_is_missing() -> None:
    azure = _Azure({"app-1": "running", "app-2": "deallocated", "app-3": None})
    inventory = await azure.told(include_stopped=True)
    assert _running(inventory) == {"app-1": True, "app-2": False, "app-3": None}
    azure.refused = _StubHttpResponseError(BUSY)
    inventory = await azure.told(include_stopped=True)
    assert _running(inventory) == {"app-1": None, "app-2": None, "app-3": None}
    assert len(inventory.warnings) == 1
    assert inventory.unanswered == []


async def test_all_states_are_one_question() -> None:
    """One for each machine is what Azure answers with "too many requests"."""
    azure = _Azure({f"app-{n}": "running" for n in range(40)})
    assert set(_running(await azure.told()).values()) == {True}
    assert azure.asked == ["the machines", "the states"]


async def test_the_warning_does_not_name_a_thousand_machines() -> None:
    azure = _Azure({f"app-{n:03}": None for n in range(200)} | {"web": "running"})
    inventory = await azure.told()
    assert len(inventory.instances) == 201
    assert "app-000" in inventory.warnings[0] and "app-199" not in inventory.warnings[0]
    assert "190 more" in inventory.warnings[0]


# ── What a sync makes of it ───────────────────────────────────────────


async def _sync(
    db: AsyncSession, endpoint: CloudEndpoint, azure: _Azure
) -> tuple[ReconcileSummary, dict[str, IPAddress]]:
    with _patch_connector(azure.connector()):
        summary = await reconcile_endpoint(db, endpoint)
    assert summary.ok, summary.error
    rows = await db.scalars(select(IPAddress).where(IPAddress.cloud_endpoint_id == endpoint.id))
    return summary, {str(row.address): row for row in rows}


async def _azure_endpoint(db: AsyncSession, **kwargs: Any) -> CloudEndpoint:
    endpoint = await _make_endpoint(db, await _make_space(db), provider="azure", **kwargs)
    await db.commit()
    return endpoint


async def test_a_sync_that_is_not_told_the_states_changes_no_machine(
    db_session: AsyncSession,
) -> None:
    azure = _Azure({"app-1": "running", "App 2": "running", "app-3": "running"})
    endpoint = await _azure_endpoint(db_session)
    _, before = await _sync(db_session, endpoint, azure)
    assert set(before) == {"10.0.1.11", "10.0.1.12", "10.0.1.13"}
    about = {address: row.description for address, row in before.items()}
    assert about["10.0.1.12"] == "azure instance App 2 (running) — name: App 2"

    azure.refused = _StubHttpResponseError(BUSY)
    summary, rows = await _sync(db_session, endpoint, azure)
    assert {address: row.id for address, row in rows.items()} == {
        address: row.id for address, row in before.items()
    }
    assert {address: row.description for address, row in rows.items()} == about
    assert (summary.addresses_deleted, summary.addresses_updated) == (0, 0)
    assert summary.instance_count == 3
    # The Cloud page shows this text and no other.
    assert BUSY in (endpoint.last_sync_error or "")

    # One answer without a state: the same, and nothing for the page to say.
    azure.refused, azure.states["app-1"] = None, None
    summary, rows = await _sync(db_session, endpoint, azure)
    assert {address: row.description for address, row in rows.items()} == about
    assert endpoint.last_sync_error is None

    # A machine that Azure calls stopped still leaves.
    azure.states |= {"app-1": "running", "app-3": "deallocated"}
    summary, rows = await _sync(db_session, endpoint, azure)
    assert set(rows) == {"10.0.1.11", "10.0.1.12"}
    assert summary.addresses_deleted == 1


async def test_a_machine_that_is_gone_leaves_although_the_states_are_refused(
    db_session: AsyncSession,
) -> None:
    azure = _Azure({"app-1": "running", "app-2": "running"})
    endpoint = await _azure_endpoint(db_session)
    await _sync(db_session, endpoint, azure)
    del azure.states["app-2"]
    azure.refused = _StubHttpResponseError(BUSY)
    _, rows = await _sync(db_session, endpoint, azure)
    assert set(rows) == {"10.0.1.11"}


async def test_a_role_that_may_not_read_the_states_mirrors_the_machines(
    db_session: AsyncSession,
) -> None:
    """Their addresses are taken in Azure, so they must not read as free here."""
    azure = _Azure({"app-1": "running", "app-2": "deallocated"})
    azure.refused = _StubClientAuthenticationError("(AuthorizationFailed) no right to read this")
    endpoint = await _azure_endpoint(db_session)
    summary, rows = await _sync(db_session, endpoint, azure)
    assert {address: row.description for address, row in rows.items()} == {
        "10.0.1.11": "azure instance app-1 (power state not known)",
        "10.0.1.12": "azure instance app-2 (power state not known)",
    }
    assert "AuthorizationFailed" in (endpoint.last_sync_error or "")
    snapshot = endpoint.last_discovery or {}
    assert [one["running"] for one in snapshot["instances"]] == [None, None]
    assert snapshot["summary"]["instances_running"] == 0
    assert snapshot["summary"]["instances_state_unknown"] == 2

    # The right is given: the state is told, and the stopped machine goes.
    azure.refused = None
    _, rows = await _sync(db_session, endpoint, azure)
    assert {address: row.description for address, row in rows.items()} == {
        "10.0.1.11": "azure instance app-1 (running)"
    }
    assert endpoint.last_sync_error is None


async def test_the_last_state_told_stands_for_stopped_machines_too(
    db_session: AsyncSession,
) -> None:
    azure = _Azure({"app-1": "running", "app-2": "deallocated"})
    endpoint = await _azure_endpoint(db_session, mirror_stopped_instances=True)
    await _sync(db_session, endpoint, azure)
    azure.refused = _StubHttpResponseError(BUSY)
    summary, rows = await _sync(db_session, endpoint, azure)
    assert rows["10.0.1.11"].description == "azure instance app-1 (running)"
    assert rows["10.0.1.12"].description == "azure instance app-2 (stopped)"
    assert summary.addresses_updated == 0
    # Every machine was wanted, so the mirror lacks nothing.
    assert endpoint.last_sync_error is None
