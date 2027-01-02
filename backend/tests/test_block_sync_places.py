"""Block Sync: a value comes off the device from where it was put (#6990), and only
when it was Block Sync that put it there (#6991). In Meraki it is put into every
network that knows the client (#6992).

Driven as a person drives it: the target is armed and changed, and blocks are made
and lifted, through the API; what the routes queue is run, then the sweep of every
minute. The devices are tables that the reconcilers change through the calls they
make. Only those calls change a table, or a test, which is then the administrator
of the firewall.
"""

from __future__ import annotations

import asyncio
import uuid
from collections import defaultdict
from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
import pytest_asyncio
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.core.security import create_access_token, hash_password
from app.models.audit import AuditLog
from app.models.auth import User
from app.models.block_sync import NetworkBlock, NetworkBlockPush
from app.models.feature_module import FeatureModule
from app.models.ipam import IPSpace
from app.models.meraki import MerakiOrg
from app.models.opnsense import OPNsenseRouter
from app.models.panos import PANOSFirewall
from app.models.unifi import UnifiController
from app.services import feature_modules
from app.services.ai.tools.block_sync import FindNetworkBlocksArgs, find_network_blocks
from app.services.block_sync import reconcile
from app.services.meraki.client import MerakiClientError
from app.services.opnsense.client import OPNsenseClientError
from app.services.panos.client import PANOSClientError
from app.services.unifi.client import UnifiClientError
from app.tasks import block_sync as tasks

IP, MAC = "192.0.2.68", "02:57:80:00:17:01"
_HOUR = {"last_pushed_at": datetime(2026, 1, 1, tzinfo=UTC)}  # long ago: it is due again


# ── The devices ──────────────────────────────────────────────────────


class _Device:
    """What one device blocks, place by place: an alias, a tag, a site."""

    error: type[Exception] = Exception
    value = IP

    def __init__(self) -> None:
        self.held: dict[str, set[str]] = defaultdict(set)
        self.refuses: dict[str, str] = {}  # place: what it answers to a write
        self.gone: set[str] = set()  # places that were deleted
        self.did: list[str] = []
        self.answers: int | None = None  # the writes it still answers, then it is away
        self.unanswered = 0

    async def __aenter__(self) -> _Device:
        return self

    async def __aexit__(self, *exc: object) -> None:
        return None

    def where(self, value: str) -> list[str]:
        return sorted(place for place, held in self.held.items() if value in held)

    def _write(self, what: str, place: str, value: str) -> None:
        if self.answers == 0:
            self.unanswered += 1
            raise self.error("timed out") from httpx.ConnectTimeout("timed out")
        if self.answers is not None:
            self.answers -= 1
        if place in self.refuses:
            raise self.error(self.refuses[place])
        self.did.append(f"{what} {place}")
        (self.held[place].add if what == "put" else self.held[place].discard)(value)


class _OPNsense(_Device):
    error = OPNsenseClientError

    def __init__(self) -> None:
        super().__init__()
        self.asked: list[str] = []
        self.off: set[str] = set()  # aliases that are switched off: they list as empty
        self.bare: set[str] = set()  # aliases whose settings hold no addresses

    def rename(self, old: str, new: str) -> None:
        """On the firewall. What the alias holds goes along, and the old name is gone."""
        self.held[new] = self.held.pop(old)
        self.gone.add(old)
        self.gone.discard(new)

    async def alias_exists(self, alias: str) -> bool:
        return await self.alias_content(alias) is not None

    async def alias_content(self, alias: str) -> set[str] | None:
        self.asked.append(alias)
        answer = self.refuses.get(f"find {alias}")
        if answer:
            raise OPNsenseClientError(answer, status_code=int(answer[5:]))
        if alias in self.gone:
            return None
        return set() if alias in self.bare else set(self.held[alias])

    async def alias_list_addresses(self, alias: str) -> list[str]:
        if alias in self.gone:
            if self.refuses.get(alias):
                raise OPNsenseClientError(self.refuses[alias], status_code=404)
            return []  # what a firewall answers for a name that it does not have
        if f"list {alias}" in self.refuses:
            raise OPNsenseClientError(self.refuses[f"list {alias}"], status_code=500)
        return [] if alias in self.off else sorted(self.held[alias])

    async def alias_add_address(self, alias: str, address: str) -> None:
        if alias in self.gone:
            raise self.error(f"nonexistent alias {alias}")
        self._write("put", alias, address)

    async def alias_delete_address(self, alias: str, address: str) -> None:
        self._write("take", alias, address)

    async def alias_reconfigure(self) -> None:
        if "reload" in self.refuses:
            raise self.error(self.refuses["reload"])
        self.did.append("reload")


class _PANOS(_Device):
    error = PANOSClientError

    async def list_registered_ips(self, tag: str) -> list[Any]:
        if f"list {tag}" in self.refuses:
            raise PANOSClientError(self.refuses[f"list {tag}"])
        return [SimpleNamespace(ip=ip) for ip in sorted(self.held[tag])]

    async def register_ip_tag(self, ip: str, tag: str) -> None:
        self._write("put", tag, ip)

    async def unregister_ip_tag(self, ip: str, tag: str) -> None:
        self._write("take", tag, ip)


class _UniFi(_Device):
    error = UnifiClientError
    value = MAC

    async def block_client(self, site: str, mac: str) -> None:
        self._write("put", site, mac)

    async def unblock_client(self, site: str, mac: str) -> None:
        self._write("take", site, mac)


class _Meraki(_Device):
    """Networks, the clients each has seen in 31 days, and the policy of each client.
    A place is the name of a network."""

    error = MerakiClientError
    value = MAC

    def __init__(self) -> None:
        super().__init__()
        self.networks = {"N_1": "Head office", "N_2": "Branch"}
        self.covered = set(self.networks)  # the target's list of networks
        self.seen: dict[str, set[str]] = {"N_1": set(), "N_2": set()}
        self.lists: list[str] = []

    async def list_networks(self, network_ids: list[str] | None = None) -> list[Any]:
        networks = [(n, name) for n, name in self.networks.items() if n in self.covered]
        return [SimpleNamespace(id=n, name=name) for n, name in networks]

    async def find_client(self, network_id: str, mac: str) -> str | None:
        self.lists.append(network_id)
        if f"ask {network_id}" in self.refuses:
            raise self.error(self.refuses[f"ask {network_id}"])
        return f"k{mac[-2:]}" if mac in self.seen[network_id] else None

    async def network_exists(self, network_id: str) -> bool:
        return network_id in self.networks

    async def set_client_policy(self, network_id: str, client_id: str, policy: str) -> None:
        assert policy in ("Blocked", "Normal")
        answer = "HTTP 404" if network_id in self.gone else self.refuses.get(network_id, "")
        if answer:
            raise MerakiClientError(answer, status_code=int(answer[5:]))
        self._write(
            "put" if policy == "Blocked" else "take",
            self.networks[network_id],
            MAC[:-2] + client_id[1:],
        )


# ── The console's side ───────────────────────────────────────────────

_KINDS: dict[str, tuple[type[_Device], str, type[Any], dict[str, str]]] = {
    "opnsense": (
        _OPNsense,
        "_opnsense_client",
        OPNsenseRouter,
        {"block_sync_api_key": "write", "block_sync_api_secret": "made-up"},
    ),
    "paloalto": (_PANOS, "_panos_client", PANOSFirewall, {"block_sync_api_key": "made-up"}),
    "unifi": (_UniFi, "_unifi_client", UnifiController, {"block_sync_api_key": "made-up"}),
    "meraki": (_Meraki, "_meraki_client", MerakiOrg, {"block_sync_api_key": "made-up"}),
}
_PLACE = {
    "opnsense": "block_alias_name",
    "paloalto": "block_tag_name",
    "unifi": "block_sync_site",
}
ONE_PLACE = pytest.mark.parametrize("target", list(_PLACE), indirect=True)
MERAKI = pytest.mark.parametrize("target", ["meraki"], indirect=True)
OPNSENSE = pytest.mark.parametrize("target", ["opnsense"], indirect=True)


class _Target:
    """One device armed as a target, with the page's buttons."""

    def __init__(self, kind: str, client: AsyncClient, db: AsyncSession, token: str) -> None:
        self.kind, self.client, self.db = kind, client, db
        cls, self.maker, self.model, self.creds = _KINDS[kind]
        self.device: Any = cls()
        self.value = cls.value
        self.headers = {"Authorization": f"Bearer {token}"}
        self.queued: list[tuple[str, str, str]] = []
        self.id: uuid.UUID = uuid.UUID(int=0)

    async def _call(self, verb: str, path: str, body: Any = None) -> Any:
        answer = await self.client.request(
            verb, f"/api/v1/block-sync{path}", headers=self.headers, json=body
        )
        assert answer.status_code < 300, answer.text
        return answer.json()

    async def arm(self, place: str | None = None, *, on: bool = True) -> None:
        body: dict[str, Any] = {"block_sync_enabled": on, **self.creds}
        if place is not None:
            body[_PLACE[self.kind]] = place
        await self._call("PUT", f"/targets/{self.kind}/{self.id}", body)

    async def disarm(self, place: str | None = None) -> None:
        await self.arm(place, on=False)

    async def work(self) -> None:
        """What the routes queued."""
        while self.queued:
            task, kind, target_id = self.queued.pop(0)
            await (tasks._run_lift if task == "lift" else tasks._run_one)(kind, target_id)

    async def settle(self) -> None:
        """What the routes queued, then the sweep of the next minute."""
        await self.work()
        await tasks._run_sweep()

    async def ask(self, value: str | None = None) -> str:
        """The block is asked for, and nothing has run yet."""
        value = value or self.value
        kind = "mac" if value.count(":") == 5 else "ip"
        made = await self._call("POST", "/blocks", {"kind": kind, "value": value})
        return str(made["id"])

    async def block(self, value: str | None = None) -> str:
        made = await self.ask(value)
        await self.settle()
        return made

    async def lift(self, block_id: str) -> None:
        await self._call("DELETE", f"/blocks/{block_id}")
        await self.settle()

    async def pushes(self, block_id: str) -> list[dict[str, Any]]:
        """What the page gets of a block, target by target."""
        (one,) = [b for b in await self._call("GET", "/blocks") if b["id"] == block_id]
        return list(one["pushes"])

    async def says(self, block_id: str) -> list[tuple[str, str | None]]:
        """The page's word on a block: the state of each target, and the error."""
        return [(p["push_status"], p["last_error"]) for p in await self.pushes(block_id)]

    async def row(self) -> Any:
        """The target's own row, as it is now."""
        return (
            await self.db.execute(
                select(self.model)
                .where(self.model.id == self.id)
                .execution_options(populate_existing=True)
            )
        ).scalar_one()

    async def audited(self, result: str = "success") -> list[dict[str, list[str]]]:
        """What the audit log says was done on the device, in order."""
        entries = select(AuditLog.new_value).where(
            AuditLog.action == "block_sync_push", AuditLog.result == result
        )
        return list((await self.db.execute(entries.order_by(AuditLog.timestamp))).scalars())

    async def write_rows(self, **values: Any) -> None:
        """Change the push rows behind the product's back."""
        await self.db.execute(update(NetworkBlockPush).values(**values))
        await self.db.commit()


@pytest_asyncio.fixture
async def target(
    request: pytest.FixtureRequest,
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
) -> AsyncGenerator[_Target, None]:
    """A device of one kind, armed; one that has places starts with ``trial``."""
    space = IPSpace(name=f"bs-{uuid.uuid4().hex[:6]}", description="")
    admin = User(
        username=f"a-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:6]}@x.com",
        display_name="Admin",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db_session.add_all([space, admin, FeatureModule(id="security.block_sync", enabled=True)])
    await db_session.flush()
    one = _Target(request.param, client, db_session, create_access_token(str(admin.id)))
    fields: dict[str, Any] = {"name": "fw1", "ipam_space_id": space.id}
    if request.param in ("opnsense", "paloalto"):
        fields["host"] = "192.0.2.1"
    if request.param == "meraki":
        fields["org_id"] = "549236"
    if request.param != "unifi":
        secret = "api_secret_encrypted" if request.param == "opnsense" else "api_key_encrypted"
        fields[secret] = encrypt_str("read")
    row = one.model(**fields)
    db_session.add(row)
    await db_session.commit()
    one.id = row.id
    feature_modules.invalidate_cache()

    monkeypatch.setattr(reconcile, one.maker, lambda _target: one.device)
    for name, task in (("lift", tasks.lift_target_now), ("one", tasks.reconcile_target_now)):
        monkeypatch.setattr(
            task,
            "delay",
            lambda kind, target_id, name=name: one.queued.append((name, kind, target_id)),
        )
    await one.arm("trial" if request.param in _PLACE else None)
    await one.work()
    yield one
    feature_modules.invalidate_cache()


# ── Another alias, tag or site ───────────────────────────────────────


@ONE_PLACE
async def test_a_block_moves_with_the_target_and_is_lifted_from_everywhere(target: _Target) -> None:
    block = await target.block()
    assert target.device.where(target.value) == ["trial"]

    await target.arm("blocked")
    await target.settle()
    assert target.device.where(target.value) == ["blocked"]
    assert await target.says(block) == [("pushed", None)]

    await target.lift(block)
    assert target.device.where(target.value) == []
    assert await target.says(block) == []


@ONE_PLACE
async def test_it_is_in_the_new_place_before_it_leaves_the_old_one(target: _Target) -> None:
    """A device in quarantine is never let through while a name is corrected."""
    await target.block()
    target.device.did.clear()
    if target.kind == "opnsense":
        target.device.asked.clear()
    await target.arm("blocked")
    await target.work()
    assert [d for d in target.device.did if d != "reload"] == ["put blocked", "take trial"]
    if target.kind == "opnsense":  # an alias counts once it is loaded
        assert target.device.did[-1] == "reload"
        # Whether the new alias is there, as it lists as empty: once in each turn.
        assert target.device.asked == ["blocked", "blocked"]


@ONE_PLACE
async def test_a_block_stays_in_the_old_place_while_the_new_one_refuses_it(target: _Target) -> None:
    block = await target.block()
    target.device.refuses["blocked"] = "no such place"
    await target.arm("blocked")
    await target.settle()
    assert target.device.where(target.value) == ["trial"]
    assert await target.says(block) == [("error", "no such place")]

    # And it is lifted from there, though the target points somewhere else.
    await target.lift(block)
    assert target.device.where(target.value) == []


@ONE_PLACE
async def test_what_does_not_leave_the_old_place_is_said_until_it_does(target: _Target) -> None:
    block = await target.block()
    target.device.refuses["trial"] = "it said no"
    await target.arm("blocked")
    await target.settle()
    ((state, error),) = await target.says(block)
    assert state == "error" and "trial" in error and "it said no" in error
    assert (await target.row()).last_block_sync_error == "1 push error(s)"

    await target.lift(block)
    assert target.device.where(target.value) == ["trial"]
    ((state, error),) = await target.says(block)
    assert state == "error" and "trial" in error

    target.device.refuses.clear()
    target.device.did.clear()
    await target.settle()
    assert [d for d in target.device.did if d != "reload"] == ["take trial"]
    assert target.device.where(target.value) == []
    assert await target.says(block) == []


@ONE_PLACE
async def test_a_lift_that_the_device_refuses_is_said_until_it_is_done(target: _Target) -> None:
    block = await target.block()
    target.device.refuses["trial"] = "it said no"
    await target.lift(block)
    ((state, error),) = await target.says(block)
    assert state == "error" and "trial" in error and "it said no" in error
    target.device.refuses.clear()
    await target.settle()
    assert target.device.where(target.value) == []
    assert await target.says(block) == []


@ONE_PLACE
async def test_a_leftover_is_not_written_to_the_audit_log_every_minute(target: _Target) -> None:
    await target.block()
    target.device.refuses["trial"] = "it said no"
    await target.arm("blocked")
    for _ in range(3):
        await target.settle()
    target.device.refuses.clear()
    await target.settle()
    value = target.value
    assert await target.audited() == [
        {"added": [value], "removed": []},
        {"added": [value], "removed": []},
        {"added": [], "removed": [f"{value} (trial)"]},
    ]


@ONE_PLACE
async def test_a_disarm_lifts_from_where_it_was_put(target: _Target) -> None:
    """Also when the same save sets another name."""
    block = await target.block()
    await target.disarm("blocked")
    await target.work()
    assert target.device.where(target.value) == []
    assert await target.says(block) == []


@ONE_PLACE
async def test_a_disarm_says_what_it_left_and_lifts_the_rest(target: _Target) -> None:
    first = await target.block()
    target.device.refuses["trial"] = "it said no"
    await target.arm("blocked")
    await target.settle()
    other = "192.0.2.69" if target.value == IP else "02:57:80:00:17:02"
    second = await target.block(other)
    await target.disarm()
    await target.work()
    assert target.device.where(target.value) == ["trial"]
    assert target.device.where(other) == []
    ((state, error),) = await target.says(first)
    assert state == "error" and "trial" in error
    assert await target.says(second) == []
    assert "1" in (await target.row()).last_block_sync_error

    # Armed again with the device in order, it comes off after all.
    target.device.refuses.clear()
    await target.arm()
    await target.settle()
    assert target.device.where(target.value) == ["blocked"]


@pytest.mark.parametrize("target", list(_KINDS), indirect=True)
async def test_a_disarm_ends_at_the_first_call_without_an_answer(target: _Target) -> None:
    """Each one takes 20 seconds. A hundred of them would keep the target, and a worker, for
    half an hour, and the page would say nothing until the end."""
    last = target.value[:-1]
    values = [f"{last}{n}" for n in (7, 8, 9)]
    if target.kind == "meraki":
        target.device.seen["N_1"].update(values)
    blocks = [await target.block(value) for value in values]
    target.device.answers = 1
    await target.disarm()
    await target.work()
    assert target.device.unanswered == 1
    assert (await target.row()).last_block_sync_error == "disarm-lift failed: timed out"
    left = {value for value in values if target.device.where(value)}
    assert len(left) == 2
    said = [await target.says(block) for block in blocks]
    assert sorted(said) == [[], [("pushed", None)], [("pushed", None)]]
    ((gone,),) = [entry["removed"] for entry in (await target.audited())[3:]]
    assert {gone} == set(values) - left

    # It answers again: armed and disarmed once more, all of them come off.
    target.device.answers = None
    await target.arm()
    await target.settle()
    await target.disarm()
    await target.work()
    assert [target.device.where(value) for value in values] == [[], [], []]
    assert (await target.row()).last_block_sync_error is None


@MERAKI
async def test_a_disarm_does_not_ask_every_network_when_none_answers(target: _Target) -> None:
    """A block of a version that did not keep where: each network is asked for the client."""
    block = await _blocked_by_an_older_version(target, "N_1", "N_2")
    asked: list[str] = []

    async def away(network_id: str, mac: str) -> None:
        asked.append(network_id)
        raise MerakiClientError("timed out") from httpx.ConnectTimeout("timed out")

    target.device.find_client = away
    await target.disarm()
    await target.work()
    assert asked == ["N_1"]
    assert (await target.row()).last_block_sync_error == "disarm-lift failed: timed out"
    assert await target.says(block) == [("pushed", None)]


@pytest.mark.parametrize("target", list(_KINDS), indirect=True)
async def test_a_disarm_that_breaks_is_said_on_the_target(
    target: _Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No sweep comes after it, so nobody would know that the blocks are still in force."""
    if target.kind == "meraki":
        target.device.seen["N_1"].add(MAC)
    block = await target.block()
    with monkeypatch.context() as broken:

        def stop(*args: object, **kwargs: object) -> None:
            raise RuntimeError("the worker was stopped")

        broken.setattr(reconcile, "_lift", stop)
        await target.disarm()
        await target.work()
    said = (await target.row()).last_block_sync_error
    assert said is not None and "RuntimeError" in said
    assert await target.says(block) == [("pushed", None)]
    assert len(await target.audited(result="error")) == 1


@pytest.mark.parametrize("target", ["unifi"], indirect=True)
async def test_a_lift_without_an_answer_does_not_hold_up_the_other_blocks(
    target: _Target,
) -> None:
    """In a pass, that is. A disarm has nothing else to do."""
    block = await target.block()

    async def away(site: str, mac: str) -> None:
        raise UnifiClientError("timed out") from httpx.ReadTimeout("timed out")

    target.device.unblock_client = away
    await target._call("DELETE", f"/blocks/{block}")
    second = await target.block("02:57:80:00:17:02")
    assert await target.says(second) == [("pushed", None)]
    ((state, error),) = await target.says(block)
    assert state == "error" and "timed out" in error


@pytest.mark.parametrize("target", ["unifi"], indirect=True)
@pytest.mark.parametrize("then", ["the next pass", "another site"])
async def test_a_client_whose_block_was_not_answered_in_time_is_on_record(
    target: _Target, then: str
) -> None:
    """The controller has blocked it, and the answer was lost."""
    write = target.device.block_client

    async def late(site: str, mac: str) -> None:
        await write(site, mac)
        raise UnifiClientError("timed out") from httpx.ReadTimeout("timed out")

    target.device.block_client = late
    block = await target.block()
    assert await target.says(block) == [("error", "timed out")]
    assert await target.audited() == []

    target.device.block_client = write
    if then == "another site":
        await target.arm("blocked")
    await target.settle()
    assert target.device.where(MAC) == ["blocked" if then == "another site" else "trial"]
    assert await target.says(block) == [("pushed", None)]
    assert [entry["added"] for entry in await target.audited()] == [[MAC]]
    await target.lift(block)
    assert target.device.where(MAC) == []


@ONE_PLACE
async def test_a_change_on_a_target_that_is_off_loses_nothing(target: _Target) -> None:
    """The disarm could not take the block off; the name is changed, then it is armed."""
    await target.block()
    target.device.refuses["trial"] = "it said no"
    await target.disarm()
    await target.work()
    target.device.refuses.clear()
    await target.disarm("blocked")
    await target.arm()
    await target.settle()
    assert target.device.where(target.value) == ["blocked"]


@ONE_PLACE
async def test_the_preview_names_the_place_a_block_has_to_leave(target: _Target) -> None:
    await target.block()
    target.device.refuses["trial"] = "it said no"
    await target.arm("blocked")
    path = f"/targets/{target.kind}/{target.id}/reconcile?preview=true"
    diff = await target._call("POST", path)
    assert diff["to_add"] == [target.value]
    assert diff["to_remove"] == [f"{target.value} (trial)"]
    await target.settle()
    assert (await target._call("POST", path))["to_remove"] == [f"{target.value} (trial)"]


# What a device answers when it has not got the old place, or the client, any more.
_GONE = [
    ("opnsense", "HTTP 404"),
    ("opnsense", ""),  # it lists as empty
    ("unifi", "controller rejected command: api.err.NoSiteContext"),
    ("unifi", "controller rejected command: api.err.UnknownUser"),
]


@pytest.mark.parametrize(("target", "answer"), _GONE, indirect=["target"])
@pytest.mark.parametrize("then", ["moved", "lifted", "disarmed", "renamed and disarmed"])
async def test_a_place_that_is_gone_from_the_device_blocks_nobody(
    target: _Target, answer: str, then: str
) -> None:
    block = await target.block()
    target.device.refuses["trial"] = answer
    target.device.gone.add("trial")
    if then == "moved":
        await target.arm("blocked")
        await target.settle()
        assert target.device.where(target.value) == ["blocked", "trial"]
        assert await target.says(block) == [("pushed", None)]
        return
    if then.endswith("disarmed"):
        await target.disarm("blocked" if then.startswith("renamed") else None)
        await target.work()
    else:
        await target.arm("blocked")
        await target.lift(block)
    assert await target.says(block) == []


@pytest.mark.parametrize("target", ["opnsense", "paloalto"], indirect=True)
async def test_an_old_place_that_cannot_be_read_is_not_called_empty(target: _Target) -> None:
    block = await target.block()
    target.device.refuses["list trial"] = "HTTP 500"
    await target.arm("blocked")
    await target.settle()
    for now in ("in force", "lifted"):
        if now == "lifted":
            await target.lift(block)
        ((state, error),) = await target.says(block)
        assert state == "error" and "trial" in error and "HTTP 500" in error
    target.device.refuses.clear()
    await target.settle()
    assert target.device.where(target.value) == []
    assert await target.says(block) == []


@OPNSENSE
@pytest.mark.parametrize("then", ["moved and lifted", "lifted", "disarmed"])
async def test_an_alias_that_was_renamed_takes_our_addresses_along(
    target: _Target, then: str
) -> None:
    """It gets another name on the firewall, and then here."""
    blocks = {ip: await target.block(ip) for ip in (IP, "192.0.2.69")}
    target.device.asked.clear()
    target.device.rename("trial", "blocked")
    if then == "disarmed":
        await target.disarm("blocked")
        await target.settle()
    else:
        await target.arm("blocked")
        if then == "moved and lifted":
            await target.settle()
            assert [await target.says(b) for b in blocks.values()] == [[("pushed", None)]] * 2
            assert target.device.asked == ["trial"]  # once, and not for each address
        for block in blocks.values():
            await target.lift(block)
    for ip, block in blocks.items():
        assert target.device.where(ip) == []
        assert await target.says(block) == []


@OPNSENSE
async def test_a_renamed_alias_is_not_guessed_while_the_firewall_does_not_answer(
    target: _Target,
) -> None:
    block = await target.block()
    target.device.rename("trial", "blocked")
    target.device.refuses["find trial"] = "HTTP 500"
    await target.arm("blocked")
    await target.settle()
    assert (await target.row()).last_block_sync_error == "HTTP 500"
    target.device.refuses.clear()
    await target.lift(block)
    assert target.device.where(IP) == []


@OPNSENSE
async def test_a_leftover_is_lifted_after_the_next_alias_was_renamed(target: _Target) -> None:
    block = await target.block()
    target.device.refuses["trial"] = "it said no"
    await target.arm("blocked")
    await target.settle()
    target.device.rename("blocked", "quarantine")
    await target.arm("quarantine")
    await target.settle()
    assert target.device.where(IP) == ["quarantine", "trial"]
    target.device.refuses.clear()
    await target.lift(block)
    assert target.device.where(IP) == []


# ── A name that the firewall does not have, an alias that lists as empty (#6991) ──


@OPNSENSE
@pytest.mark.parametrize("how", ["mistyped", "renamed here first", "renamed there first"])
async def test_a_name_that_the_firewall_does_not_have_changes_no_row(
    target: _Target, how: str
) -> None:
    """It lists as empty. The sweep comes by before the name is right on both sides."""
    target.device.held["trial"].add(IP)
    theirs, ours = await target.block(), await target.block("192.0.2.69")
    if how == "renamed there first":
        target.device.rename("trial", "blocked")
        wrong, right = "trial", "blocked"
    else:
        wrong, right = "blocked", "trial"
        target.device.gone.add(wrong)
        await target.arm(wrong)
    await target.settle()
    assert (await target.row()).last_block_sync_error == f"the firewall has no alias {wrong}"
    for block, older in ((theirs, True), (ours, False)):
        assert await target.says(block) == [("pushed", None)]
        assert [p["there_before"] for p in await target.pushes(block)] == [older]

    if how == "renamed here first":
        target.device.rename("trial", "blocked")
        right = "blocked"
    else:
        await target.arm(right)
    await target.settle()
    assert (await target.row()).last_block_sync_error is None
    assert target.device.held[right] == {IP, "192.0.2.69"}
    for block, older in ((theirs, True), (ours, False)):
        assert await target.says(block) == [("pushed", None)]
        assert [p["there_before"] for p in await target.pushes(block)] == [older]
        await target.lift(block)
    assert target.device.held[right] == {IP}


@OPNSENSE
async def test_a_block_that_is_made_under_a_wrong_name_leaves_an_older_entry(
    target: _Target,
) -> None:
    target.device.held["trial"].add(IP)
    target.device.gone.add("trail")
    await target.arm("trail")
    block = await target.block()
    assert await target.says(block) == []
    assert (await target.row()).last_block_sync_error == "the firewall has no alias trail"
    path = f"/targets/opnsense/{target.id}/reconcile?preview=true"
    diff = await target._call("POST", path)
    assert diff["error"] == "cannot read alias: the firewall has no alias trail"

    await target.arm("trial")
    await target.settle()
    assert await target.says(block) == [("pushed", None)]
    await target.lift(block)
    assert target.device.where(IP) == ["trial"]


@OPNSENSE
async def test_a_firewall_that_cannot_be_asked_for_an_alias_gets_its_blocks(
    target: _Target,
) -> None:
    """It answers 404 to the question itself. Blocks come and go there as before."""
    target.device.refuses = {f"find {alias}": "HTTP 404" for alias in ("trial", "blocked")}
    block = await target.block()
    assert target.device.where(IP) == ["trial"]
    assert await target.says(block) == [("pushed", None)]
    await target.arm("blocked")
    await target.settle()
    assert target.device.where(IP) == ["blocked"]
    await target.lift(block)
    assert target.device.where(IP) == []
    assert await target.says(block) == []
    assert (await target.row()).last_block_sync_error is None


@OPNSENSE
@pytest.mark.parametrize("whose", ["the administrator's", "ours"])
async def test_a_firewall_that_cannot_be_asked_for_the_old_alias_gets_its_blocks(
    target: _Target, whose: str
) -> None:
    """The address is in the new alias already: it was there before, or the old alias does
    not give it back. So every pass asks whether the old one is still there."""
    target.device.refuses = {f"find {alias}": "HTTP 404" for alias in ("trial", "blocked")}
    block = await target.block()
    if whose == "ours":
        target.device.refuses["trial"] = "it said no"
    else:
        target.device.held["blocked"].add(IP)
    await target.arm("blocked")
    await target.settle()
    other = await target.block("192.0.2.69")
    assert target.device.where("192.0.2.69") == ["blocked"]
    assert await target.says(other) == [("pushed", None)]

    target.device.refuses.pop("trial", None)
    await target.settle()
    assert target.device.where(IP) == ["blocked"]
    assert await target.says(block) == [("pushed", None)]
    await target.lift(block)
    assert target.device.where(IP) == ([] if whose == "ours" else ["blocked"])
    assert await target.says(block) == []
    assert (await target.row()).last_block_sync_error is None


@OPNSENSE
async def test_a_firewall_that_cannot_be_asked_for_the_old_alias_takes_a_disarm(
    target: _Target,
) -> None:
    """The same save sets another alias, and that one has an entry of the administrator."""
    target.device.refuses = {f"find {alias}": "HTTP 404" for alias in ("trial", "blocked")}
    blocks = {ip: await target.block(ip) for ip in (IP, "192.0.2.69")}
    target.device.held["blocked"].add(IP)
    await target.disarm("blocked")
    await target.work()
    assert target.device.where(IP) == ["blocked"]
    assert target.device.where("192.0.2.69") == []
    assert [await target.says(block) for block in blocks.values()] == [[], []]
    assert (await target.row()).last_block_sync_error is None


@OPNSENSE
async def test_an_empty_alias_that_the_firewall_cannot_say_a_word_on_is_left_alone(
    target: _Target,
) -> None:
    """Any other answer than a 404 may come from a firewall that is only starting."""
    target.device.refuses["find trial"] = "HTTP 503"
    block = await target.block()
    assert target.device.did == []
    assert await target.says(block) == []
    assert (await target.row()).last_block_sync_error == "HTTP 503"
    target.device.refuses.clear()
    await target.settle()
    assert await target.says(block) == [("pushed", None)]


@OPNSENSE
async def test_a_row_without_a_place_gets_none_from_a_wrong_name(target: _Target) -> None:
    """A worker of the version before has pushed it."""
    block = await target.block()
    await target.write_rows(places=None)
    target.device.gone.add("trail")
    await target.arm("trail")
    await target.settle()
    places = await target.db.scalars(select(NetworkBlockPush.places))
    assert places.all() == [None]
    await target.arm("trial")
    await target.lift(block)
    assert target.device.where(IP) == []


@OPNSENSE
async def test_a_block_that_ends_while_its_alias_is_renamed_is_lifted_after_it(
    target: _Target,
) -> None:
    """The alias has its new name on the firewall, and not yet here."""
    block = await target.block()
    target.device.rename("trial", "blocked")
    await target.lift(block)
    assert target.device.where(IP) == ["blocked"]
    assert await target.says(block) == [("pushed", None)]
    await target.arm("blocked")
    await target.settle()
    assert target.device.where(IP) == []
    assert await target.says(block) == []


@OPNSENSE
@pytest.mark.parametrize("by", ["lift", "expiry", "lift, and the reload fails"])
async def test_a_block_that_ends_under_a_wrong_name_is_lifted_from_where_it_was_put(
    target: _Target, by: str
) -> None:
    """The alias that is set is not on the firewall, and the one with the address is."""
    target.device.held["trial"].add("192.0.2.70")
    theirs, ours = await target.block("192.0.2.70"), await target.block("192.0.2.69")
    block = await target.block()
    target.device.gone.add("trail")
    await target.arm("trail")
    await target.work()
    target.device.did.clear()
    if "fails" in by:
        target.device.refuses["reload"] = "it said no"
    if by == "expiry":
        ended = update(NetworkBlock).where(NetworkBlock.value != "192.0.2.69")
        await target.db.execute(ended.values(expires_at=datetime.now(UTC) - timedelta(minutes=1)))
        await target.db.commit()
        await target.settle()
    else:
        await target.lift(theirs)
        await target.lift(block)
    assert target.device.did == ["take trial", *(["reload"] if "fails" not in by else [])]
    assert target.device.held["trial"] == {"192.0.2.69", "192.0.2.70"}
    assert [await target.says(b) for b in (block, theirs, ours)] == [[], [], [("pushed", None)]]
    assert (await target.row()).last_block_sync_error == "the firewall has no alias trail"
    assert (await target.audited())[-1] == {"added": [], "removed": [f"{IP} (trial)"]}


@OPNSENSE
@pytest.mark.parametrize(
    "why", ["renamed there", "not known", "one of two is renamed", "refused", "cannot be read"]
)
async def test_a_block_that_ends_under_a_wrong_name_stays_on_record_until_it_is_out(
    target: _Target, why: str
) -> None:
    """Where its address is now is not known, or the alias does not give it back."""
    block = await target.block()
    if why == "renamed there":
        target.device.rename("trial", "blocked")
    elif why == "not known":
        await target.write_rows(places=None)
    elif why == "one of two is renamed":
        target.device.refuses["trial"] = "it said no"
        await target.arm("second")
        await target.settle()
        assert target.device.where(IP) == ["second", "trial"]
        target.device.rename("second", "blocked")
    else:
        target.device.refuses["trial" if why == "refused" else "list trial"] = "it said no"
    before = target.device.where(IP)
    target.device.gone.add("trail")
    await target.arm("trail")
    await target.lift(block)
    assert target.device.where(IP) == before
    assert len(await target.says(block)) == 1
    assert (await target.row()).last_block_sync_error == "the firewall has no alias trail"

    target.device.refuses.clear()
    await target.arm("blocked" if "renamed" in why else "trial")
    await target.settle()
    assert target.device.where(IP) == []
    assert await target.says(block) == []
    assert (await target.row()).last_block_sync_error is None


@OPNSENSE
async def test_a_disarm_under_a_wrong_name_lifts_from_where_it_was_put(target: _Target) -> None:
    block = await target.block()
    target.device.gone.add("trail")
    await target.disarm("trail")
    await target.work()
    assert target.device.where(IP) == []
    assert await target.says(block) == []
    assert (await target.row()).last_block_sync_error is None


@OPNSENSE
async def test_a_disarm_names_an_alias_that_the_firewall_does_not_have(target: _Target) -> None:
    """Deleted there, or renamed: it cannot tell, and no pass comes after a disarm."""
    block = await target.block()
    target.device.rename("trial", "blocked")
    await target.disarm()
    await target.work()
    assert await target.says(block) == []
    said = (await target.row()).last_block_sync_error
    assert said.startswith("the firewall has no alias trial")


@OPNSENSE
@pytest.mark.parametrize("bare", [False, True], ids=["in its settings", "only in its table"])
@pytest.mark.parametrize("by", ["lift", "disarm", "another name"])
async def test_an_address_is_taken_out_of_an_alias_that_lists_as_empty(
    target: _Target, by: str, bare: bool
) -> None:
    """It is switched off, or the firewall could not read it. The address is still in it."""
    block = await target.block()
    target.device.off.add("trial")
    if bare:
        target.device.bare.add("trial")
    if by == "lift":
        await target.lift(block)
    elif by == "disarm":
        await target.disarm()
        await target.work()
    else:
        await target.arm("blocked")
        await target.settle()
    target.device.off.clear()
    assert target.device.where(IP) == (["blocked"] if by == "another name" else [])
    assert await target.says(block) == ([("pushed", None)] if by == "another name" else [])


@OPNSENSE
async def test_an_address_of_ours_is_sent_again_while_its_alias_lists_as_empty(
    target: _Target,
) -> None:
    """Somebody has emptied the table by hand, and the settings still have the address."""
    target.device.held["trial"].add("192.0.2.69")
    theirs, ours = await target.block("192.0.2.69"), await target.block()
    target.device.off.add("trial")
    target.device.did.clear()
    await target.settle()
    assert target.device.did == ["put trial", "reload"]
    for block, older in ((theirs, True), (ours, False)):
        assert await target.says(block) == [("pushed", None)]
        assert [p["there_before"] for p in await target.pushes(block)] == [older]


@OPNSENSE
async def test_an_older_entry_stays_when_its_alias_was_switched_off_at_the_block(
    target: _Target,
) -> None:
    target.device.held["trial"].add(IP)
    target.device.off.add("trial")
    theirs, ours = await target.block(), await target.block("192.0.2.69")
    target.device.off.clear()
    await target.settle()
    for block, older in ((theirs, True), (ours, False)):
        assert await target.says(block) == [("pushed", None)]
        assert [p["there_before"] for p in await target.pushes(block)] == [older]
        await target.lift(block)
    assert target.device.held["trial"] == {IP}


@pytest.mark.parametrize("target", ["opnsense", "paloalto"], indirect=True)
async def test_a_disarm_that_clears_the_name_too_lifts_all_the_same(target: _Target) -> None:
    block = await target.block()
    await target.disarm("")
    await target.work()
    assert target.device.where(target.value) == []
    assert await target.says(block) == []


@pytest.mark.parametrize("target", ["opnsense", "paloalto"], indirect=True)
async def test_a_row_without_a_place_stays_while_no_name_is_set(target: _Target) -> None:
    """An older version has pushed it. It is not known where, so it is not called lifted."""
    block = await target.block()
    await target.write_rows(places=None)
    await target.disarm("")
    await target.work()
    assert target.device.where(IP) == ["trial"]
    assert await target.says(block) == [("pushed", None)]
    await target.arm("trial")
    await target.lift(block)
    assert target.device.where(IP) == []
    assert await target.says(block) == []


@ONE_PLACE
async def test_a_name_that_never_worked_leaves_nothing_behind(target: _Target) -> None:
    """The first name is wrong and refused, the second is right: no error stays."""
    target.device.refuses["trial"] = "it said no"
    block = await target.block()
    assert await target.says(block) == [("error", "it said no")]
    await target.arm("blocked")
    await target.settle()
    assert await target.says(block) == [("pushed", None)]


# ── Rows of an older version ─────────────────────────────────────────


@ONE_PLACE
async def test_a_row_an_older_worker_wrote_gets_its_place_at_the_next_pass(target: _Target) -> None:
    block = await target.block()
    await target.write_rows(places=None)
    await target.settle()
    await target.arm("blocked")
    await target.settle()
    assert target.device.where(target.value) == ["blocked"]
    await target.lift(block)
    assert target.device.where(target.value) == []


# ── One pass at a time ───────────────────────────────────────────────


@pytest.mark.parametrize("target", list(_KINDS), indirect=True)
async def test_a_pass_gives_up_quietly_when_the_one_before_takes_too_long(
    target: _Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The next sweep looks again. None comes after a disarm: that one waits longer, and it
    says so when it had to give up."""
    assert reconcile._LIFT_WAIT_SECONDS > 10 * reconcile._PASS_WAIT_SECONDS
    monkeypatch.setattr(reconcile, "_PASS_WAIT_SECONDS", 0.1)
    monkeypatch.setattr(reconcile, "_LIFT_WAIT_SECONDS", 0.1)
    other = "192.0.2.69" if target.value == IP else "02:57:80:00:17:02"
    if target.kind == "meraki":
        target.device.seen["N_1"] |= {MAC, other}
    block = await target.block()
    await target.ask(other)
    target.device.did.clear()

    await target.db.commit()
    assert await reconcile._begin_pass(target.db, await target.row())  # it is still at work
    await target.work()
    await tasks._run_sweep()
    await tasks._run_lift(target.kind, str(target.id))
    await target.db.commit()
    assert target.device.did == []
    said = (await target.row()).last_block_sync_error
    assert said == "disarm-lift failed: another pass is still at work on this target"
    assert await target.says(block) == [("pushed", None)]
    assert await target.audited(result="error") == []

    await target.settle()
    assert target.device.did != []


@pytest.mark.parametrize("target", ["unifi"], indirect=True)
async def test_a_disarm_waits_longer_than_a_pass(
    target: _Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(reconcile, "_PASS_WAIT_SECONDS", 0.1)
    await target.block()
    await target.disarm()
    assert await reconcile._begin_pass(target.db, await target.row())  # it is still at work
    late = asyncio.create_task(target.work())
    await asyncio.sleep(1.5)
    await target.db.commit()
    await late
    assert target.device.where(target.value) == []
    assert (await target.row()).last_block_sync_error is None


@ONE_PLACE
@pytest.mark.parametrize("then", ["another name", "another block"])
async def test_a_second_pass_waits_for_the_first(target: _Target, then: str) -> None:
    """A push is under way when the name is corrected, or when a second address is blocked
    (#6520). The second pass has to see what the first one put, and where."""
    other = "192.0.2.69" if target.value == IP else "02:57:80:00:17:02"
    in_the_middle, go_on = asyncio.Event(), asyncio.Event()
    name = {"opnsense": "alias_add_address", "paloalto": "register_ip_tag", "unifi": "block_client"}
    write = getattr(target.device, name[target.kind])

    async def slow_write(*args: str) -> None:
        await write(*args)
        if not in_the_middle.is_set():
            in_the_middle.set()
            await go_on.wait()

    setattr(target.device, name[target.kind], slow_write)
    block = await target.ask()
    passes = [asyncio.create_task(tasks._run_one(target.kind, str(target.id)))]
    try:
        await asyncio.wait_for(in_the_middle.wait(), 20)
        if then == "another name":
            await target.arm("blocked")
        else:
            second = await target.ask(other)
        passes.append(asyncio.create_task(tasks._run_one(target.kind, str(target.id))))
        await asyncio.sleep(0.5)
        so_far = list(target.device.did)
    finally:
        go_on.set()
        await asyncio.gather(*passes)
    assert so_far == ["put trial"], "the second pass did not wait"
    assert await target.says(block) == [("pushed", None)]
    if then == "another name":
        assert target.device.where(target.value) == ["blocked"]
        return
    assert await target.says(second) == [("pushed", None)]
    await target.lift(second)
    assert target.device.where(other) == []


@pytest.mark.parametrize("target", list(_KINDS), indirect=True)
async def test_a_pass_that_waited_puts_nothing_on_a_target_that_is_off_by_then(
    target: _Target,
) -> None:
    if target.kind == "meraki":
        target.device.seen["N_1"].add(MAC)
    await target.ask()
    assert await reconcile._begin_pass(target.db, await target.row())  # another one is at work
    late = asyncio.create_task(tasks._run_one(target.kind, str(target.id)))
    await asyncio.sleep(0.5)
    await target.db.execute(
        update(target.model).where(target.model.id == target.id).values(block_sync_enabled=False)
    )
    await target.db.commit()
    await late
    assert target.device.did == []
    assert (await target.row()).last_block_sync_error is None


# ── An entry that was there before the block (#6991) ─────────────────

LISTS = pytest.mark.parametrize("target", ["opnsense", "paloalto"], indirect=True)
OTHER = "192.0.2.69"


@LISTS
@pytest.mark.parametrize("by", ["lift", "expiry", "disarm", "disarm with another name"])
async def test_an_entry_that_was_there_before_the_block_stays(target: _Target, by: str) -> None:
    target.device.held["trial"].add(IP)
    theirs, ours = await target.block(), await target.block(OTHER)
    assert target.device.held["trial"] == {IP, OTHER}
    assert target.device.did.count("put trial") == 1
    for block, older in ((theirs, True), (ours, False)):
        assert await target.says(block) == [("pushed", None)]
        assert [p["there_before"] for p in await target.pushes(block)] == [older]

    if by == "lift":
        await target.lift(theirs)
        await target.lift(ours)
    elif by == "expiry":
        past = datetime.now(UTC) - timedelta(minutes=1)
        await target.db.execute(update(NetworkBlock).values(expires_at=past))
        await target.db.commit()
        await target.settle()
    else:
        await target.disarm("blocked" if by.endswith("name") else None)
        await target.work()
    assert target.device.where(IP) == ["trial"]
    assert target.device.where(OTHER) == []
    for block in (theirs, ours):
        assert await target.says(block) == []


@LISTS
async def test_the_copilot_says_too_that_an_entry_was_there_before(target: _Target) -> None:
    target.device.held["trial"].add(IP)
    for value in (IP, OTHER):
        await target.block(value)
    target.db.expire_all()
    answer = await find_network_blocks(target.db, User(), FindNetworkBlocksArgs())
    said = {b["value"]: [p["there_before"] for p in b["pushes"]] for b in answer["network_blocks"]}
    assert said == {IP: [True], OTHER: [False]}


@LISTS
async def test_an_entry_that_goes_while_the_block_is_in_force_is_put_back_as_ours(
    target: _Target,
) -> None:
    target.device.held["trial"].add(IP)
    block = await target.block()
    target.device.held["trial"].clear()
    await target.settle()
    assert target.device.where(IP) == ["trial"]
    await target.lift(block)
    assert target.device.where(IP) == []


@LISTS
async def test_a_block_that_moves_leaves_the_entries_of_others_in_both_places(
    target: _Target,
) -> None:
    """One of them is in the first alias already, the other one in the second."""
    target.device.held["trial"].add(IP)
    target.device.held["blocked"].add(OTHER)
    blocks = [await target.block(), await target.block(OTHER)]
    await target.arm("blocked")
    await target.settle()
    assert target.device.held["trial"] == {IP}
    assert target.device.held["blocked"] == {IP, OTHER}
    for block in blocks:
        assert await target.says(block) == [("pushed", None)]
        await target.lift(block)
    assert target.device.held["trial"] == {IP}
    assert target.device.held["blocked"] == {OTHER}


@OPNSENSE
async def test_an_entry_that_was_there_before_stays_in_a_renamed_alias(target: _Target) -> None:
    target.device.held["trial"].add(IP)
    block = await target.block()
    target.device.rename("trial", "blocked")
    await target.arm("blocked")
    await target.settle()
    await target.lift(block)
    assert target.device.where(IP) == ["blocked"]


@LISTS
async def test_an_entry_in_the_new_place_stays_when_ours_was_taken_out_by_hand(
    target: _Target,
) -> None:
    """The old alias is still there, so it was not renamed."""
    block = await target.block()
    target.device.held["trial"].discard(IP)
    target.device.held["blocked"].add(IP)
    await target.arm("blocked")
    await target.settle()
    assert await target.says(block) == [("pushed", None)]
    await target.lift(block)
    assert target.device.where(IP) == ["blocked"]


@LISTS
async def test_what_a_pass_that_stopped_half_way_has_put_is_ours(
    target: _Target, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The worker ends after the device has the address and before the pass is written down."""
    with monkeypatch.context() as broken:

        def stop(*args: object, **kwargs: object) -> None:
            raise RuntimeError("the worker was stopped")

        broken.setattr(reconcile, "_confirm", stop)
        block = await target.ask()
        await target.work()
    assert target.device.where(IP) == ["trial"]
    ((state, _error),) = await target.says(block)
    assert state == "pending"

    await target.settle()
    assert await target.says(block) == [("pushed", None)]
    await target.lift(block)
    assert target.device.where(IP) == []


@LISTS
@pytest.mark.parametrize("what", ["lifted", "moved"])
async def test_what_changes_between_the_two_turns_of_a_pass_counts(
    target: _Target, monkeypatch: pytest.MonkeyPatch, what: str
) -> None:
    """A pass writes down what it will put on the device, and starts over. The block is
    lifted in between, or the target gets another name and another pass moves the block,
    and one that was in force before."""
    older = await target.block(OTHER)
    target.device.did.clear()
    note = reconcile._note_first
    between: list[str] = []
    block = await target.ask()

    async def then(*args: Any) -> bool:
        noted = await note(*args)
        if noted and not between:
            between.append(what)
            if what == "lifted":
                await target._call("DELETE", f"/blocks/{block}")
            else:
                await target.arm("blocked")
                await target.work()
        return noted

    monkeypatch.setattr(reconcile, "_note_first", then)
    await target.work()
    assert between == [what]
    if what == "lifted":
        assert target.device.did == []
        return
    for ip, one in ((IP, block), (OTHER, older)):
        assert target.device.where(ip) == ["blocked"]
        await target.lift(one)
        assert target.device.where(ip) == []


@pytest.mark.parametrize("target", ["opnsense"], indirect=True)
async def test_an_address_whose_alias_was_not_loaded_is_ours(target: _Target) -> None:
    target.device.refuses["reload"] = "it said no"
    block = await target.block()
    assert await target.says(block) == [("error", "reconfigure failed: it said no")]
    target.device.refuses.clear()
    await target.settle()
    assert await target.says(block) == [("pushed", None)]
    await target.lift(block)
    assert target.device.where(IP) == []


@LISTS
async def test_a_push_that_an_older_version_could_not_finish_is_ours(target: _Target) -> None:
    """It wrote no place on such a row, and the address can be on the device."""
    block = await target.block()
    await target.write_rows(places=None, last_pushed_at=None, push_status="error")
    await target.settle()
    assert await target.says(block) == [("pushed", None)]
    await target.lift(block)
    assert target.device.where(IP) == []


@LISTS
async def test_two_targets_on_one_device_leave_nothing_behind(target: _Target) -> None:
    """The second one finds the address there, put by the first."""
    first = await target.row()
    secret = "api_secret_encrypted" if target.kind == "opnsense" else "api_key_encrypted"
    second = target.model(
        name="fw1 again",
        ipam_space_id=first.ipam_space_id,
        host=first.host,
        **{secret: getattr(first, secret)},
    )
    target.db.add(second)
    await target.db.commit()
    ids = (target.id, second.id)
    target.id = second.id
    await target.arm("trial")
    block = await target.block()
    assert await target.says(block) == [("pushed", None)] * 2
    assert target.device.did.count("put trial") == 1
    for one in ids:  # one after the other, and the other one goes on in between
        assert target.device.where(IP) == ["trial"]
        target.id = one
        await target.disarm()
        await target.settle()
    assert target.device.where(IP) == []


@LISTS
async def test_the_preview_does_not_take_off_what_was_there_before(target: _Target) -> None:
    target.device.held["trial"].add(IP)
    theirs, ours = await target.block(), await target.block(OTHER)
    for block in (theirs, ours):
        await target._call("DELETE", f"/blocks/{block}")
    path = f"/targets/{target.kind}/{target.id}/reconcile?preview=true"
    assert (await target._call("POST", path))["to_remove"] == [OTHER]


# ── Meraki: the networks where it was put ────────────────────────────


@MERAKI
@pytest.mark.parametrize(
    "now",
    [{"N_1", "N_2"}, {"N_1"}, set()],
    ids=["another one knows it too", "only another one knows it", "none has seen it for a month"],
)
async def test_a_client_is_lifted_in_the_network_where_it_was_blocked(
    target: _Target, now: set[str]
) -> None:
    target.device.seen["N_2"].add(MAC)
    block = await target.block()
    assert target.device.where(MAC) == ["Branch"]
    for network, seen in target.device.seen.items():
        seen.clear()
        if network in now:
            seen.add(MAC)
    await target.lift(block)
    assert target.device.where(MAC) == []
    assert await target.says(block) == []


@MERAKI
async def test_a_disarm_lifts_a_client_that_none_has_seen_for_a_month(target: _Target) -> None:
    target.device.seen["N_2"].add(MAC)
    block = await target.block()
    target.device.seen["N_2"].clear()
    await target.disarm()
    await target.work()
    assert target.device.where(MAC) == []
    assert await target.says(block) == []


@MERAKI
async def test_a_network_that_is_gone_blocks_nobody(target: _Target) -> None:
    target.device.seen["N_2"].add(MAC)
    block = await target.block()
    target.device.gone.add("N_2")
    del target.device.networks["N_2"]
    await target.lift(block)
    assert await target.says(block) == []


@MERAKI
@pytest.mark.parametrize("covered", [True, False], ids=["", "not on the target's list any more"])
@pytest.mark.parametrize("by", ["lift", "disarm"])
async def test_a_client_that_a_network_does_not_find_is_not_called_lifted(
    target: _Target, by: str, covered: bool
) -> None:
    """The network is there and answers 404 for the client. The policy can still be set."""
    target.device.seen["N_2"].add(MAC)
    block = await target.block()
    target.device.gone.add("N_2")
    if not covered:
        target.device.covered = {"N_1"}
    if by == "lift":
        await target.lift(block)
    else:
        await target.disarm()
        await target.work()
    assert target.device.where(MAC) == ["Branch"]
    ((state, error),) = await target.says(block)
    network = "Branch" if covered else "N_2"
    assert state == "error" and error == (
        f"could not be lifted from network {network}: Meraki does not find the client there, "
        "set its policy to Normal in the Meraki dashboard"
    )

    # The network finds it again.
    target.device.gone.clear()
    if by == "disarm":
        await target.arm()
        await target.lift(block)
    else:
        await target.settle()
    assert target.device.where(MAC) == []
    assert await target.says(block) == []


@MERAKI
async def test_a_network_that_refuses_the_lift_is_named(target: _Target) -> None:
    target.device.seen["N_2"].add(MAC)
    block = await target.block()
    target.device.refuses["Branch"] = "HTTP 500"
    await target.lift(block)
    assert await target.says(block) == [
        ("error", "could not be lifted from network Branch: HTTP 500")
    ]
    target.device.refuses.clear()
    await target.settle()
    assert target.device.where(MAC) == [] and await target.says(block) == []


async def _blocked_by_an_older_version(target: _Target, *networks: str) -> str:
    """A client blocked by a version that did not write down where."""
    target.device.seen["N_2"].add(MAC)
    block = await target.block()
    await target.write_rows(places=None)
    for network in networks:
        target.device.seen[network].add(MAC)
    return block


@MERAKI
@pytest.mark.parametrize("by", ["lift", "disarm"])
async def test_an_older_block_is_lifted_in_every_network_that_knows_the_client(
    target: _Target, by: str
) -> None:
    block = await _blocked_by_an_older_version(target, "N_1", "N_2")
    if by == "lift":
        await target.lift(block)
    else:
        await target.disarm()
        await target.work()
    assert target.device.where(MAC) == []
    assert await target.says(block) == []


@MERAKI
@pytest.mark.parametrize("by", ["lift", "disarm"])
async def test_an_older_block_of_a_client_that_none_has_seen_is_not_called_lifted(
    target: _Target, by: str
) -> None:
    block = await _blocked_by_an_older_version(target)
    target.device.seen["N_2"].clear()
    await target.write_rows(**_HOUR)
    await target.settle()
    if by == "lift":
        await target.lift(block)
        await target.settle()
    else:
        await target.disarm()
        await target.work()
    assert target.device.where(MAC) == ["Branch"]
    ((state, error),) = await target.says(block)
    assert state == "error" and "Meraki dashboard" in error

    # It is lifted when it turns up again.
    target.device.seen["N_2"].add(MAC)
    await (target.arm() if by == "disarm" else target.settle())
    await target.work()
    if by == "disarm":
        await target.lift(block)
    assert target.device.where(MAC) == []
    assert await target.says(block) == []


@MERAKI
async def test_an_older_block_stays_on_the_page_while_a_network_cannot_be_asked(
    target: _Target,
) -> None:
    block = await _blocked_by_an_older_version(target, "N_1")
    target.device.refuses["ask N_2"] = "HTTP 500"
    await target.lift(block)
    ((state, error),) = await target.says(block)
    assert state == "error" and "Branch" in error and "HTTP 500" in error
    target.device.refuses.clear()
    await target.settle()
    assert target.device.where(MAC) == [] and await target.says(block) == []


@MERAKI
async def test_a_client_that_was_never_blocked_anywhere_goes_without_an_error(
    target: _Target,
) -> None:
    block = await target.block()
    ((state, error),) = await target.says(block)
    assert state == "error" and "not currently seen" in error
    await target.write_rows(places=None)  # as a version before wrote it
    await target.lift(block)
    assert await target.says(block) == []


# ── Meraki: every network that knows the client (#6992) ──────────────


@MERAKI
async def test_a_client_is_blocked_in_every_network_that_knows_it(target: _Target) -> None:
    target.device.seen = {"N_1": {MAC}, "N_2": {MAC}}
    block = await target.block()
    assert target.device.where(MAC) == ["Branch", "Head office"]
    assert await target.says(block) == [("pushed", None)]
    await target.lift(block)
    assert target.device.where(MAC) == []
    assert await target.says(block) == []
    assert await target.audited() == [
        {"added": [MAC], "removed": []},
        {"added": [], "removed": [MAC]},
    ]


@MERAKI
@pytest.mark.parametrize("answer", ["HTTP 500", "HTTP 403", "HTTP 404"])
async def test_a_network_that_does_not_take_the_block_is_named(
    target: _Target, answer: str
) -> None:
    target.device.seen = {"N_1": {MAC}, "N_2": {MAC}}
    target.device.refuses["N_2"] = answer
    block = await target.block()
    assert target.device.where(MAC) == ["Head office"]
    assert await target.says(block) == [("error", f"not blocked in network Branch: {answer}")]
    assert (await target.row()).last_block_sync_error == "1 push error(s)"

    target.device.refuses.clear()
    await target.settle()
    assert target.device.where(MAC) == ["Branch", "Head office"]
    assert await target.says(block) == [("pushed", None)]


@MERAKI
async def test_a_network_that_cannot_be_asked_is_named_and_asked_once_a_pass(
    target: _Target,
) -> None:
    target.device.seen = {"N_1": {MAC}, "N_2": {MAC}}
    target.device.refuses["ask N_2"] = "it said no"
    block, unseen = await target.ask(), await target.ask("02:57:80:00:17:02")
    target.queued.clear()
    target.device.lists.clear()
    await tasks._run_one("meraki", str(target.id))
    assert target.device.lists.count("N_2") == 1
    assert target.device.where(MAC) == ["Head office"]
    left = "could not ask network Branch: it said no"
    assert await target.says(block) == [("error", left)]
    ((state, error),) = await target.says(unseen)
    assert state == "error" and "not currently seen" in error and left in error

    target.device.refuses.clear()
    await target.settle()
    assert target.device.where(MAC) == ["Branch", "Head office"]
    assert await target.says(block) == [("pushed", None)]


@MERAKI
async def test_a_client_that_turns_up_in_another_network_is_blocked_there_too(
    target: _Target,
) -> None:
    target.device.seen["N_1"].add(MAC)
    block = await target.block()
    target.device.seen["N_2"].add(MAC)
    await target.write_rows(**_HOUR)
    await target.settle()
    assert target.device.where(MAC) == ["Branch", "Head office"]
    assert await target.says(block) == [("pushed", None)]


@MERAKI
async def test_a_client_that_moves_to_another_network_stays_blocked_in_the_first(
    target: _Target,
) -> None:
    target.device.seen["N_1"].add(MAC)
    block = await target.block()
    target.device.seen = {"N_1": set(), "N_2": {MAC}}
    target.device.held["Head office"].clear()  # set to Normal in the dashboard by hand
    await target.write_rows(**_HOUR)
    await target.settle()
    assert target.device.where(MAC) == ["Branch", "Head office"]
    await target.lift(block)
    assert target.device.where(MAC) == []


@MERAKI
async def test_a_client_that_none_has_seen_for_a_month_is_blocked_where_it_was(
    target: _Target,
) -> None:
    target.device.seen["N_2"].add(MAC)
    block = await target.block()
    target.device.seen["N_2"].clear()
    await target.write_rows(**_HOUR)
    await target.settle()
    assert await target.says(block) == [("pushed", None)]

    # The network does not find it any more. The policy can still be set, so it stays on
    # record, and the lift does not call it lifted while the network is there.
    target.device.gone.add("N_2")
    await target.write_rows(**_HOUR)
    await target.settle()
    ((state, error),) = await target.says(block)
    assert state == "error" and "not currently seen" in error
    assert [p["there_before"] for p in await target.pushes(block)] == [False]
    await target.lift(block)
    ((state, error),) = await target.says(block)
    assert state == "error" and "Branch" in error and "Meraki dashboard" in error
    del target.device.networks["N_2"]
    await target.settle()
    assert await target.says(block) == []


@MERAKI
async def test_a_network_that_does_not_find_a_client_is_no_error_while_another_one_blocks_it(
    target: _Target,
) -> None:
    target.device.seen["N_2"].add(MAC)
    block = await target.block()
    target.device.seen = {"N_1": {MAC}, "N_2": set()}
    target.device.gone.add("N_2")
    await target.write_rows(**_HOUR)
    await target.settle()
    assert target.device.where(MAC) == ["Branch", "Head office"]
    assert await target.says(block) == [("pushed", None)]
    target.device.gone.clear()
    await target.lift(block)
    assert target.device.where(MAC) == []
    assert await target.says(block) == []


@MERAKI
async def test_a_network_that_is_not_covered_any_more_gets_the_lift_only(target: _Target) -> None:
    target.device.seen = {"N_1": {MAC}, "N_2": {MAC}}
    block = await target.block()
    target.device.covered = {"N_1"}
    target.device.did.clear()
    await target.write_rows(**_HOUR)
    await target.settle()
    assert target.device.did == ["put Head office"]
    await target.lift(block)
    assert target.device.where(MAC) == []
    assert await target.says(block) == []


@MERAKI
async def test_the_only_network_that_knows_a_client_refuses_it(target: _Target) -> None:
    target.device.seen["N_2"].add(MAC)
    target.device.refuses["N_2"] = "HTTP 403"
    block = await target.block()
    assert await target.says(block) == [("error", "not blocked in network Branch: HTTP 403")]
    target.device.refuses["N_2"] = "HTTP 502"  # no word whether it is blocked
    await target.settle()
    assert await target.audited() == []
    target.device.refuses.clear()
    await target.settle()
    assert await target.audited() == [{"added": [MAC], "removed": []}]


@MERAKI
async def test_a_block_that_went_nowhere_is_lifted_while_a_network_cannot_be_asked(
    target: _Target,
) -> None:
    target.device.refuses["ask N_2"] = "HTTP 403"
    block = await target.block()
    ((state, _error),) = await target.says(block)
    assert state == "error"
    await target.lift(block)
    assert await target.says(block) == []


@MERAKI
async def test_a_network_that_never_took_the_block_does_not_hold_up_the_lift(
    target: _Target,
) -> None:
    """The key may read it and not write it."""
    target.device.seen = {"N_1": {MAC}, "N_2": {MAC}}
    target.device.refuses["N_2"] = "HTTP 403"
    block = await target.block()
    await target.lift(block)
    assert target.device.where(MAC) == []
    assert await target.says(block) == []


@MERAKI
@pytest.mark.parametrize("answer", ["HTTP 502", "it did not answer"])
async def test_a_block_that_may_have_been_taken_is_lifted(target: _Target, answer: str) -> None:
    """The answer was lost, the policy was set."""
    target.device.seen = {"N_1": {MAC}, "N_2": {MAC}}
    write = target.device.set_client_policy

    async def lost(network_id: str, client_id: str, policy: str) -> None:
        await write(network_id, client_id, policy)
        if network_id == "N_2" and policy == "Blocked":
            code = int(answer[5:]) if answer.startswith("HTTP") else None
            raise MerakiClientError(answer, status_code=code)

    target.device.set_client_policy = lost
    block = await target.block()
    assert await target.says(block) == [("error", f"not blocked in network Branch: {answer}")]
    target.device.seen["N_2"].clear()
    await target.lift(block)
    assert target.device.where(MAC) == []
    assert await target.says(block) == []


@MERAKI
async def test_a_half_blocked_client_is_not_written_to_the_audit_log_every_minute(
    target: _Target,
) -> None:
    target.device.seen = {"N_1": {MAC}, "N_2": {MAC}}
    target.device.refuses["N_2"] = "HTTP 403"
    await target.block()
    await target.settle()
    assert await target.audited() == [{"added": [MAC], "removed": []}]
    target.device.refuses.clear()
    await target.settle()
    await target.settle()
    assert await target.audited() == [{"added": [MAC], "removed": []}] * 2


@MERAKI
async def test_an_older_block_goes_into_the_other_networks_too(target: _Target) -> None:
    block = await _blocked_by_an_older_version(target, "N_1", "N_2")
    await target.write_rows(**_HOUR)
    await target.settle()
    assert target.device.where(MAC) == ["Branch", "Head office"]
    for seen in target.device.seen.values():
        seen.clear()
    await target.lift(block)
    assert target.device.where(MAC) == []
    assert await target.says(block) == []


# ── The migration ────────────────────────────────────────────────────


async def test_the_migration_says_where_the_rows_from_before_are(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The alias, tag or site that is set now, which is where a lift looked for them.
    Nothing for Meraki, for a push that never worked, and for a row that has a place."""
    import importlib.util
    from pathlib import Path

    from sqlalchemy import text

    (path,) = (Path(__file__).resolve().parents[1] / "alembic" / "versions").glob(
        "*_block_push_places.py"
    )
    spec = importlib.util.spec_from_file_location("mig6990", path)
    assert spec and spec.loader
    migration = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(migration)

    space = IPSpace(name="s6990", description="")
    db_session.add(space)
    await db_session.flush()
    key = encrypt_str("x")
    base: dict[str, Any] = {"ipam_space_id": space.id}
    targets: dict[str, Any] = {
        "opnsense": OPNsenseRouter(
            name="o", host="h", api_secret_encrypted=key, block_alias_name="blocked", **base
        ),
        "paloalto": PANOSFirewall(
            name="p", host="h", api_key_encrypted=key, block_tag_name="quarantine", **base
        ),
        "unifi": UnifiController(name="u", block_sync_site=" ", **base),
        "meraki": MerakiOrg(name="m", org_id="1", api_key_encrypted=key, **base),
    }
    nameless = OPNsenseRouter(name="n", host="h", api_secret_encrypted=key, **base)
    *blocks, left = [NetworkBlock(kind="ip", value=f"192.0.2.{n}") for n in range(4)]
    db_session.add_all([*targets.values(), *blocks, nameless, left])
    await db_session.flush()
    now = datetime.now(UTC) - timedelta(days=1)
    for kind, one in targets.items():
        for block, more in zip(
            blocks,
            ({"last_pushed_at": now}, {}, {"last_pushed_at": now, "places": ["kept"]}),
            strict=True,
        ):
            db_session.add(
                NetworkBlockPush(block_id=block.id, target_kind=kind, target_id=one.id, **more)
            )
    # Left by a disarm that cleared the name in the same save: it was not lifted then.
    old = NetworkBlockPush(block_id=left.id, target_kind="opnsense", target_id=nameless.id)
    old.last_pushed_at = now
    db_session.add(old)
    await db_session.flush()

    statements: list[str] = []
    monkeypatch.setattr(migration.op, "execute", statements.append)
    migration.upgrade()
    for _ in range(2):  # a second run changes nothing
        for statement in statements:
            await db_session.execute(text(statement))
    rows = (
        await db_session.execute(
            select(NetworkBlockPush.target_kind, NetworkBlock.value, NetworkBlockPush.places)
            .join(NetworkBlock)
            .execution_options(populate_existing=True)
        )
    ).all()
    got = {(kind, value[-1]): places for kind, value, places in rows}
    assert {k: v for k, v in got.items() if k[1] == "0"} == {
        ("opnsense", "0"): ["blocked"],
        ("paloalto", "0"): ["quarantine"],
        ("unifi", "0"): ["default"],
        ("meraki", "0"): None,
    }
    assert {v is None for k, v in got.items() if k[1] == "1"} == {True}
    assert [v for k, v in got.items() if k[1] == "2"] == [["kept"]] * 4
    assert got[("opnsense", "3")] is None  # no alias is set to look in

    # The way back, and forward again.
    column = text(
        "SELECT count(*) FROM information_schema.columns"
        " WHERE table_name = 'network_block_push' AND column_name = 'places'"
    )
    for step, there in ((migration.downgrade, 0), (migration.upgrade, 1)):
        statements.clear()
        step()
        for _ in range(2):
            for statement in statements:
                await db_session.execute(text(statement))
            assert (await db_session.execute(column)).scalar_one() == there
    await db_session.rollback()
