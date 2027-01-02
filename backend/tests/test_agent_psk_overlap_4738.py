"""Changing an agent pre-shared key without stranding agents (#4738).

The property under test: while an overlap is open an agent with the previous
key can still register, the operator can see which agents have moved, and the
overlap does not end under an agent that has not unless forced. Without an
overlap a changed key stops the old one at once.
"""

from __future__ import annotations

import json
import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, generate_api_token, hash_password
from app.models.agent_psk import AgentPskOverlap
from app.models.audit import AuditLog
from app.models.auth import APIToken, User
from app.services import agent_psk
from app.services.ai.tools import auth_grants as ag
from app.services.backup.restore import _close_restored_key_overlaps

_PW = "Rotate-pw-1!"
_OLD = "old-key-0123456789abcdef"
_NEW = "new-key-fedcba9876543210"
_ROTATION = "/api/v1/admin/agent-keys/rotation"
_KINDS = {
    "dns": ("/api/v1/dns/agents", "X-DNS-Agent-Key", "DNS_AGENT_KEY"),
    "dhcp": ("/api/v1/dhcp/agents", "X-DHCP-Agent-Key", "DHCP_AGENT_KEY"),
    "lg": ("/api/v1/looking-glass/agents", "X-LG-Agent-Key", "LG_AGENT_KEY"),
}


@pytest.fixture(autouse=True)
def _env(monkeypatch: pytest.MonkeyPatch) -> None:
    import app.api.stepup as stepup

    async def _blocked(_user_id: object) -> bool:
        return False

    async def _claim(_user_id: object) -> str | None:
        return "claim"

    async def _settle(_user_id: object, _claim_id: str, *, wrong: bool) -> None:
        return None

    monkeypatch.setattr(stepup, "stepup_password_blocked", _blocked)
    monkeypatch.setattr(stepup, "claim_stepup_attempt", _claim)
    monkeypatch.setattr(stepup, "settle_stepup_attempt", _settle)
    for _path, _header, var in _KINDS.values():
        monkeypatch.setenv(var, _OLD)


async def _user(db: AsyncSession, *, superadmin: bool = True) -> tuple[User, dict[str, str]]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:6]}",
        email=f"{uuid.uuid4().hex[:6]}@example.test",
        display_name="rotator",
        hashed_password=hash_password(_PW),
        auth_source="local",
        is_superadmin=superadmin,
        force_password_change=False,
    )
    user.groups = []
    db.add(user)
    await db.commit()
    return user, {"Authorization": f"Bearer {create_access_token(str(user.id))}"}


class _Agent:
    def __init__(self, client: AsyncClient, kind: str, name: str) -> None:
        self.client = client
        self.path, self.header, _ = _KINDS[kind]
        self.name = name
        self.agent_id = str(uuid.uuid4())
        self.token = ""

    async def register(self, key: str) -> int:
        body = {"hostname": self.name, "fingerprint": "f", "agent_id": self.agent_id}
        resp = await self.client.post(
            f"{self.path}/register", json=body, headers={self.header: key}
        )
        if resp.status_code == 200:
            self.token = resp.json()["agent_token"]
        return resp.status_code

    async def heartbeat(self, key: str | None) -> None:
        headers = {"Authorization": f"Bearer {self.token}"}
        if key is not None:
            headers[agent_psk.AGENT_KEY_ID_HEADER] = agent_psk.key_id(key)
        resp = await self.client.post(f"{self.path}/heartbeat", json={}, headers=headers)
        assert resp.status_code == 200, resp.text


async def _status(client: AsyncClient, auth: dict[str, str], kind: str) -> dict:
    resp = await client.get(_ROTATION, headers=auth)
    assert resp.status_code == 200, resp.text
    return next(k for k in resp.json()["kinds"] if k["kind"] == kind)


def _states(status: dict) -> dict[str, str]:
    return {a["name"]: a["key_state"] for a in status["agents"]}


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["dns", "dhcp", "lg"])
async def test_overlap_accepts_both_keys_until_every_agent_has_moved(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    _, auth = await _user(db_session)
    moved, offline = _Agent(client, kind, "a-moved"), _Agent(client, kind, "b-offline")
    assert await moved.register(_OLD) == 200
    assert await offline.register(_OLD) == 200

    resp = await client.post(f"{_ROTATION}/{kind}", json={"password": _PW}, headers=auth)
    assert resp.status_code == 200, resp.text
    assert resp.json()["overlap_open"] is True
    assert resp.json()["key_changed"] is False

    monkeypatch.setenv(_KINDS[kind][2], _NEW)
    # Both keys register; anything else does not.
    assert await offline.register(_OLD) == 200
    assert await moved.register("not-a-key") == 401
    status = await _status(client, auth, kind)
    assert status["key_changed"] is True
    assert _states(status) == {"a-moved": "previous", "b-offline": "previous"}

    # A registered agent that was given the new key says so on its heartbeat,
    # without registering again.
    await moved.heartbeat(_NEW)
    assert _states(await _status(client, auth, kind)) == {
        "a-moved": "current",
        "b-offline": "previous",
    }

    end = f"{_ROTATION}/{kind}/end"
    resp = await client.post(end, json={"password": _PW}, headers=auth)
    assert resp.status_code == 409, resp.text
    assert "b-offline" in resp.json()["detail"]
    assert "a-moved" not in resp.json()["detail"]
    assert await offline.register(_OLD) == 200

    assert await offline.register(_NEW) == 200
    resp = await client.post(end, json={"password": _PW}, headers=auth)
    assert resp.status_code == 200, resp.text
    assert resp.json()["overlap_open"] is False
    assert await offline.register(_OLD) == 401
    assert await offline.register(_NEW) == 200


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["dns", "dhcp", "lg"])
async def test_without_an_overlap_a_changed_key_stops_the_old_one(
    client: AsyncClient,
    db_session: AsyncSession,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
) -> None:
    agent = _Agent(client, kind, "a")
    assert await agent.register(_OLD) == 200
    monkeypatch.setenv(_KINDS[kind][2], _NEW)
    assert await agent.register(_OLD) == 401
    assert await agent.register(_NEW) == 200


@pytest.mark.asyncio
async def test_forced_end_leaves_the_named_agents_behind(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, auth = await _user(db_session)
    agent = _Agent(client, "dns", "stuck")
    assert await agent.register(_OLD) == 200
    await client.post(f"{_ROTATION}/dns", json={"password": _PW}, headers=auth)
    monkeypatch.setenv("DNS_AGENT_KEY", _NEW)

    resp = await client.post(
        f"{_ROTATION}/dns/end", json={"password": _PW, "force": True}, headers=auth
    )
    assert resp.status_code == 200, resp.text
    assert _states(resp.json()) == {"stuck": "other"}
    assert await agent.register(_OLD) == 401
    # A registered agent keeps working on its own token.
    await agent.heartbeat(None)

    rows = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.action.like("agent_key_overlap_%"))
            )
        )
        .scalars()
        .all()
    )
    ended = next(r for r in rows if r.action == "agent_key_overlap_ended")
    assert ended.new_value == {"kind": "dns", "forced": True, "agents_left_behind": ["stuck"]}
    recorded = json.dumps([r.new_value for r in rows])
    for key in (_OLD, _NEW):
        for secret in (key, agent_psk.key_hash(key), agent_psk.key_id(key)):
            assert secret not in recorded


@pytest.mark.asyncio
async def test_a_replica_still_on_the_previous_key_does_not_end_the_change_blind(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mid-rollout: one api process has the new key, another does not yet."""
    _, auth = await _user(db_session)
    agent = _Agent(client, "dns", "behind")
    assert await agent.register(_OLD) == 200
    await client.post(f"{_ROTATION}/dns", json={"password": _PW}, headers=auth)

    # A restarted replica starts up with the new key.
    monkeypatch.setenv("DNS_AGENT_KEY", _NEW)
    await agent_psk.note_configured_keys(db_session)
    await db_session.commit()

    # The request lands on a replica that still has the previous one.
    monkeypatch.setenv("DNS_AGENT_KEY", _OLD)
    status = await _status(client, auth, "dns")
    assert status["key_changed"] is True
    assert _states(status) == {"behind": "previous"}
    resp = await client.post(f"{_ROTATION}/dns/end", json={"password": _PW}, headers=auth)
    assert resp.status_code == 409, resp.text
    assert "behind" in resp.json()["detail"]

    await agent.heartbeat(_NEW)
    resp = await client.post(f"{_ROTATION}/dns/end", json={"password": _PW}, headers=auth)
    assert resp.status_code == 200, resp.text


@pytest.mark.asyncio
async def test_an_agent_that_never_reported_blocks_the_end(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A row from before the upgrade, or an older agent, is not assumed moved."""
    from app.models.dns import DNSServer

    _, auth = await _user(db_session)
    agent = _Agent(client, "dns", "quiet")
    assert await agent.register(_OLD) == 200
    row = (await db_session.execute(select(DNSServer))).scalar_one()
    row.agent_key_id = None
    await db_session.commit()

    await client.post(f"{_ROTATION}/dns", json={"password": _PW}, headers=auth)
    monkeypatch.setenv("DNS_AGENT_KEY", _NEW)
    # An older agent's heartbeat carries no fingerprint.
    await agent.heartbeat(None)
    assert _states(await _status(client, auth, "dns")) == {"quiet": "unknown"}
    resp = await client.post(f"{_ROTATION}/dns/end", json={"password": _PW}, headers=auth)
    assert resp.status_code == 409, resp.text


@pytest.mark.asyncio
async def test_an_overlap_can_be_cancelled_before_the_key_changes(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    _, auth = await _user(db_session)
    assert await _Agent(client, "dns", "a").register(_OLD) == 200
    url = f"{_ROTATION}/dns"
    assert (await client.post(url, json={"password": _PW}, headers=auth)).status_code == 200
    again = await client.post(url, json={"password": _PW}, headers=auth)
    assert again.status_code == 409, again.text
    resp = await client.post(f"{url}/end", json={"password": _PW}, headers=auth)
    assert resp.status_code == 200, resp.text
    resp = await client.post(f"{url}/end", json={"password": _PW}, headers=auth)
    assert resp.status_code == 409, resp.text


@pytest.mark.asyncio
async def test_only_a_stepped_up_superadmin_session_changes_an_overlap(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin, auth = await _user(db_session)
    _, plain = await _user(db_session, superadmin=False)
    url = f"{_ROTATION}/dns"
    assert (await client.get(_ROTATION, headers=plain)).status_code == 403
    assert (await client.post(url, json={"password": _PW}, headers=plain)).status_code == 403
    assert (await client.post(url, json={"password": "wrong"}, headers=auth)).status_code == 403
    assert (await client.post(url, json={}, headers=auth)).status_code in (403, 422)

    raw, _prefix, digest = generate_api_token()
    db_session.add(
        APIToken(
            name="t",
            token_hash=digest,
            prefix=raw[:10],
            scope="user",
            scopes=[],
            user_id=admin.id,
            created_by_user_id=admin.id,
            is_active=True,
        )
    )
    await db_session.commit()
    resp = await client.post(
        url, json={"password": _PW}, headers={"Authorization": f"Bearer {raw}"}
    )
    assert resp.status_code == 403, resp.text
    assert await db_session.get(AgentPskOverlap, "dns") is None

    monkeypatch.setenv("DNS_AGENT_KEY", "")
    resp = await client.post(url, json={"password": _PW}, headers=auth)
    assert resp.status_code == 409, resp.text


@pytest.mark.asyncio
async def test_no_response_carries_a_key_or_its_digest(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    admin, auth = await _user(db_session)
    assert await _Agent(client, "dhcp", "a").register(_OLD) == 200
    opened = await client.post(f"{_ROTATION}/dhcp", json={"password": _PW}, headers=auth)
    monkeypatch.setenv("DHCP_AGENT_KEY", _NEW)
    listed = await client.get(_ROTATION, headers=auth)
    tool = await ag.find_agent_key_rotation(db_session, admin, ag.FindAgentKeyRotationArgs())
    text = opened.text + listed.text + json.dumps(tool)
    for key in (_OLD, _NEW):
        for secret in (key, agent_psk.key_hash(key), agent_psk.key_id(key)):
            assert secret not in text
    dhcp = next(k for k in tool if k["kind"] == "dhcp")
    assert dhcp["overlap_open"] is True
    assert dhcp["agents"] == [{"name": "a", "key_state": "previous"}]

    other, _ = await _user(db_session, superadmin=False)
    refused = await ag.find_agent_key_rotation(db_session, other, ag.FindAgentKeyRotationArgs())
    assert "error" in refused[0]


@pytest.mark.asyncio
async def test_a_restore_closes_open_overlaps(db_session: AsyncSession) -> None:
    await agent_psk.open_overlap(db_session, "dns", "someone")
    await db_session.commit()
    url = db_session.bind.url.render_as_string(hide_password=False)  # type: ignore[union-attr]
    await _close_restored_key_overlaps(url)
    db_session.expire_all()
    assert await db_session.get(AgentPskOverlap, "dns") is None


def test_the_agents_compute_the_same_fingerprint() -> None:
    """Each agent package mirrors ``agent_psk.key_id``; a drift would show
    every agent as not moved."""
    import pathlib

    root = pathlib.Path(__file__).resolve().parents[2] / "agent"
    if not root.is_dir():
        pytest.skip("agent sources are not mounted")
    for pkg in (
        "dns/spatium_dns_agent",
        "dhcp/spatium_dhcp_agent",
        "looking-glass/spatium_lg_agent",
    ):
        scope: dict[str, object] = {}
        exec((root / pkg / "key_id.py").read_text(), scope)  # noqa: S102
        assert scope["AGENT_KEY_ID_HEADER"] == agent_psk.AGENT_KEY_ID_HEADER
        assert scope["key_id"](_OLD) == agent_psk.key_id(_OLD)  # type: ignore[operator]
