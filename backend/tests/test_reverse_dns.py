"""Reverse-DNS (PTR) auto-population (issue #41)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pytest
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import create_access_token, hash_password
from app.models.auth import User
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.services.ipam import reverse_dns
from app.services.ipam.reverse_dns import populate_reverse_dns, short_label

RESOLVERS = ["192.0.2.53"]  # pinned → _build_resolver skips /etc/resolv.conf


async def _make_user(db: AsyncSession) -> tuple[User, str]:
    user = User(
        username=f"u-{uuid.uuid4().hex[:8]}",
        email=f"{uuid.uuid4().hex[:8]}@example.com",
        display_name="Test",
        hashed_password=hash_password("x"),
        is_superadmin=True,
    )
    db.add(user)
    await db.flush()
    return user, create_access_token(str(user.id))


async def _make_subnet(db: AsyncSession, cidr: str = "192.0.2.0/24") -> Subnet:
    space = IPSpace(name=f"rdns-{uuid.uuid4().hex[:6]}", description="")
    db.add(space)
    await db.flush()
    block = IPBlock(space_id=space.id, network=cidr, name="b")
    db.add(block)
    await db.flush()
    subnet = Subnet(space_id=space.id, block_id=block.id, network=cidr, name="s")
    db.add(subnet)
    await db.flush()
    return subnet


# ── Pure helper ────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "fqdn,expected",
    [
        ("server01.corp.example.com.", "server01"),
        ("server01.corp.example.com", "server01"),
        ("host", "host"),
        ("a.b", "a"),
    ],
)
def test_short_label(fqdn: str, expected: str) -> None:
    assert short_label(fqdn) == expected


# ── populate_reverse_dns ────────────────────────────────────────────────


def _fake_ptr(mapping: dict[str, str]):
    async def _resolve(ip: str, resolver: object) -> str | None:  # noqa: ARG001
        return mapping.get(ip)

    return _resolve


async def test_populate_fills_hostname_and_description(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet = await _make_subnet(db_session)
    row = IPAddress(subnet_id=subnet.id, address="192.0.2.10", status="allocated")
    db_session.add(row)
    await db_session.flush()

    monkeypatch.setattr(
        reverse_dns, "resolve_ptr", _fake_ptr({"192.0.2.10": "server01.corp.example.com."})
    )
    counts = await populate_reverse_dns(db_session, resolvers=RESOLVERS)
    await db_session.flush()

    assert counts == {"scanned": 1, "resolved": 1, "updated": 1, "no_ptr": 0}
    await db_session.refresh(row)
    assert row.hostname == "server01"
    assert row.description == "server01.corp.example.com"


async def test_populate_preserves_operator_description(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet = await _make_subnet(db_session)
    row = IPAddress(
        subnet_id=subnet.id, address="192.0.2.11", status="allocated", description="my note"
    )
    db_session.add(row)
    await db_session.flush()

    monkeypatch.setattr(reverse_dns, "resolve_ptr", _fake_ptr({"192.0.2.11": "host.example.com"}))
    await populate_reverse_dns(db_session, resolvers=RESOLVERS)
    await db_session.flush()
    await db_session.refresh(row)
    assert row.hostname == "host"
    assert row.description == "my note"  # not clobbered


async def test_populate_skips_integration_and_lease_and_noncandidate(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet = await _make_subnet(db_session)
    cluster_owned = IPAddress(
        subnet_id=subnet.id,
        address="192.0.2.20",
        status="kubernetes-node",
        kubernetes_cluster_id=None,  # set below
    )
    lease = IPAddress(
        subnet_id=subnet.id, address="192.0.2.21", status="dhcp", auto_from_lease=True
    )
    available = IPAddress(subnet_id=subnet.id, address="192.0.2.22", status="available")
    good = IPAddress(subnet_id=subnet.id, address="192.0.2.23", status="discovered")
    db_session.add_all([cluster_owned, lease, available, good])
    await db_session.flush()

    monkeypatch.setattr(
        reverse_dns,
        "resolve_ptr",
        _fake_ptr(
            {
                "192.0.2.20": "k8s.example.com",
                "192.0.2.21": "lease.example.com",
                "192.0.2.22": "free.example.com",
                "192.0.2.23": "disco.example.com",
            }
        ),
    )
    counts = await populate_reverse_dns(db_session, resolvers=RESOLVERS)
    await db_session.flush()

    # Only the `discovered` row is a candidate (no provenance FK, not a
    # lease, real status). The k8s/lease/available rows are all skipped.
    assert counts["scanned"] == 1
    assert counts["updated"] == 1
    await db_session.refresh(good)
    assert good.hostname == "disco"


async def test_populate_skips_row_with_integration_fk(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A candidate-status row (allocated) that carries an integration
    # provenance FK must be excluded by the FK guard — its hostname is
    # authoritative from the upstream reconciler.
    from app.models.docker import DockerHost

    subnet = await _make_subnet(db_session)
    host = DockerHost(
        name=f"dh-{uuid.uuid4().hex[:6]}",
        endpoint="tcp://1.2.3.4:2375",
        ipam_space_id=subnet.space_id,
    )
    db_session.add(host)
    await db_session.flush()
    row = IPAddress(
        subnet_id=subnet.id,
        address="192.0.2.40",
        status="allocated",
        docker_host_id=host.id,
    )
    db_session.add(row)
    await db_session.flush()

    monkeypatch.setattr(
        reverse_dns, "resolve_ptr", _fake_ptr({"192.0.2.40": "claimed.example.com"})
    )
    counts = await populate_reverse_dns(db_session, resolvers=RESOLVERS)
    await db_session.flush()
    assert counts["scanned"] == 0  # FK guard excluded it from the candidate query
    await db_session.refresh(row)
    assert row.hostname is None


async def test_populate_no_ptr_leaves_row_untouched(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet = await _make_subnet(db_session)
    row = IPAddress(subnet_id=subnet.id, address="192.0.2.30", status="allocated")
    db_session.add(row)
    await db_session.flush()

    monkeypatch.setattr(reverse_dns, "resolve_ptr", _fake_ptr({}))  # NXDOMAIN everywhere
    counts = await populate_reverse_dns(db_session, resolvers=RESOLVERS)
    await db_session.flush()
    assert counts == {"scanned": 1, "resolved": 0, "updated": 0, "no_ptr": 1}
    await db_session.refresh(row)
    assert row.hostname is None


# ── On-demand run endpoint ──────────────────────────────────────────────


async def test_run_endpoint_queues_and_audits(
    client: AsyncClient, db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    from app.models.audit import AuditLog
    from app.tasks import reverse_dns as task_mod

    _, token = await _make_user(db_session)
    await db_session.commit()

    class _Result:
        id = "fake-task-id"

    monkeypatch.setattr(task_mod.sweep_reverse_dns, "delay", lambda *a, **k: _Result())

    r = await client.post(
        "/api/v1/settings/reverse-dns/run", headers={"Authorization": f"Bearer {token}"}
    )
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "queued"
    assert r.json()["task_id"] == "fake-task-id"

    audit = (
        (
            await db_session.execute(
                select(AuditLog).where(AuditLog.resource_display == "reverse-dns-run")
            )
        )
        .scalars()
        .all()
    )
    assert len(audit) == 1


# ── #7170 / #7171 ──────────────────────────────────────────────────────


async def test_populate_names_rows_whose_hostname_is_empty(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A reservation made without a host name stores ``""``: that is no name."""
    subnet = await _make_subnet(db_session)
    rows = [
        IPAddress(subnet_id=subnet.id, address=f"192.0.2.{n}", status=status, hostname=name)
        for n, status, name in (
            (31, "static_dhcp", ""),
            (32, "allocated", "  "),
            (33, "static_dhcp", "kept"),
        )
    ]
    db_session.add_all(rows)
    await db_session.flush()
    monkeypatch.setattr(
        reverse_dns,
        "resolve_ptr",
        _fake_ptr({f"192.0.2.{n}": f"h{n}.example.com" for n in (31, 32, 33)}),
    )

    result = await populate_reverse_dns(db_session, resolvers=RESOLVERS)

    assert result["updated"] == 2
    assert [r.hostname for r in rows] == ["h31", "h32", "kept"]


async def test_populate_folds_a_label_that_is_no_host_name(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    subnet = await _make_subnet(db_session)
    rows = [
        IPAddress(subnet_id=subnet.id, address=f"192.0.2.{n}", status="discovered")
        for n in (41, 42, 43, 44)
    ]
    db_session.add_all(rows)
    await db_session.flush()
    monkeypatch.setattr(
        reverse_dns,
        "resolve_ptr",
        _fake_ptr(
            {
                "192.0.2.41": "web_01.example.com",
                "192.0.2.42": "_lab2.example.com",
                "192.0.2.43": "PC-9.example.com",
                "192.0.2.44": "_.example.com",
            }
        ),
    )

    await populate_reverse_dns(db_session, resolvers=RESOLVERS)

    assert [r.hostname for r in rows] == ["web-01", "lab2", "PC-9", None]
    assert rows[0].description == "web_01.example.com"


async def test_a_stored_name_the_rule_refuses_does_not_block_an_edit(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    """#7171: rows an earlier sweep named ``web_01`` can still be saved."""
    _user, token = await _make_user(db_session)
    headers = {"Authorization": f"Bearer {token}"}
    subnet = await _make_subnet(db_session)
    row = IPAddress(
        subnet_id=subnet.id, address="192.0.2.50", status="discovered", hostname="web_01"
    )
    db_session.add(row)
    await db_session.commit()
    url = f"/api/v1/ipam/addresses/{row.id}"

    r = await client.put(
        url, headers=headers, json={"hostname": "web_01", "description": "front desk"}
    )
    assert r.status_code == 200, r.text
    assert (r.json()["hostname"], r.json()["description"]) == ("web_01", "front desk")

    # A changed name is still judged, in the same shape as before.
    r = await client.put(url, headers=headers, json={"hostname": "web_02"})
    assert r.status_code == 422, r.text
    assert r.json()["detail"][0]["loc"] == ["body", "hostname"]
    assert "not a valid host label" in r.json()["detail"][0]["msg"]


async def test_empty_names_do_not_crowd_out_a_discovered_address(
    db_session: AsyncSession, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Older reservations with an empty name and no PTR fill no round (#7170)."""
    monkeypatch.setattr(reverse_dns, "resolve_ptr", _fake_ptr({"192.0.2.9": "newer.example.com"}))
    subnet = await _make_subnet(db_session)
    now = datetime.now(UTC)
    for n in range(1, 4):
        db_session.add(
            IPAddress(
                subnet_id=subnet.id,
                address=f"192.0.2.{n}",
                status="static_dhcp",
                hostname="",
                created_at=now - timedelta(days=2),
            )
        )
    newer = IPAddress(subnet_id=subnet.id, address="192.0.2.9", status="discovered", created_at=now)
    db_session.add(newer)
    await db_session.commit()
    await populate_reverse_dns(db_session, resolvers=RESOLVERS, limit=3)
    await db_session.flush()
    await db_session.refresh(newer)
    assert newer.hostname == "newer"
