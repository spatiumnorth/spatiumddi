"""A whole SNMP poll against a stand-in agent that answers what real switches
answer: text with NUL bytes (#6988) and a neighbour listed twice (#7000).

The stand-in is a UDP socket on 127.0.0.1 speaking SNMPv2c, so the answers go
through pysnmp's own decoding before the poller sees them.
"""

from __future__ import annotations

import asyncio
import bisect
from collections.abc import AsyncIterator
from typing import Any

import pytest
import pytest_asyncio
from pyasn1.codec.ber import decoder, encoder
from pysnmp.proto import api, rfc1902
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.crypto import encrypt_str
from app.models.ipam import IPAddress, IPBlock, IPSpace, Subnet
from app.models.network import (
    NetworkArpEntry,
    NetworkDevice,
    NetworkFdbEntry,
    NetworkInterface,
    NetworkNeighbour,
)
from app.services.snmp import oids
from app.tasks.snmp_poll import _poll_device_async

_V2C = api.PROTOCOL_MODULES[api.SNMP_VERSION_2C]


def _oid(dotted: str) -> tuple[int, ...]:
    return tuple(int(p) for p in dotted.split("."))


class StandInAgent(asyncio.DatagramProtocol):
    """Answers GET, GETNEXT and GETBULK from ``mib``."""

    def __init__(self, mib: dict[str, Any]) -> None:
        self.load(mib)

    def load(self, mib: dict[str, Any]) -> None:
        self.mib = {_oid(k): v for k, v in mib.items()}
        self.order = sorted(self.mib)

    def connection_made(self, transport: Any) -> None:
        self.transport = transport

    def _next(self, oid: tuple[int, ...]) -> tuple[tuple[int, ...], Any]:
        i = bisect.bisect_right(self.order, oid)
        if i == len(self.order):
            return oid, _V2C.EndOfMibView("")
        return self.order[i], self.mib[self.order[i]]

    def datagram_received(self, data: bytes, addr: Any) -> None:
        req, _ = decoder.decode(data, asn1Spec=_V2C.Message())
        pdu = _V2C.apiMessage.get_pdu(req)
        asked = [tuple(name) for name, _ in _V2C.apiPDU.get_varbinds(pdu)]
        answer: list[tuple[tuple[int, ...], Any]] = []
        if pdu.isSameTypeWith(_V2C.GetRequestPDU()):
            answer = [(o, self.mib.get(o, _V2C.NoSuchInstance(""))) for o in asked]
        else:
            repeat = 1
            if pdu.isSameTypeWith(_V2C.GetBulkRequestPDU()):
                repeat = int(_V2C.apiBulkPDU.get_max_repetitions(pdu))
            for o in asked:
                for _ in range(repeat):
                    o, value = self._next(o)
                    answer.append((o, value))
        rsp = _V2C.apiMessage.get_response(req)
        _V2C.apiPDU.set_varbinds(_V2C.apiMessage.get_pdu(rsp), answer)
        self.transport.sendto(encoder.encode(rsp), addr)


def _s(value: bytes | str) -> rfc1902.OctetString:
    return rfc1902.OctetString(value.encode() if isinstance(value, str) else value)


_i = rfc1902.Integer32

_MAC_A = bytes.fromhex("00005e005301")


def _system(name: bytes = b"sw1") -> dict[str, Any]:
    return {
        oids.OID_SYS_DESCR: _s(b"Dell Networking OS"),
        oids.OID_SYS_OBJECT_ID: rfc1902.ObjectName("1.3.6.1.4.1.6027.1"),
        oids.OID_SYS_NAME: _s(name),
        oids.OID_SYS_UP_TIME: rfc1902.TimeTicks(12345),
    }


def _ports() -> dict[str, Any]:
    mib: dict[str, Any] = {}
    # ifIndex: (ifDescr, ifName, ifAlias)
    ports = {
        1: (b"port one", b"Te 0/1", b""),
        2: ("Büro".encode(), b"Te 0/2", "Büro, 2. OG".encode()),
        # Latin-1 bytes, which are not UTF-8.
        3: (b"Caf\xe9", b"", b"Caf\xe9"),
    }
    for i, (descr, name, alias) in ports.items():
        mib[f"{oids.OID_IF_DESCR}.{i}"] = _s(descr)
        mib[f"{oids.OID_IF_NAME}.{i}"] = _s(name)
        mib[f"{oids.OID_IF_ALIAS}.{i}"] = _s(alias)
        mib[f"{oids.OID_IF_OPER_STATUS}.{i}"] = _i(1)
    return mib


def _neighbour(
    index: tuple[int, int, int],
    *,
    chassis: tuple[int, bytes] = (4, _MAC_A),
    port: tuple[int, bytes] = (5, b"ge-0/0/1"),
    name: bytes = b"peer",
) -> dict[str, Any]:
    ix = ".".join(str(n) for n in index)
    return {
        f"{oids.OID_LLDP_REM_CHASSIS_ID_SUBTYPE}.{ix}": _i(chassis[0]),
        f"{oids.OID_LLDP_REM_CHASSIS_ID}.{ix}": _s(chassis[1]),
        f"{oids.OID_LLDP_REM_PORT_ID_SUBTYPE}.{ix}": _i(port[0]),
        f"{oids.OID_LLDP_REM_PORT_ID}.{ix}": _s(port[1]),
        f"{oids.OID_LLDP_REM_PORT_DESC}.{ix}": _s(b"uplink"),
        f"{oids.OID_LLDP_REM_SYS_NAME}.{ix}": _s(name),
        f"{oids.OID_LLDP_REM_SYS_DESC}.{ix}": _s(b"desc"),
    }


def _tables() -> dict[str, Any]:
    """One ARP entry and one forwarding entry, both on port 1."""
    mac = ".".join(str(b) for b in _MAC_A)
    return {
        f"{oids.OID_IP_NTP_PHYS_ADDRESS}.1.1.4.192.0.2.10": _s(_MAC_A),
        f"{oids.OID_DOT1D_BASE_PORT_IF_INDEX}.1": _i(1),
        f"{oids.OID_DOT1Q_TP_FDB_PORT}.10.{mac}": _i(1),
        f"{oids.OID_DOT1Q_TP_FDB_STATUS}.10.{mac}": _i(3),
    }


@pytest_asyncio.fixture
async def agent() -> AsyncIterator[tuple[StandInAgent, int]]:
    loop = asyncio.get_running_loop()
    transport, protocol = await loop.create_datagram_endpoint(
        lambda: StandInAgent({}), local_addr=("127.0.0.1", 0)
    )
    yield protocol, transport.get_extra_info("sockname")[1]
    transport.close()


async def _device(db: AsyncSession, port: int, **kwargs: Any) -> NetworkDevice:
    space = IPSpace(name="snmp-odd")
    db.add(space)
    await db.flush()
    device = NetworkDevice(
        name="sw1",
        hostname="sw1",
        ip_address="127.0.0.1",
        snmp_port=port,
        snmp_timeout_seconds=3,
        snmp_retries=1,
        community_encrypted=encrypt_str("public"),
        ip_space_id=space.id,
        **kwargs,
    )
    db.add(device)
    await db.commit()
    return device


async def _poll(db: AsyncSession, device: NetworkDevice) -> dict[str, Any]:
    result = await _poll_device_async(str(device.id))
    await db.rollback()
    await db.refresh(device)
    return result


async def _rows(db: AsyncSession, model: Any, *order: Any) -> list[Any]:
    query = select(model).order_by(*order).execution_options(populate_existing=True)
    return list((await db.execute(query)).scalars().all())


async def test_nul_bytes_do_not_end_the_poll(
    db_session: AsyncSession, agent: tuple[StandInAgent, int]
) -> None:
    stand_in, port = agent
    stand_in.load(
        _system(b"sw1\x00\x00")
        | _ports()
        | {
            oids.OID_SYS_DESCR: _s(b"Dell Networking OS\x00"),
            f"{oids.OID_IF_DESCR}.1": _s(b"port one\x00"),
            f"{oids.OID_IF_NAME}.1": _s(b"Te 0/1\x00"),
            f"{oids.OID_IF_NAME}.3": _s(b"\x00\x00"),
            f"{oids.OID_IF_ALIAS}.1": _s(b"\x00\x00"),
            f"{oids.OID_IF_ALIAS}.3": _s(b"Caf\xe9\x00"),
        }
        | _tables()
        | _neighbour((1, 1, 1), port=(5, b"1/25\x00"), name=b"mes\x00\x00\x00")
        | {
            f"{oids.OID_LLDP_REM_PORT_DESC}.1.1.1": _s(b"uplink\x00"),
            f"{oids.OID_LLDP_REM_SYS_DESC}.1.1.1": _s(b"desc\x00\x00"),
        }
        # Desk phones: the chassis id is a network address.
        | _neighbour((1, 2, 1), chassis=(5, b"\x01\x0a\x00\x05\x17"), name=b"phone4")
        | _neighbour(
            (1, 3, 1),
            chassis=(5, b"\x02" + bytes.fromhex("20010db8000000000000000000000023")),
            port=(4, b"\x01\xc0\xa8\x00\x28"),
            name=b"phone6",
        )
        # A binary id keeps its bytes, and an all-NUL one is not dropped.
        | _neighbour((1, 2, 2), port=(7, b"\x00\x05"), name=b"binary")
        | _neighbour((1, 2, 3), port=(7, b"\x00\x00"), name=b"zeros")
    )
    device = await _device(db_session, port)

    result = await _poll(db_session, device)

    assert result["status"] == "success", result
    assert device.last_poll_error is None
    assert (device.sys_name, device.sys_descr) == ("sw1", "Dell Networking OS")
    interfaces = await _rows(db_session, NetworkInterface, NetworkInterface.if_index)
    assert [(i.name, i.alias, i.description) for i in interfaces] == [
        ("Te 0/1", None, "port one"),
        ("Te 0/2", "Büro, 2. OG", "Büro"),
        ("Café", "Café", "Café"),
    ]
    found = {n.remote_sys_name: n for n in await _rows(db_session, NetworkNeighbour)}
    assert found["mes"].remote_port_id == "1/25"
    assert found["mes"].remote_port_desc == "uplink"
    assert found["mes"].remote_sys_desc == "desc"
    assert found["phone4"].remote_chassis_id == "10.0.5.23"
    assert found["phone6"].remote_chassis_id == "2001:db8::23"
    assert found["phone6"].remote_port_id == "192.168.0.40"
    assert found["binary"].remote_port_id == "0005"
    assert found["zeros"].remote_port_id == "0000"
    assert len(await _rows(db_session, NetworkArpEntry)) == 1
    assert len(await _rows(db_session, NetworkFdbEntry)) == 1


async def test_a_neighbour_listed_twice_is_stored_once(
    db_session: AsyncSession, agent: tuple[StandInAgent, int]
) -> None:
    stand_in, port = agent
    stand_in.load(
        _system()
        | _ports()
        | _tables()
        # Under two time marks: the later mark wins.
        | _neighbour((900, 1, 1), name=b"newer")
        | _neighbour((100, 1, 1), name=b"older")
        # Under two running numbers: the higher number wins.
        | _neighbour((100, 2, 1), name=b"first")
        | _neighbour((100, 2, 2), name=b"second")
        # A port with no interface, where the constraint does not bite.
        | _neighbour((100, 40, 1), name=b"gone")
        | _neighbour((200, 40, 1), name=b"unmapped")
        # The same device on another unmapped port is another neighbour.
        | _neighbour((100, 41, 1), name=b"other-port")
    )
    device = await _device(db_session, port)
    wanted = [(1, "newer"), (2, "second"), (40, "unmapped"), (41, "other-port")]

    for _ in range(2):  # the second poll changes nothing
        result = await _poll(db_session, device)
        assert result["status"] == "success", result
        rows = await _rows(db_session, NetworkNeighbour, NetworkNeighbour.local_port_num)
        assert [(n.local_port_num, n.remote_sys_name) for n in rows] == wanted
        assert device.last_poll_neighbour_count == len(wanted)
        assert len(await _rows(db_session, NetworkInterface)) == 3


@pytest.mark.parametrize(
    "broken,step",
    [
        ("network_interface", "interfaces"),
        ("network_arp_entry", "arp"),
        ("network_fdb_entry", "fdb"),
        ("network_neighbour", "lldp"),
    ],
)
async def test_a_table_that_cannot_be_stored_costs_only_its_own_step(
    db_session: AsyncSession,
    agent: tuple[StandInAgent, int],
    broken: str,
    step: str,
) -> None:
    stand_in, port = agent
    stand_in.load(_system() | _ports() | _tables() | _neighbour((1, 1, 1)))
    device = await _device(db_session, port)
    assert (await _poll(db_session, device))["status"] == "success"
    before = device.last_poll_at

    # The database now refuses every write to one table.
    await db_session.execute(
        text(
            "CREATE OR REPLACE FUNCTION refuse_write() RETURNS trigger LANGUAGE plpgsql AS "
            "$$ BEGIN RAISE EXCEPTION 'write refused'; END $$"
        )
    )
    await db_session.execute(
        text(
            f"CREATE TRIGGER refuse_write BEFORE INSERT OR UPDATE ON {broken} "
            "FOR EACH ROW EXECUTE FUNCTION refuse_write()"
        )
    )
    await db_session.commit()
    try:
        stand_in.load(
            _system(b"renamed")
            | _ports()
            | {f"{oids.OID_IF_ALIAS}.2": _s("changed")}
            | _tables()
            | _neighbour((1, 1, 1), name=b"moved")
        )
        result = await _poll(db_session, device)
    finally:
        await db_session.rollback()
        await db_session.execute(text(f"DROP TRIGGER refuse_write ON {broken}"))
        await db_session.commit()
        await db_session.refresh(device)

    assert result["status"] == "partial", result
    assert device.last_poll_status == "partial"
    assert device.last_poll_error is not None
    assert device.last_poll_error.startswith(f"{step}: could not be stored: ")
    assert "write refused" in device.last_poll_error
    assert device.sys_name == "renamed"
    assert device.last_poll_at > before
    assert device.next_poll_at > device.last_poll_at
    # The other steps were stored, and the broken table kept what it had.
    aliases = [
        i.alias for i in await _rows(db_session, NetworkInterface, NetworkInterface.if_index)
    ]
    assert aliases[1] == ("Büro, 2. OG" if step == "interfaces" else "changed")
    [neighbour] = await _rows(db_session, NetworkNeighbour)
    assert neighbour.remote_sys_name == ("peer" if step == "lldp" else "moved")
    assert neighbour.interface_id is not None
    [fdb] = await _rows(db_session, NetworkFdbEntry)
    assert fdb.interface_id is not None
    assert len(await _rows(db_session, NetworkArpEntry)) == 1


async def test_one_address_on_two_interfaces_is_discovered_once(
    db_session: AsyncSession, agent: tuple[StandInAgent, int]
) -> None:
    stand_in, port = agent
    stand_in.load(
        _system()
        | _ports()
        | _tables()
        | {f"{oids.OID_IP_NTP_PHYS_ADDRESS}.2.1.4.192.0.2.10": _s(_MAC_A)}
    )
    device = await _device(db_session, port, auto_create_discovered=True)
    block = IPBlock(space_id=device.ip_space_id, network="192.0.2.0/24", name="b")
    db_session.add(block)
    await db_session.flush()
    db_session.add(
        Subnet(space_id=device.ip_space_id, block_id=block.id, network="192.0.2.0/24", name="s")
    )
    await db_session.commit()

    result = await _poll(db_session, device)

    assert result["status"] == "success", result
    [address] = await _rows(db_session, IPAddress)
    assert str(address.address) == "192.0.2.10"
