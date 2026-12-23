"""NetID/DevAddr math + registry invariants — issue #4747 Phase 1.

:func:`netid_prefix_range` is the one place the Type-to-bit-widths table
(``app.models.lorawan.LORAWAN_NETID_TYPE_BITS``) turns into an actual
32-bit DevAddr range. Every other caller — the API's 422 on an
out-of-range block and the conformity check — goes through this function rather than re-deriving the
arithmetic, so the three can never disagree with each other.

See ``app.models.lorawan`` for the specification citation and the
worked table.
"""

from __future__ import annotations

import uuid

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.ipam import IPAddress
from app.models.lorawan import (
    LORAWAN_NETID_TYPE_BITS,
    LoRaWANDevAddrBlock,
    LoRaWANGateway,
    LoRaWANNetID,
)


class GatewayEUIConflict(Exception):
    """A gateway EUI is already registered to another row.

    Carries the conflicting gateway's identity, the same shape as
    BACnet's ``DeviceInstanceConflict`` — "who already holds this EUI"
    is the fact that resolves the collision.
    """

    def __init__(self, *, gateway_eui: str, existing_id: uuid.UUID, existing_name: str) -> None:
        self.gateway_eui = gateway_eui
        self.existing_id = existing_id
        self.existing_name = existing_name
        label = existing_name.strip() if existing_name else ""
        super().__init__(
            f"LoRaWAN gateway EUI {gateway_eui} is already used by {label or existing_id}"
        )


_GATEWAY_EUI_HEX_CHARS = 16


def normalize_eui(raw: str) -> str:
    """Strip ``:``/``-`` separators and lower-case to 16 hex characters."""
    cleaned = raw.replace(":", "").replace("-", "").strip().lower()
    if len(cleaned) != _GATEWAY_EUI_HEX_CHARS or any(c not in "0123456789abcdef" for c in cleaned):
        raise ValueError(
            f"gateway_eui must be {_GATEWAY_EUI_HEX_CHARS} hex characters (EUI-64), got {raw!r}"
        )
    return cleaned


def eui_search_needle(q: str) -> str | None:
    """A typed EUI fragment as stored (no separators, lower case), else None."""
    cleaned = q.replace(":", "").replace("-", "").strip().lower()
    if cleaned and all(c in "0123456789abcdef" for c in cleaned):
        return cleaned
    return None


def netid_type_from_value(netid_value: int) -> int:
    """The Type (0-7) encoded in a 24-bit NetID's top 3 bits."""
    return (netid_value >> 21) & 0x7


# Bits of a 24-bit NetID between the Type and the ID field (TS002 section
# 14, Table 1): 15 for Types 0 and 1 (6-bit ID), 12 for Type 2 (9-bit ID),
# none for Types 3-7 (21-bit ID). They must be zero.
_NETID_ID_BITS: dict[int, int] = {0: 6, 1: 6, 2: 9, 3: 21, 4: 21, 5: 21, 6: 21, 7: 21}

# Serialises DevAddr block writes install-wide: the overlap check reads
# every block, so two concurrent writers would otherwise both pass it.
_BLOCK_WRITE_LOCK_KEY = 0x4C6F5261  # "LoRa"


def netid_rfu_bits_set(netid_value: int) -> bool:
    """True when the RFU bits between a NetID's Type and ID field are non-zero."""
    id_bits = _NETID_ID_BITS[netid_type_from_value(netid_value)]
    return (netid_value & ((1 << 21) - 1)) >> id_bits != 0


async def lock_block_writes(db: AsyncSession) -> None:
    """Take the transaction-scoped install-wide DevAddr block write lock."""
    await db.execute(select(func.pg_advisory_xact_lock(_BLOCK_WRITE_LOCK_KEY)))


def netid_prefix_range(netid_value: int) -> tuple[int, int]:
    """The inclusive ``(start, end)`` 32-bit DevAddr range this NetID owns.

    Combines the Type's fixed DevAddr prefix (``Type`` one-bits then a
    zero) with the NwkID — the low ``N`` bits of ``netid_value``, where
    ``N`` is the Type's NwkID length — to get the fixed high bits every
    DevAddr under this NetID must carry. The low ``NwkAddr`` bits are
    free, which is exactly the DevAddr block an operator then carves up.
    """
    netid_type = netid_type_from_value(netid_value)
    prefix_len, nwkid_len, nwkaddr_len = LORAWAN_NETID_TYPE_BITS[netid_type]

    # Type i's prefix is i one-bits followed by a zero, as a
    # (i+1)-bit value: value = 2^(i+1) - 2.
    prefix_value = (1 << (netid_type + 1)) - 2
    nwkid = netid_value & ((1 << nwkid_len) - 1)

    high_bits = (prefix_value << (nwkid_len + nwkaddr_len)) | (nwkid << nwkaddr_len)
    start = high_bits
    end = high_bits | ((1 << nwkaddr_len) - 1)
    return start, end


async def assert_eui_available(
    db: AsyncSession,
    gateway_eui: str,
    *,
    exclude_id: uuid.UUID | None = None,
) -> None:
    """Raise :class:`GatewayEUIConflict` when ``gateway_eui`` is taken.

    Check-then-act against a uniquely-indexed column, racy by
    construction under concurrent creates — the database constraint is
    the real guard, re-mapped to the same 409 by the caller. This
    exists to make the common case name the conflicting gateway.
    """
    stmt = select(LoRaWANGateway.id, LoRaWANGateway.name).where(
        LoRaWANGateway.gateway_eui == gateway_eui
    )
    if exclude_id is not None:
        stmt = stmt.where(LoRaWANGateway.id != exclude_id)
    row = (await db.execute(stmt.limit(1))).first()
    if row is None:
        return
    raise GatewayEUIConflict(
        gateway_eui=gateway_eui, existing_id=row[0], existing_name=row[1] or ""
    )


async def sync_subnet_id(db: AsyncSession, gateway: LoRaWANGateway) -> uuid.UUID | None:
    """Point ``gateway.subnet_id`` at its IPAM address's current subnet.

    Call on create and on any update that changes ``ip_address_id``.
    Mutates in place; the caller owns flush/commit. Mirrors
    ``app.services.bacnet.registry.sync_subnet_id``.
    """
    if gateway.ip_address_id is None:
        gateway.subnet_id = None
        return None
    subnet_id = (
        await db.execute(select(IPAddress.subnet_id).where(IPAddress.id == gateway.ip_address_id))
    ).scalar_one_or_none()
    gateway.subnet_id = subnet_id
    return subnet_id


async def find_overlapping_block(
    db: AsyncSession,
    start_devaddr: int,
    end_devaddr: int,
    *,
    exclude_id: uuid.UUID | None = None,
) -> LoRaWANDevAddrBlock | None:
    """The first existing block, under ANY NetID, whose range overlaps.

    Two ranges ``[a, b]`` and ``[c, d]`` overlap iff ``a <= d and c <= b``.
    Deliberately install-wide rather than per-NetID: a DevAddr is one
    32-bit value on the air, and two NetIDs whose Type-derived prefixes
    differ cannot collide, but two NetIDs of the same Type whose ID
    fields differ only above the NwkID's width (TS002 uses only the low
    NwkID-length bits) map to the same DevAddr range.
    """
    stmt = select(LoRaWANDevAddrBlock).where(
        LoRaWANDevAddrBlock.start_devaddr <= end_devaddr,
        LoRaWANDevAddrBlock.end_devaddr >= start_devaddr,
    )
    if exclude_id is not None:
        stmt = stmt.where(LoRaWANDevAddrBlock.id != exclude_id)
    return (await db.execute(stmt.limit(1))).scalars().first()


async def get_netid_or_none(db: AsyncSession, netid_id: uuid.UUID) -> LoRaWANNetID | None:
    return await db.get(LoRaWANNetID, netid_id)


__all__ = [
    "GatewayEUIConflict",
    "assert_eui_available",
    "eui_search_needle",
    "find_overlapping_block",
    "get_netid_or_none",
    "lock_block_writes",
    "netid_rfu_bits_set",
    "netid_prefix_range",
    "netid_type_from_value",
    "normalize_eui",
    "sync_subnet_id",
]
