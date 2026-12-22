"""LoRaWAN registry — gateways, NetID and DevAddr blocks (#4747, part of #543).

LoRaWAN is the largest LoRa family in deployment (~125M devices, mostly
smart metering / buildings / cities — LoRa Alliance). A LoRaWAN gateway is an ordinary
IP host with a backhaul subnet, a DHCP reservation and a DNS name — the
IP side is exactly what SpatiumDDI already tracks. The address-planning
side is a 24-bit NetID handed out by the LoRa Alliance, split by the
operator into DevAddr blocks per tenant or region.

**NetID / DevAddr encoding**, per the LoRa Alliance LoRaWAN Backend
Interfaces specification, section 14 "DevAddr Assignment" (Table 1
"NetID Types", Table 2 "DevAddr format based on the NetID Type"), with
the Table 2 NwkID lengths for Types 3 and 4 as changed by the
LoRa Alliance change request "Fix the length of NwkId for Type 3 and
Type 4 NetIDs" (Backend Interfaces 1.0 CR, 22 May 2017), which
aligned the spec with the deployed allocation spreadsheet; cross-checked
against The Things Stack pkg/types/devaddr.go (NwkAddr bits 25, 24, 20,
17, 15, 13, 10, 7):

A NetID is 24 bits. Its top 3 bits are a "Type" (0-7) that fixes three
things: the DevAddr's leading prefix (``Type`` ones followed by a
zero, so Type *i* has an ``(i+1)``-bit prefix), how many of the NetID's
own low bits become the DevAddr's NwkID field, and how many bits are
left in the DevAddr for the NwkAddr. All three always sum to 32:

====  ============  ===========  ============  ============
Type  prefix (bin)   prefix len   NwkID len      NwkAddr len
====  ============  ===========  ============  ============
0     0              1            6              25
1     10             2            6              24
2     110            3            9              20
3     1110           4            11             17
4     11110          5            12             15
5     111110         6            13             13
6     1111110        7            15             10
7     11111110       8            17             7
====  ============  ===========  ============  ============

Table 1 of the same section fixes the NetID layout: Types 0 and 1 have
a 6-bit ID field, Type 2 a 9-bit one and Types 3-7 a 21-bit one; any
unused bits between the Type and the ID are RFU and set to zero.
NetIDs 0x000000 and 0x000001 are reserved for experimental and
non-roaming networks and need no Alliance allocation.

The NwkID is the low ``N`` bits of the 24-bit NetID value (the spec's
"LSB of ID field of the NetID"; the Type occupies the top 3 bits and
"NwkID is set to the predefined number of LSB of ID field of the
NetID"; Types 3-7 have a longer ID than NwkID, so several NetIDs share
one NwkID). Combining the
Type's fixed prefix with that NwkID yields the DevAddr *range* every
device registered against this NetID must fall inside — the "NetID
prefix" a DevAddr block is checked against below.

This module stores gateways and address-planning rows only: no device
rows (DevEUI / JoinEUI / activation), which the issue explicitly defers
to its own phase pending a scale review (a metering fleet can be
millions of rows). No root keys (AppKey / NwkKey) or session keys are
ever stored here — the network server or join server holds those, and
there is deliberately no field for them.

FK semantics:

* ``LoRaWANGateway.ip_address_id`` — nullable, ``ON DELETE SET NULL``.
  A gateway is a physical box that can be adopted into the registry
  before (or after) its IPAM address exists, and the
  ``lorawan_gateway_no_address`` conformity check depends on this being
  reachable as a real, visible state rather than refused at the
  database layer.
* ``LoRaWANDevAddrBlock.netid_id`` — ``ON DELETE CASCADE``. A DevAddr
  block is meaningless without the NetID it was carved from, the same
  relationship an IPAM subnet has to its parent block.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin

# NetID is 24 bits (0 .. 2^24 - 1).
LORAWAN_NETID_MIN: int = 0
LORAWAN_NETID_MAX: int = (1 << 24) - 1

# DevAddr is 32 bits (0 .. 2^32 - 1).
LORAWAN_DEVADDR_MIN: int = 0
LORAWAN_DEVADDR_MAX: int = (1 << 32) - 1

LORAWAN_NETID_TYPE_MIN: int = 0
LORAWAN_NETID_TYPE_MAX: int = 7

# The table above: (prefix_len, nwkid_len, nwkaddr_len) per NetID Type.
# Indexed by type (0-7). Kept here, next to the column it validates,
# rather than only in the service layer, so the CHECK constraint and
# the Python-side range math can never drift apart.
LORAWAN_NETID_TYPE_BITS: dict[int, tuple[int, int, int]] = {
    0: (1, 6, 25),
    1: (2, 6, 24),
    2: (3, 9, 20),
    3: (4, 11, 17),
    4: (5, 12, 15),
    5: (6, 13, 13),
    6: (7, 15, 10),
    7: (8, 17, 7),
}

# How a row got here. ``import`` is the CSV ingest of an estate's gateway
# inventory (``app.services.lorawan.importer``). The column is a plain
# string, so a mirror (#4748) can add its own value without a migration.
LORAWAN_GATEWAY_SOURCES: frozenset[str] = frozenset({"manual", "import"})

# ISM bands LoRaWAN Regional Parameters defines. Advisory metadata only
# — nothing here renders a channel plan or talks to a gateway.
LORAWAN_CHANNEL_PLANS: frozenset[str] = frozenset(
    {
        "EU868",
        "US915",
        "CN470",
        "AU915",
        "AS923",
        # The four AS923 frequency-offset groups; plain "AS923" stays for a
        # gateway whose group nobody recorded.
        "AS923-1",
        "AS923-2",
        "AS923-3",
        "AS923-4",
        "KR920",
        "IN865",
        "RU864",
        "EU433",
        "other",
    }
)

# The LoRaWAN gateway-to-NS reference UDP port (Semtech packet
# forwarder convention). Advisory default; stored per-gateway because
# some deployments move it.
LORAWAN_DEFAULT_PORT: int = 1700


class LoRaWANNetID(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One 24-bit LoRaWAN NetID assigned to this operator.

    ``netid_type`` is redundant with ``netid_value``'s own top 3 bits
    (the same denormalization convention as ``BACnetDevice.subnet_id``)
    — stored and constrained to match so every reader can filter/index
    on it without re-deriving it, while the CHECK constraint guarantees
    it never drifts from the value it is derived from.
    """

    __tablename__ = "lorawan_netid"
    __table_args__ = (
        UniqueConstraint("netid_value", name="uq_lorawan_netid_value"),
        CheckConstraint(
            f"netid_value >= {LORAWAN_NETID_MIN} AND netid_value <= {LORAWAN_NETID_MAX}",
            name="ck_lorawan_netid_value_range",
        ),
        CheckConstraint(
            f"netid_type >= {LORAWAN_NETID_TYPE_MIN} AND netid_type <= {LORAWAN_NETID_TYPE_MAX}",
            name="ck_lorawan_netid_type_range",
        ),
        CheckConstraint(
            "netid_type = (netid_value >> 21) & 7",
            name="ck_lorawan_netid_type_matches_value",
        ),
        Index("ix_lorawan_netid_type", "netid_type"),
    )

    netid_value: Mapped[int] = mapped_column(Integer, nullable=False)
    netid_type: Mapped[int] = mapped_column(Integer, nullable=False)

    # True when the operator declares this a public network, i.e. one
    # whose NetID is meant to be Alliance-allocated rather than a
    # private or experimental one. Drives the
    # ``lorawan_public_netid_reserved`` conformity check.
    is_public: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )

    name: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")

    tags: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    custom_fields: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )


class LoRaWANDevAddrBlock(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """A DevAddr sub-range carved out of a NetID's address space.

    ``start_devaddr`` / ``end_devaddr`` are inclusive 32-bit bounds
    (stored as ``BigInteger`` because Postgres has no native unsigned
    32-bit integer). Overlap between any two blocks, and a block that
    falls outside its NetID's own prefix range, are
    conformity checks rather than database constraints — the legal
    range depends on ``netid.netid_type``, which a ``CHECK`` clause
    cannot look up across tables.
    """

    __tablename__ = "lorawan_devaddr_block"
    __table_args__ = (
        CheckConstraint(
            f"start_devaddr >= {LORAWAN_DEVADDR_MIN} AND start_devaddr <= {LORAWAN_DEVADDR_MAX}",
            name="ck_lorawan_block_start_range",
        ),
        CheckConstraint(
            f"end_devaddr >= {LORAWAN_DEVADDR_MIN} AND end_devaddr <= {LORAWAN_DEVADDR_MAX}",
            name="ck_lorawan_block_end_range",
        ),
        CheckConstraint("end_devaddr >= start_devaddr", name="ck_lorawan_block_end_after_start"),
        Index("ix_lorawan_block_netid_id", "netid_id"),
        Index("ix_lorawan_block_start", "netid_id", "start_devaddr"),
    )

    netid_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("lorawan_netid.id", ondelete="CASCADE"),
        nullable=False,
    )

    start_devaddr: Mapped[int] = mapped_column(BigInteger, nullable=False)
    end_devaddr: Mapped[int] = mapped_column(BigInteger, nullable=False)

    name: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")

    tags: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    custom_fields: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )


class LoRaWANGateway(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    """One LoRaWAN gateway, anchored (when known) to an IPAM address.

    ``gateway_eui`` is the 64-bit gateway identifier (EUI-64, 16 hex
    characters) every network server keys a gateway on. ``UNIQUE`` is
    enforced in the database for the same reason BACnet's device
    instance and DICOM's AE Title are: duplicate gateway identity is a
    silent, hard-to-trace failure, and the uniqueness is specified, not
    a local convention.
    """

    __tablename__ = "lorawan_gateway"
    __table_args__ = (
        UniqueConstraint("gateway_eui", name="uq_lorawan_gateway_eui"),
        Index("ix_lorawan_gateway_ip_address_id", "ip_address_id"),
        CheckConstraint(
            "octet_length(gateway_eui) = 16",
            name="ck_lorawan_gateway_eui_length",
        ),
        CheckConstraint(
            "port >= 1 AND port <= 65535",
            name="ck_lorawan_gateway_port",
        ),
    )

    # Nullable + SET NULL: see the module docstring. A gateway can be
    # catalogued before its backhaul address is provisioned, and the
    # ``lorawan_gateway_no_address`` check is what makes that visible.
    ip_address_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("ip_address.id", ondelete="SET NULL"),
        nullable=True,
    )

    # Denormalized from the address, same convention as BACnet/OT —
    # kept in sync by the service layer whenever the anchor changes.
    subnet_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("subnet.id", ondelete="SET NULL"),
        nullable=True,
    )

    # Lower-cased, 16 hex characters (8 bytes). Case-folded at the API
    # layer so "AA:BB:..." / "aabb..." / mixed case never collide past
    # the unique constraint without the duplicate being visible.
    gateway_eui: Mapped[str] = mapped_column(String(16), nullable=False)

    name: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    vendor: Mapped[str] = mapped_column(String(255), nullable=False, default="", server_default="")
    model_name: Mapped[str] = mapped_column(
        String(255), nullable=False, default="", server_default=""
    )
    location: Mapped[str] = mapped_column(
        String(255), nullable=False, default="", server_default=""
    )

    # One of ``LORAWAN_CHANNEL_PLANS``. Nullable — plenty of registry
    # entries get created before the installer has picked a band.
    channel_plan: Mapped[str | None] = mapped_column(String(16), nullable=True)

    port: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=LORAWAN_DEFAULT_PORT,
        server_default=str(LORAWAN_DEFAULT_PORT),
    )

    # One of ``LORAWAN_GATEWAY_SOURCES``.
    seen_via: Mapped[str] = mapped_column(
        String(16), nullable=False, default="manual", server_default="manual"
    )
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    notes: Mapped[str] = mapped_column(Text, nullable=False, default="", server_default="")

    tags: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )
    custom_fields: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict, server_default="{}"
    )


__all__ = [
    "LORAWAN_CHANNEL_PLANS",
    "LORAWAN_DEFAULT_PORT",
    "LORAWAN_DEVADDR_MAX",
    "LORAWAN_DEVADDR_MIN",
    "LORAWAN_GATEWAY_SOURCES",
    "LORAWAN_NETID_MAX",
    "LORAWAN_NETID_MIN",
    "LORAWAN_NETID_TYPE_BITS",
    "LORAWAN_NETID_TYPE_MAX",
    "LORAWAN_NETID_TYPE_MIN",
    "LoRaWANDevAddrBlock",
    "LoRaWANGateway",
    "LoRaWANNetID",
]
