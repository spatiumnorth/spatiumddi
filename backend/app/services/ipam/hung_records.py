"""What a person has hung on an address row (#6952).

An automatic path that deletes an address row takes with it whatever was
registered on it: the database cascades an E911 ``ip`` binding, an OT device, a
BACnet/IP device and a multicast membership, and unlinks a DICOM AE title. Both
clauses here are conditions on ``IPAddress``, over uncorrelated sets, so a
subnet of many thousand addresses is judged in one statement.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import ColumnElement, String, cast, or_, select

from app.models.bacnet import BACnetDevice
from app.models.dicom import DICOMApplicationEntity
from app.models.dns import DNSRecord
from app.models.e911 import ERLBinding
from app.models.ipam import IPAddress
from app.models.multicast import MulticastMembership
from app.models.ot import OTDevice

_REGISTRIES = (ERLBinding, OTDevice, BACnetDevice, MulticastMembership, DICOMApplicationEntity)


def registered_clause() -> ColumnElement[bool]:
    """Rows a registry entry names: they are not deleted when a lease ends."""
    return or_(
        *(
            # NOT IN over a NULL is never true, and several links are nullable.
            IPAddress.id.in_(select(model.ip_address_id).where(model.ip_address_id.is_not(None)))
            for model in _REGISTRIES
        )
    )


def kept_through_trash_clause() -> ColumnElement[bool]:
    """Rows that stay while their subnet is in the Trash, so a restore brings
    back what an address typed in by hand would have: a registry entry, a DNS
    alias, tags, custom fields, an owner, a role or a decommission date."""
    aliases = (
        select(DNSRecord.ip_address_id).where(
            DNSRecord.ip_alias.is_(True), DNSRecord.ip_address_id.is_not(None)
        )
        # The subnet's delete has stamped the alias by the time this is asked.
        .execution_options(include_deleted=True)
    )

    def _filled(column: Any) -> ColumnElement[bool]:
        return cast(column, String).not_in(("{}", "[]", "null"))

    return or_(
        registered_clause(),
        IPAddress.id.in_(aliases),
        _filled(IPAddress.tags),
        _filled(IPAddress.custom_fields),
        IPAddress.owner_user_id.is_not(None),
        IPAddress.owner_group_id.is_not(None),
        IPAddress.role.is_not(None),
        IPAddress.decom_date.is_not(None),
    )
