"""Refusal for writes against an integration-synthesised zone (#2653).

Shared by the REST router (``_reject_if_synthesised_zone``) and the copilot's
DNS operations so neither path can write into a zone whose reconciler owns it.
"""

from __future__ import annotations

from typing import Any

# What is refused, as each caller's sentence needs it. A verb with "ed" put
# behind it read wrongly for half of them (#6558).
_SYNTHESISED_REFUSALS = {
    "edit": "it cannot be edited manually",
    "add": "records cannot be added to it manually",
    "import": "records cannot be imported into it manually",
    "schedule": "record changes cannot be scheduled in it",
    "move": "it cannot be moved manually",
    "delete": "it cannot be deleted manually",
    "dnssec_sign": "it cannot be DNSSEC-signed manually",
    "dnssec_unsign": "it cannot be DNSSEC-unsigned manually",
    "dnssec_rollover": "its DNSSEC keys cannot be rolled over manually",
}
_UNAUTHORED_REFUSALS = {
    "add": "records cannot be added in it",
    "create": "records cannot be created in it",
    "edit": "records cannot be edited in it",
    "import": "records cannot be imported into it",
    "schedule": "record changes cannot be scheduled in it",
    "pool": "no pool can publish records in it",
}


def synthesised_zone_error(zone: Any, op: str) -> str | None:
    """Why ``zone`` refuses ``op`` done by hand, or None when it takes it."""
    if zone.tailscale_tenant_id is not None:
        return (
            f"Zone {zone.name!r} is synthesised by the Tailscale "
            f"integration, so {_SYNTHESISED_REFUSALS[op]}. The reconciler "
            f"will overwrite any changes on the next sync. To release the "
            f"zone, unbind the DNS group on the Tailscale tenant or choose "
            f"another one. Deleting the tenant removes the zone."
        )
    if zone.netbird_instance_id is not None:
        return (
            f"Zone {zone.name!r} is synthesised by the NetBird "
            f"integration, so {_SYNTHESISED_REFUSALS[op]}. The reconciler "
            f"will overwrite any changes on the next sync. To release the "
            f"zone, unbind the DNS group on the NetBird instance or choose "
            f"another one. Deleting the instance removes the zone."
        )
    return None


def unauthored_zone_error(zone: Any, op: str) -> str | None:
    """Why ``zone`` takes no record ``op``, or None when it does (#3838).

    Only a primary zone is one SpatiumDDI authors: a secondary's or a stub's
    data is its masters', and a forward zone is a forwarders block with no zone
    file. A record written there is stored and listed but served by nobody,
    the rule IPAM already keeps (``sync_check.ipam_authors_zone``).
    """
    zone_type = zone.zone_type or "primary"
    if zone_type == "primary":
        return None
    return (
        f"Zone {zone.name!r} is a {zone_type} zone, not one SpatiumDDI serves as "
        f"primary, so {_UNAUTHORED_REFUSALS[op]}: "
        + (
            "it holds no records, queries are sent to its forwarders."
            if zone_type == "forward"
            else "its data comes from its masters, and a record written here would "
            "be served by nobody."
        )
    )
