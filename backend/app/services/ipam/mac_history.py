"""Record the MACs an IP address has been given in ``ip_mac_history``."""

from __future__ import annotations

import uuid

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.mac import canonicalize_mac
from app.services.ipam.new_device import (
    TYPED_SOURCES,
    classify_mac,
    is_locally_administered,
)

# ``source`` values that mean the MAC was seen on the network, as opposed to
# written to the address.
OBSERVED_SOURCES = frozenset({"sweep", "snmp", "dhcp_lease", "l2_sniff"})


async def record_mac_history(
    db: AsyncSession, ip_id: uuid.UUID, mac_address: str | None, *, source: str
) -> None:
    """Upsert ``(ip_id, mac)`` in ``ip_mac_history``, bumping ``last_seen``.

    Called from every path that gives an address a MAC (IPAM's create + update
    routes, the DHCP reservation mirror). The rule is "this IP currently has
    MAC X" → upsert with ``last_seen = now()``. A MAC change leaves the prior
    row alone with its earlier ``last_seen``, so the implicit history is the
    set of distinct rows for the IP.

    ``source`` names the caller's path: ``ipam`` (an address create or edit),
    ``dhcp_static`` (the reservation mirror), ``dhcp_lease`` (the lease pull),
    ``unifi`` or ``proxmox``. It is required, or the column's ``sweep`` default
    says a sweep found a MAC nobody swept (#5966). A write never replaces the
    source of a real sighting (``OBSERVED_SOURCES``), nor moves its
    ``last_seen``: every IPAM save lands here, MAC changed or not, and the save's
    time would read as the time the MAC answered (#6037). The lease pull is
    itself a sighting, so it does both.

    A typed write (``TYPED_SOURCES``) does not replace a mirror's source either:
    the row would drop out of the new-device queue as merely typed, and a mirror
    only writes again when the MAC changes. When anything else reports a row that
    was only typed, ``first_seen`` restarts, as in
    :func:`record_mac_observation`.

    A first-ever sighting is stamped with the new-device ``classification`` and
    ``is_randomized`` flag, the same as ``record_mac_observation`` (#5957);
    otherwise every row written here would default to ``new`` / not randomized
    and fire the ``new_mac_seen`` rule for known or randomised devices. On
    conflict ``is_randomized`` is refreshed (it is derived from the MAC alone,
    so this heals rows written before the fix); ``classification`` is left
    alone because an operator may have acknowledged it.

    No-op when the MAC is missing or malformed: we'd rather not poison the
    history table with garbage.
    """
    if not mac_address:
        return
    try:
        canonicalize_mac(mac_address)
    except ValueError:
        return
    classification = await classify_mac(db, mac_address, same_space_as_ip=ip_id)
    await db.execute(
        text("""
            INSERT INTO ip_mac_history
                (id, ip_address_id, mac_address, first_seen, last_seen,
                 classification, source, is_randomized)
            VALUES (gen_random_uuid(), :ip_id, CAST(:mac AS macaddr), now(), now(),
                    :classification, :source, :is_randomized)
            ON CONFLICT (ip_address_id, mac_address)
            DO UPDATE SET last_seen = CASE
                              WHEN NOT :observed AND ip_mac_history.source = ANY(:sightings)
                              THEN ip_mac_history.last_seen ELSE now() END,
                          first_seen = CASE
                              WHEN NOT :typed_write AND ip_mac_history.source = ANY(:typed)
                              THEN now() ELSE ip_mac_history.first_seen END,
                          source = CASE
                              WHEN NOT :observed AND ip_mac_history.source = ANY(:sightings)
                              THEN ip_mac_history.source
                              WHEN :typed_write AND ip_mac_history.source <> ALL(:typed)
                              THEN ip_mac_history.source
                              ELSE EXCLUDED.source END,
                          is_randomized = EXCLUDED.is_randomized
            """),
        {
            "ip_id": str(ip_id),
            "mac": mac_address,
            "classification": classification,
            "source": source,
            "observed": source in OBSERVED_SOURCES,
            "sightings": sorted(OBSERVED_SOURCES),
            "typed": sorted(TYPED_SOURCES),
            "typed_write": source in TYPED_SOURCES,
            "is_randomized": is_locally_administered(mac_address),
        },
    )
