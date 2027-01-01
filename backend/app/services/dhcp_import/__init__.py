"""DHCP configuration importer (issue #129).

Three sources, one canonical IR. Each source module parses the upstream
config (Kea JSON file, Windows DHCP WinRM live-pull, ISC ``dhcpd.conf``)
into :class:`ImportPreview`; the shared :func:`commit_import` writes the
IR to the DB stamping ``import_source`` + ``imported_at`` on every row
it creates so the provenance is queryable later.

Sister to :mod:`app.services.dns_import` — same preview/commit contract,
DHCP scopes instead of DNS zones.
"""

from .canonical import (
    ConflictAction,
    ImportedClientClass,
    ImportedPool,
    ImportedReservation,
    ImportedScope,
    ImportPreview,
    ImportSource,
    ScopeConflict,
)
from .commit import (
    CommitResult,
    CommitScopeResult,
    commit_import,
    describe_client_classes,
    describe_mac_blocks,
    describe_mirrors,
    describe_overwrites,
    describe_raw_options,
    describe_routers,
    detect_conflicts,
    drop_duplicate_reservations,
    drop_invalid_options,
    drop_invalid_pools,
    drop_invalid_relays,
    drop_invalid_reservations,
    drop_unservable_hostnames,
    fix_lease_times,
    leave_out_server_options,
    windows_group_keeps_state,
)
from .isc_dhcp_parser import IscImportError, parse_isc_config
from .kea_parser import KeaImportError, parse_kea_config
from .windows_dhcp_pull import WindowsDHCPImportError, parse_windows_dhcp_server

__all__ = [
    "CommitResult",
    "CommitScopeResult",
    "ConflictAction",
    "ImportPreview",
    "ImportSource",
    "ImportedClientClass",
    "ImportedPool",
    "ImportedReservation",
    "ImportedScope",
    "IscImportError",
    "KeaImportError",
    "ScopeConflict",
    "WindowsDHCPImportError",
    "commit_import",
    "describe_client_classes",
    "describe_mac_blocks",
    "describe_mirrors",
    "describe_overwrites",
    "describe_raw_options",
    "describe_routers",
    "detect_conflicts",
    "drop_duplicate_reservations",
    "drop_invalid_options",
    "drop_invalid_pools",
    "drop_invalid_relays",
    "drop_invalid_reservations",
    "drop_unservable_hostnames",
    "fix_lease_times",
    "leave_out_server_options",
    "parse_isc_config",
    "parse_kea_config",
    "parse_windows_dhcp_server",
    "windows_group_keeps_state",
]
