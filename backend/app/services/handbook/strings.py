"""Every fixed string of the handbook, in one place (#6031), so a translation
is a table swap. Data from the install is never put here."""

from __future__ import annotations

from typing import Final

TITLE: Final = "Network handbook"
DEFAULT_APP_TITLE: Final = "SpatiumDDI"
INTERNAL_FOOTER: Final = "{title}. Internal."
SENSITIVE_NOTE: Final = (
    "No password, key, token or community string stored in SpatiumDDI is read into this "
    "document. Text typed into notes, descriptions and custom fields is screened, but check "
    "it before you share it. It contains internal addresses and contact details, so treat "
    "it as internal."
)
REDACTED_NOTE: Final = (
    "Text that looked like a secret was removed in {count} place(s) and reads [REDACTED]."
)
UNPRINTABLE_NOTE: Final = (
    "{count} character(s) have no glyph in the PDF fonts and print as '?'. "
    "The Markdown export keeps them."
)

CHAPTERS: Final[dict[str, str]] = {
    "overview": "Overview",
    "sites": "Sites",
    "customers": "Customers and contacts",
    "dns": "DNS service",
    "dhcp": "DHCP service",
    "services": "Services",
}

STATE_LABELS: Final[dict[str, str]] = {
    "included": "Included",
    "empty": "Included, nothing recorded yet",
    "no_permission": "Not included: you do not have permission",
    "module_off": "Not included: the feature is off",
    "not_selected": "Not selected",
}

DETAIL_LABELS: Final[dict[str, str]] = {
    "auto": "Automatic",
    "summary": "Summary",
    "full": "Full",
}

SCOPE_WHOLE: Final = "Whole install"
UNASSIGNED: Final = "Not assigned to a site"
NO_SITES: Final = "No sites defined; subnets are grouped by IP space."
NOTHING_IN_SCOPE: Final = "Nothing of this kind in this scope."
BY_SPACE: Final = "Subnets are grouped by IP space."
EMPTY_OVERVIEW: Final = (
    "Nothing is recorded yet. Add IP spaces, subnets, DNS zones and DHCP scopes in the console."
)
EMPTY_SITES: Final = "No subnets recorded. Add them under IPAM."
#: Only where the Sites feature is on: its page does not exist otherwise.
ADD_SITES: Final = "Sites are added under Network, Sites."
EMPTY_CUSTOMERS: Final = (
    "No customers or providers recorded. Add them under Network, Customers and Providers."
)
EMPTY_DNS: Final = "No DNS servers. Add a server group and a server under DNS."
EMPTY_DHCP: Final = "No DHCP servers. Add a server group and a server under DHCP."
EMPTY_SERVICES: Final = "No services recorded. Add them under Network, Services."
NO_SUBNETS_AT_SITE: Final = "No subnets at this site."
RECORDS_NOT_LISTED: Final = (
    "Records are not listed here. Export a zone from the console when you need them."
)
LEASES_NOT_LISTED: Final = "Leases and MAC addresses are not part of this handbook."
MORE_ROWS: Final = "and {count} more."
TABLE_CAPPED: Final = "Only the first {shown} rows are shown; {count} more are in the console."
SITES_SUMMARISED: Final = (
    "This network is large, so each site lists its 10 fullest subnets. "
    "Choose Full detail for every subnet."
)
SITES_TABLE_ONLY: Final = (
    "This network has {count} sites, so they are listed in one table. "
    "Choose one site, or Full detail, for the subnets."
)
ZONES_OVER_LIMIT: Final = "There are {count} zones, so only the count per group is given."
SCOPES_OVER_LIMIT: Final = "There are {count} scopes, so only the count per site is given."
