### Fixed

- **The filters and sort of IPAM's tables now go by what the columns show** (#6638). On a subnet's addresses, the DHCP Pool filter filters, Hostname accepts the full name, the Status list has `deprecated`, `discovered` and any other status a row carries, a MAC regular expression is used as typed, "Clear all filters" removes the tag chips too, and IPv6 addresses sort as addresses. On an IP space's table, a row without a name no longer passes the Name filter and the Status list has `quarantine`.
