### Fixed

- **Within (CIDR) holds for IP addresses too when NetBox is imported
  (#7159).** It held back prefixes only. Every address of the NetBox came
  along, failed at the commit when it had no subnet, and counted for the
  limit of 25,000, so a large NetBox could not be cut to a size the import
  takes. The aggregates now follow it too. A status that only prefixes
  have (`container`), or only addresses (`dhcp`), no longer ends the
  preview with an error, and a status or a network that NetBox cannot
  match is refused with what to type instead. With the Tenant filter, the
  preview says how many addresses in the tenant's prefixes are left out
  because they have no tenant of their own.
