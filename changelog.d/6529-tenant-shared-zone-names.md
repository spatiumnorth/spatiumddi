### Fixed

- A tenant user is now refused a host name that another tenant holds in a shared DNS zone, also with `force`, instead of adding its address to that name. This covers create, edit, next available, bulk allocate, bulk edit and CSV import, also for an address given no DNS record, since a later DNS sync would publish it. Operators are still warned and may force.
