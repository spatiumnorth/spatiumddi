### Fixed

- A tenant user is now refused a host name that another tenant holds in a shared DNS zone, also with `force`, instead of adding its address to that name. This covers create, edit, next available, bulk allocate, bulk edit and CSV import. Operators are still warned and may force.
