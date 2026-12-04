### Fixed

- A write grant on one subnet (or an API token scoped to it) now lets its holder edit and delete the addresses in that subnet, as it already lets them create one: `PUT` and `DELETE /ipam/addresses/{id}`, address aliases and the bulk edit / bulk delete routes admit the grant and check it against each address's subnet, and the console shows the row's Edit pencil, Delete and the bulk actions for it. Addresses in any other subnet stay refused (#5338).
