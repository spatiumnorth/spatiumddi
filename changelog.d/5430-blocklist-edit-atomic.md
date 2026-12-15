### Fixed

- DNS: Edit Blocking List saves the list and its Applies to scope in one request (`PUT /api/v1/dns/blocklists/{id}/edit`), so a refused scope, such as a view another client deleted, no longer leaves the list's other changes stored. The separate list and assignments routes are unchanged.
