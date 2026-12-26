### Fixed

- **An address import no longer puts deleted addresses back in DNS** (#6621). Importing a subnet's own export with "Overwrite existing IPs" published the A and PTR records of its `orphan` (deleted) rows again. Rows with status `orphan`, `network` or `broadcast` are now written without DNS records, and the result says how many. Changing a row to `orphan`, in a file or with `PUT /api/v1/ipam/addresses/{id}`, removes its records as deleting it does, and changing it back in a file publishes them again. Renaming an address while it is orphaned publishes nothing.
