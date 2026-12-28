### Fixed

- Saving an address that an integration mirrors (a tag, a description, a new name, Bulk edit or a CSV import) no longer deletes the DHCP reservation on it when a sync had set its status back from `static_dhcp` (a reservation made before this release). The reservation stays and the address shows it again; changing the status yourself still removes it (#6934).
