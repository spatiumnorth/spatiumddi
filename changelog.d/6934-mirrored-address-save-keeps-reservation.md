### Fixed

- Saving an address that an integration mirrors (a tag, a description, a new name, Bulk edit or a CSV import) no longer deletes the DHCP reservation on it when a sync had set its status back from `static_dhcp` (a reservation made before this release). The reservation stays and the address shows it again; changing the status yourself still removes it. A save of only a tag no longer copies the text the integration had written on the address to a new reservation either (#6934).
- Importing addresses with Overwrite from a file exported while an integration had the row no longer deletes the DHCP reservation on it, or puts the integration's text on it. The import says what it left out. Bulk edit now says when a reservation did not take a description (#6934).
