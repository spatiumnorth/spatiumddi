### Fixed

- **DHCP import: a Kea configuration no longer loses class limits, global reservations or options without a word** (#6667, #6671, #6673). Pool options, `pd-pools`, global reservations, DHCPv6 reservations by DUID, `relay`, the global lease limits and both spellings of `client-class` are now imported, and an option given by its code is stored like one given by name. A class limit that a pool cannot hold leaves the pool out instead of opening it to every client, and an option of one class is no longer given to everyone. Whatever is not stored is named on the preview.
