### Fixed

- **A second address under one DNS name is now said on every path** (#6229). A DHCP reservation (new, or renamed or moved onto a taken name) answers 409 and takes `force`, as the address form does (a script that reserves a taken name on purpose must now send it); an address import, a bulk DNS zone change, the Sync DNS preview and a Trash restore list the shared names without refusing anything.
