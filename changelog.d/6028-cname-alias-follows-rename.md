### Fixed

- IPAM: renaming an address (or moving it to another DNS zone) now rewrites its CNAME aliases, which used to stay on the old name and later answered with whatever took that name. Sync DNS lists an alias already left behind as mismatched and repairs it; an alias you pointed elsewhere is left alone. Clearing an address's hostname now sends its aliases to the Trash instead of deleting or orphaning them, and naming it again brings them back ([#6028](https://github.com/spatiumnorth/spatiumddi/issues/6028)).
