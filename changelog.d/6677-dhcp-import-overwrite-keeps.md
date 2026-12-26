### Fixed

- Overwrite in the DHCP import now updates the existing scope instead of deleting it: relay agents, phone and PXE profiles, tags, the disabled state and other settings the file says nothing about are kept, as are the lease time and options of a pool and the description and tags of a reservation that the file states again, and the preview lists what will change and what will stay. Before, they were lost and a disabled scope was switched on ([#6677](https://github.com/spatiumnorth/spatiumddi/issues/6677)).
