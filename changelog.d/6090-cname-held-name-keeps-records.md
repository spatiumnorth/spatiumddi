### Fixed

- IPAM: naming an address after a CNAME that is not its own alias no longer answers 200 and deletes its A / AAAA and PTR records. Creating, Next available, Edit IP and DHCP reservations now refuse it (409), naming the record; bulk edit, imports, DHCP pulls, leases and Trash restore keep the old name's records until the new name can be published. Sync DNS lists such an address, with the reason, and removes nothing for it ([#6090](https://github.com/spatiumnorth/spatiumddi/issues/6090)).
