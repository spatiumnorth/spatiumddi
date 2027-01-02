### Fixed

- **IPAM: a subnet's DNS banner and DNS column follow a save** ([#6881](https://github.com/spatiumnorth/spatiumddi/issues/6881)). After Edit Subnet gave it a DNS zone there was no "out of sync" banner, and a host taken out of DNS stayed "in sync" until Refresh or a reload. A Sync DNS on the block or space, and a saved or deleted DHCP reservation, now refresh them too.
