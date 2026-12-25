### Fixed

- **Stamp alive hosts no longer records an address that never answered a `-Pn` Nmap scan** ([#6371](https://github.com/spatiumnorth/spatiumddi/issues/6371)). Such a scan lists every address as up without probing it first. Those with no reply are now skipped and counted. IPv4-mapped targets (`::ffff:a.b.c.d`) are refused, since a scan of one can reach the IPv4 host past a Do not probe mark on it.
