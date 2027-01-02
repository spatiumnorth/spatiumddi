### Fixed

- **Adding a name server at the root of a Windows DNS zone no longer removes the ones Windows created** ([#6156](https://github.com/spatiumnorth/spatiumddi/issues/6156)). Apex NS records are added and removed one at a time, and the last one is never removed. If an earlier version replaced them, check the zone's name servers in DNS Manager.
