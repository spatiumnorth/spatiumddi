### Fixed

- **A name server saved together with its address is served at once** ([#6388](https://github.com/spatiumnorth/spatiumddi/issues/6388)). A bulk create or a zone file with the apex NS record above the address reached BIND9 in that order, BIND refused the NS record, and it was published only with the next try. The address is now sent first, and when both are removed the NS record goes first.
