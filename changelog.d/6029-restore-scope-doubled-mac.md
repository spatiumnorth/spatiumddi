### Fixed

- DHCP: restoring a deleted scope no longer answers 500 after an address still in IPAM was given the MAC (or DUID) of another reservation of that scope. The edit now warns and leaves that reservation as it was, and a scope already in that state is refused with a 409 naming both addresses ([#6029](https://github.com/spatiumnorth/spatiumddi/issues/6029)).
