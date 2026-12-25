### Fixed

- IPAM: the name an address still has in DNS can no longer be given to a second address without a warning. After an import or bulk edit left an address's records on its old name because a CNAME held the new one, allocating or renaming another address to the old name answered 201 / 200 and the name then answered both machines. It now gets the usual name-collision 409, and bulk allocate counts it as a collision ([#6143](https://github.com/spatiumnorth/spatiumddi/issues/6143)).
