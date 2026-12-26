### Fixed

- IPAM: an address whose name a CNAME holds no longer reads "in sync" in the address list and in Sync All; the list shows the reason on hover, and the DNS sync summary API reports such names in a new `blocked` count that is part of `total` and `has_drift`. Removing an additional zone from an address with nothing published in its own zone now removes the record there, and Sync DNS no longer offers to point an alias at the held name ([#6205](https://github.com/spatiumnorth/spatiumddi/issues/6205)).
