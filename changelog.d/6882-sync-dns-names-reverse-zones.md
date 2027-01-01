### Fixed

- **IPAM: Sync DNS says which reverse zones its Apply creates** ([#6882](https://github.com/spatiumnorth/spatiumddi/issues/6882)). For a subnet without a reverse zone it said that PTR records are not written, and on a block or space nothing, while Apply created the zones and wrote them. The dialog and the subnet's banner now name the zones, and `GET .../dns-sync/preview` and `.../summary` answer them as `reverse_zones_to_create`.
