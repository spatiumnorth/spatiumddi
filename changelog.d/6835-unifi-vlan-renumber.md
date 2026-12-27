### Fixed

- **A changed VLAN ID or name on a UniFi controller no longer stops its sync** (#6835) — changing a network's VLAN ID, two networks trading names, or the first of two networks with one name going away ended every later sync with "duplicate key value violates unique constraint uq_vlan_router_name". The sync now goes through, and a network that keeps its name keeps its VLAN, with what refers to it, under the new ID, unless another network takes the old ID at the same time.
