### Fixed

- IPAM: what you write on an address that an integration mirrors with Bulk edit, an address import or a NetBox / phpIPAM import with Overwrite, Populate from DNS, Mark as Orphan or a DHCP reservation now holds, as a change in Edit address does. The next sync no longer puts the source's values back, and no longer deletes the row when its source goes. An orphaned address stays an orphan and can still be restored. A tag or custom field alone locks nothing ([#6870](https://github.com/spatiumnorth/spatiumddi/issues/6870)).
