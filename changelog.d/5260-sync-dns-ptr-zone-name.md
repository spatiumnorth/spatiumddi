### Fixed

- Sync DNS now names the reverse zone a PTR is held in on its Mismatched and Stale rows when that is not the zone IPAM would pick (a wider /16 zone, or the same name in another view), so the dialog shows that Apply moves the record (#5260).
