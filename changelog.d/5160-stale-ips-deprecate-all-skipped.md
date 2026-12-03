### Fixed

- IPAM Stale IPs: "Deprecate all" for a caller who may write only part of the filter now returns the matching rows of subnets it cannot write in `skipped`, so deprecated plus skipped reaches the count the button showed (#5160).
