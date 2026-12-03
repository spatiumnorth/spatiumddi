### Fixed

- IPAM Stale IPs: "Deprecate all" for a caller who may write only part of the filter now accounts for every row the button counted. Rows of subnets the caller cannot write and rows outside its address set are skipped and counted in the new `skipped_count` and `skipped_not_permitted` fields, and the page says "skipped K (J outside your write permission)", so deprecated plus skipped reaches the count the button showed. `skipped` names only rows of subnets the caller may read, at most 5000 (#5160).
