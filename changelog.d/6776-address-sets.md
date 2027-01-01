### Fixed

- **Address sets are narrowed before the limit.** The address-set list
  and the Copilot / MCP address-set tools now pick the rows you may read
  first, then search, sort, cut and count them, so a page of results is
  no longer shorter than it should be. The two tools also follow the same
  rule as the list: they need a grant on address sets. A role that only
  reads subnets, including the built-in Auditor, Compliance Editor and
  Network Editor, is no longer offered them; a delegate with `write` or
  `delete` on one set sees that set.
