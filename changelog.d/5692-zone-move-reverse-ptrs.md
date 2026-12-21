### Fixed

- Move zone's refusal of a zone with bound subnets now names the route that works (move their reverse zones too, then bind them again), Move on a reverse zone warns when its subnet's forward zone stays in the old group, and Sync DNS says where a re-bound subnet's PTRs stayed instead of reading as in sync.
