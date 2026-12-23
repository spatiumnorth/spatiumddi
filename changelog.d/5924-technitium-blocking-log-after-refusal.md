### Fixed

- The Technitium DNS agent no longer logs `technitium_blocking_applied` when the daemon refused part of a blocklist apply. It logs a `technitium_blocking_partly_applied` warning with what was wanted and what was not added or removed. A refusal to list the current names, which stops any from being removed, is now shown on the server row too, and `sync_apply_partial` carries the number of refusals beside its first five (#5924).
