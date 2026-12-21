### Fixed

- The Technitium DNS agent no longer logs `technitium_blocking_applied` when the daemon refused part of a blocklist apply. It logs a `technitium_blocking_partly_applied` warning with what was wanted and what was not added or removed (#5924).
