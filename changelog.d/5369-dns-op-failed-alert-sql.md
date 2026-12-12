### Fixed

- The "DNS record change not applied" alert rule no longer loads every failed record op of the last 24 hours on each 60-second alert pass. It now counts and groups them in the database, so a flood of failed ops no longer slows every alert or loads the database; the alert's subjects and message are unchanged. (#5369)
