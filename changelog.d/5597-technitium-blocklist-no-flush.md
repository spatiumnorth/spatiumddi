### Fixed

- A Technitium server's blocked and allowed sets are no longer flushed and re-imported on every change, which let blocked names resolve until the last import chunk landed. The agent now imports the new names first and then deletes the stale ones, so the set is never emptied; an unchanged set still makes no calls, and a failed import leaves the previous names in place. (#5597)
