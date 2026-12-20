### Fixed

- DNS scheduled changes due at the same instant now run removals first (delete, then update, then create), so "activate the new A, deactivate the old CNAME" no longer fails on the name clash; the zone's Scheduled changes list shows same-instant changes in that run order.
