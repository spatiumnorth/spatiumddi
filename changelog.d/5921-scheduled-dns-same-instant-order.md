### Fixed

- DNS scheduled changes due at the same instant now run removals first, so "activate the new A, deactivate the old CNAME" no longer fails on the name clash. The rank (delete, then update, then create) applies across records; one record's changes at that instant keep the order they were made in. The zone's Scheduled changes list shows same-instant changes in that run order.
