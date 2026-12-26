### Fixed

- Moving a DNS zone to another server group no longer makes the scheduled changes of its view-scoped records fail with "The record changed after this change was scheduled"; they carry over and still run, and the move preview now says how many scheduled changes the zone has.
