### Changed

- **Smaller database with query logging on (#7241).** The note that a query-log
  or DHCP activity-log batch has arrived is now kept for the log retention (at
  least 24 hours) plus 2 days, no longer for 35 days. On a busy install this
  table (`agent_ingest_receipt`) was larger than the query log itself. The first
  hourly clean-up after the update deletes the old rows in small steps. Postgres
  uses the freed space again but does not give it back to the disk by itself; to
  get it back at once, run `VACUUM FULL agent_ingest_receipt` at a quiet time.
  It locks the table while it runs, so agents wait with their logs and metrics.
