### Fixed

- **Counts no longer run into the next word (#5393).** Conformity
  framework cards read "0/6 policies enabled" again, and a DNS server's
  Stats tab reads "1,234 queries in window.", where the noun had been
  drawn against the word after it.
- **The DNS server Stats and Logs tabs no longer state a fixed 24 h
  query-log retention (#5393).** The retention is the
  `log_retention_hours` setting (1 to 168 hours), so both lines now
  point at Settings → Data Retention instead.
