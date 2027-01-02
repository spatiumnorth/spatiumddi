### Fixed

- **A background job is sent when Redis drops its connection at the wrong
  moment (#7146).** The first job for a queue on each connection to Redis
  declares the queue. When Redis dropped the connection right then, the
  job was not sent: Start and Resume of a rolling upgrade, the refresh of
  the OUI vendor list and the issue of an ACME certificate answered 500,
  and beat left out one run of a task. That was rare, and likelier while
  the Redis master is moved to another node. The job now goes out on a new
  connection, once.
