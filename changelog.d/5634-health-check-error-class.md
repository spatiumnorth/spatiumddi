### Changed

- **The health probes name a failed check's error type, not its
  message (#5634).** `/health/ready` and `/health/startup` now answer
  `error: <ExceptionClass>` in `checks`. The message is in the api log.
  A Redis Sentinel error is shorter in every log: it gives the error per
  sentinel, without redis-py's description of each client.
