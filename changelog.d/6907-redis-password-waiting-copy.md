### Fixed

- **With a password on Redis, a copy that waits after a Replace gets
  its node too** (appliance, #6907). The supervisor asked the
  Sentinels for the master without the password. They refused, so the
  copy went on waiting, and after 10 minutes the log said that Redis
  had no master. Now the supervisor may read the one Secret that has
  the password, also when it is your own (`redis.auth.existingSecret`),
  and asks with it. When it is still refused, the log says that and
  why (`supervisor.redis.sentinels_refuse`), and the troubleshooting
  guide says what to do.
