### Fixed

- **Another password for Redis, or none any more, loses nothing (Redis
  with Sentinel, #7123).** The pods get that one after the other. The
  ones that still had the old password refused those that had the new
  one, so a copy stood still until the master had restarted as well.
  Then the Sentinels chose a copy that had stood still, and what was
  written to Redis during the restart, background jobs for instance,
  was gone. A copy could be left behind as well. Now the first pod that
  restarts logs in at the others with the old password, which Redis on
  its volume still has in its file, and has them let the new one in
  beside it. Each of them forgets the old one when it restarts. This
  holds for the appliance, the Helm chart with `redis.kind: sentinel`,
  and the manifest `k8s/ha/redis-sentinel.yaml`.
