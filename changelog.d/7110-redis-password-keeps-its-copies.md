### Fixed

- **When a password is set on Redis while it runs, no copy is left
  behind and nothing is lost (Redis with Sentinel, #7110).** The pods
  get the password one after the other. A copy that had it was refused
  by a master that had none yet, so it stood still for the rest of the
  restart, and the Sentinels did not know it. In the end one copy could
  follow another copy for good, with all pods `Ready`, and while that
  one was away no other master could be chosen. Or the Sentinels chose
  a copy that had stood still, and what was written to Redis during the
  restart, background jobs for instance, was gone. There could also be
  two masters, because a Sentinel without the password takes a master
  that has it for gone. Now such a copy is let in and goes on following
  the master, and it gives the password to the Sentinels that have none
  yet. This holds for the appliance, the Helm chart with
  `redis.kind: sentinel`, and the manifest `k8s/ha/redis-sentinel.yaml`.
  If a copy was left behind on your cluster, the upgrade mends it
  (`docs/TROUBLESHOOTING.md`). It does not hold when a password is
  changed or taken away (#7123): do that at a quiet time.
