### Fixed

- **Restarting the Redis pods no longer makes two masters (#6935).**
  When the pod of the Redis master restarted, the Sentinels made another
  copy the master, also when that pod was back within seconds. It then
  came back as the master as well, for ten seconds and more, until the
  Sentinels told it to follow. Background jobs that were sent to it in
  that time were lost. In a rolling restart, which was over in about 20
  seconds, the new Sentinels could also miss the change. Two copies
  stayed masters then, with the background jobs split between them. The
  pod of the master now waits until the others have a new one, for 15
  seconds at the most, and follows it. And a rolling restart waits 30
  seconds after each pod (`redis.sentinel.minReadySeconds` in the chart's
  values). This upgrade restarts the Redis pods, for the first time since
  1.0.0, and does it like that already.
