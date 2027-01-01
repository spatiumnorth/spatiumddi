### Fixed

- **Redis has a new master in less than a minute also when the vote for
  one was split (#6941).** When a node of a three-node cluster is lost,
  and the Redis master with it, the two Sentinels that are left have to
  agree on another copy. Now and then both begin at the same moment and
  each votes for itself, and they try again later. That was two minutes
  later, no background job ran meanwhile, and the second vote could be
  split like the first one. They try again after 40 seconds now, and not
  both at the same moment, so Redis has a master about 50 seconds after
  the loss. In the chart that is `redis.sentinel.failoverTimeoutMs`,
  which is now 20000. `helm upgrade --reuse-values` keeps the old 60000,
  and a number of your own is kept too.
