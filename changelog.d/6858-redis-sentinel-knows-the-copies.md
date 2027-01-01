### Fixed

- **Redis gets a new master also when the copies that are left were
  restarted (#6858).** When the node with the Redis master went and
  another copy had just been made anew, for instance by a Replace, the
  Sentinel of that copy knew no copy that it could choose, and gave up.
  No background job ran for two minutes or more. When the third copy was
  restarted as well, or when the node of the first copy did not come back
  after a power cut, that did not end before the lost node was back or a
  person helped. A copy that starts while the master is away now waits
  for one, for a minute if it has data. When there is none after 40
  seconds, it asks the Sentinel that saw the master go for another one.
  And when all copies start at once and the first one does not come, the
  Sentinels of the others get to know the copies, and choose one of them.
