### Fixed

- **A demote of two control-plane nodes is no longer refused by chance
  (#6566).** Before a demote, the Redis master moves to a node that stays.
  Now and then it moved to the other node that leaves instead: Redis
  Sentinel had read the pods' priorities just before the demote changed
  them, and picked by the old ones. The demote was then refused after 30
  seconds with a reason that pointed at Redis's health, although nothing
  was wrong with it. The demote now waits until Sentinel can know the
  change, which adds a second and a half. It asks for the move again if
  the master lands on a leaving node all the same, or has not moved after
  ten seconds.
