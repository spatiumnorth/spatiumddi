### Fixed

- **A demoted node leaves only after the database's primary has moved
  (#5582).** A demote wakes the leaving nodes, so they stopped their k3s
  within a second, while CloudNativePG was still moving the primary off them.
  Sign-in then stayed away for one and a half to two minutes. Every leaving
  node now waits until the primary runs on a node that stays. If it cannot
  move, the node leaves anyway after about 90 seconds.
