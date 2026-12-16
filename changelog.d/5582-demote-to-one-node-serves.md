### Fixed

- **Demoting a control plane to one node no longer stops sign-in for
  about a minute (#5582).** When the members had left, four single pods on
  the last node were replaced one after the other, because their pod
  template or limit followed the node count: CoreDNS, the api, Postgres and
  Redis. Now the last api pod serves until the one-node pod beside it is
  ready, the Postgres memory limit and `max_connections` stay as they are
  when the control plane shrinks, so CloudNativePG has nothing to restart,
  and CoreDNS keeps its pod. Promoting again finds the same limits and
  changes nothing either. The new api pod needs 544 MiB of free memory
  requests on the last node while both run; without it the old one keeps
  serving. Redis still restarts once, which a sign-in does not wait for.
- **A demoted node leaves only after the database's primary has moved
  (#5582).** A demote wakes the leaving nodes, so they stopped their k3s
  within a second, while CloudNativePG was still moving the primary off them.
  Sign-in then stayed away for one and a half to two minutes. Every leaving
  node now waits until the primary runs on a node that stays. If it cannot
  move, the node leaves anyway after about 90 seconds.
- The demote dialog and the docs now say what a demote does interrupt: if
  the database's primary runs on a node you demote, sign-in and the API stop
  for up to about 20 seconds while it moves to one that stays (#5582).
