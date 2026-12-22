### Fixed

- **The Postgres operator's rollout finishes after a demote to one
  control-plane node (#5682).** Below three nodes the supervisor removes
  the CloudNativePG operator's required anti-affinity (#2240), and the
  pods that rollout replaced still carried the required rule, which kept
  the new pod off the only node while the Deployment waited for it: one
  operator pod ran, two stayed Pending, and the Deployment stayed
  unavailable. The same patch now lets the Deployment stop both old
  operator pods first (`maxUnavailable: 100%`), a few seconds without an
  operator on a cluster that has no standby to promote. Back at three
  nodes the Deployment's default comes back with the required rule, so
  that rollout keeps an operator running. A rollout an older supervisor
  left stuck is freed at the next heartbeat.
