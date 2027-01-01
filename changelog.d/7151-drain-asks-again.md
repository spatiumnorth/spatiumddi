### Fixed

- **One unanswered question to the Kubernetes API no longer ends a
  node's drain, and the rolling upgrade with it (#7151).** The drain asks
  every three seconds which pods are left on the node. A single refused
  connection, timeout or 503 failed the step, and the upgrade stood still
  until somebody started it again. The drain now asks again, for up to
  five minutes, as the steps beside it do. That time is not taken from
  the two minutes the pods have to leave. When the API server stays away,
  the error says so and does not blame the pods. The wait for the
  database's primary, just before, no longer ends at a refused connection
  either.
