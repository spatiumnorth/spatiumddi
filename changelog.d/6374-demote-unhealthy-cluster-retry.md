### Fixed

- **Appliance: a demote no longer fails because etcd briefly answered "unhealthy cluster"** (#6374). etcd gives that answer just after the leader has changed, for instance when two control-plane nodes are demoted together. The leaving node now asks again for up to a minute, with k3s still running, and the demote fails only if the answer does not clear.
