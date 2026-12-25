### Fixed

- **Appliance: a demote no longer fails because etcd briefly answered "unhealthy cluster"** (#6374). etcd can give that answer for a moment, and did when two control-plane nodes were demoted together. The leaving node now asks again for about a minute, with k3s still running, and the demote fails only if the answer does not clear.
