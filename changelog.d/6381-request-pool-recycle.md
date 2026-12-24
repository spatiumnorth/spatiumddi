### Fixed

- **A very long import no longer runs the database primary out of memory** (#6381). The api now closes a database connection once it is 10 minutes old, so the Postgres process behind it cannot keep growing. On appliance control planes of several large nodes, the Postgres memory limit also rises, as far as the node has free memory; Postgres restarts once there after the upgrade. Single nodes, smaller nodes and the Helm chart keep their limit.
