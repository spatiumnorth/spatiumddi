### Fixed

- **A very long import no longer runs the database primary out of memory** (#6381). The api now closes a database connection once it is 10 minutes old, so the Postgres process behind it cannot keep growing, and the Postgres memory limit allows 32 MiB for each connection instead of 14. The higher limit changes the appliance's Postgres settings on control planes of more than one node and on single nodes with less than about 13 GiB of RAM, and the Helm chart's derived limit (about 12.5 GiB at the chart's defaults): Postgres restarts once after the upgrade where its limit moves.
