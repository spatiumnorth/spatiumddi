### Fixed

- **Docs: what an appliance node is.** The installation guide now has a table of the three choices behind a node (what was installed, membership of the control-plane cluster, the services it runs) and says what a fourth node does. TOPOLOGIES.md no longer says that a second "First node" install can be promoted, which the API refuses, and it and APPLIANCE.md no longer say that a promoted DNS appliance gets no PostgreSQL copy (#6375).
