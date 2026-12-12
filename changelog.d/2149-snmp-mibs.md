### Added

- SNMP MIB modules `SPATIUM-SMI` and `SPATIUMDDI-MIB` under `mibs/`, rooted at enterprise number 67298 (Spatium North Inc.): platform and slot upgrade state, roles and health, host-config apply status, DNS and DHCP status and counters, per-scope and per-pool DHCP occupancy, DHCP HA state, and six notifications. Definitions only; serving them over SNMP and sending the traps follow in #2150 and #2151. `make mibs-check` and a CI job validate them with smilint, Net-SNMP and pysmi (#2149).
