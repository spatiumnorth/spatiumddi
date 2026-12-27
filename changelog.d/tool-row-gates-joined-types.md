### Fixed

- **Three Copilot / MCP tools check the second type they read.**
  `trace_circuit_impact` names overlays and sites only to a caller who
  may read them, `find_switchport` uses an IPAM MAC only for a caller who
  may read the address or its subnet (otherwise the ARP table alone), and
  `count_multicast_groups_by_vrf` names VRFs only to a VRF reader. Counts
  are unchanged, and a `withheld` field says what was left out.
