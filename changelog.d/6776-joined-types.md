### Fixed

- **Copilot / MCP tools check the second type they read.**
  `trace_circuit_impact` names overlays and sites only to a caller who
  may read them; `find_switchport` uses an IPAM MAC only for a caller who
  may read all addresses or the address's subnet (otherwise the ARP table
  alone); `count_multicast_groups_by_vrf` names VRFs only to a VRF
  reader; `count_e911_unbound_voice_subnets` lists only the subnets you
  may read; `find_dns_encrypted_transports` names a certificate only to a
  certificate-store reader; `find_dns_secondary_health` needs read on both
  DNS zones and DNS server groups, as its REST routes do; and `list_vrfs` matches an AS number only for
  an ASN reader. Counts are unchanged, and a `withheld` field or the
  tool's message says what was left out. The built-in
  Auditor and Compliance Editor therefore no longer get the certificate's
  name.
