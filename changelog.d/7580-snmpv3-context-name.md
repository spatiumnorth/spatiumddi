### Fixed

- **The SNMPv3 context name of a network device is now sent (#7580).** Test
  Connection and every poll ask in that context. Before, the name was saved
  and never used, so a router with several VRFs answered with its default
  tables. A MAC address already filled in from the wrong table is not
  replaced by a later poll; clear it by hand.
