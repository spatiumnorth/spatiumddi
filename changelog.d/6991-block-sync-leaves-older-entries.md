### Fixed

- **Block Sync leaves an entry that was on the firewall before the block
  (#6991).** When an address was in the OPNsense alias already, or had the tag
  on a Palo Alto firewall, a block of the same address took it over: once the
  block was lifted or had run out, the entry of the firewall's administrator was
  gone. Now SpatiumDDI only takes out what it has put in. The Lift dialog says
  where an address stays blocked for that reason. A block from before this
  upgrade cannot tell and is lifted as before. While an OPNsense firewall has no
  alias of the name that is set, the target says so, and nothing new is blocked
  until the name is right. A block that ends in that time is still lifted from
  the alias it was put in, when the firewall has that one.
- An address that is blocked while the upgrade runs can count as one that was
  there before, when an old worker has put it on the firewall in these minutes
  (#6991). Then the Lift dialog says that it stays, and the firewall's
  administrator has to take it out.
