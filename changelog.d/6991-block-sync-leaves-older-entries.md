### Fixed

- **Block Sync leaves an entry that was on the firewall before the block
  (#6991).** When an address was in the OPNsense alias already, or had the tag
  on a Palo Alto firewall, a block of the same address took it over: once the
  block was lifted or had run out, the entry of the firewall's administrator was
  gone. Now SpatiumDDI only takes out what it has put in. The Lift dialog says
  where an address stays blocked for that reason. A block from before this
  upgrade cannot tell and is lifted as before.
