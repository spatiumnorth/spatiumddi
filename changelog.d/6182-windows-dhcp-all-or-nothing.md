### Fixed

- **Windows DHCP: a save that fails no longer leaves part of it behind
  (#6182, #6175, #6177).** A scope, reservation or exclusion change that
  Windows refuses is undone on every server of the group, and one that
  cannot be reached is found before anything is written. Creating a
  failover relationship no longer hangs, and changing one to hot standby
  works; Windows keeps the roles fixed when the relationship was created. An address import
  no longer keeps Static DHCP addresses that Windows refused to reserve.
