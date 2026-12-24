### Fixed

- **A Kea failover pair works whatever its servers are called (#6272).**
  A name with a space at either end, or with characters such as Chinese,
  Cyrillic or emoji, made Kea refuse the pair's configuration. Kea is now
  given a name it can take, the same on both members, with no rename
  needed; its own logs show that name. Creating or renaming a DHCP server
  trims spaces from the ends and refuses a blank name.
