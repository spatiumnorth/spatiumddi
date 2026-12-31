### Fixed

- **Block Sync lifts a block from where it was put (#6990).** After the
  firewall alias, tag or UniFi site of an armed target was changed, a lift, an
  expiry or a disarm looked in the new one only. The address stayed blocked in
  the old one, and the page no longer listed it. For Meraki, a client that
  another network had seen since, or that none had seen for 31 days, stayed
  blocked in the same way. Now each push keeps where it was put and is taken
  out of there. When you change the name, blocks in force move along: into the
  new one first, then out of the old one. What a device refuses stays on the
  page as an error, with the name of the place, until it is out. Two pushes to
  one target no longer run at the same time. When switching a target off fails
  half way, the target says so.
- Blocks from before this upgrade count as put where their target points at the
  upgrade (#6990). If you changed an alias, tag or site before, look for
  leftovers in the old one on the device.

### Migrations

- `f2a6d8c04b97` (#6990) adds `network_block_push.places`, filled with the
  alias, tag or site that is set now.
