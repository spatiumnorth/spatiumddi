### Added

- **The audit log keeps enough to put a change back (#883).** An edit of an
  IP space, block, subnet, address or NAT mapping, single or bulk, now records
  the old and the stored new value of every field that changed, and names them
  in `changed_fields`. A permanent delete of an IP address, DHCP reservation,
  DHCP pool or DNS record records the whole row. A value kept only in part (cut
  at 2,048 characters, or redacted) is named in `_incomplete_fields`. IPAM
  update rows no longer repeat fields the edit did not change. There is no undo
  button yet, and only changes made from this release can be undone later.
  Audit rows, and so audit forwards and event webhooks, now carry more of what
  is stored on those objects.
  Screenshot: none — audit row content only; no new page or control.
