### Added

- **The audit log keeps enough to put a change back (#883).** An edit of an
  IP space, block, subnet, address or NAT mapping, single or bulk, now records
  the old and the stored new value of every field that changed, and names them
  in `changed_fields`. A permanent delete of an IP address, DHCP reservation,
  DHCP pool or DNS record records the whole row. A value kept only in part (cut
  at 2,048 characters, or redacted) is named in `_incomplete_fields`. There is
  no undo button yet, and only changes made from this release can be undone
  later.
  Screenshot: none — audit row content only; no new page or control.

### Changed

- **Audit forward and webhook payloads for IPAM edits (#883).** `old_value` and
  `new_value` of an IPAM update row now hold only the fields that changed, so a
  syslog or webhook receiver that read an unchanged field from `new_value` no
  longer finds it; a save that changed nothing carries neither. Rows with old
  values also carry `_incomplete_fields`, and permanent deletes carry the whole
  row, so audit rows hold more of what is stored on those objects.
- **Compliance-change alerts now fire for permanently deleted addresses
  (#883).** A permanent delete of an address in a PCI, HIPAA or internet-facing
  subnet (single, bulk or orphan purge, one alert per address) was skipped
  because the audit row did not name the subnet. It now does.
