### Added

- **Edit and delete locks on IPAM, DNS and DHCP objects (#3361).** A
  space, block, subnet, address, DNS server group, view, zone, record,
  DHCP scope or static reservation can be locked with a required reason.
  A `delete` lock keeps the object from being deleted; an `edit` lock
  also freezes its operative fields (address, name, CIDR, record value
  and TTL, SOA, scope ranges) while description, tags, custom fields and
  owner stay editable. Refusals are `423 Locked` with
  `code: "resource_locked"` naming the object, level and who locked it.
  A parent delete, split, merge or move that would take a locked object
  with it is refused naming it; bulk edits and deletes skip locked rows
  and report each one; an IPAM change the DNS sync would carry into a
  locked record is refused, and the automatic writers skip it. New
  `lock` permission per resource type, `/api/v1/locks`, and the
  `find_locked_resources` Copilot tool. Integration-owned rows cannot be
  locked.

- An edit-locked IP address that mirrors a DHCP reservation now also
  refuses the reservation's own hostname / MAC / address edit and its
  delete (#3361).

- A DNS server group's edit lock now also freezes its ACLs, TSIG keys,
  trust anchors and server options (an ACL's description and a key's
  notes stay editable) (#3361).
- New `resource_lock_removed` alert rule (seeded disabled): one event per
  unlock naming who removed the lock, what it protected and the reason
  given. The DNS drift report lists each locked record whose live value
  on a server differs from the saved one (#3361).

- The locks show in the UI on every lockable type: a padlock and a
  Lock / Unlock action (reason dialog, behind the `lock` grant), Delete
  disabled with the reason on a locked row, and a "Locked" filter on the
  IPAM, DNS record / zone and DHCP scope / static lists (#3361).

### Migrations

- `a3361c0de1f7` — #3361, adds the lock columns to `ip_space`,
  `ip_block`, `subnet`, `ip_address`, `dns_server_group`, `dns_view`,
  `dns_zone`, `dns_record`, `dhcp_scope` and `dhcp_static_assignment`.

- The lock now reaches the write paths that went around the plain edit and
  delete routes (#3361): deleting an alias that is a locked record; the
  Copilot DNSSEC sign / unsign and dynamic-update ACL proposals on an
  edit-locked zone; applying an IPAM template or a DHCP option template to
  an edit-locked block, subnet or scope; a DHCP reservation (REST or
  proposal) created at, or moved to, an edit-locked address; the DHCP and
  DNS importers' `overwrite` over a locked scope or zone (reported as
  failed, left as it was); the per-subnet address CSV import and the NetBox
  import over a locked address (reported, not rewritten); a new block
  adopting an edit-locked block or subnet; and the Windows cutover's scope
  activation and TTL pre-flight.

- Integration mirrors (Docker, Kubernetes, UniFi, Proxmox, Tailscale, NetBird,
  OPNsense, cloud) leave a locked IPAM address alone (#3361): they do not
  adopt an operator row that carries a lock, and the sync reports it as
  skipped (locked). The Windows cutover refuses an edit-locked managed scope
  as a blocker, before anything is changed on either server.
