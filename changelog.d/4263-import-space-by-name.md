### Fixed

- **The NetBox and phpIPAM imports match an IP space by name only among
  the install-wide spaces (#4263).** When a tenant owns a space with the
  name of a NetBox VRF or a phpIPAM section, the import now uses the
  install-wide space of that name, or makes one, as the CSV import does.
  To import into a tenant's space, pick it as the single target space;
  the preview names the tenant. With one space per VRF or section, the
  preview also says when a tenant has a space of one of those names: rows
  an earlier import put there are not matched, so they are imported again
  into the install-wide space.
