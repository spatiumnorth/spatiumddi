### Fixed

- **Windows DHCP: deleting many reservations at once works (#6182).** With
  more than about 75 reservations in one Windows scope, the delete was
  refused and nothing changed. Undoing a failed change also puts
  reservations with long names and descriptions back.
