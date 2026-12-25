### Fixed

- **An appliance waiting for approval receives only its state.** Until you
  approve it, it is sent no host configuration, roles or upgrade orders, and
  of what it reports only the inventory on the Fleet page is stored. Once
  approved it is configured as before, and the SSH key its installer was given
  is imported then.
