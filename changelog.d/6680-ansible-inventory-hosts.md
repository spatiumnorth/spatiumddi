### Fixed

- **The Ansible inventory lists hosts only, and all of them (#6680).** It had
  the network and the broadcast address of every subnet as hosts. And where IP
  spaces use the same addresses it lost hosts: one whose hostname and address
  were both taken replaced the host that had them, and a play on the group of
  one space could run with the data of another. Such a host is now called by
  its address and its space, `10.0.0.5_Branch_2`. When several addresses share
  a hostname, the one that was created first is called by it, and the others by
  their address. One that is deleted, deprecated or available comes last, so a
  host that has moved keeps its name. Before, the order of the rows in the
  database decided that, and an edit could change it. If you use `--limit` or
  `host_vars` with such a hostname, or with an address that several IP spaces
  use, check once after the upgrade which host has it.
