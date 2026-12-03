### Fixed

- The IPAM DNS zone pickers (Allocate IP and its "Also publish in" extra zones list, Edit IP Address, Bulk edit, Bulk allocate, and the Primary Zone and Additional zones pickers of the subnet, block and space DNS settings) now append the group and view to a zone name that more than one listed zone shares, so same-named zones in different views or groups can be told apart. A role that cannot read the group or its views sees a short id in their place (#5148).
