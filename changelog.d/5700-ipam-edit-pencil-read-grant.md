### Fixed

- In IPAM, a role that reads every subnet and writes one, but has no read on IP addresses, no longer gets an Edit pencil that opens a dialog it cannot load ("Permission denied: need 'read' on 'ip_address'"); the pencil, the row menu's Edit and the detail's Edit are disabled and name the missing grant (#5700).
