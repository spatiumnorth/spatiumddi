### Fixed

- Edit DHCP Scope, Edit Client Class and Edit Option Template no longer put back a DHCP option (or, for a scope, a relay address) another client changed while the dialog was open: Save re-reads the row and applies only the entries the operator changed (#5178).
