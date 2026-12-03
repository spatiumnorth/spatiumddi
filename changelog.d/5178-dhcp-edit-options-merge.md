### Fixed

- Edit DHCP Scope, Edit Client Class, Edit Option Template, Edit PXE profile and Edit Phone Profile no longer put back a DHCP option, relay address or boot rule another client changed while the dialog was open: Save re-reads the row and applies only the entries the operator changed, and when both changed the same entry the Save is refused with a message naming it (#5178).
