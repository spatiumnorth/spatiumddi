### Fixed

- Edit Subnet, Edit IP Block and Edit Address no longer put back a custom field or tag another client changed while the dialog was open: Save re-reads the row and applies only the keys the operator changed, and when both changed the same key the Save is refused with a message naming it (#5084).
