### Fixed

- Sending a DHCP scope or subnet to the Trash and restoring it no longer deletes a reservation's BACnet/IP device and multicast memberships for good or unlinks its DICOM AE: the address row is kept, as it already was for E911 bindings, DNS aliases and OT descriptors, so the restore brings them back on the same address.
