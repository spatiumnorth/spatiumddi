### Fixed

- A DHCP import into a group with a Windows DHCP server or a FortiGate now writes the imported scopes to it, and removes there the reservations an Overwrite removed. A scope that could not be written is left switched off and named in the result. Applying an option template now writes the scope too (#7576).
