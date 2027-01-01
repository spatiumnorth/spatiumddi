### Fixed

- **SpatiumDDI now says that a FortiGate DHCP server does not enforce MAC blocks** (#7468). A block showed as active for a FortiGate although nothing was ever sent to it. The MAC Blocks tab, the block dialog and answer on New Devices, the Copilot's block preview and Sync Leases now name the server and say to block the device on the FortiGate itself, and the block sync no longer counts a FortiGate as done.
