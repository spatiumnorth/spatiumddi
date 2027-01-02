### Fixed

- Windows cutover: Roll back of a DHCP scope now lists the devices that hold an address from SpatiumDDI which the Windows server does not know of, and says what to do for them. Windows has such an address as free and may give it out a second time. The runbook no longer says that a rollback is invisible to clients (#7394).
