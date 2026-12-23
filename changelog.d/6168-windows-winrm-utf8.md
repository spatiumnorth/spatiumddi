### Fixed

- **Windows DNS and DHCP: non-ASCII text read over WinRM arrives intact** ([#6168](https://github.com/spatiumnorth/spatiumddi/issues/6168)). PowerShell wrote its output in the server's console code page and SpatiumDDI read it as UTF-8, so a TXT value, zone name, scope name or description such as `Zürich café` came back damaged, and a later sync or save wrote the damaged text to Windows. Values an earlier version already stored damaged are not repaired: compare them with Windows, then delete or retype them.
