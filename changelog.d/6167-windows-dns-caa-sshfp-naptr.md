### Fixed

- **A single CAA, SSHFP, NAPTR or TLSA record can be written to Windows DNS with WinRM credentials** ([#6167](https://github.com/spatiumnorth/spatiumddi/issues/6167)), and these types are now read back by sync, drift and import.
