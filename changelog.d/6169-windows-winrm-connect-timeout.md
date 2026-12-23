### Fixed

- **Windows DNS and DHCP: an unreachable WinRM port is reported in 10 seconds** ([#6169](https://github.com/spatiumnorth/spatiumddi/issues/6169)). Test Connection, record and zone writes and other calls waited about 135 seconds, so the web page showed "did not answer" after 60 seconds and never the connection error.
