### Fixed

- The DHCP import no longer stores lease times that make Kea refuse its whole configuration, such as a maximum below the default: the lease is held between the minimum and maximum, as ISC dhcpd does, and the preview says so. A file without any lease time now gets its source server's default (43200 seconds for dhcpd, 7200 for Kea) instead of 86400, with a notice ([#6674](https://github.com/spatiumnorth/spatiumddi/issues/6674)).
