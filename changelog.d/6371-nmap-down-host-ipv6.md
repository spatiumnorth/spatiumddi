### Fixed

- **An Nmap scan now says when an address is down, and scans IPv6 targets** ([#6371](https://github.com/spatiumnorth/spatiumddi/issues/6371)). A single address that does not answer reads "down" instead of "unknown". An IPv6 address or range gets `-6` by itself, where it used to complete without scanning anything. A scan in which nmap could scan no address is marked failed, for example an IPv6 target on a worker with no IPv6 route.
