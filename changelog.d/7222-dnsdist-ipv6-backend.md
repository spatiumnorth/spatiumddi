### Fixed

- **The dnsdist front of PowerDNS answers on a Docker network that has IPv6** (#7222). It wrote the backend's IPv6 address without brackets; it now brackets it, and uses the IPv4 address when the name has both.
