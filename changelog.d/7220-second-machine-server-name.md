### Fixed

- **A second DNS or DHCP machine registered under a server name already in use is refused while the first one still runs** (#7220). It used to be let in at once, and two DHCP machines then handed out the same addresses. A replaced machine or a re-made container is let in by itself once the old one has been silent for about a minute.
