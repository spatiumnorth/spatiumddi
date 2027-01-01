### Fixed

- **A Windows DNS server written by dynamic updates now gets an MX priority of 0 as 0** ([#6748](https://github.com/spatiumnorth/spatiumddi/issues/6748)). It was sent as 10, so a primary and its backup became equal, a null MX stopped being one, and Sync with server added a second MX at 10. A record already sent wrong stays so until its name is written again: change its TTL once. If Sync with server already added a second MX at 10, delete that one.
