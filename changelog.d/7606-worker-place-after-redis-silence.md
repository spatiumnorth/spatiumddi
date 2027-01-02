### Fixed

- **Background jobs no longer stop for good after Redis was silent for some
  seconds (#7606).** A job that ended while Redis did not answer kept its
  place in the worker. Once all places were lost, no DNS or DHCP change
  reached a server and no check or alert ran until the worker was restarted,
  while its health read as good.
