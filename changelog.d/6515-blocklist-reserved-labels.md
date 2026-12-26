### Fixed

- **A blocking list takes no name that ends in `rpz-ip`, `rpz-client-ip`,
  `rpz-nsdname` or `rpz-nsip`.** BIND reads those as a trigger on an
  address or a name server, not on the name asked for. New entries are
  refused; one stored earlier is left out of the policy zone.
