### Fixed

- A resolver entry that is not an IP address, such as a host name, made a DNS
  propagation check or a DNSBL check answer "Internal Server Error". The
  propagation checks and the DNSBL settings now refuse such an entry and name
  it, and a DNSBL resolver list already stored with one is reported as the
  check's error until it is replaced (#6518).
