### Fixed

- **A name template's padding width is at most 99 in IPAM templates and
  multicast bulk allocate,** as it already was on IPAM bulk allocate, and
  a child name template is at most 255 characters. A template saved
  earlier with a wider token is refused when it is applied: edit it.
