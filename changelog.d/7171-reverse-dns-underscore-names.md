### Fixed

- The reverse DNS sweep stores a PTR label such as `web_01` as `web-01`. An address it named with the underscore before can be saved again: a host name that was not changed is no longer refused.
