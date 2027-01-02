### Fixed

- The LDAP sign-in provider dialog shows the port in use for a provider stored without one (389 without SSL, 636 with) instead of 636, and no longer stores a port unless one is typed, so an unrelated edit does not move sign-ins to another port.
