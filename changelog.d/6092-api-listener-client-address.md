### Fixed

- The api's own TLS listener (port 8443, used by the appliance supervisors) reports the address a connection came from in `X-Real-IP`, as the web frontend does, so a sign-in or change made through it is recorded with the caller's address.
