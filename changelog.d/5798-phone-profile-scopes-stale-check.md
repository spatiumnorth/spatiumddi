### Fixed

- DHCP Phone Profiles: `PUT /dhcp/phone-profiles/{id}/scopes` accepts `expected_scope_ids` and answers 409, naming the scopes attached or detached meanwhile, when the profile's scopes no longer match; a client that omits it replaces the list as before, the profile row is locked while the lists are compared, and the console now sends it and shows the conflict message (#5798).
