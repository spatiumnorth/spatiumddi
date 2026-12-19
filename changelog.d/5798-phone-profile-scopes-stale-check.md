### Fixed

- DHCP Phone Profiles: `PUT /dhcp/phone-profiles/{id}/scopes` accepts `expected_scope_ids` and answers 409, naming the scopes attached or detached meanwhile, when the profile's scopes no longer match; a client that omits it replaces the list as before, and the console now sends it (#5798).
