### Fixed

- API tokens: the Revoke confirmation told every owner "you can re-enable it later", but only a superadmin can re-enable a token, and nobody can re-enable an expired one. The confirmation now says what each reader can actually do: other users are told to create a new token, an expired token is said to be gone for good, and a superadmin revoking a disabled owner's token is told the owner must be re-enabled first.
