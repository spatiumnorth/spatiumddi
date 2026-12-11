### Fixed

- OIDC sign-in no longer fails with "The token is not yet valid" when the appliance's clock trails the identity provider's by a few seconds; the ID token's `iat` / `nbf` / `exp` checks now allow 60 s of clock skew (#5519).
