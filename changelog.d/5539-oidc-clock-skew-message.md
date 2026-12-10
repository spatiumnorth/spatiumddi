### Fixed

- An OIDC sign-in refused because the ID token's expiry or issue time disagrees with this host's clock now says it is a clock problem (check NTP on the SpatiumDDI host and the identity provider) instead of "check provider configuration"; the log line carries the same hint. Other refusals keep their message.
