### Fixed

- A DNS pool created or edited through the API with a TCP health check and no target port is now refused with a 422, the same rule the Edit pool dialog applies; before, the pool was accepted and could never pass a check, so it never served its name. A health-check port outside 1-65535 is refused too (#5429).
