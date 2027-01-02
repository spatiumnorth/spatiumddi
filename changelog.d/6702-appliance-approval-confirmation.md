### Fixed

- Approving an appliance (and re-authorizing a revoked one) now asks for your password or authenticator code. Scripts that call approve must send `stepup_password` or `stepup_totp_code`, and the Copilot can no longer approve an appliance. An admin who signs in through a directory or SSO must set up an authenticator first, or a local admin does it.
