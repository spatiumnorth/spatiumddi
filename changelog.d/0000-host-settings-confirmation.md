### Fixed

- Saving appliance host settings now asks for your password or authenticator code when the change adds an SSH key, loosens SSH access, or changes package sources, their keys, proxies or unattended upgrades. Scripts that make such a change through `PUT /settings` must send `stepup_password` or `stepup_totp_code`. Install-time SSH keys reported by an appliance are imported only once it is approved.
