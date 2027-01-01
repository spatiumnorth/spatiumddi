### Fixed

- **The test button of a saved sign-in provider now tests what the dialog shows (#6414).** It used to test the stored settings, so a changed host, base DN or entity ID that was not saved yet got the answer for the old value. A secret field left blank uses the stored secret, and only at the address it was entered for: after a change of host, port or TLS checking the secret has to be entered again, as on save. The result now goes away when a setting changes, and a discovery URL probe of unsaved OIDC settings no longer answers from an earlier probe.
