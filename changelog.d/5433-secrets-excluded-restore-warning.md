### Fixed

- Restoring an Exclude-secrets backup, from a file or from a backup destination, now warns before Apply that nobody can sign in afterwards (local passwords, sessions and API tokens are cleared) and requires an acknowledgement; the manifest preview returns a `secrets_excluded` flag, and the archive README and the Exclude secrets help text say the same.
