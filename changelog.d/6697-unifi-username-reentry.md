### Fixed

- Moving a UniFi controller's mode, host, port or cloud host ID (or turning TLS checking down) on a username + password sign-in now asks for the user name again along with the password, both on Save and on Test Connection. The API never returns the user name, so it is treated like the password.
