### Fixed

- **A "Test Connection" answer no longer stays beside settings that were not tested (#6390).** After a test, changing the address, port, a credential, a TLS box or a CA bundle left the old green "Authenticated" (or red error) in place. The answer now goes away when a setting the test uses is changed, in the server, device, integration, AI provider and import forms. The sign-in provider dialog is not changed yet.
