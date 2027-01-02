### Fixed

- **SAML "Test connection" names the addresses sign-in uses.** With External URL blank it answered with `http://localhost` as the ACS URL and entity ID, and before the first save with `/auth/None/callback`. It now takes the address the same way sign-in and the SP metadata do, and names none for a provider that is not saved yet ([#6772](https://github.com/spatiumnorth/spatiumddi/issues/6772)).
