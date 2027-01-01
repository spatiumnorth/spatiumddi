### Fixed

- **OIDC "Test connection" asks the address in the form.** After one good test in Add Provider, every other discovery URL answered "discovery OK" for an hour with the first server's details, and a saved provider's test could answer for a server that was gone. The test now fetches each time, and an edited discovery URL is read anew at sign-in by every API process ([#7133](https://github.com/spatiumnorth/spatiumddi/issues/7133)).
