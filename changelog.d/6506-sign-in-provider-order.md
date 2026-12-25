### Fixed

- **Changes to which sign-in providers are asked for a password ask for the confirmation.** LDAP, RADIUS and TACACS+ providers are tried in order, and each one tried receives what was typed. Where their accounts or group mappings reach superadmin, adding an enabled one, turning one on, changing where or how an enabled one connects, or changing the order of the enabled ones (by priority, or by a rename at an equal priority) now asks for your password, or an authenticator code for an account without one. Turning a provider off or deleting it does not ask.
