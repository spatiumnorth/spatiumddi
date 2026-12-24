### Changed

- The re-authentication a SAML user does before setting up two-factor authentication now needs a sign-in they take part in. If the identity provider reports that it signed them in automatically (Kerberos, Windows integrated authentication, an earlier session or the client's address), two-factor setup is not started, and the Account page and the audit log say why. To allow it, require a password or another sign-in step for SpatiumDDI at the identity provider. Signing in is unchanged.
