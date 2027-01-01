### Fixed

- **An authenticator can no longer be set up while the account's sign-in provider is turned off.** A session that was still open when an LDAP, RADIUS, TACACS+, OIDC or SAML provider was turned off could set up two-factor authentication on the strength of a recent sign-in. The Account page now says why the set-up is unavailable, and an enrolment that was started before cannot be finished while the provider is off. Turn the provider on again and it works as before. Local accounts are not affected, and an authenticator that was already set up stays.
