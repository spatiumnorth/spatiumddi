### Fixed

- **Settings no longer takes an External URL that no link can be built from** (#6587). A value such as `ddi.example.com` without `https://` was saved, and SAML and OIDC sign-in then failed. Save now asks for a full `http://` or `https://` address (or an empty box), in the API too. A value saved earlier is left as it is: Settings marks it, and the SAML metadata page says to correct it.
