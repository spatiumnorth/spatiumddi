### Fixed

- **LDAP with StartTLS works against Active Directory and Samba.** Sign-in and Test connection asked the directory for its schema between StartTLS and the bind, which these refuse with `operationsError`, so every sign-in failed ([#6683](https://github.com/spatiumnorth/spatiumddi/issues/6683)).
