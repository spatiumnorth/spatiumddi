### Fixed

- **Ending one session from the Sessions page now works however often that session has been refreshed.** Revoking a row that had since been refreshed 64 times or more did nothing and still answered success, and so did the sign-out of a reused refresh cookie for the other holder. Both now reach the session in use. If it cannot be found because its records are damaged, Revoke answers an error instead of success, and a reused cookie signs out every session of the account.
