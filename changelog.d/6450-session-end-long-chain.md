### Fixed

- **Ending one session from the Sessions page now works however often that session has been refreshed.** Revoking a row that had since been refreshed 64 times or more did nothing and still answered success, and so did the sign-out of a reused refresh cookie for the other holder. Both now reach the session in use. If it cannot be found because its records are damaged, Revoke answers an error instead of success, and a reused cookie signs out every session of the account.
- **A refresh at the same moment can no longer carry a session past a sign-out, a password change or reset, or an account being disabled.** In a narrow overlap of two refreshes, the newest session could stay signed in.
- **A Revoke that is refused on the Sessions page now says why.** The page showed nothing when the server turned it down.
