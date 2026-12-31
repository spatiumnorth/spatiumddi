### Fixed

- **After a restore of an "Exclude secrets" backup the API tokens are no
  longer called active (#6782).** Such a backup does not hold them, so
  every one of them is refused (401). The API Tokens page still listed them
  as Active, and changing the password, the first thing to do after such a
  restore, said that they "are still active". The page now lists them as
  "Cleared by a restore" and the password change does not count them, also
  on an install that restored such a backup before this release. Re-enabling
  one is refused, because it would still get a 401. The result of the
  restore says to create new ones.
