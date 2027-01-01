### Fixed

- **An unusable value from an identity provider ends on the sign-in page
  (#6863).** An OpenID Connect `groups` claim that is a number answered
  500, and a subject, user name or display name too long for an account
  answered 422, both with no audit row. Each now returns to the sign-in
  page with a reason and writes a row. An over-long value is refused,
  never cut: an existing account whose user name has grown too long at
  the provider still signs in. A user name, subject or display name claim
  that is a list, an object or a boolean is now refused.
